//! The five MCP tools of simple mode. Their names are their own, so the
//! strict path's tools, delete fence and catalogue are not involved.
use super::{
    Caps,
    command::{Progress, Report},
    guest::{Command, Output},
    host::{Host, Refused, State, Status},
    scratch::parse_id,
};
use arx_guest::{
    ScriptStatus,
    simple::{MAX_SCRIPT, MAX_TIMEOUT_S, MIN_TIMEOUT_S},
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use std::{sync::Arc, time::Duration};

pub(super) const CREATE: &str = "simple_vm_create";
pub(super) const STATUS: &str = "simple_vm_status";
pub(super) const RUN: &str = "simple_vm_run";
pub(super) const RUN_STATUS: &str = "simple_vm_run_status";
pub(super) const DELETE: &str = "simple_vm_delete";
#[cfg(test)]
pub(super) const NAMES: [&str; 5] = [CREATE, STATUS, RUN, RUN_STATUS, DELETE];

/// Longer calls risk the client's own tool-call timeout.
const MAX_WAIT: u64 = 60;
/// A caller who waits for a command's whole limit also gets its verdict.
const VERDICT_SLACK: u64 = 5;
/// Encoded size of one stream in a reply: JSON inside a JSON text block, so
/// escapes count twice. Two of them and the envelope stay inside the
/// transport's 64 KiB response frame.
const STREAM_BUDGET: usize = 28 * 1024;

#[derive(Clone)]
pub(crate) struct Tools(pub(super) Arc<Host>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    #[serde(default = "default_vcpus")]
    vcpus: u32,
    #[serde(default = "default_memory")]
    memory_mib: u32,
    #[serde(default = "default_lifetime")]
    lifetime_seconds: u32,
}

fn default_vcpus() -> u32 {
    Caps::DEFAULT.vcpus
}
fn default_memory() -> u32 {
    Caps::DEFAULT.memory_mib
}
fn default_lifetime() -> u32 {
    Caps::DEFAULT.lifetime_seconds
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wait {
    #[serde(default)]
    wait_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    vm_id: String,
    script: String,
    #[serde(default = "default_timeout")]
    timeout_seconds: u32,
    #[serde(default)]
    as_root: bool,
    #[serde(default = "default_wait")]
    wait_seconds: u64,
}

fn default_timeout() -> u32 {
    60
}
fn default_wait() -> u64 {
    MAX_WAIT
}

/// How long the call that starts a command stays with it.
fn first_wait(timeout_seconds: u32, wait_seconds: u64) -> Duration {
    let (timeout, wait) = (u64::from(timeout_seconds), wait_seconds.min(MAX_WAIT));
    Duration::from_secs(if wait >= timeout {
        wait.max(timeout + VERDICT_SLACK)
    } else {
        wait
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunStatus {
    vm_id: String,
    run_id: String,
    #[serde(default)]
    wait_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delete {
    vm_id: String,
}

fn schema() -> [Tool; 5] {
    let id = json!({"type":"string","pattern":"^[0-9a-f]{32}$"});
    let tool = |name, description, properties: Value, required: &[&str]| {
        let schema = json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
        Tool::new(
            name,
            description,
            Arc::new(schema.as_object().cloned().unwrap_or_default()),
        )
    };
    [
        tool(
            CREATE,
            "Create one throwaway Ubuntu 24.04 VM without network on this machine. Returns at once; use simple_vm_status with wait_seconds until its state is running. It is removed when its lifetime ends.",
            json!({
                "vcpus":{"type":"integer","minimum":Caps::MIN.vcpus,"maximum":Caps::MAX.vcpus,"default":Caps::DEFAULT.vcpus},
                "memory_mib":{"type":"integer","minimum":Caps::MIN.memory_mib,"maximum":Caps::MAX.memory_mib,"default":Caps::DEFAULT.memory_mib},
                "lifetime_seconds":{"type":"integer","minimum":Caps::MIN.lifetime_seconds,"maximum":Caps::MAX.lifetime_seconds,"default":Caps::DEFAULT.lifetime_seconds},
            }),
            &[],
        ),
        tool(
            STATUS,
            "Show the current simple-mode VM, or how the last one ended",
            json!({"wait_seconds":{"type":"integer","minimum":0,"maximum":MAX_WAIT,"default":0,"description":"Wait up to this long while the VM is starting"}}),
            &[],
        ),
        tool(
            RUN,
            "Run a /bin/sh script in the VM, as the unprivileged user nobody unless as_root is true. Returns its status, exit code and the last part of stdout and stderr. A script still running after wait_seconds is not stopped: the reply then has status running, a run_id for simple_vm_run_status and the output so far. One script runs at a time, and its background processes end with it.",
            json!({
                "vm_id":id,
                "script":{"type":"string","minLength":1,"maxLength":MAX_SCRIPT,"description":"Write errors with >&2; /dev/stdout and /dev/stderr cannot be opened by path"},
                "timeout_seconds":{"type":"integer","minimum":MIN_TIMEOUT_S,"maximum":MAX_TIMEOUT_S,"default":default_timeout(),"description":"The script is killed after this long. The VM's own lifetime still applies."},
                "as_root":{"type":"boolean","default":false,"description":"true: run as root inside this throwaway VM, with HOME=/root. false: run as the unprivileged user nobody. Neither has any rights on the host."},
                "wait_seconds":{"type":"integer","minimum":0,"maximum":MAX_WAIT,"default":default_wait(),"description":"Wait up to this long for the script to finish before replying"},
            }),
            &["vm_id", "script"],
        ),
        tool(
            RUN_STATUS,
            "Show how far a script started by simple_vm_run is: its output so far while it is running, or its result. The VM keeps the latest script's result until the next simple_vm_run.",
            json!({
                "vm_id":id,
                "run_id":{"type":"string","pattern":"^[0-9a-f]{16}$"},
                "wait_seconds":{"type":"integer","minimum":0,"maximum":MAX_WAIT,"default":0,"description":"Wait up to this long for the script to finish"},
            }),
            &["vm_id", "run_id"],
        ),
        tool(
            DELETE,
            "Stop a simple-mode VM and delete its disk. Cannot be undone.",
            json!({"vm_id":id}),
            &["vm_id"],
        ),
    ]
}

fn parse<T: DeserializeOwned>(arguments: Map<String, Value>) -> Result<T, Refused> {
    serde_json::from_value(Value::Object(arguments))
        .map_err(|_| Refused("invalid arguments".into()))
}

fn vm_id(value: &str) -> Result<crate::vm::Id, Refused> {
    parse_id(value).ok_or_else(|| Refused("invalid vm_id".into()))
}

fn status_value(status: &Status) -> Value {
    let mut value = json!({
        "vm_id":hex::encode(status.id),
        "state":status.state.name(),
        "vcpus":status.caps.vcpus,
        "memory_mib":status.caps.memory_mib,
    });
    match &status.state {
        State::Removed(reason) | State::CleanupFailed(reason) => {
            value["reason"] = reason.as_str().into();
            if let Some(log) = &status.log {
                value["console"] = fit(log, STREAM_BUDGET).0.into();
            }
        }
        _ => value["expires_in_seconds"] = status.expires_in.as_secs().into(),
    }
    value
}

/// The longest end of `text` whose twice-encoded JSON form fits `budget`.
fn fit(text: &str, budget: usize) -> (&str, bool) {
    let mut left = budget;
    for (at, c) in text.char_indices().rev() {
        let cost = match c {
            '"' | '\\' => 4,
            '\n' | '\t' => 3,
            c => c.len_utf8(),
        };
        if cost > left {
            return (&text[at + c.len_utf8()..], true);
        }
        left -= cost;
    }
    (text, false)
}

fn report_value(report: &Report) -> Value {
    let stream = |output: &Output| {
        let (text, cut) = fit(&output.text, STREAM_BUDGET);
        json!({"text":text,"truncated":cut || output.truncated})
    };
    let mut value = json!({
        "run_id":report.run_id,
        "stdout":stream(&report.stdout),
        "stderr":stream(&report.stderr),
    });
    match report.progress {
        Progress::Running { elapsed } => {
            value["status"] = "running".into();
            value["elapsed_seconds"] = elapsed.as_secs().into();
        }
        Progress::Finished { status, exit_code } => {
            value["status"] = match status {
                ScriptStatus::Exited => "exited",
                ScriptStatus::Unavailable => "unavailable",
                ScriptStatus::TimedOut => "timed_out",
                ScriptStatus::LaunchFailed => "launch_failed",
                ScriptStatus::Terminated => "terminated",
            }
            .into();
            value["exit_code"] = exit_code.into();
        }
    }
    value
}

pub(super) fn call(
    host: &Arc<Host>,
    name: &str,
    arguments: Map<String, Value>,
) -> Result<Value, Refused> {
    match name {
        CREATE => {
            let args: Create = parse(arguments)?;
            let caps = Caps {
                vcpus: args.vcpus,
                memory_mib: args.memory_mib,
                lifetime_seconds: args.lifetime_seconds,
            };
            host.create(caps).map(|status| status_value(&status))
        }
        STATUS => {
            let args: Wait = parse(arguments)?;
            let wait = Duration::from_secs(args.wait_seconds.min(MAX_WAIT));
            Ok(host
                .status(wait)
                .map_or_else(|| json!({"state":"none"}), |status| status_value(&status)))
        }
        RUN => {
            let args: Run = parse(arguments)?;
            let wait = first_wait(args.timeout_seconds, args.wait_seconds);
            let command = Command {
                script: args.script,
                timeout_s: args.timeout_seconds,
                as_root: args.as_root,
            };
            host.run(vm_id(&args.vm_id)?, command, wait)
                .map(|report| report_value(&report))
        }
        RUN_STATUS => {
            let args: RunStatus = parse(arguments)?;
            let wait = Duration::from_secs(args.wait_seconds.min(MAX_WAIT));
            host.run_status(vm_id(&args.vm_id)?, &args.run_id, wait)
                .map(|report| report_value(&report))
        }
        DELETE => {
            let args: Delete = parse(arguments)?;
            host.delete(vm_id(&args.vm_id)?)?;
            Ok(json!({"vm_id":args.vm_id,"state":"removed"}))
        }
        _ => Err("unknown tool".into()),
    }
}

impl ServerHandler for Tools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: schema().into(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let host = self.0.clone();
        let result = tokio::task::spawn_blocking(move || {
            call(&host, &request.name, request.arguments.unwrap_or_default())
        })
        .await
        .unwrap_or_else(|_| Err("internal error".into()));
        let (value, error) = match result {
            Ok(value) => (value, false),
            Err(Refused(reason)) => (json!({"error":reason}), true),
        };
        let text = vec![ContentBlock::text(value.to_string())];
        Ok(if error {
            CallToolResult::error(text)
        } else {
            CallToolResult::success(text)
        }
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_cut_from_the_front_to_its_encoded_size() {
        assert_eq!(fit("abc", 3), ("abc", false));
        assert_eq!(fit("abcd", 3), ("bcd", true));
        assert_eq!(fit("a\nb", 4), ("\nb", true));
        assert_eq!(fit("é1", 2), ("1", true));
        for noisy in ["\"\\", "\n\t", "\u{fffd}", "x"] {
            let noisy = noisy.repeat(super::super::guest::TAIL);
            let (tail, cut) = fit(&noisy, STREAM_BUDGET);
            let twice = json!(json!(tail).to_string()).to_string();
            assert!(cut && twice.len() <= STREAM_BUDGET + 8, "{}", twice.len());
        }
        // Both streams at their limit still fit one response frame.
        const { assert!(2 * STREAM_BUDGET + 4096 < crate::local::RESPONSE_LIMIT) };
    }

    #[test]
    fn a_call_waits_for_a_short_command_and_never_much_beyond_a_minute() {
        let wait = |timeout, wait| first_wait(timeout, wait).as_secs();
        assert_eq!((wait(60, 60), wait(5, 60), wait(5, 5)), (65, 60, 10));
        assert_eq!((wait(1800, 60), wait(1800, u64::MAX)), (60, 60));
        assert_eq!((wait(60, 3), wait(60, 0), wait(1, 0)), (3, 0, 0));
    }

    #[test]
    fn tools_have_their_own_names() {
        assert_eq!(schema().map(|tool| tool.name.to_string()), NAMES);
        for name in NAMES {
            assert!(!crate::mcp::vm::forwarded_tool(name), "{name}");
        }
    }
}
