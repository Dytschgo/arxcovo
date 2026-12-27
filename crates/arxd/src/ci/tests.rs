//! Whole pipelines against fake daemons that speak the real protocol, on a
//! paused clock, and one over the real authenticated local transport.
use super::{
    config::Pipeline,
    execute,
    jobs::{Outcome, Report},
    plan,
    scheduler::schedule,
    session::{Connect, installed_clients},
};
use crate::service::Shutdown;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

const VM: &str = "0123456789abcdef0123456789abcdef";
const OTHER_VM: &str = "ffffffffffffffffffffffffffffffff";
const RUN: &str = "0123456789abcdef";

/// The client file named `name`. Only the fakes read the name again.
fn client(name: &str) -> PathBuf {
    let root = if cfg!(windows) {
        r"C:\private-clients"
    } else {
        "/private-clients"
    };
    Path::new(root).join(name)
}

fn host(name: &str) -> Value {
    json!({"name": name, "client_config": client(name), "runs_on": "local_host"})
}

fn remote(name: &str, node: u64) -> Value {
    json!({"name": name, "client_config": client(name),
        "runs_on": {"remote_host": {"node": node, "workspace": "arxcovo"}}})
}

fn vm(name: &str) -> Value {
    json!({"name": name, "client_config": client(name), "runs_on": {"simple_vm": {}}})
}

fn command(name: &str, needs: &[&str], targets: &[&str]) -> Value {
    json!({"name": name, "needs": needs, "targets": targets,
        "run": {"command": {"tool": "cargo", "args": ["check"]}}})
}

fn script(name: &str, needs: &[&str], targets: &[&str]) -> Value {
    json!({"name": name, "needs": needs, "targets": targets, "run": {"script": "uname -a"}})
}

fn file(targets: &[Value], jobs: &[Value]) -> Value {
    json!({"version": 1, "max_parallel": 4, "targets": targets, "jobs": jobs})
}

fn parse(file: &Value) -> Result<Pipeline, String> {
    Pipeline::parse(file.to_string().as_bytes()).map_err(|refusal| refusal.to_string())
}

/// How a fake daemon answers one tool call.
enum Reply {
    Value(Value),
    After(u64, Value),
    /// The tool's own error.
    Fault(&'static str),
    /// A protocol error with its `data`.
    Error(i64, &'static str, Value),
    Text(&'static str),
    Hang,
    Close,
}

/// The client's name, the tool and the arguments.
type Call = (String, String, Value);
type Answer = dyn Fn(&str, &str, &Value) -> Reply + Send + Sync;

/// Every daemon of a test. It gets the client's name, the tool and the
/// arguments, and keeps them.
#[derive(Clone)]
struct Fake {
    calls: Arc<Mutex<Vec<Call>>>,
    answer: Arc<Answer>,
}

impl Fake {
    fn new(answer: impl Fn(&str, &str, &Value) -> Reply + Send + Sync + 'static) -> Self {
        Self {
            calls: Arc::default(),
            answer: Arc::new(answer),
        }
    }

    fn connect(&self) -> Connect {
        let fake = self.clone();
        Arc::new(move |path: &Path| {
            let name = path.file_name()?.to_str()?.to_owned();
            if name == "refused" {
                return None;
            }
            let (near, far) = tokio::io::duplex(64 * 1024);
            tokio::spawn(fake.clone().serve(name, far));
            Some(near)
        })
    }

    async fn serve(self, client: String, stream: DuplexStream) {
        let mut stream = BufReader::new(stream);
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await.unwrap() == 0 {
                return;
            }
            let request: Value = serde_json::from_str(&line).unwrap();
            let id = &request["id"];
            let text = |text: String, error: bool| {
                json!({"jsonrpc": "2.0", "id": id, "result":
                    {"content": [{"type": "text", "text": text}], "isError": error}})
            };
            let reply = match request["method"].as_str().unwrap() {
                "initialize" => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
                "notifications/initialized" => continue,
                "tools/call" => {
                    let tool = request["params"]["name"].as_str().unwrap();
                    let arguments = &request["params"]["arguments"];
                    self.calls.lock().unwrap().push((
                        client.clone(),
                        tool.to_owned(),
                        arguments.clone(),
                    ));
                    match (self.answer)(&client, tool, arguments) {
                        Reply::Value(value) => text(value.to_string(), false),
                        Reply::After(seconds, value) => {
                            tokio::time::sleep(Duration::from_secs(seconds)).await;
                            text(value.to_string(), false)
                        }
                        Reply::Fault(reason) => text(json!({"error": reason}).to_string(), true),
                        Reply::Error(code, message, data) => json!({"jsonrpc": "2.0", "id": id,
                            "error": {"code": code, "message": message, "data": data}}),
                        Reply::Text(raw) => text(raw.to_owned(), false),
                        Reply::Hang => std::future::pending().await,
                        Reply::Close => return,
                    }
                }
                other => panic!("unexpected method {other}"),
            };
            // A notification before the answer must not be read as the answer.
            let frames = format!(
                "{}\n{reply}\n",
                json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {}})
            );
            if stream.write_all(frames.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    async fn run_until(&self, file: &Value, stop: &Shutdown) -> Value {
        let summary = execute(parse(file).unwrap(), self.connect(), stop).await;
        serde_json::to_value(&summary).unwrap()
    }

    async fn run(&self, file: &Value) -> Value {
        self.run_until(file, &Shutdown::default()).await
    }

    fn calls(&self, tool: &str) -> Vec<(String, Value)> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, called, _)| called == tool)
            .map(|(client, _, arguments)| (client.clone(), arguments.clone()))
            .collect()
    }
}

/// What the Windows foreground daemon answers.
fn exited(code: i32) -> Value {
    json!({"stop_reason": "exited", "exit_code": code, "cleanup_confirmed": true,
        "matches_current_user": true, "stdout": "private output", "stderr": ""})
}

fn forwarded(code: i32) -> Value {
    let end = if code == 0 { "succeeded" } else { "failed" };
    json!({"outcome": end, "target_activity": {
        "outcome": end, "exit_code": code, "cleanup_confirmed": true,
    }})
}

/// (outcome, reason) of each job.
fn outcomes(summary: &Value) -> Vec<(&str, &str)> {
    summary["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|job| {
            (
                job["outcome"].as_str().unwrap(),
                job["reason"].as_str().unwrap_or(""),
            )
        })
        .collect()
}

/// A simple-mode daemon whose script ends with `exit_code`.
fn vm_answer(tool: &str, exit_code: i32) -> Reply {
    Reply::Value(match tool {
        "simple_vm_create" => json!({"vm_id": VM, "state": "starting"}),
        "simple_vm_status" => json!({"vm_id": VM, "state": "running"}),
        "simple_vm_run" => json!({"run_id": RUN, "status": "running"}),
        "simple_vm_run_status" => {
            json!({"run_id": RUN, "status": "exited", "exit_code": exit_code,
                "stdout": {"text": "private output", "truncated": false}})
        }
        "simple_vm_delete" => json!({"vm_id": VM, "state": "removed"}),
        other => panic!("unexpected tool {other}"),
    })
}

#[test]
fn a_pipeline_file_is_refused_for_every_kind_of_mistake() {
    type Change = fn(&mut Value);
    let base = file(
        &[host("pc"), remote("linux", 2), vm("vm")],
        &[
            command("build", &[], &["pc", "linux"]),
            script("smoke", &["build"], &["vm"]),
        ],
    );
    assert!(parse(&base).is_ok());
    let cases: [(Change, &str); 33] = [
        (|f| f["version"] = 2.into(), "version"),
        (|f| f["max_parallel"] = 0.into(), "max_parallel"),
        (|f| f["max_parallel"] = 8.into(), "max_parallel"),
        (|f| f["shell"] = true.into(), "line 1"),
        (|f| f["jobs"][0]["retry"] = 1.into(), "line 1"),
        (|f| f["targets"] = json!([]), "targets"),
        (|f| f["jobs"] = json!([]), "jobs"),
        (
            |f| f["targets"] = (0..17).map(|n| host(&format!("t{n}"))).collect(),
            "targets",
        ),
        (
            |f| f["targets"][1]["name"] = "pc".into(),
            "target pc is there twice",
        ),
        (
            |f| f["jobs"][1]["name"] = "build".into(),
            "job build is there twice",
        ),
        (|f| f["jobs"][0]["name"] = "Build it".into(), "job name"),
        (|f| f["targets"][0]["name"] = "".into(), "target name"),
        (
            |f| f["targets"][0]["client_config"] = "pc.json".into(),
            "absolute",
        ),
        (|f| f["jobs"][0]["needs"] = json!(["nope"]), "needs has a"),
        (
            |f| f["jobs"][1]["needs"] = json!(["build", "build"]),
            "twice",
        ),
        (
            |f| f["jobs"][0]["targets"] = json!(["nope"]),
            "targets has a",
        ),
        (|f| f["jobs"][0]["targets"] = json!(["pc", "pc"]), "twice"),
        (|f| f["jobs"][0]["targets"] = json!([]), "no target"),
        (|f| f["jobs"][0]["needs"] = json!(["build"]), "circle"),
        (|f| f["jobs"][0]["needs"] = json!(["smoke"]), "circle"),
        (|f| f["jobs"][0]["targets"] = json!(["pc", "vm"]), "is a VM"),
        (|f| f["jobs"][1]["targets"] = json!(["pc"]), "is a host"),
        (
            |f| f["jobs"][0]["run"]["command"]["tool"] = "sh".into(),
            "approved tool",
        ),
        (
            |f| f["jobs"][0]["run"]["command"]["cwd"] = "../x".into(),
            "relative cwd",
        ),
        (
            |f| f["jobs"][0]["run"]["command"]["cwd"] = "crates".into(),
            "remote target linux",
        ),
        (
            |f| f["jobs"][0]["run"]["command"]["output_bytes"] = 8192.into(),
            "remote target linux",
        ),
        (
            |f| f["jobs"][0]["run"]["command"]["args"] = json!(["x".repeat(4097)]),
            "remote target linux",
        ),
        (|f| f["jobs"][0]["timeout_s"] = 3601.into(), "timeout_s"),
        (|f| f["jobs"][1]["timeout_s"] = 1801.into(), "timeout_s"),
        (|f| f["jobs"][1]["run"]["script"] = "".into(), "script"),
        (
            |f| f["targets"][1]["runs_on"]["remote_host"]["workspace"] = "../x".into(),
            "workspace",
        ),
        (
            |f| f["targets"][2]["runs_on"]["simple_vm"]["vcpus"] = 5.into(),
            "vcpus",
        ),
        (
            |f| f["targets"][2]["runs_on"]["simple_vm"]["image"] = "-x".into(),
            "image",
        ),
    ];
    for (index, (change, expected)) in cases.into_iter().enumerate() {
        let mut changed = base.clone();
        change(&mut changed);
        let refusal = parse(&changed).err().unwrap_or_default();
        assert!(refusal.contains(expected), "case {index}: {refusal:?}");
    }
}

#[test]
fn a_repeated_key_is_refused_and_a_refusal_repeats_no_value() {
    let good = file(&[host("pc")], &[command("build", &[], &["pc"])]).to_string();
    let twice = good.replacen('{', r#"{"version":1,"#, 1);
    assert!(Pipeline::parse(twice.as_bytes()).is_err());

    let private = "PRIVATE-VALUE";
    for (from, to) in [
        ("\"version\":1", format!("\"version\":\"{private}\"")),
        ("\"local_host\"", format!("\"{private}\"")),
        ("\"needs\":[]", format!("\"needs\":[\"{private}\"]")),
        ("\"cargo\"", format!("\"{private}\"")),
    ] {
        assert!(good.contains(from));
        let changed = good.replacen(from, &to, 1);
        let refusal = Pipeline::parse(changed.as_bytes()).err().unwrap();
        assert!(!refusal.to_string().contains(private), "{refusal}");
    }
}

#[test]
fn a_plan_lists_the_stages_without_private_values() {
    let mut jobs = [
        script("smoke", &["build", "lint"], &["vm"]),
        command("build", &["lint"], &["linux", "pc"]),
        command("lint", &[], &["pc"]),
    ];
    jobs[2]["timeout_s"] = 600.into();
    let pipeline = parse(&file(&[host("pc"), remote("linux", 7), vm("vm")], &jobs)).unwrap();
    assert_eq!(
        serde_json::to_value(plan(&pipeline)).unwrap(),
        json!({"version": 1, "max_parallel": 4, "jobs": [
            {"job": "lint", "stage": 1, "needs": [], "timeout_s": 600,
                "targets": [{"target": "pc", "runs_on": "local_host"}]},
            {"job": "build", "stage": 2, "needs": ["lint"], "timeout_s": 60,
                "targets": [{"target": "linux", "runs_on": "remote_host"},
                    {"target": "pc", "runs_on": "local_host"}]},
            {"job": "smoke", "stage": 3, "needs": ["build", "lint"], "timeout_s": 60,
                "targets": [{"target": "vm", "runs_on": "simple_vm"}]},
        ]})
    );
}

#[tokio::test(start_paused = true)]
async fn independent_jobs_run_together_and_one_target_does_one_job_at_a_time() {
    let fake = Fake::new(|client, tool, _| match tool {
        "discover_build_targets" => Reply::Value(json!({"targets": [2]})),
        _ if client == "linux" => Reply::After(10, forwarded(0)),
        _ => Reply::After(10, exited(0)),
    });
    // `same` is this computer under another name.
    let mut pipeline = file(
        &[host("pc"), host("same"), remote("linux", 2)],
        &[
            command("a", &[], &["pc"]),
            command("b", &[], &["same", "linux"]),
            command("c", &[], &["same"]),
            command("d", &["b"], &["linux"]),
        ],
    );
    let summary = fake.run(&pipeline).await;
    assert_eq!(summary["succeeded"], true, "{summary}");
    let starts: Vec<_> = summary["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|job| {
            let started = job["started_ms"].as_u64().unwrap();
            (job["target"].as_str().unwrap().to_owned(), started / 5000)
        })
        .collect();
    let expected = [("pc", 0_u64), ("linux", 0), ("same", 2), ("linux", 2)];
    assert_eq!(starts, expected.map(|(name, at)| (name.to_owned(), at)));

    pipeline["max_parallel"] = 1.into();
    let summary = fake.run(&pipeline).await;
    assert!(summary["duration_ms"].as_u64().unwrap() >= 40_000);
}

#[tokio::test(start_paused = true)]
async fn a_failed_job_skips_only_what_needs_it() {
    let fake = Fake::new(|client, _, _| Reply::Value(exited(i32::from(client == "bad") * 3)));
    let summary = fake
        .run(&file(
            &[host("bad"), host("good")],
            &[
                command("last", &["middle"], &["good"]),
                command("middle", &["first"], &["good"]),
                command("first", &[], &["bad"]),
                command("other", &[], &["good"]),
            ],
        ))
        .await;
    assert_eq!(
        outcomes(&summary),
        [
            ("skipped", "dependency"),
            ("skipped", "dependency"),
            ("failed", "exit_code"),
            ("succeeded", ""),
        ]
    );
    assert_eq!(summary["jobs"][2]["exit_code"], 3);
    assert_eq!(summary["succeeded"], false);
    assert_eq!(fake.calls("run_command").len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_host_answer_becomes_only_what_it_proves() {
    let refused = json!({"outcome": "refused"});
    let cases = [
        (Reply::Value(exited(0)), "succeeded", ""),
        (Reply::Value(exited(1)), "failed", "exit_code"),
        (
            Reply::Value(
                json!({"stop_reason": "timeout", "exit_code": null, "cleanup_confirmed": true, "matches_current_user": true}),
            ),
            "failed",
            "timeout",
        ),
        (
            Reply::Value(
                json!({"stop_reason": "output_limit", "exit_code": null, "cleanup_confirmed": true, "matches_current_user": true}),
            ),
            "failed",
            "output_limit",
        ),
        (
            Reply::Value(
                json!({"stop_reason": "exited", "exit_code": 0, "cleanup_confirmed": false}),
            ),
            "unknown",
            "cleanup_unconfirmed",
        ),
        (
            Reply::Value(json!({"stop_reason": "exited", "exit_code": 0})),
            "unknown",
            "malformed_reply",
        ),
        (
            Reply::Value(
                json!({"outcome": "succeeded", "cleanup_confirmed": true, "exit_code": 0}),
            ),
            "succeeded",
            "",
        ),
        (
            Reply::Value(
                json!({"outcome": "succeeded", "cleanup_confirmed": true, "exit_code": 1}),
            ),
            "unknown",
            "malformed_reply",
        ),
        (
            Reply::Value(json!({"outcome": "failed", "exit_code": 101, "cleanup_confirmed": true})),
            "failed",
            "exit_code",
        ),
        (
            Reply::Value(json!({"outcome": "refused", "target_activity": null})),
            "refused",
            "refused_by_target",
        ),
        (
            Reply::Value(json!({"outcome": "unknown", "target_activity": null})),
            "unknown",
            "no_result",
        ),
        (Reply::Value(json!({})), "unknown", "malformed_reply"),
        (Reply::Text("not JSON"), "unknown", "malformed_reply"),
        (
            Reply::Error(-32602, "invalid", Value::Null),
            "refused",
            "invalid_arguments",
        ),
        (Reply::Error(-32603, "busy", Value::Null), "refused", "busy"),
        (
            Reply::Error(-32603, "private reason", refused),
            "refused",
            "refused_by_target",
        ),
        (
            Reply::Error(-32603, "shutdown", json!({"outcome": "failed"})),
            "unknown",
            "no_result",
        ),
        (
            Reply::Error(-32603, "execution_failed", Value::Null),
            "unknown",
            "no_result",
        ),
        (Reply::Fault("private reason"), "unknown", "no_result"),
        (Reply::Close, "unknown", "reply_lost"),
        (Reply::Hang, "unknown", "reply_lost"),
    ];
    for (index, (reply, outcome, reason)) in cases.into_iter().enumerate() {
        let reply = Mutex::new(Some(reply));
        // A second call would find no answer: nothing is ever sent twice.
        let fake = Fake::new(move |_, _, _| reply.lock().unwrap().take().unwrap());
        let summary = fake
            .run(&file(&[host("pc")], &[command("build", &[], &["pc"])]))
            .await;
        assert_eq!(outcomes(&summary), [(outcome, reason)], "case {index}");
        assert_eq!(fake.calls("run_command").len(), 1, "case {index}");
        assert!(!summary.to_string().contains("private"), "case {index}");
    }
}

#[tokio::test(start_paused = true)]
async fn missing_or_contradictory_evidence_holds_the_host_and_blocks_dependents() {
    let local = [
        json!({"outcome":"succeeded", "exit_code":0}),
        json!({"outcome":"failed","cleanup_confirmed":null,"exit_code":1}),
        json!({"outcome":"succeeded","cleanup_confirmed":true}),
        json!({"outcome":"succeeded","cleanup_confirmed":true,"exit_code":null}),
        json!({"outcome":"succeeded","cleanup_confirmed":true,"exit_code":0,"stop_reason":"not_known"}),
        json!({"outcome":"succeeded","cleanup_confirmed":true,"exit_code":0,"metadata":{"stop_reason":"timeout"}}),
        json!({"stop_reason":"exited","cleanup_confirmed":true,"exit_code":0,"matches_current_user":false}),
        forwarded(0),
    ];
    let remote_bad = [
        exited(0),
        json!({"outcome":"succeeded","exit_code":0,"cleanup_confirmed":true}),
        json!({"outcome":"succeeded","target_activity":null,"exit_code":0,"cleanup_confirmed":true}),
        json!({"outcome":"succeeded","target_activity":{"exit_code":0,"cleanup_confirmed":true,"outcome":"failed"}}),
        json!({"outcome":"succeeded","target_activity":{"exit_code":0,"outcome":"succeeded"}}),
        json!({"outcome":"succeeded","target_activity":{"cleanup_confirmed":true,"outcome":"succeeded"}}),
        json!({"outcome":"failed","target_activity":{"exit_code":1,"outcome":"failed","cleanup_confirmed":false}}),
    ];
    for (target, replies) in [(host("pc"), &local[..]), (remote("pc", 2), &remote_bad[..])] {
        for (index, bad) in replies.iter().enumerate() {
            let reply = bad.clone();
            let fake = Fake::new(move |_, tool, _| match tool {
                "discover_build_targets" => Reply::Value(json!({"targets":[2]})),
                "run_command" => Reply::Value(reply.clone()),
                _ => panic!("unexpected dispatch"),
            });
            let summary = fake
                .run(&file(
                    &[target.clone(), vm("vm")],
                    &[
                        command("first", &[], &["pc"]),
                        command("second", &[], &["pc"]),
                        script("later", &["first"], &["vm"]),
                    ],
                ))
                .await;
            assert_eq!(summary["jobs"][0]["outcome"], "unknown", "case {index}");
            assert_eq!(summary["jobs"][1]["reason"], "target_unavailable");
            assert_eq!(summary["jobs"][2]["reason"], "dependency");
            assert_eq!(fake.calls("run_command").len(), 1);
            assert!(fake.calls("simple_vm_create").is_empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_failure_keeps_the_dedicated_or_forwarded_reason() {
    let fake = Fake::new(|client, tool, _| match (client, tool) {
        (_, "discover_build_targets") => Reply::Value(json!({"targets":[2]})),
        ("linux", _) => Reply::Value(forwarded(101)),
        _ => Reply::Value(json!({"outcome":"failed","cleanup_confirmed":true,
            "metadata":{"stop_reason":"output_limit"}})),
    });
    let summary = fake
        .run(&file(
            &[host("pc"), remote("linux", 2)],
            &[
                command("first", &[], &["pc"]),
                command("second", &[], &["linux"]),
            ],
        ))
        .await;
    assert_eq!(
        outcomes(&summary),
        [("failed", "output_limit"), ("failed", "exit_code")]
    );
}

#[tokio::test(start_paused = true)]
async fn after_an_unknown_end_a_target_gets_no_more_work() {
    let fake = Fake::new(|client, tool, _| match (client, tool) {
        ("pc", _) => Reply::Close,
        (_, "discover_build_targets") => Reply::Value(json!({"targets": [2]})),
        _ => Reply::Value(forwarded(0)),
    });
    let summary = fake
        .run(&file(
            &[host("pc"), remote("linux", 2)],
            &[
                command("first", &[], &["pc"]),
                command("only-pc", &[], &["pc"]),
                command("either", &[], &["pc", "linux"]),
            ],
        ))
        .await;
    assert_eq!(
        outcomes(&summary),
        [
            ("unknown", "reply_lost"),
            ("skipped", "target_unavailable"),
            ("succeeded", ""),
        ]
    );
    let clients: Vec<_> = fake
        .calls("run_command")
        .into_iter()
        .map(|(client, _)| client)
        .collect();
    assert_eq!(clients.iter().filter(|client| *client == "pc").count(), 1);
    assert_eq!(clients.len(), 2);
}

fn connected(target: &str, alias: &str) -> Value {
    json!({"name":target,"client_config":client("desk"),"runs_on":{"connected_host":alias}})
}

fn named_job(name: &str, target: &str) -> Value {
    json!({"name":name,"targets":[target],"run":{"build":"check"}})
}

#[test]
fn connected_jobs_send_only_a_catalog_name() {
    for invalid in [
        file(&[connected("a", "../a")], &[named_job("job", "a")]),
        file(&[host("a")], &[named_job("job", "a")]),
        file(&[connected("a", "desk")], &[command("job", &[], &["a"])]),
        file(&[connected("a", "desk")], &[script("job", &[], &["a"])]),
    ] {
        assert!(parse(&invalid).is_err());
    }
    let mut good = file(&[connected("a", "mini")], &[named_job("check", "a")]);
    assert_eq!(
        json!(plan(&parse(&good).unwrap()))["jobs"][0]["targets"][0]["runs_on"],
        "connected_host"
    );
    for bad in [
        json!("cargo test"),
        json!("../x"),
        json!({"name":"x","args":[]}),
        json!(""),
    ] {
        good["jobs"][0]["run"]["build"] = bad;
        assert!(parse(&good).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn connected_jobs_overlap_across_machines_but_share_each_alias_slot() {
    let fake = Fake::new(|client, tool, args| {
        assert_eq!(client, "desk");
        assert_eq!(tool, "host_build");
        assert_eq!(
            args,
            &json!({"name":"check","timeout_s":60,"target":args["target"]})
        );
        Reply::After(4, json!({"kind":"finished","exit_code":0}))
    });
    let pipeline = file(
        &[
            connected("a", "mini"),
            connected("b", "other"),
            connected("c", "mini"),
        ],
        &[
            named_job("one", "a"),
            named_job("two", "b"),
            named_job("three", "c"),
        ],
    );
    let summary = fake.run(&pipeline).await;
    assert_eq!(summary["succeeded"], true);
    let jobs = &summary["jobs"];
    assert!(jobs[0]["started_ms"].as_u64().unwrap() < 1000);
    assert!(jobs[1]["started_ms"].as_u64().unwrap() < 1000);
    assert!(jobs[2]["started_ms"].as_u64().unwrap() >= 4000);
    let targets: Vec<_> = fake
        .calls("host_build")
        .into_iter()
        .map(|(_, v)| v["target"].clone())
        .collect();
    assert_eq!(targets.iter().filter(|v| **v == "mini").count(), 2);
    assert_eq!(targets.iter().filter(|v| **v == "other").count(), 1);
}

#[tokio::test(start_paused = true)]
async fn connected_unknown_results_never_replay_or_use_another_route() {
    for invalid in [
        json!({"kind":"unknown"}),
        json!({"kind":"finished"}),
        json!({"kind":"finished","exit_code":0,"fault":"unconfirmed"}),
        json!({"kind":"service","state":"running"}),
    ] {
        let fake = Fake::new(move |_, _, _| Reply::Value(invalid.clone()));
        let mut first = named_job("first", "a");
        first["targets"] = json!(["a", "b"]);
        let mut after = named_job("after", "b");
        after["needs"] = json!(["first"]);
        let result = fake
            .run(&file(
                &[
                    connected("a", "mini"),
                    connected("b", "local"),
                    connected("c", "mini"),
                ],
                &[first, after, named_job("other", "c")],
            ))
            .await;
        let rows = outcomes(&result);
        assert_eq!(rows[0].0, "unknown");
        assert_eq!(rows[1], ("skipped", "dependency"));
        assert_eq!(rows[2], ("skipped", "target_unavailable"));
        assert_eq!(fake.calls("host_build").len(), 1);
        assert!(fake.calls("run_command").is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn a_connected_host_reports_only_confirmed_results() {
    for (reply, expected) in [
        (json!({"kind":"busy"}), ("refused", "busy")),
        (json!({"kind":"refused"}), ("refused", "refused_by_target")),
        (
            json!({"kind":"finished","exit_code":7}),
            ("failed", "exit_code"),
        ),
        (json!({"kind":"timed_out"}), ("failed", "timeout")),
    ] {
        let fake = Fake::new(move |_, _, _| Reply::Value(reply.clone()));
        let result = fake
            .run(&file(
                &[connected("a", "worker")],
                &[named_job("first", "a")],
            ))
            .await;
        assert_eq!(outcomes(&result), [expected]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_remote_job_names_its_target_and_never_falls_back_to_this_host() {
    let fake = Fake::new(|_, tool, _| match tool {
        "discover_build_targets" => Reply::Value(json!({"targets": [2, 5]})),
        _ => Reply::Value(forwarded(0)),
    });
    let summary = fake
        .run(&file(
            &[remote("there", 5), remote("absent", 3), host("refused")],
            &[
                command("on-there", &[], &["there"]),
                command("on-absent", &[], &["absent"]),
                command("on-refused", &[], &["refused"]),
            ],
        ))
        .await;
    assert_eq!(
        outcomes(&summary),
        [
            ("succeeded", ""),
            ("refused", "target_not_listed"),
            ("refused", "no_connection"),
        ]
    );
    let arguments = json!({"tool": "cargo", "args": ["check"], "timeout_s": 60,
        "output_bytes": 4096, "target": 5, "workspace": "arxcovo"});
    assert_eq!(fake.calls("run_command"), [("there".to_owned(), arguments)]);

    // A daemon that forwards nothing does not know the discovery tool.
    let fake = Fake::new(|_, tool, _| {
        assert_eq!(tool, "discover_build_targets");
        Reply::Error(-32602, "unknown tool or arguments", Value::Null)
    });
    let summary = fake
        .run(&file(&[remote("a", 5)], &[command("job", &[], &["a"])]))
        .await;
    assert_eq!(outcomes(&summary), [("refused", "target_not_listed")]);
}

#[tokio::test(start_paused = true)]
async fn a_vm_job_runs_offline_without_root_in_its_own_vm_and_removes_it() {
    let polls = Mutex::new(0);
    let fake = Fake::new(move |_, tool, _| {
        let mut polls = polls.lock().unwrap();
        *polls += 1;
        // The second and fifth call are the first of their kind.
        match (tool, *polls) {
            ("simple_vm_status", 2) => Reply::Value(json!({"vm_id": VM, "state": "starting"})),
            ("simple_vm_run_status", 5) => {
                Reply::Value(json!({"run_id": RUN, "status": "running"}))
            }
            _ => vm_answer(tool, 0),
        }
    });
    let mut job = script("smoke", &[], &["vm"]);
    job["timeout_s"] = 100.into();
    let summary = fake.run(&file(&[vm("vm")], &[job])).await;
    assert_eq!(summary["succeeded"], true, "{summary}");
    assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed");
    let calls: Vec<_> = fake
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(_, tool, arguments)| (tool.clone(), arguments.clone()))
        .collect();
    let status = json!({"wait_seconds": 20});
    let run_status = json!({"vm_id": VM, "run_id": RUN, "wait_seconds": 20});
    let expected = [
        (
            "simple_vm_create",
            json!({"vcpus": 2, "memory_mib": 2048, "lifetime_seconds": 640, "internet": false}),
        ),
        ("simple_vm_status", status.clone()),
        ("simple_vm_status", status),
        (
            "simple_vm_run",
            json!({"vm_id": VM, "script": "uname -a", "timeout_seconds": 100,
                "as_root": false, "wait_seconds": 0}),
        ),
        ("simple_vm_run_status", run_status.clone()),
        ("simple_vm_run_status", run_status),
        ("simple_vm_delete", json!({"vm_id": VM})),
    ];
    assert_eq!(
        calls,
        expected.map(|(tool, arguments)| (tool.to_owned(), arguments))
    );
}

#[tokio::test(start_paused = true)]
async fn a_created_vm_is_removed_however_its_job_ends() {
    type Case = (&'static str, fn() -> Reply, &'static str, &'static str);
    let cases: [Case; 8] = [
        (
            "simple_vm_status",
            || Reply::Value(json!({"vm_id": VM, "state": "removed"})),
            "failed",
            "vm_start",
        ),
        (
            "simple_vm_status",
            || Reply::Value(json!({"vm_id": VM, "state": "starting"})),
            "failed",
            "vm_start",
        ),
        (
            "simple_vm_status",
            || Reply::Value(json!({"vm_id": OTHER_VM, "state": "running"})),
            "failed",
            "vm_status",
        ),
        ("simple_vm_run", || Reply::Close, "unknown", "vm_run"),
        (
            "simple_vm_run",
            || Reply::Fault("private reason"),
            "unknown",
            "vm_run",
        ),
        (
            "simple_vm_run_status",
            || Reply::Hang,
            "unknown",
            "vm_run_status",
        ),
        (
            "simple_vm_run_status",
            || Reply::Value(json!({"run_id": RUN, "status": "running"})),
            "unknown",
            "vm_run_status",
        ),
        (
            "simple_vm_run_status",
            || Reply::Value(json!({"run_id": RUN, "status": "timed_out", "exit_code": null})),
            "failed",
            "timeout",
        ),
    ];
    for (index, (at, reply, outcome, reason)) in cases.into_iter().enumerate() {
        let fake = Fake::new(move |_, tool, _| {
            if tool == at {
                reply()
            } else {
                vm_answer(tool, 0)
            }
        });
        let summary = fake
            .run(&file(&[vm("vm")], &[script("smoke", &[], &["vm"])]))
            .await;
        assert_eq!(outcomes(&summary), [(outcome, reason)], "case {index}");
        assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed", "case {index}");
        assert_eq!(
            fake.calls("simple_vm_delete"),
            [("vm".to_owned(), json!({"vm_id": VM}))],
            "case {index}"
        );
    }
}

/// A VM job with two inputs and two artifacts.
fn build(name: &str) -> Value {
    let mut job = script(name, &[], &["vm"]);
    job["inputs"] = json!([
        {"host": "private-src/a.py", "guest": "/tmp/a.py"},
        {"host": "private-src/b.py", "guest": "/tmp/b.py"},
    ]);
    job["artifacts"] = json!([
        {"host": "private-out/a.bin", "guest": "/tmp/out/a.bin"},
        {"host": "private-out/b.bin", "guest": "/tmp/out/b.bin"},
    ]);
    job
}

fn receipt(key: &str, path: &str) -> Value {
    let mut value = json!({"bytes": 5, "sha256": "a".repeat(64)});
    value[key] = path.into();
    value
}

/// [`vm_answer`] of a daemon that also copies files.
fn file_answer(tool: &str, arguments: &Value) -> Reply {
    let key = match tool {
        "simple_vm_copy_in" => "guest_path",
        "simple_vm_copy_out" => "host_path",
        _ => return vm_answer(tool, 0),
    };
    Reply::Value(receipt(key, arguments[key].as_str().unwrap()))
}

/// `build`, and a host job that needs it.
fn build_then_host() -> Value {
    file(
        &[vm("vm"), host("pc")],
        &[build("build"), command("after", &["build"], &["pc"])],
    )
}

#[test]
fn wrong_file_lists_are_refused_before_anything_runs() {
    type Change = fn(&mut Value);
    let base = file(
        &[host("pc"), vm("vm")],
        &[
            build("one"),
            script("two", &[], &["vm"]),
            command("host", &[], &["pc"]),
        ],
    );
    let cases: [(Change, &str); 17] = [
        (|f| f["jobs"][2]["inputs"] = json!([]), "only a VM job"),
        (|f| f["jobs"][2]["artifacts"] = json!([]), "only a VM job"),
        (|f| f["jobs"][2]["inputs"] = Value::Null, "line 1"),
        (|f| f["jobs"][0]["artifacts"] = Value::Null, "line 1"),
        (|f| f["jobs"][0]["inputs"][0]["mode"] = 493.into(), "line 1"),
        (
            |f| f["jobs"][0]["inputs"][0] = json!({"host": "a"}),
            "line 1",
        ),
        (|f| f["jobs"][0]["inputs"] = json!("private-src"), "line 1"),
        (
            |f| {
                f["jobs"][0]["inputs"] = (0..9)
                    .map(|n| json!({"host": format!("{n}"), "guest": format!("/tmp/{n}")}))
                    .collect();
            },
            "at most 8 inputs",
        ),
        (
            |f| f["jobs"][0]["inputs"][1]["guest"] = "/tmp/A.py".into(),
            "same or overlapping",
        ),
        (
            |f| f["jobs"][0]["inputs"][1]["host"] = "private-src/a.py".into(),
            "same or overlapping",
        ),
        (
            |f| f["jobs"][0]["artifacts"][0]["guest"] = "/tmp/a.py".into(),
            "same or overlapping",
        ),
        (
            |f| f["jobs"][0]["artifacts"][1]["guest"] = "/tmp/out/a.bin/x".into(),
            "same or overlapping",
        ),
        (
            |f| f["jobs"][0]["inputs"][0]["guest"] = "/tmp/new/a.py".into(),
            "directly in /tmp/",
        ),
        (
            |f| f["jobs"][0]["artifacts"][1]["host"] = "private-out/A.bin".into(),
            "job one: an artifact overlaps",
        ),
        (
            |f| f["jobs"][1]["artifacts"] = json!([{"host": "private-out", "guest": "/tmp/x"}]),
            "job two: an artifact overlaps",
        ),
        (
            |f| f["jobs"][0]["inputs"][0]["host"] = "private-out/a.bin".into(),
            "job one: an input overlaps",
        ),
        (
            |f| f["jobs"][1]["inputs"] = json!([{"host": "private-out/a.bin", "guest": "/tmp/x"}]),
            "job two: an input overlaps",
        ),
    ];
    for (index, (change, expected)) in cases.into_iter().enumerate() {
        let mut changed = base.clone();
        change(&mut changed);
        let refusal = parse(&changed).err().unwrap_or_default();
        assert!(refusal.contains(expected), "case {index}: {refusal:?}");
        assert!(!refusal.contains("private"), "case {index}: {refusal:?}");
    }

    // Several jobs may read the same input, and an empty list copies nothing.
    let mut shared = base;
    shared["jobs"][1]["inputs"] = shared["jobs"][0]["inputs"].clone();
    shared["jobs"][1]["artifacts"] = json!([{"host": "private-out2", "guest": "/tmp/a"}]);
    let plan = serde_json::to_string(&plan(&parse(&shared).unwrap())).unwrap();
    assert!(!plan.contains("private") && !plan.contains("/tmp"));
    shared["jobs"][1]["inputs"] = json!([]);
    shared["jobs"][1]["artifacts"] = json!([]);
    assert!(parse(&shared).is_ok());
}

#[test]
fn a_file_path_is_plain_on_every_system() {
    let refusal = |list: &str, side: &str, path: &str| {
        let mut job = script("job", &[], &["vm"]);
        job[list] = json!([{"host": "a", "guest": "/tmp/a"}]);
        job[list][0][side] = path.into();
        parse(&file(&[vm("vm")], &[job])).err()
    };
    let long_name = "n".repeat(65);
    let long_path = vec!["n".repeat(48); 5].join("/");
    let bad_names = [
        "", ".", "..", "../a", "a/../b", "a//b", "a/", "a/.git/b", ".hidden", "-a", "a.", "a ",
        "a b", "a:b", "a\\b", "a*", "a~1", "a\0", "a\n", "é", "NUL", "con.txt", "a/Com1.x", "lpt0",
        "aux/a", &long_name, &long_path,
    ];
    for list in ["inputs", "artifacts"] {
        for name in bad_names {
            let host = refusal(list, "host", name).unwrap_or_default();
            assert!(host.contains("a host path must"), "{list} {name:?}: {host}");
            let guest = refusal(list, "guest", &format!("/tmp/{name}")).unwrap_or_default();
            assert!(guest.contains("a guest path must"), "{list} {name:?}");
        }
        for host in ["/a", "C:/a", "C:a", "//server/a"] {
            assert!(refusal(list, "host", host).is_some(), "{list} {host}");
        }
        for guest in ["/tmp", "tmp/a", "a", "/etc/a", "/var/tmp/a", "/TMP/a"] {
            assert!(refusal(list, "guest", guest).is_some(), "{list} {guest}");
        }
        for name in ["a", "_a-1.2.py", "COM", "COM10", "console.txt", "7"] {
            assert_eq!(refusal(list, "host", &format!("d/{name}")), None);
            assert_eq!(refusal(list, "guest", &format!("/tmp/{name}")), None);
        }
    }
    assert_eq!(refusal("artifacts", "guest", "/tmp/out/a"), None);
}

/// The example of the guide, up to the exact calls.
#[tokio::test(start_paused = true)]
async fn the_python_example_copies_in_compiles_and_copies_out() {
    let guide = include_str!("../../../../docs/ci-scheduler.md");
    let section = guide.split("## Files for a VM job").nth(1).unwrap();
    let example = section.split("```json").nth(1).unwrap();
    let mut example: Value = serde_json::from_str(example.split("```").next().unwrap()).unwrap();
    // The path of the guide is absolute only on Windows.
    example["targets"][0]["client_config"] = json!(client("vm"));
    let script = example["jobs"][0]["run"]["script"].clone();
    assert!(script.as_str().unwrap().contains("py_compile"));

    let fake = Fake::new(|_, tool, arguments| file_answer(tool, arguments));
    let summary = fake.run(&example).await;
    assert_eq!(outcomes(&summary), [("succeeded", "")]);
    assert_eq!(summary["succeeded"], true);
    assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed");
    let text = summary.to_string();
    assert!(!text.contains("hello") && !text.contains("aaaa"));
    let calls: Vec<_> = fake
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(_, tool, arguments)| (tool.clone(), arguments.clone()))
        .collect();
    let expected = [
        (
            "simple_vm_create",
            // 70 seconds more for each of the two files.
            json!({"vcpus": 2, "memory_mib": 2048, "lifetime_seconds": 800, "internet": false}),
        ),
        ("simple_vm_status", json!({"wait_seconds": 20})),
        (
            "simple_vm_copy_in",
            json!({"vm_id": VM, "host_path": "src/hello.py", "guest_path": "/tmp/hello.py",
                "as_root": false}),
        ),
        (
            "simple_vm_run",
            json!({"vm_id": VM, "script": script, "timeout_seconds": 120,
                "as_root": false, "wait_seconds": 0}),
        ),
        (
            "simple_vm_run_status",
            json!({"vm_id": VM, "run_id": RUN, "wait_seconds": 20}),
        ),
        (
            "simple_vm_copy_out",
            json!({"vm_id": VM, "guest_path": "/tmp/hello.pyc", "host_path": "out/hello.pyc",
                "as_root": false, "overwrite": false}),
        ),
        ("simple_vm_delete", json!({"vm_id": VM})),
    ];
    assert_eq!(
        calls,
        expected.map(|(tool, arguments)| (tool.to_owned(), arguments))
    );
}

#[tokio::test(start_paused = true)]
async fn an_input_without_a_clear_receipt_stops_the_job_before_its_script() {
    let good = || receipt("guest_path", "/tmp/a.py");
    let with = |key: &str, wrong: Value| {
        let mut value = good();
        value[key] = wrong;
        Reply::Value(value)
    };
    let mut cases = vec![
        Reply::Fault("file transfer is not enabled in server configuration"),
        Reply::Fault("private reason"),
        Reply::Error(-32602, "private reason", Value::Null),
        Reply::Close,
        Reply::Hang,
        Reply::Text("not JSON"),
        Reply::Value(json!({})),
        Reply::Value(receipt("host_path", "/tmp/a.py")),
        with("guest_path", "/tmp/b.py".into()),
        with("sha256", "A".repeat(64).into()),
        with("sha256", "a".repeat(63).into()),
    ];
    for bytes in [json!(null), json!(-1), json!("5"), json!(67_108_865)] {
        cases.push(with("bytes", bytes));
    }
    for (index, reply) in cases.into_iter().enumerate() {
        let reply = Mutex::new(Some(reply));
        // A second copy would find no answer.
        let fake = Fake::new(move |_, tool, arguments| match tool {
            "simple_vm_copy_in" => reply.lock().unwrap().take().unwrap(),
            _ => file_answer(tool, arguments),
        });
        let summary = fake.run(&build_then_host()).await;
        assert_eq!(
            outcomes(&summary),
            [("failed", "copy_in"), ("skipped", "dependency")],
            "case {index}"
        );
        assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed", "case {index}");
        assert!(!summary.to_string().contains("private"), "case {index}");
        assert_eq!(fake.calls("simple_vm_copy_in").len(), 1, "case {index}");
        for never in ["simple_vm_run", "simple_vm_copy_out", "run_command"] {
            assert!(fake.calls(never).is_empty(), "case {index}: {never}");
        }
        assert_eq!(
            fake.calls("simple_vm_delete"),
            [("vm".to_owned(), json!({"vm_id": VM}))],
            "case {index}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_artifact_without_a_clear_receipt_fails_the_job_and_is_never_copied_again() {
    let wrong = |key: &str, value: Value| {
        let mut answer = receipt("host_path", "private-out/a.bin");
        answer[key] = value;
        Reply::Value(answer)
    };
    let cases = [
        (
            Reply::Fault("host_path already exists; set overwrite to replace it"),
            "failed",
        ),
        (
            Reply::Fault("the guest refused: cannot read guest_path: private"),
            "failed",
        ),
        (Reply::Error(-32602, "private", Value::Null), "failed"),
        (
            Reply::Fault("the transfer did not finish and the VM is being removed: private"),
            "unknown",
        ),
        (Reply::Fault("internal error"), "unknown"),
        (Reply::Error(-32603, "private", Value::Null), "unknown"),
        (Reply::Close, "unknown"),
        (Reply::Hang, "unknown"),
        (Reply::Text("not JSON"), "unknown"),
        (Reply::Value(json!({})), "unknown"),
        (wrong("host_path", "private-out/b.bin".into()), "unknown"),
        (wrong("bytes", json!(67_108_865)), "unknown"),
        (wrong("sha256", json!(null)), "unknown"),
    ];
    for (index, (reply, outcome)) in cases.into_iter().enumerate() {
        let reply = Mutex::new(Some(reply));
        let fake = Fake::new(move |_, tool, arguments| match tool {
            "simple_vm_copy_out" => reply.lock().unwrap().take().unwrap(),
            _ => file_answer(tool, arguments),
        });
        let summary = fake.run(&build_then_host()).await;
        assert_eq!(
            outcomes(&summary),
            [(outcome, "copy_out"), ("skipped", "dependency")],
            "case {index}"
        );
        // The script itself did pass.
        assert_eq!(summary["jobs"][0]["exit_code"], 0, "case {index}");
        assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed", "case {index}");
        assert_eq!(summary["succeeded"], false, "case {index}");
        assert!(!summary.to_string().contains("private"), "case {index}");
        assert_eq!(fake.calls("simple_vm_run").len(), 1, "case {index}");
        assert_eq!(fake.calls("simple_vm_copy_out").len(), 1, "case {index}");
        assert_eq!(fake.calls("simple_vm_delete").len(), 1, "case {index}");
        assert!(fake.calls("run_command").is_empty(), "case {index}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_script_that_did_not_succeed_gives_no_artifacts() {
    for (end, outcome, reason) in [
        (
            json!({"run_id": RUN, "status": "exited", "exit_code": 7}),
            "failed",
            "exit_code",
        ),
        (
            json!({"run_id": RUN, "status": "timed_out", "exit_code": null}),
            "failed",
            "timeout",
        ),
        (
            json!({"run_id": RUN, "status": "exited"}),
            "unknown",
            "malformed_reply",
        ),
    ] {
        let fake = Fake::new(move |_, tool, arguments| match tool {
            "simple_vm_run_status" => Reply::Value(end.clone()),
            _ => file_answer(tool, arguments),
        });
        let summary = fake.run(&file(&[vm("vm")], &[build("build")])).await;
        assert_eq!(outcomes(&summary), [(outcome, reason)]);
        assert_eq!(fake.calls("simple_vm_copy_in").len(), 2);
        assert!(fake.calls("simple_vm_copy_out").is_empty());
        assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed");
    }
}

#[tokio::test(start_paused = true)]
async fn an_interrupt_at_any_step_of_a_file_job_sends_only_the_removal() {
    for (at, outcome) in [
        ("simple_vm_create", "skipped"),
        ("simple_vm_status", "skipped"),
        ("simple_vm_copy_in", "skipped"),
        ("simple_vm_run", "unknown"),
        ("simple_vm_run_status", "unknown"),
        ("simple_vm_copy_out", "unknown"),
    ] {
        // Its answer comes at once or, except for the VM's ID, never.
        for hang in [false, true] {
            if hang && at == "simple_vm_create" {
                continue;
            }
            let stop = Shutdown::default();
            let interrupt = stop.clone();
            let fake = Fake::new(move |_, tool, arguments| {
                if tool == at {
                    interrupt.cancel();
                    if hang {
                        return Reply::Hang;
                    }
                }
                file_answer(tool, arguments)
            });
            let summary = fake.run_until(&build_then_host(), &stop).await;
            assert_eq!(
                outcomes(&summary),
                [(outcome, "interrupted"), ("skipped", "interrupted")],
                "{at} {hang}"
            );
            assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed", "{at} {hang}");
            let calls = fake.calls.lock().unwrap();
            let after: Vec<_> = calls
                .iter()
                .map(|(_, tool, _)| tool.as_str())
                .skip_while(|tool| *tool != at)
                .skip(1)
                .collect();
            assert_eq!(after, ["simple_vm_delete"], "{at} {hang}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_vm_that_was_never_confirmed_is_reported_and_never_touched() {
    let lost: [fn() -> Reply; 4] = [
        || Reply::Close,
        || Reply::Hang,
        || Reply::Fault("internal error"),
        || Reply::Value(json!({"vm_id": "../x", "state": "starting"})),
    ];
    for (index, reply) in lost.into_iter().enumerate() {
        let fake = Fake::new(move |_, _, _| reply());
        let summary = fake
            .run(&file(
                &[vm("vm"), vm("same")],
                &[script("one", &[], &["vm"]), script("two", &[], &["same"])],
            ))
            .await;
        assert_eq!(
            outcomes(&summary),
            [("unknown", "vm_create"), ("skipped", "target_unavailable")],
            "case {index}"
        );
        assert_eq!(summary["jobs"][0]["vm_cleanup"], "unconfirmed");
        // No status either: it could show another caller's VM.
        assert_eq!(fake.calls.lock().unwrap().len(), 1, "case {index}");
    }

    // Someone else's VM is there: a plain refusal, and it stays.
    let fake = Fake::new(|_, _, _| Reply::Fault("only one VM at a time"));
    let summary = fake
        .run(&file(&[vm("vm")], &[script("one", &[], &["vm"])]))
        .await;
    assert_eq!(outcomes(&summary), [("refused", "vm_create")]);
    assert_eq!(summary["jobs"][0].get("vm_cleanup"), None);
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_failed_cleanup_is_retried_then_reported_and_fails_the_pipeline() {
    let left = Arc::new(Mutex::new(1));
    let failures = left.clone();
    let fake = Fake::new(move |_, tool, _| {
        let mut left = failures.lock().unwrap();
        if tool == "simple_vm_delete" && *left > 0 {
            *left -= 1;
            return Reply::Close;
        }
        vm_answer(tool, 0)
    });
    let pipeline = file(
        &[vm("vm")],
        &[script("one", &[], &["vm"]), script("two", &[], &["vm"])],
    );
    let summary = fake.run(&pipeline).await;
    assert_eq!(summary["succeeded"], true, "{summary}");
    assert_eq!(fake.calls("simple_vm_delete").len(), 3);

    *left.lock().unwrap() = usize::MAX;
    let summary = fake.run(&pipeline).await;
    assert_eq!(
        outcomes(&summary),
        [("succeeded", ""), ("skipped", "target_unavailable")]
    );
    assert_eq!(summary["jobs"][0]["vm_cleanup"], "unconfirmed");
    assert_eq!(summary["succeeded"], false);
}

#[tokio::test(start_paused = true)]
async fn a_successful_script_cannot_unblock_a_host_job_until_the_vm_is_removed() {
    let fake = Fake::new(|_, tool, _| match tool {
        "simple_vm_delete" => Reply::Close,
        "run_command" => panic!("must not release dependent work"),
        _ => vm_answer(tool, 0),
    });
    let pipeline = file(
        &[vm("vm"), host("host")],
        &[
            script("probe", &[], &["vm"]),
            command("build", &["probe"], &["host"]),
        ],
    );
    let summary = fake.run(&pipeline).await;
    assert_eq!(
        outcomes(&summary),
        [("succeeded", ""), ("skipped", "dependency")]
    );
    assert_eq!(summary["jobs"][0]["vm_cleanup"], "unconfirmed");
    assert!(fake.calls("run_command").is_empty());
    assert_eq!(summary["succeeded"], false);
}

#[tokio::test(start_paused = true)]
async fn a_stop_during_an_rpc_sends_only_cleanup_afterwards() {
    for at in [
        "simple_vm_create",
        "simple_vm_status",
        "discover_build_targets",
    ] {
        let stop = Shutdown::default();
        let interrupt = stop.clone();
        let fake = Fake::new(move |_, tool, _| {
            if tool == at {
                interrupt.cancel();
            }
            if tool == "discover_build_targets" {
                return Reply::Value(json!({"targets":[2]}));
            }
            vm_answer(tool, 0)
        });
        let pipeline = if at == "discover_build_targets" {
            file(&[remote("linux", 2)], &[command("build", &[], &["linux"])])
        } else {
            file(&[vm("vm")], &[script("smoke", &[], &["vm"])])
        };
        let summary = fake.run_until(&pipeline, &stop).await;
        assert_eq!(summary["succeeded"], false);
        assert!(fake.calls("run_command").is_empty());
        assert!(fake.calls("simple_vm_run").is_empty());
        if at == "simple_vm_create" {
            assert!(fake.calls("simple_vm_status").is_empty());
        }
        if at != "discover_build_targets" {
            assert_eq!(summary["jobs"][0]["vm_cleanup"], "removed");
            assert_eq!(fake.calls("simple_vm_delete").len(), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_interrupt_starts_nothing_more_and_still_removes_the_vm() {
    let stop = Shutdown::default();
    let interrupt = stop.clone();
    let fake = Fake::new(move |_, tool, _| match tool {
        "run_command" => Reply::Hang,
        "simple_vm_run_status" => {
            interrupt.cancel();
            Reply::Hang
        }
        tool => vm_answer(tool, 0),
    });
    let pipeline = file(
        &[host("pc"), vm("vm")],
        &[
            command("build", &[], &["pc"]),
            script("smoke", &[], &["vm"]),
            command("later", &[], &["pc"]),
            command("after", &["smoke"], &["pc"]),
        ],
    );
    let summary = fake.run_until(&pipeline, &stop).await;
    assert_eq!(
        outcomes(&summary),
        [
            ("unknown", "interrupted"),
            ("unknown", "interrupted"),
            ("skipped", "interrupted"),
            ("skipped", "interrupted"),
        ]
    );
    assert_eq!(summary["jobs"][1]["vm_cleanup"], "removed");
    assert_eq!(fake.calls("run_command").len(), 1);

    // Interrupted before the start, nothing is sent at all.
    let fake = Fake::new(|_, tool, _| panic!("unexpected {tool}"));
    let summary = fake.run_until(&pipeline, &stop).await;
    assert!(
        outcomes(&summary)
            .iter()
            .all(|job| *job == ("skipped", "interrupted"))
    );
}

#[tokio::test(start_paused = true)]
async fn a_summary_has_only_names_words_and_numbers() {
    let fake = Fake::new(|_, tool, _| match tool {
        "run_command" => Reply::Value(exited(0)),
        tool => vm_answer(tool, 7),
    });
    let mut jobs = [
        command("build", &[], &["pc"]),
        script("smoke", &["build"], &["vm"]),
    ];
    jobs[0]["run"]["command"]["args"] = json!(["private-argument"]);
    jobs[1]["run"]["script"] = "echo private-script".into();
    let mut summary = fake.run(&file(&[host("pc"), vm("vm")], &jobs)).await;
    summary["duration_ms"] = 0.into();
    for job in summary["jobs"].as_array_mut().unwrap() {
        assert!(job["started_ms"].is_u64() && job["duration_ms"].is_u64());
        job["started_ms"] = 0.into();
        job["duration_ms"] = 0.into();
    }
    assert_eq!(
        summary,
        json!({"version": 1, "succeeded": false, "duration_ms": 0, "jobs": [
            {"job": "build", "target": "pc", "outcome": "succeeded", "exit_code": 0,
                "started_ms": 0, "duration_ms": 0},
            {"job": "smoke", "target": "vm", "outcome": "failed", "reason": "exit_code",
                "exit_code": 7, "started_ms": 0, "duration_ms": 0, "vm_cleanup": "removed"},
        ]})
    );
}

#[tokio::test(start_paused = true)]
async fn a_panic_in_one_job_is_an_unknown_end_and_holds_its_target() {
    let pipeline = parse(&file(
        &[host("pc"), vm("vm")],
        &[
            command("breaks", &[], &["pc"]),
            command("next", &[], &["pc"]),
            script("other", &[], &["vm"]),
        ],
    ))
    .unwrap();
    let finished = schedule(&pipeline, &Shutdown::default(), |job, _| async move {
        assert_ne!(job, 0, "the panic of this test");
        Report {
            outcome: Outcome::Succeeded,
            reason: None,
            exit_code: Some(0),
            cleanup: None,
        }
    })
    .await;
    let outcomes: Vec<_> = finished.iter().map(|job| job.report.outcome).collect();
    assert_eq!(
        outcomes,
        [Outcome::Unknown, Outcome::Skipped, Outcome::Succeeded]
    );
}

fn write_private(path: &Path, value: &Value) {
    std::fs::write(path, value.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    crate::dashboard::tests::set_owner_private(path);
}

/// The real client files, bridge, kernel peer check, credential and daemon
/// listener. This daemon has neither an executor nor simple VM mode.
#[tokio::test]
async fn installed_client_files_reach_a_real_daemon_and_only_with_their_credential() {
    use sha2::{Digest, Sha256};
    let root = crate::service::application::tests::private_temp();
    let dir = root.path().join("c");
    crate::dashboard::tests::private_dir(&dir);
    let state = root.path().join("s");
    crate::dashboard::tests::private_dir(&state);
    let address = if cfg!(windows) {
        let unique = root.path().file_name().unwrap().to_string_lossy();
        format!(
            r"\\.\pipe\arxcovo-ci-{}-{}",
            std::process::id(),
            unique.replace('.', "-")
        )
    } else {
        dir.join("e.sock").to_str().unwrap().to_owned()
    };
    let identity = crate::local::vm_supervisor_identity().unwrap();
    let listener = crate::local::Listener::bind(&crate::local::Endpoint {
        address: address.clone(),
        client_identity: identity.clone(),
    })
    .unwrap();
    let token = "a".repeat(64);
    let config = Arc::new(crate::config::Config {
        execution: None,
        execution_settings: None,
        development_execution: None,
        listen: None,
        dashboard: None,
        state_dir: state.clone(),
        local: None,
        agents: vec![crate::config::Agent {
            principal: "owner".into(),
            token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
        }],
    });
    let activity = Arc::new(crate::store::Activity::open(&state).unwrap());
    let stop = Shutdown::default();
    let daemon = tokio::spawn(listener.run_until(config, activity, stop.clone()));

    let good = dir.join("good.json");
    let wrong = dir.join("wrong.json");
    for (path, token) in [(&good, token), (&wrong, "b".repeat(64))] {
        write_private(
            path,
            &json!({"address": address, "expected_server_identity": identity, "token": token}),
        );
    }
    let mut targets = [
        host("good"),
        vm("good-vm"),
        host("wrong"),
        host("missing"),
        remote("far", 2),
    ];
    for (target, path) in
        targets
            .iter_mut()
            .zip([&good, &good, &wrong, &dir.join("missing.json"), &good])
    {
        target["client_config"] = json!(path);
    }
    let pipeline = file(
        &targets,
        &[
            command("host", &[], &["good"]),
            script("vm", &[], &["good-vm"]),
            command("wrong", &[], &["wrong"]),
            command("missing", &[], &["missing"]),
            command("far", &[], &["far"]),
        ],
    );
    let summary = execute(
        parse(&pipeline).unwrap(),
        installed_clients(),
        &Shutdown::default(),
    )
    .await;
    stop.cancel();
    daemon.await.unwrap().unwrap();
    let summary = serde_json::to_value(&summary).unwrap();
    assert_eq!(
        outcomes(&summary),
        [
            ("refused", "execution_unavailable"),
            ("refused", "vm_create"),
            ("refused", "no_connection"),
            ("refused", "no_connection"),
            ("refused", "target_not_listed"),
        ]
    );
}
