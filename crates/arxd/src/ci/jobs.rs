//! One job on one target, sent once. What is reported is what the target
//! confirmed: a missing or unclear answer is `unknown`, never a guess.
use super::{
    config::{Command, FileCopy, Job, RunsOn, Target, Vm, Work},
    session::{CallError, Connect, Session},
};
use crate::service::Shutdown;
use arx_guest::simple::MAX_TRANSFER_BYTES;
use serde::Serialize;
use serde_json::{Value, json};
use std::{num::NonZeroU64, time::Duration};
use tokio::time::Instant;

/// For a call that the daemon answers at once.
const CALL_BUDGET: Duration = Duration::from_secs(30);
/// What a host may take beyond the command's own limit, for its cleanup.
const HOST_SLACK: Duration = Duration::from_mins(1);
/// Simple VM mode itself gives a VM four minutes to boot.
const BOOT_BUDGET: Duration = Duration::from_mins(5);
/// Past the script's own limit, for the guest's verdict.
const VERDICT_BUDGET: Duration = Duration::from_mins(1);
/// How long the daemon may hold one status call.
const STATUS_WAIT_SECONDS: u64 = 20;
const STATUS_BUDGET: Duration = Duration::from_secs(50);
/// Between two status calls, also when the daemon answers at once.
const POLL: Duration = Duration::from_millis(500);
/// The daemon itself waits up to 30 seconds for the VM to stop.
const DELETE_BUDGET: Duration = Duration::from_secs(45);
const DELETE_ATTEMPTS: usize = 3;
/// The VM's lifetime beyond its script: the boot, the verdict and the delete.
/// It ends the VM when this process cannot.
const LIFETIME_SLACK_SECONDS: u32 = 540;
/// For one file. The daemon itself gives up after 55 seconds. The VM lives this
/// much longer for each file of its job.
const COPY_SECONDS: u32 = 70;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    /// The target confirmed exit code 0.
    Succeeded,
    /// The target confirmed another end, or its VM never got ready.
    Failed,
    /// The work never started.
    Refused,
    /// The work may have run, or may still run.
    Unknown,
    /// Not sent at all.
    Skipped,
}

impl Outcome {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Refused => "refused",
            Self::Unknown => "unknown",
            Self::Skipped => "skipped",
        }
    }
}

/// What became of the VM that a job created.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Cleanup {
    Removed,
    Unconfirmed,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Report {
    pub(super) outcome: Outcome,
    /// One of this module's fixed words, never text from a target.
    pub(super) reason: Option<&'static str>,
    pub(super) exit_code: Option<i64>,
    pub(super) cleanup: Option<Cleanup>,
}

impl Report {
    fn new(outcome: Outcome, reason: Option<&'static str>) -> Self {
        Self {
            outcome,
            reason,
            exit_code: None,
            cleanup: None,
        }
    }
    fn failed(reason: &'static str) -> Self {
        Self::new(Outcome::Failed, Some(reason))
    }
    fn refused(reason: &'static str) -> Self {
        Self::new(Outcome::Refused, Some(reason))
    }
    pub(super) fn unknown(reason: &'static str) -> Self {
        Self::new(Outcome::Unknown, Some(reason))
    }
    pub(super) fn skipped(reason: &'static str) -> Self {
        Self::new(Outcome::Skipped, Some(reason))
    }

    fn exited(exit_code: Option<i64>) -> Self {
        let mut report = match exit_code {
            Some(0) => Self::new(Outcome::Succeeded, None),
            Some(_) => Self::failed("exit_code"),
            None => Self::unknown("malformed_reply"),
        };
        report.exit_code = exit_code;
        report
    }

    /// Whether something of this job may still be on its target.
    pub(super) fn may_linger(&self) -> bool {
        match self.cleanup {
            Some(cleanup) => cleanup == Cleanup::Unconfirmed,
            None => self.outcome == Outcome::Unknown,
        }
    }

    pub(super) fn all_well(&self) -> bool {
        self.outcome == Outcome::Succeeded && self.cleanup != Some(Cleanup::Unconfirmed)
    }
}

pub(super) struct Runner {
    pub(super) connect: Connect,
    pub(super) stop: Shutdown,
}

impl Runner {
    pub(super) async fn run(&self, target: &Target, job: &Job) -> Report {
        match (&target.runs_on, &job.work) {
            (RunsOn::ConnectedHost(alias), Work::Build(name)) => {
                self.named_build(target, alias, name, job.timeout_s).await
            }
            (RunsOn::SimpleVm(vm), Work::Script(script)) => self.vm(target, vm, script, job).await,
            (RunsOn::LocalHost, Work::Command(command)) => {
                self.host(target, None, command, job.timeout_s).await
            }
            (RunsOn::RemoteHost(remote), Work::Command(command)) => {
                let remote = Some((remote.node, remote.workspace.as_str()));
                self.host(target, remote, command, job.timeout_s).await
            }
            // The pipeline check lets none of these through.
            _ => Report::refused("unsupported"),
        }
    }

    /// `None` when the owner interrupts before `work` ends.
    async fn unless_stopped<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        // A first poll can already send an RPC, even if no reply is ready.
        if self.stop.is_cancelled() {
            return None;
        }
        tokio::select! {
            biased;
            () = self.stop.cancelled() => None,
            value = work => Some(value),
        }
    }

    /// A session in which nothing has been started yet.
    async fn ready(&self, target: &Target, node: Option<NonZeroU64>) -> Result<Session, Report> {
        let setup = async {
            let mut session = Session::open(&self.connect, &target.client_config)
                .await
                .ok_or_else(|| Report::refused("no_connection"))?;
            if let Some(node) = node
                && !listed(&mut session, node).await
            {
                return Err(Report::refused("target_not_listed"));
            }
            Ok(session)
        };
        let session = self.unless_stopped(setup).await;
        if self.stop.is_cancelled() {
            return Err(Report::skipped("interrupted"));
        }
        session.unwrap_or_else(|| Err(Report::skipped("interrupted")))
    }

    async fn named_build(
        &self,
        target: &Target,
        alias: &str,
        name: &str,
        timeout_s: u32,
    ) -> Report {
        use crate::hosts::Reply;
        let mut session = match self.ready(target, None).await {
            Ok(session) => session,
            Err(report) => return report,
        };
        let args = json!({"target":alias,"name":name,"timeout_s":timeout_s});
        let budget = Duration::from_secs(timeout_s.into()) + HOST_SLACK;
        match self
            .unless_stopped(session.call("host_build", &args, budget))
            .await
        {
            None => Report::unknown("interrupted"),
            Some(Err(CallError::Unsent)) => Report::refused("not_sent"),
            Some(Err(_)) => Report::unknown("no_result"),
            Some(Ok(value)) => match serde_json::from_value::<Reply>(value) {
                Ok(Reply::Finished { exit_code }) => Report::exited(Some(exit_code.into())),
                Ok(Reply::Refused) => Report::refused("refused_by_target"),
                Ok(Reply::Busy) => Report::refused("busy"),
                Ok(Reply::TimedOut) => Report::failed("timeout"),
                Ok(Reply::Unknown) => Report::unknown("no_result"),
                _ => Report::unknown("malformed_reply"),
            },
        }
    }

    async fn host(
        &self,
        target: &Target,
        remote: Option<(NonZeroU64, &str)>,
        command: &Command,
        timeout_s: u32,
    ) -> Report {
        let mut session = match self.ready(target, remote.map(|(node, _)| node)).await {
            Ok(session) => session,
            Err(report) => return report,
        };
        let mut arguments = json!({
            "tool": command.tool,
            "args": command.args,
            "timeout_s": timeout_s,
            "output_bytes": command.output_bytes,
        });
        if !command.cwd.is_empty() {
            arguments["cwd"] = command.cwd.as_str().into();
        }
        if let Some((node, workspace)) = remote {
            arguments["target"] = node.get().into();
            arguments["workspace"] = workspace.into();
        }
        let budget = Duration::from_secs(timeout_s.into()) + HOST_SLACK;
        self.unless_stopped(session.call("run_command", &arguments, budget))
            .await
            .map_or_else(
                || Report::unknown("interrupted"),
                |reply| host_report(reply, remote.is_some()),
            )
    }

    async fn vm(&self, target: &Target, vm: &Vm, script: &str, job: &Job) -> Report {
        let mut session = match self.ready(target, None).await {
            Ok(session) => session,
            Err(report) => return report,
        };
        let files = job.inputs.iter().chain(&job.artifacts);
        let copying: u32 = files.map(|_| COPY_SECONDS).sum();
        let mut arguments = json!({
            "vcpus": vm.vcpus,
            "memory_mib": vm.memory_mib,
            "lifetime_seconds": job.timeout_s + LIFETIME_SLACK_SECONDS + copying,
            "internet": false,
        });
        if let Some(image) = &vm.image {
            arguments["image"] = image.as_str().into();
        }
        if self.stop.is_cancelled() {
            return Report::skipped("interrupted");
        }
        // Not cut short by an interrupt: its answer is the only proof of which
        // VM is ours.
        let reply = session
            .call("simple_vm_create", &arguments, CALL_BUDGET)
            .await;
        let id = match created(reply) {
            Ok(id) => id,
            Err(report) => return report,
        };
        let mut report = self
            .in_vm(&mut session, &id, script, job)
            .await
            .unwrap_or_else(|report| report);
        report.cleanup = Some(self.delete(session, target, &id).await);
        report
    }

    /// Everything between the creation of our VM and its removal. The first
    /// step that is not confirmed is the last one.
    async fn in_vm(
        &self,
        session: &mut Session,
        id: &str,
        script: &str,
        job: &Job,
    ) -> Result<Report, Report> {
        self.boot(session, id).await?;
        self.copy_in(session, id, &job.inputs).await?;
        let report = self.script(session, id, script, job.timeout_s).await;
        if report.outcome == Outcome::Succeeded {
            self.copy_out(session, id, &job.artifacts)
                .await
                .map_err(|mut lost| {
                    lost.exit_code = report.exit_code;
                    lost
                })?;
        }
        Ok(report)
    }

    /// Whatever goes wrong here, the script was never sent.
    async fn copy_in(
        &self,
        session: &mut Session,
        id: &str,
        files: &[FileCopy],
    ) -> Result<(), Report> {
        for file in files {
            let arguments = json!({
                "vm_id": id,
                "host_path": file.host,
                "guest_path": file.guest,
                "as_root": false,
            });
            let budget = Duration::from_secs(COPY_SECONDS.into());
            let reply = self
                .unless_stopped(session.call("simple_vm_copy_in", &arguments, budget))
                .await
                .ok_or_else(|| Report::skipped("interrupted"))?;
            if !reply.is_ok_and(|value| arrived(&value, "guest_path", &file.guest)) {
                return Err(Report::failed("copy_in"));
            }
        }
        Ok(())
    }

    /// Without a clear answer the file may be on the host, now or a moment
    /// later. It is not asked for again.
    async fn copy_out(
        &self,
        session: &mut Session,
        id: &str,
        files: &[FileCopy],
    ) -> Result<(), Report> {
        for file in files {
            let arguments = json!({
                "vm_id": id,
                "guest_path": file.guest,
                "host_path": file.host,
                "as_root": false,
                "overwrite": false,
            });
            let budget = Duration::from_secs(COPY_SECONDS.into());
            let reply = self
                .unless_stopped(session.call("simple_vm_copy_out", &arguments, budget))
                .await
                .ok_or_else(|| Report::unknown("interrupted"))?;
            match reply {
                Ok(value) if arrived(&value, "host_path", &file.host) => {}
                Err(error) if not_placed(&error) => return Err(Report::failed("copy_out")),
                _ => return Err(Report::unknown("copy_out")),
            }
        }
        Ok(())
    }

    async fn boot(&self, session: &mut Session, id: &str) -> Result<(), Report> {
        let deadline = Instant::now() + BOOT_BUDGET;
        let arguments = json!({"wait_seconds": STATUS_WAIT_SECONDS});
        while Instant::now() < deadline {
            let status = self
                .unless_stopped(session.call("simple_vm_status", &arguments, STATUS_BUDGET))
                .await
                .ok_or_else(|| Report::skipped("interrupted"))?
                .map_err(|_| Report::failed("vm_status"))?;
            // Status shows the daemon's latest VM, whoever created it.
            if status["vm_id"] != id {
                return Err(Report::failed("vm_status"));
            }
            match status["state"].as_str() {
                Some("running") => return Ok(()),
                Some("starting") => {}
                _ => return Err(Report::failed("vm_start")),
            }
            self.unless_stopped(tokio::time::sleep(POLL))
                .await
                .ok_or_else(|| Report::skipped("interrupted"))?;
        }
        Err(Report::failed("vm_start"))
    }

    async fn script(
        &self,
        session: &mut Session,
        id: &str,
        script: &str,
        timeout_s: u32,
    ) -> Report {
        let deadline = Instant::now() + Duration::from_secs(timeout_s.into()) + VERDICT_BUDGET;
        let start = json!({
            "vm_id": id,
            "script": script,
            "timeout_seconds": timeout_s,
            "as_root": false,
            "wait_seconds": 0,
        });
        let mut reply = match self
            .unless_stopped(session.call("simple_vm_run", &start, CALL_BUDGET))
            .await
        {
            None => return Report::unknown("interrupted"),
            Some(Err(CallError::Unsent)) => return Report::refused("not_sent"),
            Some(Err(_)) => return Report::unknown("vm_run"),
            Some(Ok(reply)) => reply,
        };
        let Some(run_id) = lower_hex(&reply["run_id"], 16) else {
            return Report::unknown("malformed_reply");
        };
        let arguments = json!({"vm_id": id, "run_id": run_id, "wait_seconds": STATUS_WAIT_SECONDS});
        loop {
            if reply["run_id"] != run_id.as_str() {
                return Report::unknown("malformed_reply");
            }
            if let Some(report) = script_report(&reply) {
                return report;
            }
            if Instant::now() >= deadline {
                return Report::unknown("vm_run_status");
            }
            let next = async {
                tokio::time::sleep(POLL).await;
                session
                    .call("simple_vm_run_status", &arguments, STATUS_BUDGET)
                    .await
            };
            reply = match self.unless_stopped(next).await {
                None => return Report::unknown("interrupted"),
                Some(Err(_)) => return Report::unknown("vm_run_status"),
                Some(Ok(reply)) => reply,
            };
        }
    }

    /// Deleting this exact ID again is harmless, so a lost answer is asked for
    /// again over a new connection. An interrupt does not stop it.
    async fn delete(&self, session: Session, target: &Target, id: &str) -> Cleanup {
        let arguments = json!({"vm_id": id});
        let mut session = Some(session).filter(Session::usable);
        for _ in 0..DELETE_ATTEMPTS {
            if session.is_none() {
                session = Session::open(&self.connect, &target.client_config).await;
            }
            if let Some(mut session) = session.take()
                && let Ok(value) = session
                    .call("simple_vm_delete", &arguments, DELETE_BUDGET)
                    .await
                && value["vm_id"] == id
                && value["state"] == "removed"
            {
                return Cleanup::Removed;
            }
            tokio::time::sleep(POLL).await;
        }
        Cleanup::Unconfirmed
    }
}

/// Whether the daemon offers `node` to this client at this moment.
async fn listed(session: &mut Session, node: NonZeroU64) -> bool {
    session
        .call("discover_build_targets", &json!({}), CALL_BUDGET)
        .await
        .is_ok_and(|value| {
            value["targets"]
                .as_array()
                .is_some_and(|targets| targets.iter().any(|target| *target == node.get()))
        })
}

/// JSON-RPC's "method not found" and "invalid params": nothing was started.
fn rejected(code: i64) -> bool {
    matches!(code, -32601 | -32602)
}

/// The daemon's error messages that it gives only before a command starts, and
/// the word that a summary has for each.
const NOT_STARTED: [(&str, &str); 8] = [
    ("busy", "busy"),
    ("execution unavailable", "execution_unavailable"),
    ("identity_mismatch", "identity_mismatch"),
    ("invalid_arguments", "invalid_arguments"),
    ("preflight_failed", "preflight_failed"),
    ("quarantined", "quarantined"),
    ("shutdown", "shutdown"),
    ("unavailable", "unavailable"),
];

fn host_report(reply: Result<Value, CallError>, forwarded: bool) -> Report {
    match reply {
        Ok(value) => finished(&value, forwarded),
        Err(CallError::Unsent) => Report::refused("not_sent"),
        Err(CallError::Answered {
            code,
            message,
            outcome,
        }) => {
            let known = NOT_STARTED
                .iter()
                .find(|(text, _)| *text == message)
                .map(|(_, word)| *word);
            match outcome.as_deref() {
                Some("refused" | "rejected") => {
                    Report::refused(known.unwrap_or("refused_by_target"))
                }
                // The daemon says `failed` once the command may have started.
                Some(_) => Report::unknown("no_result"),
                None if rejected(code) => Report::refused("invalid_arguments"),
                None => known.map_or_else(|| Report::unknown("no_result"), Report::refused),
            }
        }
        Err(CallError::Tool(_)) => Report::unknown("no_result"),
        Err(CallError::Malformed) => Report::unknown("malformed_reply"),
        Err(CallError::Lost) => Report::unknown("reply_lost"),
    }
}

/// A forwarded build must carry the target's own matching terminal facts.
/// Windows foreground commands report the stop reason without an outcome.
fn finished(value: &Value, forwarded: bool) -> Report {
    let malformed = || Report::unknown("malformed_reply");
    let outcome = match value.get("outcome") {
        Some(value) => match value.as_str() {
            Some("refused" | "rejected") => return Report::refused("refused_by_target"),
            Some("unknown") => return Report::unknown("no_result"),
            Some(end @ ("succeeded" | "failed")) => Some(end),
            _ => return malformed(),
        },
        None if !forwarded => None,
        None => return malformed(),
    };
    let facts = match (forwarded, value.get("target_activity")) {
        (true, Some(activity)) if activity["outcome"].as_str() == outcome => activity,
        (false, None) => value,
        _ => return malformed(),
    };
    match facts["cleanup_confirmed"].as_bool() {
        Some(true) => {}
        Some(false) => return Report::unknown("cleanup_unconfirmed"),
        None => return malformed(),
    }
    if outcome.is_none() && facts["matches_current_user"] != true {
        return malformed();
    }
    let exit_code = facts["exit_code"].as_i64();
    let top = facts.get("stop_reason");
    let detail = facts["metadata"].get("stop_reason");
    if top.is_some() && detail.is_some() && top != detail {
        return malformed();
    }
    let stop = top.or(detail);
    let stopped = match stop.map(Value::as_str) {
        None | Some(Some("exited")) => None,
        Some(Some("timeout")) => Some("timeout"),
        Some(Some("output_limit")) => Some("output_limit"),
        Some(Some("cancelled")) => Some("cancelled"),
        Some(Some("shutdown")) => Some("shutdown"),
        Some(Some("failed")) => Some("failed"),
        _ => return malformed(),
    };
    match outcome {
        Some("succeeded") if stopped.is_none() && exit_code == Some(0) => Report::exited(exit_code),
        Some("failed") => {
            let exited = exit_code.is_some_and(|code| code != 0);
            let mut report =
                Report::failed(stopped.unwrap_or(if exited { "exit_code" } else { "failed" }));
            report.exit_code = exit_code;
            report
        }
        None if facts["stop_reason"] == "exited" => Report::exited(exit_code),
        None => stopped.map_or_else(malformed, Report::failed),
        _ => malformed(),
    }
}

/// The ID of the VM that `simple_vm_create` made. Without a clear answer there
/// may be a VM that nobody here may touch: the daemon's status could show
/// another caller's.
fn created(reply: Result<Value, CallError>) -> Result<String, Report> {
    let lost = || {
        let mut report = Report::unknown("vm_create");
        report.cleanup = Some(Cleanup::Unconfirmed);
        report
    };
    match reply {
        Ok(value) => lower_hex(&value["vm_id"], 32).ok_or_else(lost),
        Err(CallError::Unsent) => Err(Report::refused("not_sent")),
        // The tool gives every other reason before it starts a VM.
        Err(CallError::Tool(reason)) if reason != "internal error" => {
            Err(Report::refused("vm_create"))
        }
        Err(CallError::Answered { code, .. }) if rejected(code) => {
            Err(Report::refused("vm_create"))
        }
        Err(_) => Err(lost()),
    }
}

/// Whether this is a whole receipt for a file at `path`. The daemon and the
/// guest have compared size and digest; this client sees neither file.
fn arrived(receipt: &Value, key: &str, path: &str) -> bool {
    receipt[key] == path
        && receipt["bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes <= MAX_TRANSFER_BYTES)
        && lower_hex(&receipt["sha256"], 64).is_some()
}

/// How the daemon's reasons start when it surely put no file on the host.
const NOT_PLACED: [&str; 3] = [
    "file transfer is not enabled",
    "host_path ",
    "the guest refused: ",
];

fn not_placed(error: &CallError) -> bool {
    match error {
        CallError::Unsent => true,
        CallError::Tool(reason) => NOT_PLACED.iter().any(|start| reason.starts_with(start)),
        CallError::Answered { code, .. } => rejected(*code),
        CallError::Malformed | CallError::Lost => false,
    }
}

/// `None` while the script runs.
fn script_report(reply: &Value) -> Option<Report> {
    Some(match reply["status"].as_str() {
        Some("running") => return None,
        Some("exited") => Report::exited(reply["exit_code"].as_i64()),
        Some("timed_out") => Report::failed("timeout"),
        Some("launch_failed") => Report::failed("launch_failed"),
        Some("terminated") => Report::failed("terminated"),
        Some("unavailable") => Report::failed("unavailable"),
        _ => Report::unknown("malformed_reply"),
    })
}

fn lower_hex(value: &Value, digits: usize) -> Option<String> {
    let text = value.as_str()?;
    (text.len() == digits
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn a_cancelled_dispatch_never_polls_the_send() {
        let runner = Runner {
            connect: Arc::new(|_| None),
            stop: Shutdown::default(),
        };
        runner.stop.cancel();
        let mut sent = false;
        let reply = runner.unless_stopped(async { sent = true }).await;
        assert!(reply.is_none() && !sent);
    }
}
