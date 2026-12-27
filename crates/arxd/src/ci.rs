//! `arxd ci`: run the owner's private pipeline on the owner's own hosts and VMs
//! (ADR 0106). It is an ordinary client of daemons that already run. It opens no
//! listener, has no authority of its own, and shows no output, address or ID.
mod config;
mod jobs;
mod scheduler;
mod session;
#[cfg(test)]
mod tests;

use crate::service::Shutdown;
use config::Pipeline;
use jobs::{Cleanup, Outcome, Runner};
use scheduler::Finished;
use serde::Serialize;
use session::Connect;
use std::{ffi::OsString, fmt, io::Write, path::Path, sync::Arc, time::Duration};

/// One call on the same authenticated local bridge as the scheduler. The
/// caller supplies a fixed tool name and treats a missing answer as uncertain.
pub(crate) async fn local_tool(
    client: &Path,
    tool: &'static str,
    args: &serde_json::Value,
    budget: Duration,
) -> Option<serde_json::Value> {
    session::Session::open(&session::installed_clients(), client)
        .await?
        .call(tool, args, budget)
        .await
        .ok()
}

/// The entry of `arxd ci`. Returns the exit status: 0 when every job succeeded
/// and every VM was removed, 1 otherwise, 2 for wrong arguments and 3 for a
/// refused pipeline file.
#[must_use]
pub fn main(args: &[OsString]) -> i32 {
    let run = match args {
        [verb, flag, _] if flag == "--config" && verb == "run" => true,
        [verb, flag, _] if flag == "--config" && verb == "plan" => false,
        _ => {
            note(format_args!(
                "usage: arxd ci plan --config FILE | arxd ci run --config FILE"
            ));
            return 2;
        }
    };
    let Ok(bytes) = crate::local::private_file(Path::new(&args[2])) else {
        note(format_args!(
            "ci: the pipeline file must be an absolute path to a file of at most 16 KiB that only you can read, in a directory that only you can read"
        ));
        return 3;
    };
    let pipeline = match Pipeline::parse(&bytes) {
        Ok(pipeline) => pipeline,
        Err(refusal) => {
            note(format_args!("ci: pipeline refused: {refusal}"));
            return 3;
        }
    };
    drop(bytes);
    if !run {
        return i32::from(!print(&plan(&pipeline)));
    }
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        note(format_args!("ci: cannot start"));
        return 1;
    };
    let summary = runtime.block_on(async {
        let stop = Shutdown::default();
        let signalled = stop.clone();
        tokio::spawn(async move {
            if interrupt().await.is_ok() {
                note(format_args!(
                    "ci: interrupted; no new job starts, and VMs of this run are being removed"
                ));
                signalled.cancel();
            }
        });
        execute(pipeline, session::installed_clients(), &stop).await
    });
    let printed = print(&summary);
    i32::from(!(printed && summary.succeeded))
}

/// One line on the owner's terminal. A closed one stops nothing.
fn note(line: fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "arxd: {line}");
}

fn print(value: &impl Serialize) -> bool {
    serde_json::to_string_pretty(value)
        .is_ok_and(|text| writeln!(std::io::stdout(), "{text}").is_ok())
}

#[cfg(unix)]
async fn interrupt() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn interrupt() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}

#[derive(Serialize)]
struct Plan<'a> {
    version: u32,
    max_parallel: usize,
    jobs: Vec<PlannedJob<'a>>,
}

#[derive(Serialize)]
struct PlannedJob<'a> {
    job: &'a str,
    stage: usize,
    needs: Vec<&'a str>,
    targets: Vec<PlannedTarget<'a>>,
    timeout_s: u32,
}

#[derive(Serialize)]
struct PlannedTarget<'a> {
    target: &'a str,
    runs_on: &'static str,
}

/// What `run` would do. It reads no client file and contacts nothing.
fn plan(pipeline: &Pipeline) -> Plan<'_> {
    let mut jobs: Vec<_> = pipeline
        .jobs
        .iter()
        .map(|job| PlannedJob {
            job: &job.name,
            stage: job.stage,
            needs: job
                .needs
                .iter()
                .map(|need| pipeline.jobs[*need].name.as_str())
                .collect(),
            targets: job
                .targets
                .iter()
                .map(|target| &pipeline.targets[*target])
                .map(|target| PlannedTarget {
                    target: &target.name,
                    runs_on: target.kind(),
                })
                .collect(),
            timeout_s: job.timeout_s,
        })
        .collect();
    jobs.sort_by_key(|job| job.stage);
    Plan {
        version: 1,
        max_parallel: pipeline.max_parallel,
        jobs,
    }
}

/// Only names from the pipeline file, fixed words and numbers.
#[derive(Serialize)]
struct Summary {
    version: u32,
    succeeded: bool,
    duration_ms: u64,
    jobs: Vec<SummaryJob>,
}

#[derive(Serialize)]
struct SummaryJob {
    job: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_ms: Option<u64>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    vm_cleanup: Option<Cleanup>,
}

impl Summary {
    fn new(pipeline: &Pipeline, finished: Vec<Finished>, took: Duration) -> Self {
        Self {
            version: 1,
            succeeded: finished.iter().all(|job| job.report.all_well()),
            duration_ms: millis(took),
            jobs: pipeline
                .jobs
                .iter()
                .zip(finished)
                .map(|(job, finished)| SummaryJob {
                    job: job.name.clone(),
                    target: finished
                        .target
                        .map(|target| pipeline.targets[target].name.clone()),
                    outcome: finished.report.outcome,
                    reason: finished.report.reason,
                    exit_code: finished.report.exit_code,
                    started_ms: finished.started.map(millis),
                    duration_ms: millis(finished.took),
                    vm_cleanup: finished.report.cleanup,
                })
                .collect(),
        }
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

async fn execute(pipeline: Pipeline, connect: Connect, stop: &Shutdown) -> Summary {
    let pipeline = Arc::new(pipeline);
    let runner = Arc::new(Runner {
        connect,
        stop: stop.clone(),
    });
    let epoch = tokio::time::Instant::now();
    let finished = scheduler::schedule(&pipeline, stop, |job, target| {
        let (pipeline, runner) = (pipeline.clone(), runner.clone());
        async move {
            let (job, target) = (&pipeline.jobs[job], &pipeline.targets[target]);
            note(format_args!("ci: {} started on {}", job.name, target.name));
            let report = runner.run(target, job).await;
            let outcome = report.outcome.as_str();
            note(format_args!("ci: {} {outcome}", job.name));
            if report.cleanup == Some(Cleanup::Unconfirmed) {
                note(format_args!(
                    "ci: the VM of {} may still be there; check simple VM mode on {}",
                    job.name, target.name
                ));
            }
            report
        }
    })
    .await;
    Summary::new(&pipeline, finished, epoch.elapsed())
}
