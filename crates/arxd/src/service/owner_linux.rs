//! Terminal evidence for the dormant standalone Linux owner backend.
#![allow(dead_code)]

use super::{
    config::{LinuxOwnerCredential, Rights},
    executor::ToolVersion,
    preflight::ExecutionUnavailable as Unavailable,
};
use crate::exec::hierarchy::parse::{Hardening, RightsFact, classify_rights, rights_line};
use crate::{
    exec::{self, ObservedIdentity, Outcome, RunResult},
    owner_exec::LinuxOwnerObservation,
    store::{ObservationPoint, Reason, StopReason, TreeBoundary},
};
use serde::Serialize;
use serde_json::{Value, json};

pub(super) mod backend;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Qualification,
    Discovery,
    Command,
}

/// These fields can be passed to the authenticated audit integration without
/// introducing a claim about the client or the durable execution profile.
#[derive(Serialize)]
pub(super) struct TerminalEvidence {
    pub stop_reason: Option<StopReason>,
    pub exit_code: Option<i32>,
    pub tree_boundary: Option<TreeBoundary>,
    pub cleanup_confirmed: Option<bool>,
    pub identity_matches_pin: Option<bool>,
    pub observed_uid: Option<u32>,
    pub observed_gid: Option<u32>,
    pub observation_point: Option<ObservationPoint>,
    pub reason: Option<Reason>,
    #[serde(skip)]
    pre_exec: Option<(u32, u32)>,
}

enum Payload {
    Command {
        stdout: exec::CapturedOutput,
        stderr: exec::CapturedOutput,
    },
    Discovery(Vec<ToolVersion>),
}

pub(super) struct Terminal {
    pub evidence: TerminalEvidence,
    payload: Option<Payload>,
    fault: Option<Unavailable>,
}

impl Terminal {
    pub(super) fn fault(&self) -> Option<Unavailable> {
        self.fault
    }

    pub(super) fn receipt(&self) -> crate::store::linux_owner::LinuxOwnerEvidence {
        crate::store::linux_owner::LinuxOwnerEvidence {
            pre_exec: self.evidence.pre_exec,
            standard_rights: self.evidence.reason.is_none(),
            stop: self.evidence.stop_reason,
            exit_code: self.evidence.exit_code,
            boundary: self.evidence.tree_boundary,
            cleanup_confirmed: self.evidence.cleanup_confirmed,
        }
    }

    /// Use after authenticated terminal persistence. A withheld stream has no
    /// retained bytes or byte counts, including when the identity still matches.
    pub(super) fn command_output(self, budget: usize) -> Value {
        match self.payload {
            Some(Payload::Command { stdout, stderr }) => json!({
                "stdout": output_value(&stdout, budget),
                "stderr": output_value(&stderr, budget),
            }),
            _ => json!({
                "stdout": {"head":"","tail":"","dropped_bytes":null},
                "stderr": {"head":"","tail":"","dropped_bytes":null},
            }),
        }
    }

    /// The integration must persist before returning rows or updating its cache.
    pub(super) fn into_tools(self) -> Option<Vec<ToolVersion>> {
        match self.payload {
            Some(Payload::Discovery(tools)) => Some(tools),
            _ => None,
        }
    }
}

fn output_value(output: &exec::CapturedOutput, budget: usize) -> Value {
    let limit = budget.min(7168) / 2;
    let text = |bytes: &[u8]| {
        bytes
            .iter()
            .take(limit)
            .map(|&b| match b {
                b' '..=b'~' | b'\t' | b'\n' | b'\r' => char::from(b),
                _ => '\u{fffd}',
            })
            .collect::<String>()
    };
    let clipped = output.head.len().saturating_sub(limit) + output.tail.len().saturating_sub(limit);
    json!({
        "head": text(&output.head),
        "tail": text(&output.tail),
        "dropped_bytes": output.dropped_bytes.saturating_add(clipped as u64),
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeRow {
    name: String,
    found: bool,
    version: serde_json::Value,
}

fn parse_tools(result: &RunResult) -> Option<(Vec<ToolVersion>, RightsFact)> {
    if result.stdout.dropped_bytes != 0 {
        return None;
    }
    let mut bytes = result.stdout.head.clone();
    bytes.extend_from_slice(&result.stdout.tail);
    let mut lines = std::str::from_utf8(&bytes).ok()?.lines();
    let mut tools = Vec::new();
    for expected in crate::development::TOOLS {
        let row: ProbeRow = serde_json::from_str(lines.next()?).ok()?;
        let version = match row.version {
            Value::Null => None,
            Value::String(value)
                if row.found
                    && !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|b| (32..=126).contains(&b) && !b"/\\".contains(&b)) =>
            {
                Some(value)
            }
            _ => return None,
        };
        if row.name != *expected {
            return None;
        }
        tools.push(ToolVersion {
            name: row.name,
            found: row.found,
            version,
        });
    }
    let rights = rights_line(lines.next()?)?;
    lines.next().is_none().then_some((tools, rights))
}

impl TerminalEvidence {
    fn observe(owner: LinuxOwnerCredential, observed: LinuxOwnerObservation) -> Self {
        let (mut uid, mut gid, mut matches) = (None, None, None);
        if let Some(identity) = &observed.identity {
            uid = (identity.uid == owner.uid()).then_some(identity.uid);
            gid = (identity.gid == owner.primary_gid()).then_some(identity.gid);
            matches = Some(uid.is_some() && gid.is_some());
        }
        Self {
            stop_reason: observed.outcome.map(|outcome| match outcome {
                Outcome::Exited => StopReason::Exited,
                Outcome::TimedOut => StopReason::Timeout,
                Outcome::Cancelled => StopReason::Cancelled,
                Outcome::Shutdown => StopReason::Shutdown,
            }),
            exit_code: observed.exit_code,
            tree_boundary: observed.boundary.map(|boundary| match boundary {
                exec::TreeBoundary::LinuxCgroupV2 => TreeBoundary::LinuxCgroup,
                exec::TreeBoundary::MacProcessGroupBestEffort => TreeBoundary::ProcessGroup,
            }),
            cleanup_confirmed: observed.cleanup,
            identity_matches_pin: matches,
            observed_uid: uid,
            observed_gid: gid,
            observation_point: matches.map(|_| ObservationPoint::PreExec),
            reason: None,
            pre_exec: observed
                .identity
                .map(|identity| (identity.uid, identity.gid)),
        }
    }
}

fn containment_fault(evidence: &TerminalEvidence, residue: bool) -> Option<Reason> {
    if evidence.cleanup_confirmed != Some(true)
        || residue
        || evidence.tree_boundary != Some(TreeBoundary::LinuxCgroup)
    {
        Some(Reason::CleanupUnconfirmed)
    } else if evidence.identity_matches_pin == Some(false) {
        Some(Reason::IdentityMismatch)
    } else {
        None
    }
}

fn uncertain(
    owner: LinuxOwnerCredential,
    observation: LinuxOwnerObservation,
    residue: bool,
) -> Terminal {
    let mut evidence = TerminalEvidence::observe(owner, observation);
    if residue {
        evidence.cleanup_confirmed = Some(false);
    }
    evidence.reason =
        Some(containment_fault(&evidence, residue).unwrap_or(Reason::ExecutionFailed));
    Terminal {
        evidence,
        payload: None,
        fault: Some(Unavailable::Quarantined),
    }
}

fn assess(
    operation: Operation,
    owner: LinuxOwnerCredential,
    result: RunResult,
    residue: bool,
) -> Terminal {
    let cleanup = Some(result.tree_cleanup_confirmed && !residue);
    let ObservedIdentity {
        uid,
        gid,
        daemon_was_root,
    } = result.identity;
    let mut terminal = Terminal {
        evidence: TerminalEvidence::observe(
            owner,
            LinuxOwnerObservation {
                identity: Some(ObservedIdentity {
                    uid,
                    gid,
                    daemon_was_root,
                }),
                outcome: Some(result.outcome),
                exit_code: result.exit_code,
                boundary: Some(result.tree_boundary),
                cleanup,
            },
        ),
        payload: None,
        fault: None,
    };
    let fault = containment_fault(&terminal.evidence, residue).or_else(|| {
        (!daemon_was_root || (result.outcome == Outcome::Exited && result.exit_code.is_none()))
            .then_some(Reason::ExecutionFailed)
    });
    if let Some(reason) = fault {
        terminal.evidence.reason = Some(reason);
        terminal.fault = Some(Unavailable::Quarantined);
        return terminal;
    }
    match operation {
        Operation::Command => {
            terminal.payload = Some(Payload::Command {
                stdout: result.stdout,
                stderr: result.stderr,
            });
        }
        Operation::Qualification | Operation::Discovery
            if result.outcome == Outcome::Exited && result.exit_code == Some(0) =>
        {
            match parse_tools(&result) {
                Some((tools, fact))
                    if classify_rights(Rights::Standard, Hardening::Standard, fact).is_ok() =>
                {
                    terminal.payload = Some(Payload::Discovery(tools));
                }
                _ => {
                    terminal.evidence.reason = Some(Reason::ExecutionFailed);
                    terminal.fault = Some(Unavailable::RightsMismatch);
                }
            }
        }
        Operation::Qualification | Operation::Discovery => {}
    }
    if result.outcome == Outcome::Shutdown {
        terminal.fault = Some(Unavailable::Stopping);
    }
    terminal
}
