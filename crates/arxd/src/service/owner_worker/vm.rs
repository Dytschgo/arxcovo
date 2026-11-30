//! ADR 0086 PR 5: VM, qualification and current-user DPAPI requests through
//! the verified worker. The service forwards a fixed set of VM tools and the
//! dashboard catalog read as data on the leased pipe. Only the worker opens
//! the owner's VM state, and only the worker's VM host calls DPAPI. Every reply
//! is bounded before allocation, strictly parsed and checked here before the
//! service relays it. No reply field confers path or handle authority: the
//! service never interprets a VM value beyond these shape checks.
use super::Refusal;
use crate::vm::{DashboardVm, Guest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Every VM reply frame, checked before allocation.
pub(super) const VM_REPLY_FRAME: usize = 512 * 1024;
/// The largest forwarded argument object, serialized. The largest VM tool
/// argument is a 4,096-character guest script (24 KiB fully escaped).
pub(super) const VM_ARGUMENTS: usize = 32 * 1024;
/// At most this many catalog rows travel in one reply; more is `truncated`.
pub(crate) const CATALOG_VMS: usize = 256;
/// At most this many restore points per catalog row; more is `truncated`.
pub(crate) const CATALOG_SNAPSHOTS: usize = 16;
/// Nesting bound for forwarded arguments and tool replies.
const MAX_DEPTH: usize = 16;
/// A tool's wall-clock bound in the worker, including a first VM host open
/// with its startup sweep. Guest scripts run for at most 120 seconds.
const TOOL_DEADLINE_S: u64 = 180;
const CATALOG_DEADLINE_S: u64 = 30;

/// How the worker's VM teardown ended, reported in its shutdown reply.
/// Ordered by severity: a combined outcome is the worst of its parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Teardown {
    /// Admission and ingress retired, every live run's checked stop shut
    /// its guest down and released its process and media, every stage
    /// joined and recovery confirmed custody, all within the budget.
    Clean,
    /// Every stage finished, but a live run's checked stop needed force:
    /// its guest ignored or outlasted the powerdown, so the run's Job was
    /// terminated. In-flight guest writes may be lost; media custody follows
    /// the run's stop disposition and recovery and is never reported clean.
    Forced,
    /// A stage timed out or failed: the reaper did not join, the close
    /// barrier or a worker or stop did not finish, the publication did not
    /// settle, or recovery failed. VM release is unconfirmed; the service's
    /// Job termination ends any remaining process and the next launch's
    /// startup sweep reconciles retained media.
    Unconfirmed,
}

/// One VM request. `Tool` carries the authenticated MCP principal, a name
/// from [`forwarded`] and its JSON arguments; the worker's VM inventory
/// applies its own strict argument schema. `Catalog` is the dashboard's
/// read-only VM view, optionally for one VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum VmOperation {
    Tool {
        principal: String,
        name: String,
        arguments: Map<String, Value>,
    },
    Catalog {
        vm: Option<String>,
    },
}

/// The VM tools the service forwards to the worker: the foreground VM tool
/// set except `list_hosts` and `list_activity`, which the service serves
/// itself from its own read-only inventory and activity. No forwarded tool
/// deletes a static VM or a backup; the static and backup fence is the VM
/// controller's, and the service adds no other route.
pub(crate) fn forwarded(name: &str) -> bool {
    crate::mcp::vm::forwarded_tool(name)
}

/// A principal the service activity store also accepts.
pub(crate) fn principal_valid(principal: &str) -> bool {
    (1..=64).contains(&principal.len())
        && principal
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !principal.eq_ignore_ascii_case("arxd")
}

fn hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The nesting depth of a JSON value, stopping once past `MAX_DEPTH`.
fn depth(value: &Value, at: usize) -> usize {
    if at > MAX_DEPTH {
        return at;
    }
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| depth(item, at + 1))
            .max()
            .unwrap_or(at),
        Value::Object(map) => map
            .values()
            .map(|item| depth(item, at + 1))
            .max()
            .unwrap_or(at),
        _ => at,
    }
}

fn bounded(map: &Map<String, Value>, bytes: usize) -> bool {
    map.values().all(|value| depth(value, 1) <= MAX_DEPTH)
        && serde_json::to_vec(map).is_ok_and(|body| body.len() <= bytes)
}

impl VmOperation {
    /// The request bounds, checked by the service before submission and by
    /// the worker again before dispatch.
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Tool {
                principal,
                name,
                arguments,
            } => principal_valid(principal) && forwarded(name) && bounded(arguments, VM_ARGUMENTS),
            Self::Catalog { vm } => vm.as_deref().is_none_or(hex32),
        }
    }
    pub(super) fn deadline(&self) -> std::time::Duration {
        std::time::Duration::from_secs(match self {
            Self::Tool { .. } => TOOL_DEADLINE_S,
            Self::Catalog { .. } => CATALOG_DEADLINE_S,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CatalogGuest {
    UbuntuX86_64,
    WindowsX86_64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CatalogState {
    Creating,
    Stopped,
    Running,
    Snapshotting,
    Failed,
    Destroying,
}
impl CatalogState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Snapshotting => "snapshotting",
            Self::Failed => "failed",
            Self::Destroying => "destroying",
        }
    }
    fn parse(state: &str) -> Option<Self> {
        [
            Self::Creating,
            Self::Stopped,
            Self::Running,
            Self::Snapshotting,
            Self::Failed,
            Self::Destroying,
        ]
        .into_iter()
        .find(|known| known.as_str() == state)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogSnapshot {
    pub(crate) id: String,
    pub(crate) created_at_ms: Option<i64>,
    pub(crate) size: Option<u64>,
}

/// One dashboard VM row as data: identifiers, state and sizes only. It holds
/// no path, credential, DPAPI output or guest content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogVm {
    pub(crate) id: String,
    pub(crate) template: String,
    pub(crate) guest: CatalogGuest,
    pub(crate) state: CatalogState,
    pub(crate) expires_at_ms: i64,
    pub(crate) cpus: Option<u32>,
    pub(crate) memory: Option<u64>,
    pub(crate) disk: u64,
    pub(crate) snapshots: Vec<CatalogSnapshot>,
}

/// The worker's VM reply. A VM refusal (`ok: false`) is a completed exchange
/// with the VM inventory's own typed reason, not a worker failure.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum VmOutput {
    Tool {
        ok: bool,
        value: Map<String, Value>,
    },
    Catalog {
        vms: Vec<CatalogVm>,
        truncated: bool,
    },
}

fn reason_valid(reason: &str) -> bool {
    (1..=64).contains(&reason.len())
        && reason.as_bytes()[0].is_ascii_lowercase()
        && reason
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl VmOutput {
    /// Shape checks before the service uses the reply as data.
    pub(super) fn validate(&self, operation: &VmOperation) -> Result<(), Refusal> {
        let valid = match (self, operation) {
            (Self::Tool { ok: true, value }, VmOperation::Tool { .. }) => {
                !value.contains_key("ok") && bounded(value, VM_REPLY_FRAME)
            }
            // A refusal keeps the VM inventory's exact wire shape: a typed
            // reason and, only after a reaper sweep, a retry hint.
            (Self::Tool { ok: false, value }, VmOperation::Tool { .. }) => {
                value
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(reason_valid)
                    && value.iter().all(|(key, field)| match key.as_str() {
                        "reason" => true,
                        "retryable" => field.is_boolean(),
                        "retry_after_ms" => field.is_u64(),
                        _ => false,
                    })
            }
            (Self::Catalog { vms, .. }, VmOperation::Catalog { vm }) => {
                vms.len() <= CATALOG_VMS
                    && vms.windows(2).all(|pair| pair[0].id < pair[1].id)
                    && vm
                        .as_deref()
                        .is_none_or(|id| vms.len() <= 1 && vms.iter().all(|row| row.id == id))
                    && vms.iter().all(|row| {
                        hex32(&row.id)
                            && hex32(&row.template)
                            && row.snapshots.len() <= CATALOG_SNAPSHOTS
                            && row.snapshots.iter().all(|s| hex32(&s.id))
                    })
            }
            _ => false,
        };
        valid.then_some(()).ok_or(Refusal::Protocol)
    }
}

fn id16(hex: &str) -> Option<[u8; 16]> {
    let mut id = [0; 16];
    hex::decode_to_slice(hex, &mut id).ok()?;
    Some(id)
}

impl CatalogVm {
    /// The worker's row from its read-only catalog connection.
    pub(crate) fn from_dashboard(row: DashboardVm) -> Option<Self> {
        let mut snapshots = row.snapshots;
        snapshots.truncate(CATALOG_SNAPSHOTS);
        Some(Self {
            id: hex::encode(row.id),
            template: hex::encode(row.template),
            guest: match row.guest {
                Guest::UbuntuX86_64 => CatalogGuest::UbuntuX86_64,
                Guest::WindowsX86_64 => CatalogGuest::WindowsX86_64,
            },
            state: CatalogState::parse(row.state)?,
            expires_at_ms: row.expires_at_ms,
            cpus: row.cpus,
            memory: row.memory,
            disk: row.disk,
            snapshots: snapshots
                .into_iter()
                .map(|s| CatalogSnapshot {
                    id: hex::encode(s.id),
                    created_at_ms: s.created_at_ms,
                    size: s.size,
                })
                .collect(),
        })
    }

    /// The service's dashboard row, after [`VmOutput::validate`].
    pub(crate) fn into_dashboard(self) -> Option<DashboardVm> {
        Some(DashboardVm {
            id: id16(&self.id)?,
            template: id16(&self.template)?,
            guest: match self.guest {
                CatalogGuest::UbuntuX86_64 => Guest::UbuntuX86_64,
                CatalogGuest::WindowsX86_64 => Guest::WindowsX86_64,
            },
            state: self.state.as_str(),
            expires_at_ms: self.expires_at_ms,
            cpus: self.cpus,
            memory: self.memory,
            disk: self.disk,
            snapshots: self
                .snapshots
                .into_iter()
                .map(|s| {
                    Some(crate::store::vm::DashboardSnapshot {
                        id: id16(&s.id)?,
                        created_at_ms: s.created_at_ms,
                        size: s.size,
                    })
                })
                .collect::<Option<_>>()?,
        })
    }
}

/// The worker side of VM requests. Production opens the owner's VM state from
/// the configured foreground VM config (`vm_host`); tests inject fakes.
pub(crate) trait VmBackend: Send + Sync + 'static {
    /// Dispatch one forwarded tool for `principal`. The value is the VM
    /// inventory's structured result without its `ok` key.
    fn tool(
        &self,
        principal: &str,
        name: &str,
        arguments: Map<String, Value>,
        cancelled: &dyn Fn() -> bool,
    ) -> (bool, Map<String, Value>);
    /// Start background VM work (the reaper) on the worker runtime once open.
    fn start(self: std::sync::Arc<Self>) {}
    /// The read-only dashboard catalog, bounded to [`CATALOG_VMS`] rows.
    fn catalog(&self, vm: Option<[u8; 16]>) -> anyhow::Result<(Vec<CatalogVm>, bool)>;
    /// Retire admission and ingress, request a checked stop of every live
    /// run and confirm VM process and media release, all within `budget`.
    fn drain(
        self: std::sync::Arc<Self>,
        budget: std::time::Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Teardown> + Send>>;
}

/// Opens the backend for the launch's bound VM config, off the runtime.
pub(crate) type Opener = std::sync::Arc<
    dyn Fn(&std::path::Path) -> anyhow::Result<std::sync::Arc<dyn VmBackend>> + Send + Sync,
>;

/// Bounded catalog rows for one reply: at most [`CATALOG_VMS`] rows and
/// [`CATALOG_SNAPSHOTS`] restore points each; anything cut sets `truncated`.
pub(crate) fn catalog_page(rows: Vec<DashboardVm>) -> anyhow::Result<(Vec<CatalogVm>, bool)> {
    let mut truncated = rows.len() > CATALOG_VMS;
    let mut page = Vec::with_capacity(rows.len().min(CATALOG_VMS));
    for row in rows.into_iter().take(CATALOG_VMS) {
        truncated |= row.snapshots.len() > CATALOG_SNAPSHOTS;
        page.push(CatalogVm::from_dashboard(row).ok_or_else(|| anyhow::anyhow!("VM catalog row"))?);
    }
    Ok((page, truncated))
}

#[cfg(test)]
mod tests;
