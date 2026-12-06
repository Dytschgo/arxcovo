//! Private types shared by the dormant Linux owner mechanism and its runner.
use crate::exec::{ObservedIdentity, Outcome, RunError, TreeBoundary};
use std::collections::BTreeMap;

#[cfg(target_os = "linux")]
#[path = "exec/unix/owner_workspace.rs"]
pub(crate) mod workspace;

#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinuxOwnerPhase {
    Qualification,
    Workload,
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy)]
pub(crate) struct LinuxOwnerInvocation<'a> {
    pub phase: LinuxOwnerPhase,
    pub environment: &'a BTreeMap<String, String>,
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Default)]
pub(crate) struct LinuxOwnerObservation {
    pub identity: Option<ObservedIdentity>,
    pub outcome: Option<Outcome>,
    pub exit_code: Option<i32>,
    pub boundary: Option<TreeBoundary>,
    pub cleanup: Option<bool>,
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug)]
pub(crate) struct LinuxOwnerRunFailure {
    pub phase: RunError,
    pub observed: LinuxOwnerObservation,
}
