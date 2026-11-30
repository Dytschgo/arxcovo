use super::{Binding, Diagnostic, FileKind, Origin, Stage};
use serde::{Deserialize, Serialize};

/// The final diagnostic written by an incomplete run, after every record.
/// It lists the unattempted stages and the unmeasured dependencies.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Incomplete {
    pub contract: u16,
    pub origin: Origin,
    pub binding: Binding,
    pub blocked_at: Option<Stage>,
    pub unattempted: Vec<Stage>,
    pub unmeasured: Vec<String>,
    pub dispatched_effects: u16,
    pub charge_retained: bool,
    /// Why a completion was latched late, if it was.
    pub late: Option<Diagnostic>,
    /// Record files the sink refused; the summary is still written last.
    pub unwritten: Vec<FileKind>,
}
