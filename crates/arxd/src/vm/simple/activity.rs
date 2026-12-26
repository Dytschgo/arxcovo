//! What each agent has asked simple mode to do since `arxd` started. In memory
//! only, and nothing from a call or a reply but the tool's own name.
use serde_json::{Value, json};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, VecDeque},
    sync::{Mutex, MutexGuard, PoisonError},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// How many entries of each kind are kept for one agent. Each kind has its own
/// room, so polling and refused calls never push an action out.
pub(super) const MAX_ACTIONS: usize = 1000;
pub(super) const MAX_REJECTIONS: usize = 200;
pub(super) const MAX_READS: usize = 200;
/// Entries in one reply.
pub(super) const MAX_PAGE: usize = 50;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    /// The call did its work. For a script this says nothing about its result.
    Ok,
    /// The work was begun and may have had an effect, but did not complete.
    Failed,
    /// Turned down, by `arxd` or by the agent in the VM.
    Refused,
    InvalidArguments,
    UnknownTool,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Refused => "refused",
            Self::InvalidArguments => "invalid_arguments",
            Self::UnknownTool => "unknown_tool",
        }
    }
}

/// A tool of this mode.
#[derive(Clone, Copy)]
pub(super) struct Known {
    pub name: &'static str,
    /// It only shows something.
    pub reads: bool,
}

struct Entry {
    id: u64,
    ended: OffsetDateTime,
    /// `None` for a name that is not one of this mode's. What it was is not kept.
    tool: Option<&'static str>,
    kind: &'static str,
    outcome: Outcome,
}

impl Entry {
    fn value(&self) -> Value {
        let mut value = json!({
            "id":self.id,
            "ended_at":text(self.ended),
            "kind":self.kind,
            "outcome":self.outcome.name(),
        });
        if let Some(tool) = self.tool {
            value["tool"] = tool.into();
        }
        value
    }
}

#[derive(Default)]
struct Entries {
    actions: VecDeque<Entry>,
    rejections: VecDeque<Entry>,
    reads: VecDeque<Entry>,
}

struct Agents {
    next_id: u64,
    /// By authenticated principal, so their number is that of the configured
    /// agents.
    entries: BTreeMap<String, Entries>,
}

/// One for the life of the daemon.
pub(super) struct Log {
    since: OffsetDateTime,
    agents: Mutex<Agents>,
}

fn now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(0).unwrap_or(now)
}

fn text(time: OffsetDateTime) -> Option<String> {
    time.format(&Rfc3339).ok()
}

impl Log {
    pub fn new() -> Self {
        Self {
            since: now(),
            agents: Mutex::new(Agents {
                next_id: 1,
                entries: BTreeMap::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Agents> {
        self.agents.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A call that goes on record when the returned value is dropped, so also
    /// if its work panics.
    pub fn begin<'a>(&'a self, principal: &'a str, tool: Option<Known>) -> Pending<'a> {
        Pending {
            log: self,
            principal,
            tool,
            outcome: Outcome::Failed,
        }
    }

    /// The newest entries of `principal` with an ID below `before_id`, newest
    /// first.
    pub fn page(
        &self,
        principal: &str,
        before_id: u64,
        limit: usize,
        include_reads: bool,
    ) -> Value {
        let agents = self.lock();
        let mut found: Vec<&Entry> = Vec::new();
        if let Some(entries) = agents.entries.get(principal) {
            let (actions, rejections) = (entries.actions.iter(), entries.rejections.iter());
            found.extend(actions.chain(rejections));
            if include_reads {
                found.extend(&entries.reads);
            }
        }
        found.retain(|entry| entry.id < before_id);
        found.sort_unstable_by_key(|entry| Reverse(entry.id));
        let more = found.len() > limit;
        found.truncate(limit);
        let mut value = json!({
            "retention":"in_memory",
            "since":text(self.since),
            "entries":found.iter().map(|entry| entry.value()).collect::<Vec<_>>(),
        });
        if more && let Some(last) = found.last() {
            value["next_before_id"] = last.id.into();
        }
        value
    }
}

pub(super) struct Pending<'a> {
    log: &'a Log,
    principal: &'a str,
    tool: Option<Known>,
    pub outcome: Outcome,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut agents = self.log.lock();
        let id = agents.next_id;
        agents.next_id += 1;
        let entries = agents.entries.entry(self.principal.to_owned()).or_default();
        let accepted = matches!(self.outcome, Outcome::Ok | Outcome::Failed);
        let (kind, kept, max) = match self.tool {
            Some(tool) if accepted && tool.reads => ("read", &mut entries.reads, MAX_READS),
            Some(_) if accepted => ("action", &mut entries.actions, MAX_ACTIONS),
            _ => ("rejection", &mut entries.rejections, MAX_REJECTIONS),
        };
        if kept.len() == max {
            kept.pop_front();
        }
        kept.push_back(Entry {
            id,
            ended: now(),
            tool: self.tool.map(|tool| tool.name),
            kind,
            outcome: self.outcome,
        });
    }
}
