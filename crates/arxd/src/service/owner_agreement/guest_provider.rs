//! Narrow fixture for the two sealed boots. The same group file supplies
//! both primaries. Only the system glibc passwd source changes.
#![forbid(unsafe_code)]

use super::super::super::super::owner_compare::{Group, Lookup, Passwd};
use super::*;
use lookup::{Error as Failure, Packing};

#[path = "guest_observer.rs"]
pub mod observer;

pub(super) const LOGIN: &str = "fixture";
const UID: u32 = 1061;
const BASE: Group<'static> = Group {
    name: b"base",
    gid: 1072,
};
const ALTERNATE: Group<'static> = Group {
    name: b"alternate",
    gid: 1073,
};
const EXTRA: Group<'static> = Group {
    name: b"extra",
    gid: 1074,
};
const SUDO: Group<'static> = Group {
    name: b"sudo",
    gid: 27,
};

fn user(primary: Group<'_>) -> Passwd<'static> {
    Passwd {
        login: LOGIN,
        uid: UID,
        primary_gid: primary.gid,
        shell: b"/bin/sh",
    }
}

// Reuse the full-file decoder and uniqueness checks. The exchange checks
// these enrolled bytes against held and newly opened files on both sides.
// An explicit final member makes an early end of the group scan observable.
fn local(files: Files<'_>) -> Result<(), Refusal> {
    with_local_rows(files.passwd, files.group, |rows| {
        let owner = rows.passwd.iter().find(|p| p.login == LOGIN);
        let last = rows.groups.last().ok_or(Refusal::Incomplete)?;
        if owner != Some(&user(BASE))
            || last.group != EXTRA
            || last.members != [LOGIN]
            || rows.groups[..rows.groups.len() - 1]
                .iter()
                .any(|r| r.members.contains(&LOGIN))
            || rows.groups.iter().any(|r| r.group.name == b"wheel")
            || [BASE, ALTERNATE, SUDO]
                .iter()
                .any(|g| !rows.groups.iter().any(|r| r.group == *g))
        {
            return Err(Refusal::Ineligible);
        }
        Request::Bind { login: LOGIN }.prepare(rows).map(|_| ())
    })
}

fn exact(a: Lookups<'_>, p: Group<'_>) -> bool {
    let m = a.membership;
    matches!(a.forward, Lookup::One(found) if found == user(p))
        && a.reverse_uid == UID
        && matches!(a.reverse, Lookup::One(found) if found == user(p))
        && a.primary_lookup_gid == p.gid
        && matches!(a.primary, Lookup::One(found) if found == p)
        && m.login == LOGIN
        && m.primary_gid == p.gid
        && (m.raw == [p.gid, EXTRA.gid] || m.raw == [EXTRA.gid, p.gid])
        && matches!(a.sudo, Lookup::One(found) if found == SUDO)
        && matches!(a.wheel, Lookup::ConfirmedAbsent)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub role: Role,
    pub call: Call<'static>,
    pub policy: Digest,
    pub image: Digest,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Point {
    Forward,
    Reverse,
    Primary,
    Membership,
    Sudo,
    Wheel,
    Absence,
    Complete,
    Reply,
}

pub struct Observed<'a> {
    pub scope: Scope,
    pub answers: Lookups<'a>,
    pub packing: [Packing; 2],
}

/// One independently monitored operation. Require pinned, caller-independent
/// default dispatch, the unique enrolled source, no cache, override, outage,
/// hidden denial or alternate packer, and files-only group resolution.
/// Adjacent fields alone prove neither provider nor delivery. At Absence
/// independently check the complete group source and clean negative. At
/// Complete require independent evidence of all six actual calls, including
/// raw counts and keys. Never construct observations from the role's answers.
pub trait Witness {
    /// Return the measured scope and checkpoint, including their original
    /// operation and challenge. Refuse stale, out-of-order or missing events.
    fn current(&mut self, point: Point) -> Observation<(Scope, Point)>;
    /// Fresh independent glibc calls for this challenge, also on the control.
    fn independent(&mut self) -> Observation<Observed<'_>>;
}

pub(in super::super) struct Live<W> {
    scope: Scope,
    host: Group<'static>,
    witness: W,
    next: usize,
    negative: bool,
    complete: bool,
}

impl<W: Witness> Live<W> {
    pub(in super::super) fn begin(
        role: Role,
        boot: Boot,
        view: View<'_>,
        image: Digest,
        call: Call<'_>,
        observe: impl FnOnce(Scope) -> Observation<W>,
    ) -> Observation<Self> {
        if call.login != LOGIN
            || call.epoch != view.epoch
            || (call.local_uid, call.local_gid) != (UID, BASE.gid)
            || call.challenge == [0; 32]
            || call.deadline_ns == 0
        {
            return Err(Missing);
        }
        local(view.files).map_err(|_| Missing)?;
        let scope = Scope {
            role,
            call: Call {
                login: LOGIN,
                epoch: call.epoch,
                operation: call.operation,
                challenge: call.challenge,
                deadline_ns: call.deadline_ns,
                local_uid: call.local_uid,
                local_gid: call.local_gid,
            },
            policy: view.policy,
            image,
        };
        Ok(Self {
            scope,
            host: match boot {
                Boot::Control => BASE,
                Boot::Changed => ALTERNATE,
            },
            witness: observe(scope)?,
            next: 0,
            negative: false,
            complete: false,
        })
    }

    fn check(&mut self, point: Point) -> Result<(), Failure> {
        if self.witness.current(point).ok() == Some((self.scope, point)) {
            Ok(())
        } else {
            Stage::Witness.check(Err(Failure::Unverified))
        }
    }
}

const STEPS: [Point; 6] = [
    Point::Forward,
    Point::Reverse,
    Point::Primary,
    Point::Membership,
    Point::Sudo,
    Point::Wheel,
];

impl<W: Witness> Qualification for Live<W> {
    fn check_live(&mut self, login: &str) -> Result<(), Failure> {
        if login != LOGIN {
            return Err(Failure::Unverified);
        }
        self.check(*STEPS.get(self.next).ok_or(Failure::Unverified)?)?;
        self.next += 1;
        Ok(())
    }

    fn confirm_absence(&mut self, login: &str, key: &CStr) -> Result<(), Failure> {
        if login != LOGIN || key != c"wheel" || self.next != STEPS.len() || self.negative {
            return Err(Failure::Unverified);
        }
        self.check(Point::Absence)?;
        self.negative = true;
        Ok(())
    }

    fn verify_complete(
        &mut self,
        answers: Lookups<'_>,
        packing: [Packing; 2],
    ) -> Result<(), Failure> {
        if self.complete || !self.negative {
            return Err(Failure::Unverified);
        }
        let expected = match self.scope.role {
            Role::Candidate => BASE,
            Role::Service if packing == [Packing::Adjacent; 2] => self.host,
            Role::Service => return Err(Failure::Unverified),
        };
        let independent = Stage::Witness
            .check(self.witness.independent())
            .map_err(|_| Failure::Unverified)?;
        if independent.scope != self.scope
            || independent.packing != [Packing::Adjacent; 2]
            || !exact(independent.answers, self.host)
        {
            return Stage::Witness.check(Err(Failure::Unverified));
        }
        if !exact(answers, expected) {
            return Err(Failure::Unverified);
        }
        self.check(Point::Complete)?;
        self.complete = true;
        Ok(())
    }

    fn verify_reply(&mut self, host: Lookups<'_>) -> Result<(), Failure> {
        if !self.complete || self.scope.role != Role::Candidate || !exact(host, self.host) {
            return Err(Failure::Unverified);
        }
        self.complete = false;
        self.check(Point::Reply)
    }
}
