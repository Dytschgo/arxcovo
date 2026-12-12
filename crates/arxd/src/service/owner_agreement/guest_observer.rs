//! ADR 0101 proof 2 only. The supervisor runs observe_boot in a separate,
//! unprivileged, dynamically linked GNU process. Provide one private stream
//! per subject per call. No endpoint selection, subprocess or ambient entry.
//! The subject transmits only context, never its answers or packing.
#![forbid(unsafe_code)]

use super::*;
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum End {
    Subject,
    Observer,
}

/// Mandatory live manager/supervisor guard, retained across blocking work.
/// Authenticate BOTH original tasks and exclusive stream ownership (no fd
/// transfer, alias, extra controls or exec), including independent observer
/// launch, credentials, invocation, image/dependency and provider pins.
/// Require the same protected account view and a separately enforced absolute
/// watchdog, including startup, I/O, NSS and final rendezvous. A socketpair,
/// EOF, clock polls or an echoed challenge alone establish none of this.
pub trait Attestation {
    /// Return the independently enrolled live operation, never decoded bytes.
    /// Refuse loss, restart, stale scope or a different stream at any check.
    fn authenticate(&mut self, stream: &UnixStream, end: End) -> Observation<Scope>;

    /// As Witness::current, for the local end's actual calls. Independently
    /// establish clean negatives at Absence and full provider and call evidence
    /// at Complete. The subject's Reply also requires continuity of delivery.
    fn checkpoint(&mut self) -> Observation<(Scope, Point)>;
}

struct Link<A> {
    stream: UnixStream,
    guard: A,
    end: End,
    scope: Scope,
}

impl<A: Attestation> Link<A> {
    fn open(stream: UnixStream, mut guard: A, end: End) -> Observation<Self> {
        let scope = guard.authenticate(&stream, end)?;
        let call = scope.call;
        if call.login != LOGIN
            || (call.local_uid, call.local_gid) != (UID, BASE.gid)
            || scope.policy == [0; 32]
            || scope.image == [0; 32]
        {
            return Err(Missing);
        }
        codec::encode_request(call, Monotonic.now()?).map_err(|_| Missing)?;
        Ok(Self {
            stream,
            guard,
            end,
            scope,
        })
    }

    fn check(&mut self) -> Observation<Ns> {
        if self.guard.authenticate(&self.stream, self.end)? != self.scope {
            return Err(Missing);
        }
        let now = Monotonic.now()?;
        if now >= self.scope.call.deadline_ns {
            return Err(Missing);
        }
        Ok(now)
    }

    fn event(&mut self, point: Point) -> Observation<(Scope, Point)> {
        self.check()?;
        let measured = self.guard.checkpoint()?;
        self.check()?;
        if measured != (self.scope, point) {
            return Err(Missing);
        }
        Ok(measured)
    }

    fn send(&mut self, bytes: &[u8]) -> Observation<()> {
        let remaining = self.scope.call.deadline_ns - self.check()?;
        self.stream
            .set_write_timeout(Some(Duration::from_nanos(remaining)))
            .and_then(|()| self.stream.write_all(bytes))
            .map_err(|_| Missing)?;
        self.check()?;
        self.stream.shutdown(Shutdown::Write).map_err(|_| Missing)
    }

    fn receive(&mut self, max: usize) -> Observation<Vec<u8>> {
        let remaining = self.scope.call.deadline_ns - self.check()?;
        self.stream
            .set_read_timeout(Some(Duration::from_nanos(remaining)))
            .map_err(|_| Missing)?;
        let mut bytes = Vec::with_capacity(max + 1);
        (&self.stream)
            .take((max + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Missing)?;
        self.check()?;
        if bytes.len() > max {
            return Err(Missing);
        }
        Ok(bytes)
    }
}

// Domain-separate from the service protocol. The inner codec binds the full
// call (including epoch, operation and challenge) and retains raw membership.
fn prefix(scope: Scope) -> Vec<u8> {
    let mut bytes = b"ARXOBS\x01".to_vec();
    bytes.push(match scope.role {
        Role::Candidate => 1,
        Role::Service => 2,
    });
    bytes.extend(scope.policy);
    bytes.extend(scope.image);
    bytes
}

fn request(scope: Scope, now: Ns) -> Observation<Vec<u8>> {
    let mut bytes = prefix(scope);
    bytes.extend(codec::encode_request(scope.call, now).map_err(|_| Missing)?);
    Ok(bytes)
}

/// Return this from GuestBoot::observe on both candidate and service.
/// The same call needs two distinct observer invocations, one per role.
pub struct Remote<A> {
    link: Link<A>,
    reply: Option<Vec<u8>>,
    raw: [u32; codec::GROUPS],
}

impl<A: Attestation> Remote<A> {
    pub fn open(scope: Scope, stream: UnixStream, guard: A) -> Observation<Self> {
        let link = Link::open(stream, guard, End::Subject)?;
        if link.scope != scope {
            return Err(Missing);
        }
        Ok(Self {
            link,
            reply: None,
            raw: [0; codec::GROUPS],
        })
    }
}

impl<A: Attestation> Witness for Remote<A> {
    fn current(&mut self, point: Point) -> Observation<(Scope, Point)> {
        self.link.event(point)
    }

    fn independent(&mut self) -> Observation<Observed<'_>> {
        if self.reply.is_some() {
            return Err(Missing);
        }
        let scope = self.link.scope;
        let bytes = request(scope, self.link.check()?)?;
        self.link.send(&bytes)?;
        let header = prefix(scope);
        let reply = self.link.receive(header.len() + 2 + codec::MAX_REPLY)?;
        let payload = self
            .reply
            .insert(reply)
            .strip_prefix(header.as_slice())
            .ok_or(Missing)?;
        let (layout, facts) = payload.split_at_checked(2).ok_or(Missing)?;
        let packing = match layout {
            [1, 1] => [Packing::Adjacent; 2],
            _ => return Err(Missing),
        };
        let answers = codec::decode_reply(facts, scope.call, self.link.check()?, &mut self.raw)
            .map_err(|_| Missing)?;
        Ok(Observed {
            scope,
            answers,
            packing,
        })
    }
}

// The observer has its own six checkpoints and negative witness. It does
// not recursively ask the subject to qualify its measurements.
struct Measurement<'a, A> {
    link: &'a mut Link<A>,
    next: usize,
    primary: Group<'static>,
    reply: Option<Vec<u8>>,
}

impl<A: Attestation> Qualification for Measurement<'_, A> {
    fn check_live(&mut self, login: &str) -> Result<(), Failure> {
        if login != LOGIN {
            return Err(Failure::Unverified);
        }
        let point = *STEPS.get(self.next).ok_or(Failure::Unverified)?;
        self.link.event(point).map_err(|_| Failure::Unverified)?;
        self.next += 1;
        Ok(())
    }

    fn confirm_absence(&mut self, login: &str, key: &CStr) -> Result<(), Failure> {
        if self.next != STEPS.len() || login != LOGIN || key != c"wheel" {
            return Err(Failure::Unverified);
        }
        self.link
            .event(Point::Absence)
            .map_err(|_| Failure::Unverified)?;
        self.next += 1;
        Ok(())
    }

    fn verify_complete(
        &mut self,
        answers: Lookups<'_>,
        packing: [Packing; 2],
    ) -> Result<(), Failure> {
        if self.next != STEPS.len() + 1
            || self.reply.is_some()
            || !exact(answers, self.primary)
            || packing != [Packing::Adjacent; 2]
        {
            return Err(Failure::Unverified);
        }
        self.link
            .event(Point::Complete)
            .map_err(|_| Failure::Unverified)?;
        // Serialize exactly the answers and layouts supplied together by the
        // collector, only after qualification. Never send a partial result.
        let scope = self.link.scope;
        let now = self.link.check().map_err(|_| Failure::Unverified)?;
        let mut reply = prefix(scope);
        reply.extend(packing.map(|p| u8::from(p == Packing::Adjacent)));
        reply.extend(
            codec::encode_reply(scope.call, answers, now).map_err(|_| Failure::Unverified)?,
        );
        self.reply = Some(reply);
        Ok(())
    }

    fn verify_reply(&mut self, _: Lookups<'_>) -> Result<(), Failure> {
        Err(Failure::Unverified)
    }
}

/// Called once by the separately launched observer with independent pins.
/// A fresh ledger is valid only for a fresh boot. On any loss abort the proof.
/// Supervisor must retain this task through both subjects' final checks.
pub fn observe_boot<A: Attestation>(
    boot: Boot,
    pins: &Pins<'_>,
    backing: Backing,
    next: impl FnMut() -> Observation<(UnixStream, A)>,
) -> Checked<()> {
    if !cfg!(all(target_env = "gnu", not(target_feature = "crt-static"))) {
        return Err(Stop::Enrollment);
    }
    run(boot, pins, backing, next, |measurement| {
        // Only the fixed login enters libc. resolve_default derives reverse UID,
        // primary lookup and getgrouplist keys from its own getpwnam_r return.
        lookup::resolve_default(LOGIN, measurement)
    })
}

fn run<A: Attestation>(
    boot: Boot,
    pins: &Pins<'_>,
    backing: Backing,
    mut next: impl FnMut() -> Observation<(UnixStream, A)>,
    mut resolve: impl FnMut(&mut Measurement<'_, A>) -> Result<lookup::Records, Failure>,
) -> Checked<()> {
    backing.validate(pins)?;
    local(pins.view.files).map_err(Stop::Local)?;
    let mut seen = BTreeSet::new();
    for &operation in boot.operations() {
        let mut candidate = None;
        for role in [Role::Candidate, Role::Service] {
            let (stream, guard) = next()?;
            let mut link = Link::open(stream, guard, End::Observer)?;
            let scope = link.scope;
            let call = scope.call;
            if scope.role != role
                || scope.policy != backing.policy
                || scope.image != backing.image
                || call.epoch != backing.epoch
                || call.operation != operation
            {
                return Err(Stop::Enrollment);
            }
            match role {
                Role::Candidate if seen.insert(call.challenge) => candidate = Some(call),
                Role::Service if candidate == Some(call) => {}
                _ => return Err(Stop::Replay),
            }
            // Require byte equality to the independent, canonical scope, including EOF.
            let expected = request(scope, link.check()?)?;
            if link.receive(expected.len())? != expected {
                return Err(Stop::Frame);
            }
            let mut measurement = Measurement {
                link: &mut link,
                next: 0,
                primary: match boot {
                    Boot::Control => BASE,
                    Boot::Changed => ALTERNATE,
                },
                reply: None,
            };
            resolve(&mut measurement).map_err(Stop::Lookup)?;
            let reply = measurement.reply.ok_or(Missing)?;
            link.send(&reply)?;
            link.check()?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "guest_observer_tests.rs"]
mod tests;
