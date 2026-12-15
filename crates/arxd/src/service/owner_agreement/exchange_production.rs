//! ADR 0101 D2-2 production surface of the audited account exchange.
//!
//! The protocol, comparison, custody brackets and peer checks are the
//! audited `Runtime` exchange. This module adds the fixed production
//! endpoint, a sanitized refusal class for callers and logs, the static-`arxd`
//! client entry, the long-running service loop and the service activation.
//!
//! D2-2: the installed release enrolls the service. [`run`] verifies the
//! root-owned release against the sealed process's own image, enrolls the
//! production pins, manager, custody and qualification adapters and then
//! calls `service::activate`. `arxd.service` reaches [`Runtime::agree`]
//! through its `AgreedResolver` for every Linux owner check.
#![forbid(unsafe_code)]

use super::{
    Agreement, Call, Checked, Clock, Custody, Kernel, Manager, Ns, Observation, Qualification,
    Refusal, Runtime, Site, Stop, codec, lookup,
};

/// The fixed, service-owned listener. `arx-lookup.service` creates its parent
/// as `RuntimeDirectory=arxcovo-lookup`. No caller selects an endpoint.
pub const ENDPOINT: &str = "/run/arxcovo-lookup/exchange.sock";

/// Why an account lookup exchange refused. Every class refuses the owner
/// check. Labels carry no account values, paths or peer identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupRefusal {
    /// No release generation enrolls the service, its pins or this role.
    NotEnrolled,
    /// The endpoint, a kernel or manager observation or the system lookup was
    /// unavailable. This includes a transport wait that reached its cutoff.
    Unavailable,
    /// The absolute monotonic deadline passed or the clock went backwards.
    Expired,
    /// The peer's kernel credentials, pidfd, socket or managed unit did not
    /// match, or the peer changed during the exchange.
    Peer,
    /// A record was empty, short, oversized, truncated or not exactly one.
    Malformed,
    /// A replayed challenge, a reused connection or a reply for another call.
    Stale,
    /// The held account files or the enrolled view changed or lost custody.
    Custody,
    /// A lookup could not be qualified as complete, current and unambiguous.
    Unverified,
    /// The views disagree, or the stored IDs no longer match.
    Disagreement,
    /// The account is not an eligible owner.
    Ineligible,
}

impl LookupRefusal {
    /// A fixed label for diagnostics.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::NotEnrolled => "not-enrolled",
            Self::Unavailable => "unavailable",
            Self::Expired => "expired",
            Self::Peer => "peer",
            Self::Malformed => "malformed",
            Self::Stale => "stale",
            Self::Custody => "custody",
            Self::Unverified => "unverified",
            Self::Disagreement => "disagreement",
            Self::Ineligible => "ineligible",
        }
    }

    fn compared(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Disagreement | Refusal::StoredIdsChanged => Self::Disagreement,
            Refusal::InvalidLogin | Refusal::Ineligible => Self::Ineligible,
            Refusal::MissingLocal | Refusal::Ambiguous | Refusal::Incomplete => Self::Unverified,
            Refusal::Malformed => Self::Malformed,
        }
    }
}

// Exhaustive: a new stop must choose its class here.
impl From<Stop> for LookupRefusal {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Enrollment => Self::NotEnrolled,
            Stop::Missing | Stop::Capacity | Stop::Lookup(lookup::Error::Unavailable) => {
                Self::Unavailable
            }
            Stop::Clock | Stop::Codec(codec::Error::Expired) => Self::Expired,
            Stop::Peer | Stop::Manager => Self::Peer,
            Stop::Frame | Stop::Codec(codec::Error::Malformed | codec::Error::Incomplete) => {
                Self::Malformed
            }
            Stop::Replay | Stop::Codec(codec::Error::Context) => Self::Stale,
            Stop::Custody => Self::Custody,
            Stop::Decision
            | Stop::Lookup(
                lookup::Error::InvalidLogin
                | lookup::Error::Malformed
                | lookup::Error::Inconsistent
                | lookup::Error::Unverified,
            ) => Self::Unverified,
            Stop::Local(refusal) | Stop::Compare(refusal) => Self::compared(refusal),
        }
    }
}

impl<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock> Runtime<'_, K, M, C, T> {
    /// The static `arxd` side of one owner check. Only an exact agreement
    /// returns; it grants no credential or workload authority. At `d2-2`
    /// every `arxd.service` Linux owner lookup routes through it.
    pub(in super::super) fn agree<Q: Qualification>(
        &mut self,
        site: Site<'_>,
        until: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
    ) -> Result<Agreement, LookupRefusal> {
        self.client(site, until, qualify)
            .map_err(LookupRefusal::from)
    }
}

/// Why the `arx-lookup` service stopped. A refused connection never stops
/// it. Labels carry no account values, paths or peer identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// A refusal no later connection can clear: no enrollment, lost own
    /// custody of the enrolled view, or a ledger whose every slot is held by
    /// an attempt that never rotates out.
    Refused(LookupRefusal),
    /// The listener could not be bound, failed, or the wait for the next
    /// connection lost its clock.
    Listener,
    /// `NOTIFY_SOCKET` was set but readiness could not be delivered.
    Readiness,
    /// The process's own credentials changed or could not be rechecked.
    Credentials,
}

impl Stopped {
    /// A fixed label for diagnostics.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Refused(refusal) => refusal.label(),
            Self::Listener => "listener",
            Self::Readiness => "readiness",
            Self::Credentials => "credentials",
        }
    }
}

/// The `arx-lookup` process around the service loop.
pub trait Host {
    /// Called exactly once, after the endpoint is bound and listening and
    /// before the first accept. `false` stops the service before it serves.
    fn ready(&mut self) -> bool;
    /// Recheck the process's own credentials after every connection.
    fn healthy(&mut self) -> bool;
}

/// Each accepted connection starts a fresh service horizon of this length.
/// The candidate's absolute request deadline must fall inside it.
pub(super) const WINDOW: Ns = 60 * 1_000_000_000;

// A refusal that no later connection can clear ends the service, including
// an own view of the enrolled custody that changed or could not be read
// (`Runtime::begin`). Every other refusal belongs to one connection, which
// closes immediately or drains after a half-closed reply. An unauthenticated
// peer never reaches a ledger slot.
fn fatal(stop: &Stop) -> bool {
    matches!(stop, Stop::Enrollment | Stop::Custody)
}

impl<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock> Runtime<'_, K, M, C, T> {
    /// Serve exchanges one at a time. Continue after a per-peer refusal,
    /// draining a half-closed reply if the final peer check refused.
    /// Stop only on a missing horizon, a [`fatal`] refusal, an exhausted
    /// ledger or a failed health check. `SIGTERM` keeps its default action.
    pub(in super::super) fn serve_loop(
        &mut self,
        mut horizon: impl FnMut(&mut Self) -> Observation<Ns>,
        mut serve: impl FnMut(&mut Self, Ns) -> Checked<()>,
        mut healthy: impl FnMut(&mut Self) -> Option<Stopped>,
    ) -> Stopped {
        loop {
            let Ok(until) = horizon(self) else {
                return Stopped::Listener;
            };
            match serve(self, until) {
                Err(stop) if fatal(&stop) => return Stopped::Refused(stop.into()),
                Err(_) if self.exhausted() => {
                    return Stopped::Refused(LookupRefusal::Unavailable);
                }
                Ok(()) | Err(_) => {}
            }
            if let Some(stopped) = healthy(self) {
                return stopped;
            }
        }
    }
}

/// Seal the `arx-lookup` process against exec (owner 2026-12-14, Option 1A)
/// and confirm the seal from its own procfs status. The binary calls this
/// first, before its credential checks; [`run`] refuses an unsealed process.
///
/// # Errors
///
/// [`LookupRefusal::Unavailable`] when the filter cannot be installed or its
/// NNP and filter-mode seccomp evidence is missing, and on every target
/// without the native transport.
pub fn seal() -> Result<(), LookupRefusal> {
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    {
        super::agreed_resolver::seal().map_err(|_| LookupRefusal::Unavailable)
    }
    #[cfg(not(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )))]
    {
        Err(LookupRefusal::Unavailable)
    }
}

/// The `arx-lookup` service body after [`seal`] and its own entry checks
/// pass (D2-2). It confirms the seal, verifies the root-owned release against
/// its own image, enrolls the production pins and hands them to
/// [`service::activate`]. An unsealed process, an unverified release or a
/// refused enrollment stops before binding [`ENDPOINT`] or signalling
/// readiness.
#[must_use]
pub fn run(host: &mut impl Host) -> Stopped {
    enrolled(host)
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn enrolled(host: &mut impl Host) -> Stopped {
    super::agreed_resolver::serve_installed(host)
}

// Without the native transport no release can enroll the service.
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
)))]
fn enrolled(host: &mut impl Host) -> Stopped {
    let _ = host;
    Stopped::Refused(LookupRefusal::NotEnrolled)
}

/// The production activation over the native kernel transport.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in super::super) mod service {
    use super::super::native_transport::{Monotonic, NativeKernel, Pidfd};
    use super::super::{Missing, Pins, Role};
    use super::{
        Call, Checked, Clock, Custody, Host, LookupRefusal, Manager, Ns, Observation,
        Qualification, Runtime, Stopped, WINDOW,
    };

    /// What the release generation enrolls for the production service. The
    /// candidate is static `arxd`, so it is enrolled as root.
    pub(in super::super::super) struct Enrollment<'a, M, C, F> {
        pub(in super::super::super) pins: Pins<'a>,
        pub(in super::super::super) manager: M,
        pub(in super::super::super) custody: C,
        /// A fresh qualification for each authenticated request.
        pub(in super::super::super) qualify: F,
    }

    /// Bind the fixed endpoint, signal readiness, then serve until a stop.
    /// Order: enrolled pins, bind and listen, readiness, first accept.
    pub(in super::super::super) fn activate<M, C, Q, F>(
        enrollment: Enrollment<'_, M, C, F>,
        host: &mut impl Host,
    ) -> Stopped
    where
        M: Manager<Pidfd>,
        C: Custody<Pidfd>,
        Q: Qualification,
        F: FnMut(Call<'_>) -> Observation<Q>,
    {
        let Enrollment {
            pins,
            manager,
            custody,
            mut qualify,
        } = enrollment;
        // Invalid pins never bind or leave a socket node behind.
        if !pins.valid() {
            return Stopped::Refused(LookupRefusal::NotEnrolled);
        }
        let Ok(kernel) = NativeKernel::production_service() else {
            return Stopped::Listener;
        };
        start(
            Runtime::production(Role::Service, pins, (kernel, manager, custody, Monotonic)),
            host,
            |rt, until| rt.serve(until, &mut qualify),
        )
    }

    // Everything after the bind, shared with the tests' own listener.
    pub(super) fn start<'a, M: Manager<Pidfd>, C: Custody<Pidfd>>(
        runtime: Checked<Runtime<'a, NativeKernel, M, C, Monotonic>>,
        host: &mut impl Host,
        serve: impl FnMut(&mut Runtime<'a, NativeKernel, M, C, Monotonic>, Ns) -> Checked<()>,
    ) -> Stopped {
        let mut runtime = match runtime {
            Ok(runtime) => runtime,
            Err(stop) => return Stopped::Refused(stop.into()),
        };
        if !runtime.kernel.listening() {
            return Stopped::Listener;
        }
        if !host.ready() {
            return Stopped::Readiness;
        }
        runtime.serve_loop(
            |rt| {
                rt.kernel.await_connection()?;
                Monotonic.now()?.checked_add(WINDOW).ok_or(Missing)
            },
            serve,
            |rt| {
                if !rt.kernel.listening() {
                    Some(Stopped::Listener)
                } else if !host.healthy() {
                    Some(Stopped::Credentials)
                } else {
                    None
                }
            },
        )
    }
}

// The tests use the native kernel transport, which exists only on these
// targets (see account_exchange.rs).
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "exchange_production_tests.rs"]
mod tests;
