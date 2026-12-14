//! ADR 0101 D2-2 production surface of the audited account exchange.
//!
//! The protocol, comparison, custody brackets and peer checks are the
//! unchanged `Runtime` exchange. This module adds only the fixed production
//! endpoint, a sanitized refusal class for callers and logs, the dormant
//! static-`arxd` client entry and the fail-closed service loop.
//!
//! Nothing here is reachable at `d2-1`. The service refuses before it binds
//! because no release generation enrolls it, and no owner call site calls
//! [`Runtime::agree`]. The D2-2 switch supplies the enrolled pins, manager,
//! custody and qualification adapters.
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
    /// returns; it grants no credential or workload authority. Dormant until
    /// the D2-2 switch routes each Linux owner call site through it.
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

/// Serve exchanges one at a time until the first refusal, which ends the
/// service. The audited ledger never evicts a challenge or connection, so a
/// replacement process needs a fresh enrolled generation (ADR 0101).
pub(in super::super) fn serve_until_refused(
    mut horizon: impl FnMut() -> Observation<Ns>,
    mut serve: impl FnMut(Ns) -> Checked<()>,
) -> LookupRefusal {
    loop {
        let Ok(until) = horizon() else {
            return LookupRefusal::Unavailable;
        };
        if let Err(stop) = serve(until) {
            return stop.into();
        }
    }
}

/// The `arx-lookup` service body after its own entry checks pass. At `d2-1`
/// no release generation enrolls the service, so it refuses before binding
/// [`ENDPOINT`] or reading any account or manager state.
#[must_use]
pub fn run() -> LookupRefusal {
    match enrolled() {
        Ok(never) => match never {},
        Err(refusal) => refusal,
    }
}

fn enrolled() -> Result<std::convert::Infallible, LookupRefusal> {
    Err(LookupRefusal::NotEnrolled)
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
