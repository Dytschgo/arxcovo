//! ADR 0101 D2-2 dormant owner resolver and the two role compositions.
//!
//! [`AgreedResolver`] resolves every Linux owner lookup through the account
//! agreement. Nothing constructs it at `d2-1`: the atomic D2-2 switch wires
//! it into the service's configuration load and Linux backend, and flips the
//! lookup service's enrollment. A bare `linux_owner_account` refuses, so no
//! un-agreed lookup can slip through once it is wired.
//!
//! Scope (owner 2026-12-14, Option 3A, ADR 0101). [`AgreedResolver`] belongs
//! to `arxd.service` alone: the service process's own peer checks require the
//! `arxd.service` main task, so no standalone CLI could qualify through it.
//! 3A exempts exactly one flow from the every-call live comparison: the owner
//! binding write in standalone owner CLI `install` and `configure`, with its
//! associated CLI validation (`from_linux_owner_request` and
//! `ServiceConfig::parse` in that flow), which keeps the static-musl
//! `/etc/passwd` and `/etc/group` resolution and claims no agreement. CLI
//! `Operation::StartPreflight` (`arxd service start`, `Action::Start`) is
//! **not** exempt: it stays under the every-call live-comparison rule unless
//! Dylan extends 3A. `arxd.service` always enforces a fresh live
//! [`AgreedResolver`] agreement at every start and revalidation before it
//! opens any runtime surface or accepts requests; a CLI-written binding never
//! satisfies it. Stop cleanup stays lookup-free.
#![forbid(unsafe_code)]

use super::custody_production::{Bounded, Bracket, Held, ProductionCustody, Watch, Watchdog, hold};
use super::enrollment_production::{Disk, Enrolled, Expected, HostDisk, require};
use super::manager_production::{
    Identity, ManagerWatch, ProductionManager, lookup_identity, sealed, status_facts,
};
use super::native_transport::{Monotonic, NativeKernel};
use super::production::{Host, LookupRefusal, Stopped, service};
use super::qualification_production::{self as qualification, HostSource, Live};
use super::{Agreement, Missing, Ns, Observation, Pins, Role, Runtime, Site, View};
use crate::service::{
    config::{Account, AccountKind, Resolver},
    layout::Error,
    native::{
        NativeResolver,
        owner_handles::{FixedAccounts, Origin},
    },
};
use std::{sync::Arc, time::Duration};

/// An owned copy of one call site, for the bounded worker.
#[derive(Clone)]
enum OwnedSite {
    Bind(String),
    Revalidate(String, String, u32),
    Preflight(String, String, u32),
}

impl OwnedSite {
    fn of(site: Site<'_>) -> Self {
        match site {
            Site::Bind(login) => Self::Bind(login.to_owned()),
            Site::Revalidate(login, identity, gid) => {
                Self::Revalidate(login.to_owned(), identity.to_owned(), gid)
            }
            Site::Preflight(login, identity, gid) => {
                Self::Preflight(login.to_owned(), identity.to_owned(), gid)
            }
        }
    }

    fn site(&self) -> Site<'_> {
        match self {
            Self::Bind(login) => Site::Bind(login),
            Self::Revalidate(login, identity, gid) => Site::Revalidate(login, identity, *gid),
            Self::Preflight(login, identity, gid) => Site::Preflight(login, identity, *gid),
        }
    }
}

type Check = dyn Fn(Site<'_>, Ns) -> Result<Agreement, LookupRefusal> + Send + Sync;

/// The service process's owner resolver once D2-2 is switched on.
pub(super) struct AgreedResolver {
    check: Arc<Check>,
    bounded: Bounded,
    budget: Duration,
}

impl AgreedResolver {
    /// Every owner check runs `check` on one bounded worker under an
    /// absolute cutoff of `budget` from its start.
    pub(super) fn new(
        check: impl Fn(Site<'_>, Ns) -> Result<Agreement, LookupRefusal> + Send + Sync + 'static,
        budget: Duration,
    ) -> Self {
        Self {
            check: Arc::new(check),
            bounded: Bounded::default(),
            budget,
        }
    }

    /// The production resolver for a verified release. Spawn its first
    /// check only after the capability strip and seccomp install.
    pub(super) fn production(expected: &'static Expected<'static>, budget: Duration) -> Self {
        Self::new(
            move |site, until| candidate_check(expected, &FixedAccounts, HostDisk, site, until),
            budget,
        )
    }
}

impl Resolver for AgreedResolver {
    fn revision(&self, value: &str) -> Result<Option<String>, Error> {
        NativeResolver.revision(value)
    }

    fn account(&self, value: &str) -> Result<Account, Error> {
        NativeResolver.account(value)
    }

    // Only `resolve_linux_owner` may reach an owner, through the agreement.
    fn linux_owner_account(&self, _: &str) -> Result<Account, Error> {
        Err(Error::Identity)
    }

    fn resolve_linux_owner(&self, site: Site<'_>) -> Result<Account, Error> {
        let owned = OwnedSite::of(site);
        let check = Arc::clone(&self.check);
        // A timeout, a busy earlier worker or any refusal is `Identity`,
        // which every bound check reports as `PreflightFailed`.
        match self
            .bounded
            .run(self.budget, move |until| check(owned.site(), until))
        {
            Ok(Ok(agreed)) => Ok(Account {
                identity: agreed.uid.to_string(),
                gid: Some(agreed.primary_gid),
                kind: AccountKind::User,
                administrative: agreed.administrative,
            }),
            Ok(Err(_)) | Err(_) => Err(Error::Identity),
        }
    }

    fn workspace_safe(&self, path: &str) -> Result<bool, Error> {
        NativeResolver.workspace_safe(path)
    }
}

fn view(held: &Held, measured: super::enrollment_production::Measured) -> View<'_> {
    View {
        epoch: measured.epoch,
        files: held.files(),
        policy: measured.policy,
        candidate_launch: measured.candidate_launch,
        service_launch: measured.service_launch,
    }
}

/// One `arxd` owner check, from a fresh enrollment to the post-exchange
/// recheck. Fresh pins and a fresh `Runtime` per check, so an ordinary
/// account change never poisons later checks.
pub(super) fn candidate_check<O: Origin, D: Disk + Clone>(
    expected: &Expected<'_>,
    origin: &O,
    disk: D,
    site: Site<'_>,
    until: Ns,
) -> Result<Agreement, LookupRefusal> {
    let held = hold(origin.clone(), until).map_err(|_| LookupRefusal::Custody)?;
    let identity =
        lookup_identity(&held.passwd, &held.group).map_err(|_| LookupRefusal::NotEnrolled)?;
    let enrolled = Enrolled::enroll(
        disk.clone(),
        Role::Candidate,
        expected,
        (&held.passwd, &held.group),
        until,
    )
    .map_err(|_| LookupRefusal::NotEnrolled)?;
    let measured = enrolled.measured();
    let nsswitch = enrolled.nsswitch().to_vec();
    let [candidate, service] = enrolled.units();
    let manager = ProductionManager::connect(
        Role::Candidate,
        expected.service,
        identity,
        measured.epoch.release,
        disk,
        until,
    )
    .map_err(|_| LookupRefusal::Unavailable)?;
    let (bus_id, owner) = manager.pinned();
    let pins = Pins {
        view: view(&held, measured),
        candidate,
        service,
        bus_id,
        owner: owner.to_owned(),
    };
    let custody = ProductionCustody::new(
        origin.clone(),
        Role::Candidate,
        pins.view,
        (enrolled, ()),
        until,
    )
    .map_err(|_| LookupRefusal::Custody)?;
    let kernel = NativeKernel::production_candidate().map_err(|_| LookupRefusal::Unavailable)?;
    let mut runtime =
        Runtime::production(Role::Candidate, pins, (kernel, manager, custody, Monotonic))
            .map_err(LookupRefusal::from)?;
    let bytes = qualification::Held {
        passwd: &held.passwd,
        group: &held.group,
        nsswitch: &nsswitch,
    };
    let agreement = runtime.agree(site, until, |call| {
        Ok(Live::new(
            Role::Candidate,
            call,
            bytes,
            HostSource {
                origin: origin.clone(),
                until,
            },
            (),
        ))
    })?;
    // The whole eight-step custody walk ran, and no enrolled input was
    // swapped during the exchange.
    if !runtime.custody.finished() || runtime.custody.recheck(until).is_err() {
        return Err(LookupRefusal::Custody);
    }
    Ok(agreement)
}

/// The process host, stopped as soon as the manager can no longer observe
/// the pinned systemd owner (for example after `daemon-reexec`). It closes
/// the watchdog bracket at the two points the service goes idle: before the
/// readiness signal and after every connection, served or refused.
struct Watched<'h, H> {
    host: &'h mut H,
    manager: ManagerWatch,
    watch: Watch,
}

impl<H: Host> Host for Watched<'_, H> {
    fn ready(&mut self) -> bool {
        self.watch.disarm();
        self.host.ready()
    }
    fn healthy(&mut self) -> bool {
        let healthy = !self.manager.changed() && self.host.healthy();
        self.watch.disarm();
        healthy
    }
}

fn own_identity(identity: Identity) -> bool {
    use rustix::process::{getegid, geteuid, getgid, getuid};
    let ids = [getuid(), geteuid()].map(rustix::process::Uid::as_raw);
    let gids = [getgid(), getegid()].map(rustix::process::Gid::as_raw);
    matches!(identity, Identity::Static { uid, gid } if ids == [uid; 2] && gids == [gid; 2])
}

/// The `arx-lookup` service from its enrollment to its stop. `startup`
/// bounds the enrollment, the manager connection and the bind; the watchdog
/// is armed at `startup` for all of it.
pub(super) fn serve_enrolled<O: Origin, D: Disk + Clone>(
    expected: &Expected<'_>,
    (origin, disk): (O, D),
    watch: &Watch,
    host: &mut impl Host,
    startup: Ns,
) -> Stopped {
    let refused = Stopped::Refused;
    if watch.begin(startup).is_err() {
        return refused(LookupRefusal::Unavailable);
    }
    // Disarmed on every return path; the host disarms before readiness.
    let _startup = Bracket(watch);
    let Ok(held) = hold(origin.clone(), startup) else {
        return refused(LookupRefusal::Custody);
    };
    // Only the enrolled static identity serves.
    if !lookup_identity(&held.passwd, &held.group).is_ok_and(own_identity) {
        return refused(LookupRefusal::NotEnrolled);
    }
    let Ok(enrolled) = Enrolled::enroll(
        disk.clone(),
        Role::Service,
        expected,
        (&held.passwd, &held.group),
        startup,
    ) else {
        return refused(LookupRefusal::NotEnrolled);
    };
    let measured = enrolled.measured();
    let nsswitch = enrolled.nsswitch().to_vec();
    let [candidate, service] = enrolled.units();
    let Ok(manager) = ProductionManager::connect(
        Role::Service,
        expected.candidate,
        Identity::Root,
        measured.epoch.release,
        disk,
        startup,
    ) else {
        return refused(LookupRefusal::Unavailable);
    };
    let watched = manager.watch();
    let (bus_id, owner) = manager.pinned();
    let pins = Pins {
        view: view(&held, measured),
        candidate,
        service,
        bus_id,
        owner: owner.to_owned(),
    };
    let Ok(custody) = ProductionCustody::new(
        origin.clone(),
        Role::Service,
        pins.view,
        (enrolled, watch.clone()),
        startup,
    ) else {
        return refused(LookupRefusal::Custody);
    };
    let bytes = qualification::Held {
        passwd: &held.passwd,
        group: &held.group,
        nsswitch: &nsswitch,
    };
    service::activate(
        service::Enrollment {
            pins,
            manager,
            custody,
            qualify: |call: super::Call<'_>| {
                // The connection bracket is already armed and tightened to
                // this deadline; the host disarms it once `serve` returns.
                watch.arm(call.deadline_ns)?;
                Ok(Live::new(
                    Role::Service,
                    call,
                    bytes,
                    HostSource {
                        origin: origin.clone(),
                        until: call.deadline_ns,
                    },
                    (),
                ))
            },
        },
        &mut Watched {
            host,
            manager: watched,
            watch: watch.clone(),
        },
    )
}

/// Seal this process against exec (owner 2026-12-14, Option 1A) and confirm
/// the seal from its own procfs status: NNP and filter-mode seccomp.
pub(super) fn seal() -> Observation<()> {
    crate::service::supervisor_seccomp::install_lookup_no_exec_filter().map_err(|_| Missing)?;
    let pid = rustix::process::getpid()
        .as_raw_nonzero()
        .get()
        .cast_unsigned();
    require(sealed(&status_facts(&HostDisk.status(pid)?)?))
}

/// The production `arx-lookup` service for a verified release: sealed
/// against exec before anything else, the fixed account names, the host
/// disk and a watchdog that kills this process if a blocking call outlives
/// its cutoff.
pub(super) fn serve_host(expected: &Expected<'_>, host: &mut impl Host, startup: Ns) -> Stopped {
    serve_sealed(expected, host, startup, seal)
}

/// [`serve_host`] with its seal injected, so in-process tests never seal
/// the test runner itself.
pub(super) fn serve_sealed(
    expected: &Expected<'_>,
    host: &mut impl Host,
    startup: Ns,
    seal: impl FnOnce() -> Observation<()>,
) -> Stopped {
    // Before any read, bind or readiness: no later code here can exec.
    if seal().is_err() {
        return Stopped::Refused(LookupRefusal::Unavailable);
    }
    let Ok(watchdog) = Watchdog::spawn(Watchdog::kill_self()) else {
        return Stopped::Refused(LookupRefusal::Unavailable);
    };
    serve_enrolled(
        expected,
        (FixedAccounts, HostDisk),
        &watchdog.watch(),
        host,
        startup,
    )
}

#[cfg(test)]
#[path = "agreed_resolver_tests.rs"]
mod tests;
