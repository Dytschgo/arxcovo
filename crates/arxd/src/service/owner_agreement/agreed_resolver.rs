//! ADR 0101 D2-2 owner resolver and the two role compositions.
//!
//! [`AgreedResolver`] resolves every Linux owner lookup of `arxd.service`
//! through the live account agreement with `arx-lookup`. The D2-2 switch
//! builds it once per service process from this process's own verified
//! release ([`service_resolver`]) and uses it for the configuration load,
//! every revalidation and the Linux backend. A bare `linux_owner_account`
//! refuses, so no un-agreed lookup can slip through.
//!
//! Scope (owner 2026-12-14, Options 3A and S1, ADR 0101). [`AgreedResolver`]
//! belongs to `arxd.service` alone: the service process's own peer checks
//! require the `arxd.service` main task, so no standalone CLI could qualify
//! through it. Exactly two standalone owner CLI flows are exempt from the
//! every-call live comparison and keep the static-musl `/etc/passwd` and
//! `/etc/group` resolution, claiming no agreement:
//!
//! - 3A: the owner binding write in `install` and `configure`, with its
//!   associated CLI validation (`from_linux_owner_request` and
//!   `ServiceConfig::parse` in that flow);
//! - S1: `Operation::StartPreflight` under `arxd service start`
//!   (`Action::Start`), whose Linux plan runs `systemctl start` before
//!   `systemctl enable`, so a start that the service refuses never enables it.
//!
//! The exception follows the CLI flow, not the function. `arxd.service`
//! (`Type=notify`) always enforces a fresh live agreement, including the 2A
//! `io.systemd.Multiplexer` cross-check, at every start and revalidation
//! before it sends `READY=1`, opens any runtime surface or accepts requests;
//! a CLI-written binding or a passed CLI start preflight never satisfies it.
//! Stop cleanup stays lookup-free.
#![forbid(unsafe_code)]

#[cfg(feature = "full")]
use super::custody_production::Bounded;
use super::custody_production::{Bracket, Held, ProductionCustody, Watch, Watchdog, hold};
use super::enrollment_production::{Disk, Enrolled, Expected, HostDisk, now, require};
use super::manager_production::{
    CANDIDATE, Identity, LOOKUP_SYSUSERS, ManagerWatch, ProductionManager, SERVICE,
    lookup_identity, sealed, status_facts,
};
#[cfg(feature = "full")]
use super::native_transport::{Monotonic, NativeKernel};
use super::production::{Host, LookupRefusal, Stopped, service};
use super::qualification_production::{self as qualification, HostSource, Live};
#[cfg(feature = "full")]
use super::{Agreement, Runtime, Site};
use super::{Missing, Ns, Observation, Pins, Role, View};
#[cfg(feature = "full")]
use crate::service::{
    config::{Account, AccountKind, Resolver},
    layout::Error,
    native::NativeResolver,
};
use crate::service::{
    native::owner_handles::{FixedAccounts, Origin},
    release_manifest::{ReleaseError, Verified},
};
#[cfg(feature = "full")]
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

/// An owned copy of one call site, for the bounded worker.
#[derive(Clone)]
#[cfg(feature = "full")]
enum OwnedSite {
    Bind(String),
    Revalidate(String, String, u32),
    Preflight(String, String, u32),
}

#[cfg(feature = "full")]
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

#[cfg(feature = "full")]
type Check = dyn Fn(Site<'_>, Ns) -> Result<Agreement, LookupRefusal> + Send + Sync;

/// The service process's owner resolver (D2-2).
#[cfg(feature = "full")]
pub(in crate::service) struct AgreedResolver {
    check: Arc<Check>,
    bounded: Bounded,
    budget: Duration,
}

#[cfg(feature = "full")]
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

#[cfg(feature = "full")]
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

    // An unbound (UID-only) owner never reaches the agreement, so the
    // service refuses it before store, bind or READY=1.
    fn requires_bound_linux_owner(&self) -> bool {
        true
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
#[cfg(feature = "full")]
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
    confirm_sealed()
}

/// This process's own procfs status shows the seal: `NoNewPrivs: 1` and
/// filter-mode `Seccomp: 2`. Installs nothing.
pub(super) fn confirm_sealed() -> Observation<()> {
    let pid = rustix::process::getpid()
        .as_raw_nonzero()
        .get()
        .cast_unsigned();
    require(sealed(&status_facts(&HostDisk.status(pid)?)?))
}

/// Each `arxd` owner check, from a fresh enrollment to the post-exchange
/// recheck, runs under this absolute cutoff from its start.
#[cfg(feature = "full")]
pub(super) const CHECK_BUDGET: Duration = Duration::from_secs(10);

/// The `arx-lookup` enrollment, manager connection and bind run under this
/// absolute cutoff from the verified release; the watchdog enforces it.
pub(super) const STARTUP_BUDGET: Ns = 10 * 1_000_000_000;

/// The enrollment inputs of a verified release, for either role. `manifest`
/// is the exact canonical manifest text the verifier hashed and parsed
/// ([`crate::service::release_manifest::Manifest::render`] round-trips it).
pub(super) fn expected<'a>(manifest: &'a [u8], verified: &Verified) -> Expected<'a> {
    Expected {
        manifest,
        lookup_digest: verified.manifest.lookup,
        candidate: CANDIDATE,
        service: SERVICE,
        sysusers: LOOKUP_SYSUSERS,
    }
}

/// The production `arx-lookup` service once its process is sealed: confirm
/// the seal, verify the root-owned release against this process's own image
/// (which yields the manifest-verified `arxd` pin), enroll and serve. The
/// seal check, the verifier and the service body are injected so tests need
/// no installed release and never seal the runner. Every refusal here comes
/// before any account read, bind or readiness.
pub(super) fn serve_release<H: Host>(
    host: &mut H,
    confirm: impl FnOnce() -> Observation<()>,
    verify: impl FnOnce() -> Result<Verified, ReleaseError>,
    serve: impl FnOnce(&Expected<'_>, &mut H, Ns) -> Stopped,
) -> Stopped {
    if confirm().is_err() {
        return Stopped::Refused(LookupRefusal::Unavailable);
    }
    let Ok(verified) = verify() else {
        return Stopped::Refused(LookupRefusal::NotEnrolled);
    };
    let manifest = verified.manifest.render();
    let Some(startup) = now().ok().and_then(|t| t.checked_add(STARTUP_BUDGET)) else {
        return Stopped::Refused(LookupRefusal::Expired);
    };
    serve(&expected(manifest.as_bytes(), &verified), host, startup)
}

/// The production `arx-lookup` body for a process that sealed itself before
/// its credential checks: [`serve_release`] over the installed release, then
/// [`serve_sealed`], whose seal step confirms the seal once more.
pub(super) fn serve_installed(host: &mut impl Host) -> Stopped {
    serve_release(
        host,
        confirm_sealed,
        crate::service::release_manifest::verify_for_lookup,
        |expected, host, startup| serve_sealed(expected, host, startup, confirm_sealed),
    )
}

#[cfg(feature = "full")]
static SERVICE_RESOLVER: OnceLock<AgreedResolver> = OnceLock::new();

/// `arxd.service`'s one owner resolver. The first call verifies this
/// process's own release with `verify` (production:
/// [`crate::service::release_manifest::verify_running_arxd`], which requires
/// both compiled digests and the root-owned `release.sha256`) and fails
/// closed on any refusal, leaving no resolver; later calls reuse it. Each of
/// its owner checks re-enrolls against the same manifest bytes.
///
/// # Errors
///
/// The verifier's [`ReleaseError`].
#[cfg(feature = "full")]
pub(in crate::service) fn service_resolver(
    verify: impl FnOnce() -> Result<Verified, ReleaseError>,
) -> Result<&'static AgreedResolver, ReleaseError> {
    if let Some(resolver) = SERVICE_RESOLVER.get() {
        return Ok(resolver);
    }
    let verified = verify()?;
    // One allocation per service process, alive for its whole lifetime.
    let manifest: &'static [u8] = Box::leak(verified.manifest.render().into_bytes().into());
    let expected: &'static Expected<'static> = Box::leak(Box::new(expected(manifest, &verified)));
    Ok(SERVICE_RESOLVER.get_or_init(|| AgreedResolver::production(expected, CHECK_BUDGET)))
}

/// A service resolver whose `arx-lookup` is unavailable: every agreement
/// attempt refuses and is counted in `checks`.
#[cfg(test)]
#[cfg(feature = "full")]
pub(in crate::service) fn unavailable_for_test(
    checks: Arc<std::sync::atomic::AtomicUsize>,
) -> AgreedResolver {
    AgreedResolver::new(
        move |_, _| {
            checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(LookupRefusal::Unavailable)
        },
        Duration::from_secs(5),
    )
}

/// The resolver [`service_resolver`] built in this process, if any.
#[cfg(feature = "full")]
pub(in crate::service) fn installed_service_resolver() -> Option<&'static AgreedResolver> {
    SERVICE_RESOLVER.get()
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
#[cfg(feature = "full")]
#[path = "agreed_resolver_tests.rs"]
mod tests;
