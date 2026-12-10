#![cfg_attr(
    not(any(test, all(windows, target_arch = "x86_64"))),
    allow(
        dead_code,
        unused_variables,
        reason = "native publication is Windows x64 only"
    )
)]
mod effects;

use anyhow::{Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    num::NonZeroU16,
    path::{Path, PathBuf},
};
use tokio::sync::{Mutex, OwnedMutexGuard};

#[cfg(all(windows, target_arch = "x86_64"))]
use crate::vm::publish::{
    cloudflare::{CloudflareDns, DnsBearer},
    connector::{Connector, ConnectorError, Plan, TunnelCredential},
    windows::{public_roots, read_secret},
};
use crate::{
    service::Shutdown,
    store::vm::publish::{HostIntent, HostState, Intent, Phase},
    vm::{
        FailureReason as Failure, Id, Refusal,
        paths::{ArtifactPin, LocalPath},
        publish::{
            Hostname, MAX_HOSTNAMES, RouteSlot, TunnelId,
            cloudflare::{
                DnsApi, DnsError, Reconciled, RecordId, Removal, Route, SendAuthority, Sent,
                Submission, arbitrate,
            },
            hex_id, validate_hostname_set,
        },
        static_web::{ORIGIN_PORT_FIRST, ORIGIN_PORT_LAST, StaticName, StaticOriginIdentity},
    },
};
use std::sync::Arc;

/// One enrolled public hostname bound to a fixed Compose project/service/route slot.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RouteBinding {
    #[serde(deserialize_with = "single_hostname")]
    pub(crate) hostname: Hostname,
    pub(crate) project_id: String,
    pub(crate) service: String,
    pub(crate) project_slot: u8,
    pub(crate) service_index: u8,
    pub(crate) route_slot: u8,
}

impl RouteBinding {
    fn target(&self) -> arx_guest::compose::routing::RouteTarget {
        self.slot().target(&self.hostname)
    }

    fn slot(&self) -> RouteSlot {
        RouteSlot {
            project_id: self.project_id.clone(),
            service: self.service.clone(),
            project_slot: self.project_slot,
            service_index: self.service_index,
            slot: self.route_slot,
        }
    }
}

/// All values come from the owner-private foreground profile.
#[cfg_attr(test, derive(Clone))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    /// Sorted, unique list of 1..=8 exact hostnames in the same enrolled
    /// zone (ADR 0064 §4).
    #[serde(deserialize_with = "hostnames")]
    hostnames: Vec<Hostname>,
    /// Optional explicit enrolled DNS zone name (e.g. `example.invalid`).
    #[serde(default, deserialize_with = "opt_hostname")]
    zone_name: Option<Hostname>,
    /// Optional fixed project/service/route slots matching `hostnames` 1-to-1.
    #[serde(default)]
    routes: Vec<RouteBinding>,
    static_name: String,
    host_id: String,
    tunnel_id: String,
    account_id: String,
    zone_id: String,
    private_root: PathBuf,
    dns_ciphertext: PathBuf,
    tunnel_ciphertext: PathBuf,
    connector: PathBuf,
    connector_length: u64,
    connector_sha256: String,
}

fn single_hostname<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Hostname, D::Error> {
    let name = String::deserialize(input)?;
    Hostname::parse(&name).map_err(|_| serde::de::Error::custom("invalid publication hostname"))
}

fn opt_hostname<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<Hostname>, D::Error> {
    let value = Option::<String>::deserialize(input)?;
    value
        .map(|name| {
            Hostname::parse(&name)
                .map_err(|_| serde::de::Error::custom("invalid publication zone name"))
        })
        .transpose()
}

fn hostnames<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<Hostname>, D::Error> {
    let raw = Vec::<String>::deserialize(input)?;
    if raw.is_empty() || raw.len() > MAX_HOSTNAMES {
        return Err(serde::de::Error::custom(
            "publication hostname count out of bounds",
        ));
    }
    let parsed: Vec<Hostname> = raw
        .into_iter()
        .map(|name| {
            Hostname::parse(&name)
                .map_err(|_| serde::de::Error::custom("invalid publication hostname"))
        })
        .collect::<Result<_, _>>()?;
    validate_hostname_set(&parsed, None).map_err(|_| {
        serde::de::Error::custom("publication hostnames must be sorted, unique, and in one zone")
    })?;
    Ok(parsed)
}

impl Profile {
    fn path(path: &Path) -> Result<LocalPath> {
        let path = LocalPath::parse(path.to_str().unwrap_or_default())
            .map_err(|_| anyhow::anyhow!("invalid publication profile"))?;
        ensure!(!path.is_drive_root(), "invalid publication profile");
        Ok(path)
    }

    /// Platform-independent validation of the hostname list, zone, and
    /// project/service/route slot bindings.
    pub(crate) fn validate_binding(&self) -> Result<()> {
        ensure!(
            validate_hostname_set(&self.hostnames, self.zone_name.as_ref()).is_ok(),
            "invalid publication hostnames or zone"
        );
        ensure!(
            self.hostnames.len() == 1 || !self.routes.is_empty(),
            "multi-host binding requires route slots"
        );
        ensure!(
            self.routes.is_empty() || self.zone_name.is_some(),
            "routed binding requires an enrolled zone"
        );
        if !self.routes.is_empty() {
            ensure!(
                self.routes.len() == self.hostnames.len(),
                "publication route count mismatch"
            );
            let mut routes = Vec::with_capacity(self.routes.len());
            for (expected_host, binding) in self.hostnames.iter().zip(&self.routes) {
                ensure!(
                    binding.hostname == *expected_host,
                    "publication route hostname order mismatch"
                );
                routes.push(binding.target());
            }
            arx_guest::compose::routing::validate_routes(
                self.zone_name.as_ref().map(Hostname::as_str),
                &routes,
            )
            .map_err(|_| anyhow::anyhow!("invalid publication route bindings"))?;
        }
        Ok(())
    }

    pub(crate) fn validate_route_union(
        &self,
        private: &[arx_guest::compose::routing::RouteTarget],
    ) -> Result<()> {
        if !self.has_routes() {
            return Ok(());
        }
        self.validate_binding()?;
        let mut combined = private.to_vec();
        combined.extend(self.routes.iter().map(RouteBinding::target));
        combined.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        // Full binding equality is required for an overlapping hostname.
        // Conflicting duplicates remain for the table validator to reject.
        combined.dedup();
        // The guest validates the merged table in the publication zone.
        arx_guest::compose::routing::validate_routes(
            self.zone_name.as_ref().map(Hostname::as_str),
            &combined,
        )
        .map_err(|error| anyhow::anyhow!("invalid combined Compose route bindings: {error:?}"))
    }

    pub(crate) fn validate(&self, state: &LocalPath) -> Result<()> {
        self.validate_binding()?;
        let private = Self::path(&self.private_root)?;
        let dns = Self::path(&self.dns_ciphertext)?;
        let tunnel = Self::path(&self.tunnel_ciphertext)?;
        let connector = Self::path(&self.connector)?;
        ensure!(
            cfg!(all(windows, target_arch = "x86_64"))
                && TunnelId::parse(&self.tunnel_id).is_ok()
                && hex_id(&self.account_id)
                && hex_id(&self.zone_id)
                && hex_id(&self.host_id)
                && StaticName::parse(&self.static_name)
                    .is_ok_and(|name| name.as_str() == self.static_name)
                && Path::new(dns.as_str()).parent() == Some(Path::new(private.as_str()))
                && Path::new(tunnel.as_str()).parent() == Some(Path::new(private.as_str()))
                && !dns.overlaps(&tunnel)
                && !state.overlaps(&private)
                && !state.overlaps(&connector)
                && !private.overlaps(&connector)
                && (1..=128 * 1024 * 1024).contains(&self.connector_length)
                && self.connector_sha256.len() == 64
                && self
                    .connector_sha256
                    .as_bytes()
                    .chunks_exact(32)
                    .all(|slice| { std::str::from_utf8(slice).is_ok_and(hex_id) }),
            "invalid publication profile"
        );
        Ok(())
    }

    pub(crate) fn has_routes(&self) -> bool {
        !self.routes.is_empty()
    }

    pub(crate) fn target(&self, host: Id, name: &StaticName) -> bool {
        self.host_id == hex::encode(host) && self.static_name == name.as_str()
    }

    pub(crate) fn intent(&self, vm: Id, origin: &Origin) -> Result<Intent> {
        self.validate_binding()?;
        ensure!(
            !self.hostnames.contains(
                &origin
                    .name()
                    .map_err(|_| anyhow::anyhow!("invalid readiness name"))?
            ),
            "reserved readiness hostname"
        );
        let mut hash = Sha256::new();
        let feed = |hash: &mut Sha256, bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        feed(&mut hash, &(self.hostnames.len() as u64).to_be_bytes());
        for hostname in &self.hostnames {
            feed(&mut hash, hostname.as_str().as_bytes());
        }
        if let Some(zone_name) = &self.zone_name {
            feed(&mut hash, zone_name.as_str().as_bytes());
        }
        feed(&mut hash, &(self.routes.len() as u64).to_be_bytes());
        for route in &self.routes {
            feed(&mut hash, route.hostname.as_str().as_bytes());
            feed(&mut hash, route.project_id.as_bytes());
            feed(&mut hash, route.service.as_bytes());
            feed(
                &mut hash,
                &[route.project_slot, route.service_index, route.route_slot],
            );
        }
        for bytes in [
            self.static_name.as_bytes(),
            self.host_id.as_bytes(),
            self.tunnel_id.as_bytes(),
            self.account_id.as_bytes(),
            self.zone_id.as_bytes(),
            self.private_root.as_os_str().as_encoded_bytes(),
            self.dns_ciphertext.as_os_str().as_encoded_bytes(),
            self.tunnel_ciphertext.as_os_str().as_encoded_bytes(),
            self.connector.as_os_str().as_encoded_bytes(),
            self.connector_sha256.as_bytes(),
            &self.connector_length.to_be_bytes(),
        ] {
            feed(&mut hash, bytes);
        }
        let nonce =
            Route::new_nonce().map_err(|_| anyhow::anyhow!("publication nonce unavailable"))?;
        let mut seen_markers = std::collections::BTreeSet::new();
        seen_markers.insert(nonce.clone());
        let mut hosts = Vec::with_capacity(self.hostnames.len());
        for (index, hostname) in self.hostnames.iter().enumerate() {
            let marker = loop {
                let candidate = Route::new_nonce()
                    .map_err(|_| anyhow::anyhow!("publication marker unavailable"))?;
                if seen_markers.insert(candidate.clone()) {
                    break candidate;
                }
            };
            let route = self.routes.get(index).map(RouteBinding::slot);
            hosts.push(HostIntent {
                position: u8::try_from(index)
                    .map_err(|_| anyhow::anyhow!("publication host index overflow"))?,
                hostname: hostname.clone(),
                route,
                marker,
                post_possible: false,
                record: None,
                ambiguous: false,
                state: HostState::Pending,
                reason: None,
            });
        }
        Ok(Intent {
            vm,
            generation: origin.generation,
            boot: origin.boot,
            revision: hash.finalize().into(),
            tunnel: self.tunnel_id.clone(),
            zone: self.zone_id.clone(),
            credential_ref: Self::path(&self.dns_ciphertext)?.as_str().to_owned(),
            nonce,
            phase: Phase::Publishing,
            reason: None,
            hosts,
        })
    }
}

/// A custodied origin witness belongs to one active static generation and
/// one held boot. The runtime retires it before releasing the origin.
#[derive(Clone)]
pub(crate) struct Origin {
    pub(crate) generation: Id,
    pub(crate) source_generation: Id,
    pub(crate) boot: Id,
    pub(crate) port: NonZeroU16,
    pub(crate) ca_path: PathBuf,
    #[cfg_attr(
        not(all(windows, target_arch = "x86_64")),
        allow(dead_code, reason = "read by the Windows connector plan")
    )]
    pub(crate) ca_receipt: ArtifactPin,
    pub(crate) retired: Retirement,
}

/// A custodied origin's retirement. Retiring takes the fence a first DNS
/// transport write holds, so a retirement either precedes that write and
/// withholds it, or follows it and finds the POST possibly sent.
#[derive(Clone, Default)]
pub(crate) struct Retirement {
    token: Shutdown,
    route: Option<Shutdown>,
    /// The loss of the host registry a host-port boot relies on
    /// (ADR 0087 PR 4a). It retires the origin like a route change.
    registry: Option<Shutdown>,
    fence: Arc<std::sync::Mutex<()>>,
}

impl Retirement {
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) fn on_route(route: Shutdown) -> Self {
        Self {
            route: Some(route),
            ..Self::default()
        }
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) fn with_registry(mut self, registry: Option<Shutdown>) -> Self {
        self.registry = registry;
        self
    }

    pub(crate) fn retire(&self) {
        let _fence = self.fence();
        self.token.cancel();
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.token.is_cancelled()
            || self
                .route
                .iter()
                .chain(&self.registry)
                .any(Shutdown::is_cancelled)
    }

    pub(crate) fn token(&self) -> &Shutdown {
        &self.token
    }

    async fn route_cancelled(&self) {
        let watched = |signal: &Option<Shutdown>| {
            let signal = signal.clone();
            async move {
                match signal {
                    Some(signal) => signal.cancelled().await,
                    None => std::future::pending().await,
                }
            }
        };
        tokio::select! {
            biased;
            () = watched(&self.route) => {}
            () = watched(&self.registry) => {}
        }
    }

    pub(crate) async fn cancelled(&self) {
        tokio::select! {
            biased;
            () = self.route_cancelled() => {}
            () = self.token.cancelled() => {}
        }
    }

    fn fence(&self) -> std::sync::MutexGuard<'_, ()> {
        self.fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Origin {
    fn name(&self) -> Result<Hostname, Failure> {
        let plan = StaticOriginIdentity::for_generation(self.source_generation).provisioning();
        Hostname::parse(plan.server_name()).map_err(|_| Failure::OriginUnavailable)
    }

    fn current(&self) -> bool {
        !self.retired.is_retired()
            && (ORIGIN_PORT_FIRST..=ORIGIN_PORT_LAST).contains(&self.port.get())
    }
}

struct GuestRoutes {
    session: Arc<crate::vm::compose::Session>,
    zone: Hostname,
}

pub(crate) struct Prepared {
    routes: Option<GuestRoutes>,
    dns: Dns,
    start: Start,
}

enum Start {
    #[cfg(all(windows, target_arch = "x86_64"))]
    Native(Arc<Profile>, TunnelCredential),
    #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
    Closed(std::convert::Infallible),
    #[cfg(test)]
    Fixture(Arc<Fake>),
}

#[allow(clippy::large_enum_variant)]
enum Dns {
    #[cfg(all(windows, target_arch = "x86_64"))]
    Native(CloudflareDns),
    #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
    Closed(std::convert::Infallible),
    #[cfg(test)]
    Fixture(Arc<Fake>),
}

impl Profile {
    fn prepare(self: &Arc<Self>, routes: Option<GuestRoutes>) -> Result<Prepared, Refusal> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let dns = native_dns(&self.dns_ciphertext).ok_or(Refusal::PublishCredentialMissing)?;
            let tunnel = TunnelId::parse(&self.tunnel_id).map_err(|_| Refusal::Invalid)?;
            let credential =
                TunnelCredential::load(&self.tunnel_ciphertext, &self.account_id, &tunnel)
                    .map_err(|_| Refusal::PublishCredentialMissing)?;
            Ok(Prepared {
                routes,
                dns,
                start: Start::Native(self.clone(), credential),
            })
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            let _ = routes;
            Err(Refusal::QualificationMissing)
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn native_dns(path: &Path) -> Option<Dns> {
    let local = Profile::path(path).ok()?;
    let path = Path::new(local.as_str());
    let raw = read_secret(path, 512).ok()?;
    let bearer = DnsBearer::new(std::str::from_utf8(&raw).ok()?.to_owned()).ok()?;
    CloudflareDns::new(bearer, public_roots().ok()?)
        .ok()
        .map(Dns::Native)
}

fn host_route(intent: &Intent, host: &HostIntent) -> Result<Route, Failure> {
    let invalid = |_| Failure::DnsUnavailable;
    Route::new(
        &intent.zone,
        host.hostname.clone(),
        &TunnelId::parse(&intent.tunnel).map_err(invalid)?,
        &host.marker,
    )
    .map_err(invalid)
}

impl DnsApi for Dns {
    async fn preflight(&self, route: &Route) -> Result<(), DnsError> {
        match *self {
            #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
            Self::Closed(never) => match never {},
            #[cfg(all(windows, target_arch = "x86_64"))]
            Self::Native(ref dns) => dns.preflight(route).await,
            #[cfg(test)]
            Self::Fixture(ref fake) => fake.preflight(route).await,
        }
    }

    async fn create(
        &self,
        route: &Route,
        submission: &Submission<'_>,
    ) -> Result<RecordId, DnsError> {
        match *self {
            #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
            Self::Closed(never) => match never {},
            #[cfg(all(windows, target_arch = "x86_64"))]
            Self::Native(ref dns) => dns.create(route, submission).await,
            #[cfg(test)]
            Self::Fixture(ref fake) => fake.create(route, submission).await,
        }
    }

    async fn reconcile(&self, route: &Route) -> Result<Reconciled, DnsError> {
        match *self {
            #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
            Self::Closed(never) => match never {},
            #[cfg(all(windows, target_arch = "x86_64"))]
            Self::Native(ref dns) => dns.reconcile(route).await,
            #[cfg(test)]
            Self::Fixture(ref fake) => fake.reconcile(route).await,
        }
    }

    async fn remove(&self, route: &Route, id: &RecordId) -> Result<Removal, DnsError> {
        match *self {
            #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
            Self::Closed(never) => match never {},
            #[cfg(all(windows, target_arch = "x86_64"))]
            Self::Native(ref dns) => dns.remove(route, id).await,
            #[cfg(test)]
            Self::Fixture(ref fake) => fake.remove(route, id).await,
        }
    }
}

enum LocalProcess {
    #[cfg(all(windows, target_arch = "x86_64"))]
    Native(Box<Connector>),
    #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
    Closed(std::convert::Infallible),
    #[cfg(test)]
    Fixture(Arc<Fake>),
}

impl LocalProcess {
    async fn ready(&self, probe_apps: bool) -> Result<(), Failure> {
        match *self {
            #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
            Self::Closed(never) => {
                let _ = probe_apps;
                match never {}
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            Self::Native(ref connector) => {
                if !connector.running() {
                    return Err(Failure::ConnectorExited);
                }
                if !connector.ready().await {
                    return Err(Failure::ConnectorUnready);
                }
                connector
                    .origin_ready(probe_apps)
                    .await
                    .map_err(|_| Failure::OriginUnavailable)
            }
            #[cfg(test)]
            Self::Fixture(ref fake) => {
                if probe_apps
                    && fake
                        .upstream_unavailable
                        .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(Failure::OriginUnavailable);
                }
                fake.ready()
            }
        }
    }

    async fn stop(&mut self) -> bool {
        match *self {
            #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
            Self::Closed(never) => match never {},
            #[cfg(all(windows, target_arch = "x86_64"))]
            Self::Native(ref mut connector) => connector.stop().await.is_ok(),
            #[cfg(test)]
            Self::Fixture(ref fake) => {
                use std::sync::atomic::Ordering::SeqCst;
                assert!(
                    !fake.stop_panic.swap(false, SeqCst),
                    "synthetic connector stop panic"
                );
                if fake
                    .stop_failures
                    .fetch_update(SeqCst, SeqCst, |left| left.checked_sub(1))
                    .is_ok()
                {
                    return false;
                }
                fake.local.store(false, SeqCst);
                true
            }
        }
    }
}

/// What a failed connector start left behind locally.
#[derive(Default)]
enum Unsettled {
    #[default]
    Nothing,
    /// A spawned process whose termination is not yet confirmed. It stays
    /// in the local slot, so stops retry it and quiescence waits for it.
    Process(LocalProcess),
    /// A failed ingress-file write whose removal could not be confirmed.
    /// The residue keeps its private custody and is never handed to a
    /// connector, but its cleanup is not confirmed.
    Residue,
}

impl Unsettled {
    /// The start boundary's custody decision. A held process always wins:
    /// a failed file disposition never stands in for unconfirmed process
    /// termination.
    fn from_start(held: Option<LocalProcess>, residue: bool) -> Self {
        match (held, residue) {
            (Some(process), _) => Self::Process(process),
            (None, true) => Self::Residue,
            (None, false) => Self::Nothing,
        }
    }
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
struct ConnectContext<'a> {
    hostnames: &'a [Hostname],
    tunnel: &'a TunnelId,
    origin: &'a Origin,
    origin_name: &'a Hostname,
}

impl Start {
    #[cfg(all(windows, target_arch = "x86_64"))]
    async fn connect_native(
        profile: &Profile,
        credential: &TunnelCredential,
        ctx: &ConnectContext<'_>,
        shutdown: &Shutdown,
        unsettled: &mut Unsettled,
    ) -> Result<LocalProcess, Failure> {
        let mut sha256 = [0; 32];
        hex::decode_to_slice(&profile.connector_sha256, &mut sha256)
            .map_err(|_| Failure::ConnectorFailed)?;
        let probes: Vec<_> = profile
            .routes
            .iter()
            .map(|binding| {
                let target = binding.slot().target(&binding.hostname);
                (binding.hostname.clone(), target.probe_path())
            })
            .collect();
        let plan = Plan {
            probes: &probes,
            executable: &profile.connector,
            binary_receipt: ArtifactPin {
                size: profile.connector_length,
                sha256,
            },
            private_root: &profile.private_root,
            hostnames: ctx.hostnames,
            tunnel: ctx.tunnel,
            credential,
            origin_port: ctx.origin.port,
            origin_name: ctx.origin_name,
            ca_path: &ctx.origin.ca_path,
            ca_receipt: ctx.origin.ca_receipt,
        };
        let mut held = None;
        let result =
            Connector::start_cancellable(&plan, ctx.origin.retired.token(), shutdown, &mut held)
                .await;
        let residue = matches!(result, Err(ConnectorError::ResidueUnremoved));
        *unsettled = Unsettled::from_start(
            held.map(|held| LocalProcess::Native(Box::new(held))),
            residue,
        );
        result
            .map(Box::new)
            .map(LocalProcess::Native)
            .map_err(|reason| match reason {
                ConnectorError::Origin => Failure::OriginUnavailable,
                ConnectorError::Crashed => Failure::ConnectorExited,
                ConnectorError::Readiness => Failure::ConnectorUnready,
                ConnectorError::CleanupPending | ConnectorError::ResidueUnremoved => {
                    Failure::CleanupUnconfirmed
                }
                _ => Failure::ConnectorFailed,
            })
    }

    #[cfg(test)]
    async fn connect_fixture(
        fake: Arc<Fake>,
        ctx: &ConnectContext<'_>,
        shutdown: &Shutdown,
        unsettled: &mut Unsettled,
    ) -> Result<LocalProcess, Failure> {
        use std::sync::atomic::Ordering::SeqCst;
        // Probe each requested Host against the origin before starting the connector.
        fake.probe_origin_hosts(ctx.hostnames)?;
        fake.starts.fetch_add(1, SeqCst);
        if fake.residue.swap(false, SeqCst) {
            // As the native connector reports a failed ingress
            // write whose removal it could not confirm.
            *unsettled = Unsettled::from_start(None, true);
            return Err(Failure::CleanupUnconfirmed);
        }
        if fake.start_held.swap(false, SeqCst) {
            // As a native start that failed after spawn and whose
            // stop could not confirm termination: the process is
            // still running and handed back.
            fake.local.store(true, SeqCst);
            *unsettled = Unsettled::from_start(Some(LocalProcess::Fixture(fake)), false);
            return Err(Failure::CleanupUnconfirmed);
        }
        *fake.ingress.lock().unwrap() = Some(
            crate::vm::publish::ingress(
                ctx.tunnel,
                ctx.hostnames,
                ctx.origin.port,
                ctx.origin_name,
                ctx.origin.ca_path.to_str().unwrap(),
            )
            .map_err(|_| Failure::ConnectorFailed)?,
        );
        // As the native start, revocation or shutdown aborts it.
        tokio::select! {
            biased;
            () = ctx.origin.retired.cancelled() => return Err(Failure::OriginUnavailable),
            () = shutdown.cancelled() => return Err(Failure::OriginUnavailable),
            held = hold(&fake.start_gate) => held.map_err(|_| Failure::ConnectorFailed)?,
        }
        fake.ready()?;
        fake.local.store(true, SeqCst);
        Ok(LocalProcess::Fixture(fake))
    }

    async fn connect(
        self,
        intent: &Intent,
        origin: &Origin,
        shutdown: &Shutdown,
        unsettled: &mut Unsettled,
    ) -> Result<LocalProcess, Failure> {
        if !origin.current() || shutdown.is_cancelled() {
            return Err(Failure::OriginUnavailable);
        }
        let hostnames: Vec<Hostname> = intent
            .hosts
            .iter()
            .map(|host| host.hostname.clone())
            .collect();
        let tunnel = TunnelId::parse(&intent.tunnel).map_err(|_| Failure::ConnectorFailed)?;
        let origin_name = origin.name()?;
        match self {
            #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
            Self::Closed(never) => match never {},
            #[cfg(all(windows, target_arch = "x86_64"))]
            Self::Native(profile, credential) => {
                let ctx = ConnectContext {
                    hostnames: &hostnames,
                    tunnel: &tunnel,
                    origin,
                    origin_name: &origin_name,
                };
                Self::connect_native(&profile, &credential, &ctx, shutdown, unsettled).await
            }
            #[cfg(test)]
            Self::Fixture(fake) => {
                let ctx = ConnectContext {
                    hostnames: &hostnames,
                    tunnel: &tunnel,
                    origin,
                    origin_name: &origin_name,
                };
                Self::connect_fixture(fake, &ctx, shutdown, unsettled).await
            }
        }
    }
}

struct Live {
    vm: Id,
    /// The activation that started this connector. Deferred stops are
    /// bound to it, so they can never stop a later activation of `vm`.
    generation: u64,
    origin: Origin,
    connector: LocalProcess,
}

/// An activation's owner, intent and revocation latch. Kept in memory so
/// an authenticated owner unpublish revokes it without `SQLite`, the
/// dispatch gate or the effects slot.
struct Activation {
    generation: u64,
    vm: Id,
    owner: String,
    /// The intent this activation admits; owner causes are bound to it.
    nonce: String,
    /// Notified only after `revoked`, the owner cause and the stop
    /// obligation are recorded under the registry lock.
    token: Shutdown,
    /// Latched by owner revocation under the registry lock. The first DNS
    /// transport write checks it under the same lock.
    revoked: bool,
}

/// What admission hands a publish worker for its activation.
pub(crate) struct Ticket {
    pub(crate) generation: u64,
    pub(crate) revoked: Shutdown,
}

/// One activation generation's local stop obligation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop {
    /// Recorded by a revocation; no runner has claimed it yet.
    Requested,
    /// Claimed by exactly one runner. Further requests coalesce.
    Running,
    /// The last attempt left the connector live. A later revocation
    /// requests it again; a confirmed stop of that connector settles it.
    Failed,
}

/// The publication transition authority. Synchronous and short, never held
/// across an await or `SQLite`, so an authenticated unpublish wins without
/// the effects slot, `SQLite` or DNS.
#[derive(Default)]
struct Activations {
    /// The latest admitted activation.
    current: Option<Activation>,
    /// An activation registered before its admission transaction, so an
    /// owner unpublish racing that transaction still revokes it.
    pending: Option<Activation>,
    /// The last generation issued. Generations only increase.
    issued: u64,
    /// The generation whose live connector failed its last stop attempt.
    /// Cleared once that connector is confirmed stopped. This alone closes
    /// publish admission.
    unconfirmed: Option<u64>,
    /// `(intent_nonce, host_marker)` pairs whose worker exited before
    /// submitting its marked POST. Kept until the intent is released, so
    /// a failed withdrawal and a failed release in one outage still leave
    /// the proof to a later cleanup.
    unsubmitted: std::collections::HashSet<(String, String)>,
    /// Intent nonces an owner revocation cancelled. The owner cause wins
    /// over every other reason in the phase, release, audit and receipt
    /// writes of that intent, and is kept until the intent is gone.
    cancelled: Vec<String>,
    /// The worker's failure for the one durable intent. Kept until
    /// release so a failed checkpoint can be retried with the same cause.
    worker_failure: Option<(String, Failure)>,
    /// Local stop obligations, at most one per activation generation.
    stops: std::collections::BTreeMap<u64, Stop>,
    /// Shutdown containment has begun. No activation registers and no
    /// revocation records a stop obligation afterwards, and no first DNS
    /// transport write passes.
    sealed: bool,
    /// A worker or stop completion was lost to a panic or cancellation.
    /// Sticky: the final drain stays unconfirmed.
    lost: bool,
    /// The last activation whose failed ingress-file write left a residue
    /// it could not remove. Sticky: the final drain stays unconfirmed.
    residue: Option<u64>,
    /// Publish receipts whose cleanup an unremoved residue left
    /// unconfirmed, kept until their terminal write is durable, so orphan
    /// settlement records them as unconfirmed as well.
    unconfirmed_receipts: std::collections::HashSet<i64>,
}

impl Activations {
    fn find(&self, generation: u64) -> Option<&Activation> {
        [self.current.as_ref(), self.pending.as_ref()]
            .into_iter()
            .flatten()
            .find(|activation| activation.generation == generation)
    }

    /// The owner revocation transition. For every current or registered
    /// activation of `vm` that `owner` started (any owner for an admitted
    /// unpublish), latches the revocation and its owner cause and records
    /// one generation-scoped stop obligation, then notifies the token.
    /// Returns the obligations it newly requested. A request for one that
    /// is already requested or running coalesces; a failed one is
    /// requested again. After the shutdown seal it has no authority.
    fn revoke(&mut self, vm: Id, owner: Option<&str>) -> Vec<u64> {
        if self.sealed {
            return Vec::new();
        }
        let Self {
            current,
            pending,
            cancelled,
            stops,
            ..
        } = self;
        let mut requested = Vec::new();
        for activation in [current.as_mut(), pending.as_mut()].into_iter().flatten() {
            if activation.vm != vm || owner.is_some_and(|owner| activation.owner != owner) {
                continue;
            }
            activation.revoked = true;
            if !cancelled.contains(&activation.nonce) {
                cancelled.push(activation.nonce.clone());
            }
            if !matches!(
                stops.get(&activation.generation),
                Some(Stop::Requested | Stop::Running)
            ) {
                stops.insert(activation.generation, Stop::Requested);
                requested.push(activation.generation);
            }
            activation.token.cancel();
        }
        requested
    }

    /// Keeps owner causes only for `keep` and for live activations.
    fn prune_causes(&mut self, keep: Option<&str>) {
        let Self {
            current,
            pending,
            cancelled,
            ..
        } = self;
        cancelled.retain(|nonce| {
            keep == Some(nonce.as_str())
                || [current.as_ref(), pending.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(|activation| activation.nonce == *nonce)
        });
    }
}

/// One publish worker's first-write authority. Owner revocation and the
/// shutdown seal take the registry lock, and origin retirement takes the
/// origin's retirement fence; the first write holds both. Each of them
/// therefore either precedes the first write and withholds it, or follows
/// it and finds the POST possibly sent.
struct Permit<'a> {
    publication: &'a Publication,
    generation: u64,
    origin: &'a Origin,
    shutdown: &'a Shutdown,
    /// Written only under the registry lock.
    possibly: std::sync::atomic::AtomicBool,
}

impl SendAuthority for Permit<'_> {
    fn first_write(
        &self,
        write: &mut dyn FnMut() -> std::task::Poll<std::io::Result<usize>>,
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::sync::atomic::Ordering::SeqCst;
        let activations = self.publication.activations();
        let _retirement = self.origin.retired.fence();
        let mut possibly = self.possibly.load(SeqCst);
        let result = arbitrate(
            &mut possibly,
            || {
                !activations.sealed
                    && !self.shutdown.is_cancelled()
                    && !self.origin.retired.is_retired()
                    && activations
                        .find(self.generation)
                        .is_some_and(|activation| !activation.revoked)
            },
            write,
        );
        self.possibly.store(possibly, SeqCst);
        result
    }

    fn sent(&self) -> Sent {
        if self.possibly.load(std::sync::atomic::Ordering::SeqCst) {
            Sent::Possibly
        } else {
            Sent::Never
        }
    }
}

/// A claimed stop obligation. Dropping it records the outcome: settled,
/// failed and retryable, or lost when the runner never finished.
struct StopClaim<'a> {
    publication: &'a Publication,
    generation: u64,
    stopped: Option<bool>,
}

impl Drop for StopClaim<'_> {
    fn drop(&mut self) {
        let mut activations = self.publication.activations();
        match self.stopped {
            Some(true) => {
                activations.stops.remove(&self.generation);
            }
            Some(false) => {
                activations.stops.insert(self.generation, Stop::Failed);
            }
            None => {
                activations.stops.insert(self.generation, Stop::Failed);
                activations.lost = true;
            }
        }
        drop(activations);
        self.publication.stops_changed.notify_waiters();
    }
}

/// The outcome of one publication cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cleanup {
    /// The local connector is confirmed stopped and no intent remains.
    Released,
    /// The intent stays durable as pending, for this reason.
    Pending(Failure),
}

/// The outcome of one reaper or final reconciliation turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Turn {
    /// Another effect holds the slot; nothing was decided.
    Busy,
    /// No publication intent remains.
    Idle,
    /// A published intent whose connector is ready.
    Healthy,
    /// The intent stays durable as pending, for this reason.
    Pending(Failure),
}

/// Why a final drain cannot claim a clean publication settlement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Unconfirmed {
    /// A durable intent or a pending publication receipt remains.
    Publication,
    /// A worker or stop completion was lost to a panic or cancellation.
    LostCompletion,
    /// A failed ingress-file write left a residue this process could not
    /// remove.
    LocalResidue,
    /// The final reconciliation failed or did not finish in time.
    Reconciliation,
}

/// The publication part of a quiescent drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Drained {
    /// Every effect joined, local ingress is confirmed down, no intent and
    /// no pending publication receipt remain.
    Clean,
    Unconfirmed(Unconfirmed),
}

#[derive(Default)]
pub(crate) struct Publication {
    effects: Arc<Mutex<()>>,
    /// Never held across a `SQLite` call, so a local stop never waits on
    /// the store.
    local: Mutex<Option<Live>>,
    /// The transition authority; see [`Activations`].
    activations: std::sync::Mutex<Activations>,
    /// Signalled whenever a stop obligation settles or fails.
    stops_changed: tokio::sync::Notify,
    #[cfg(test)]
    pub(crate) fake: std::sync::Mutex<Option<Arc<Fake>>>,
    /// Parks a publish worker after its final token check, before its
    /// commit transaction.
    #[cfg(test)]
    pub(crate) commit_gate: std::sync::Mutex<Option<FakeGate>>,
    /// Parks the next deferred revocation stop.
    #[cfg(test)]
    pub(crate) stop_gate: std::sync::Mutex<Option<FakeGate>>,
    /// Parks the next unpublish worker before it waits for the slot.
    #[cfg(test)]
    pub(crate) unpublish_gate: std::sync::Mutex<Option<FakeGate>>,
    /// Parks the next publish worker, uncancellably, before any effect.
    #[cfg(test)]
    pub(crate) activate_gate: std::sync::Mutex<Option<FakeGate>>,
    /// Deferred stop completions and registry clears, in order.
    #[cfg(test)]
    pub(crate) events: std::sync::Mutex<Vec<&'static str>>,
    /// The registry size each cleanup observed on entry.
    #[cfg(test)]
    pub(crate) cleanup_registry: std::sync::Mutex<Vec<usize>>,
    /// Parks a publish worker after its pre-submission cancellation check
    /// and before its DNS POST future is first polled.
    #[cfg(test)]
    pub(crate) submit_gate: std::sync::Mutex<Option<FakeGate>>,
    /// Parks a publish worker after its durable possible-POST marker and
    /// before its pre-submission cancellation check.
    #[cfg(test)]
    pub(crate) marker_gate: std::sync::Mutex<Option<FakeGate>>,
    /// Parks a publish worker inside its commit transaction, after the
    /// final authorization and before COMMIT. The transaction holds the
    /// store, so the release side is synchronous.
    #[cfg(test)]
    pub(crate) commit_hook: std::sync::Mutex<Option<CommitHook>>,
    /// Receipts whose worker is alive. A pending publication receipt
    /// outside this set lost its terminal write, and the reaper settles it.
    workers: std::sync::Mutex<std::collections::HashSet<i64>>,
}

/// Held from the runtime route check through the snapshot commit or abort.
/// The dispatch gate precedes the effects slot, and registry/local guards
/// are released before any `SQLite` operation. Local-origin release for the
/// exact active generation and writer epoch is bound independently before
/// admission and commit.
pub(crate) struct SnapshotRoute {
    vm: Id,
    #[cfg(test)]
    origin_release: Option<(Id, Id)>,
    _slot: OwnedMutexGuard<()>,
}

impl SnapshotRoute {
    pub(crate) fn vm(&self) -> Id {
        self.vm
    }

    #[cfg(test)]
    pub(crate) fn bind_origin_release(&mut self, generation: Id, epoch: Id) {
        self.origin_release = Some((generation, epoch));
    }

    #[cfg(test)]
    pub(crate) fn origin_release(&self) -> Option<(Id, Id)> {
        self.origin_release
    }
}

impl Publication {
    pub(crate) fn snapshot_route(&self, vm: Id) -> Option<SnapshotRoute> {
        let slot = self.claim()?;
        let activations = self.activations();
        let registered = [activations.current.as_ref(), activations.pending.as_ref()]
            .into_iter()
            .flatten()
            .any(|activation| activation.vm == vm);
        if registered
            || activations.lost
            || activations.unconfirmed.is_some()
            || !activations.stops.is_empty()
        {
            return None;
        }
        drop(activations);
        if self
            .local
            .try_lock()
            .ok()?
            .as_ref()
            .is_some_and(|live| live.vm == vm)
        {
            return None;
        }
        Some(SnapshotRoute {
            vm,
            #[cfg(test)]
            origin_release: None,
            _slot: slot,
        })
    }

    #[cfg_attr(
        not(test),
        allow(
            clippy::unused_self,
            reason = "the test transport belongs to this publication"
        )
    )]
    pub(crate) fn prepare(
        &self,
        profile: &Arc<Profile>,
        session: Option<Arc<crate::vm::compose::Session>>,
        origin: &Origin,
    ) -> Result<Prepared, Refusal> {
        if !origin.current() {
            return Err(Refusal::NotReady);
        }
        let routes = if profile.routes.is_empty() {
            None
        } else {
            let session = session
                .filter(|session| session.matches_origin(origin))
                .ok_or(Refusal::NotReady)?;
            Some(GuestRoutes {
                session,
                zone: profile.zone_name.clone().ok_or(Refusal::Invalid)?,
            })
        };
        #[cfg(test)]
        if let Some(fake) = self.fake.lock().unwrap().as_ref() {
            use std::sync::atomic::Ordering;
            fake.credential_reads.fetch_add(1, Ordering::SeqCst);
            if !fake.credential.load(Ordering::SeqCst) {
                return Err(Refusal::PublishCredentialMissing);
            }
            return Ok(Prepared {
                routes,
                dns: Dns::Fixture(fake.clone()),
                start: Start::Fixture(fake.clone()),
            });
        }
        profile.prepare(routes)
    }

    pub(crate) fn claim(&self) -> Option<OwnedMutexGuard<()>> {
        self.effects.clone().try_lock_owned().ok()
    }

    /// Waits for in-flight effects, for example a held DNS POST, to settle.
    pub(crate) async fn slot(&self) -> OwnedMutexGuard<()> {
        self.effects.clone().lock_owned().await
    }

    fn activations(&self) -> std::sync::MutexGuard<'_, Activations> {
        self.activations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers the activation about to be admitted, before its admission
    /// transaction. The caller holds the dispatch gate and the effects slot,
    /// and then calls [`Self::admitted`] or [`Self::abandon`]. After the
    /// shutdown seal nothing registers.
    pub(crate) fn register(&self, vm: Id, owner: &str, nonce: &str) -> Option<Ticket> {
        let mut activations = self.activations();
        if activations.sealed {
            return None;
        }
        activations.issued += 1;
        let generation = activations.issued;
        let token = Shutdown::default();
        activations.pending = Some(Activation {
            generation,
            vm,
            owner: owner.to_owned(),
            nonce: nonce.to_owned(),
            token: token.clone(),
            revoked: false,
        });
        Some(Ticket {
            generation,
            revoked: token,
        })
    }

    /// The registered activation was admitted and is now current. The
    /// previous intent was released before admission, so its owner cause
    /// is spent.
    pub(crate) fn admitted(&self, generation: u64) {
        let mut activations = self.activations();
        if let Some(pending) = activations
            .pending
            .take_if(|pending| pending.generation == generation)
        {
            activations.current = Some(pending);
            activations.prune_causes(None);
            activations.worker_failure = None;
        }
    }

    /// The publication of `vm` ended with its connector confirmed stopped.
    /// Called under the effects slot, where only the durable intent's
    /// activation can be current for `vm`.
    fn retire(&self, vm: Id) {
        self.activations()
            .current
            .take_if(|current| current.vm == vm);
    }

    /// The shutdown seal, in the transition that requests shutdown
    /// containment: no activation registers, no revocation records a stop
    /// obligation and no first DNS transport write passes afterwards.
    /// `shutdown` is notified after the seal is recorded.
    pub(crate) fn seal(&self, shutdown: &Shutdown) {
        let mut activations = self.activations();
        activations.sealed = true;
        shutdown.cancel();
    }

    /// Daemon shutdown after every worker and stop joined and local
    /// ingress is confirmed down. Owner causes and no-submission proof are
    /// cleared only once the publication settled.
    pub(crate) fn clear(&self, settled: bool) {
        #[cfg(test)]
        self.events.lock().unwrap().push("cleared");
        let mut activations = self.activations();
        activations.current = None;
        activations.pending = None;
        activations.stops.clear();
        if settled {
            activations.cancelled.clear();
            activations.worker_failure = None;
            activations.unsubmitted.clear();
        }
    }

    /// A live connector failed its last stop attempt. Only this closes
    /// publish admission.
    pub(crate) fn stop_unconfirmed(&self) -> bool {
        self.activations().unconfirmed.is_some()
    }

    /// A worker or stop completion was lost to a panic or cancellation.
    #[cfg(test)]
    pub(crate) fn lost(&self) -> bool {
        self.activations().lost
    }

    #[cfg(test)]
    pub(crate) fn registry_len(&self) -> usize {
        let activations = self.activations();
        usize::from(activations.current.is_some()) + usize::from(activations.pending.is_some())
    }

    /// Recorded stop obligations, in any state.
    #[cfg(test)]
    pub(crate) fn stop_obligations(&self) -> usize {
        self.activations().stops.len()
    }

    /// Latched owner causes.
    #[cfg(test)]
    pub(crate) fn owner_causes(&self) -> usize {
        self.activations().cancelled.len()
    }

    fn unsubmitted(&self, nonce: &str, marker: &str) -> bool {
        self.activations()
            .unsubmitted
            .contains(&(nonce.to_owned(), marker.to_owned()))
    }

    fn mark_unsubmitted(&self, nonce: &str, marker: &str) {
        self.activations()
            .unsubmitted
            .insert((nonce.to_owned(), marker.to_owned()));
    }

    fn clear_unsubmitted(&self, nonce: &str) {
        self.activations()
            .unsubmitted
            .retain(|(entry_nonce, _)| entry_nonce != nonce);
    }

    /// An owner revocation cancelled the publication of this intent.
    fn owner_cancelled(&self, nonce: &str) -> bool {
        self.activations()
            .cancelled
            .iter()
            .any(|cancelled| cancelled == nonce)
    }

    fn record_worker_failure(&self, nonce: &str, failure: Failure) {
        self.activations().worker_failure = Some((nonce.to_owned(), failure));
    }

    /// Owner revocation takes precedence over a worker or cleanup failure.
    fn cause(&self, nonce: &str, reason: Option<Failure>) -> Option<Failure> {
        let activations = self.activations();
        if activations
            .cancelled
            .iter()
            .any(|cancelled| cancelled == nonce)
        {
            Some(Failure::Cancelled)
        } else {
            activations
                .worker_failure
                .as_ref()
                .filter(|(failed_nonce, _)| failed_nonce == nonce)
                .map(|(_, failure)| *failure)
                .or(reason)
        }
    }

    /// The registered activation was refused and never ran.
    pub(crate) fn abandon(&self, generation: u64) {
        let mut activations = self.activations();
        if let Some(pending) = activations
            .pending
            .take_if(|pending| pending.generation == generation)
        {
            activations
                .cancelled
                .retain(|nonce| *nonce != pending.nonce);
        }
    }

    /// Owner revocation before any store, gate, slot or DNS dependency;
    /// see [`Activations::revoke`]. Whatever the request key: the replay
    /// ledger decides only the response and the durable bookkeeping. The
    /// returned obligations are already recorded; a runner only executes
    /// them, and the final drain services any whose runner never started.
    #[must_use]
    pub(crate) fn revoke_owned(&self, owner: &str, vm: Id) -> Vec<u64> {
        self.activations().revoke(vm, Some(owner))
    }

    /// Revokes every activation of `vm` after an admitted owner unpublish
    /// committed `revoking`.
    #[must_use]
    pub(crate) fn revoke(&self, vm: Id) -> Vec<u64> {
        self.activations().revoke(vm, None)
    }

    /// Records a joined worker or stop task. A panic or cancellation is a
    /// lost completion, whoever harvests it.
    pub(crate) fn record_join<T>(&self, joined: &Result<T, tokio::task::JoinError>) {
        if joined.is_err() {
            self.activations().lost = true;
        }
    }

    /// Held across a publication admission transaction, then records its
    /// receipt, so the reaper never treats a just-admitted receipt as lost.
    pub(crate) fn workers(&self) -> std::sync::MutexGuard<'_, std::collections::HashSet<i64>> {
        self.workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The worker for `receipt` exited.
    pub(crate) fn untrack(&self, receipt: i64) {
        self.workers().remove(&receipt);
    }

    /// Runs one recorded stop obligation if it is still requested. A
    /// coalesced or stale runner finds it claimed or settled and returns.
    pub(crate) async fn run_stop(&self, generation: u64) {
        let claimed = {
            let mut activations = self.activations();
            match activations.stops.get_mut(&generation) {
                Some(stop @ Stop::Requested) => {
                    *stop = Stop::Running;
                    true
                }
                _ => false,
            }
        };
        if claimed {
            self.service_stop(generation).await;
        }
    }

    async fn service_stop(&self, generation: u64) {
        let mut claim = StopClaim {
            publication: self,
            generation,
            stopped: None,
        };
        claim.stopped = Some(self.stop_activation(generation).await);
    }

    /// The drain's stop settlement, after the seal: runs every requested
    /// obligation whose runner never started and waits for every running
    /// one. No obligation can be recorded meanwhile.
    pub(crate) async fn settle_stops(&self) {
        loop {
            let changed = self.stops_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (claimed, running) = {
                let mut activations = self.activations();
                let claimed: Vec<u64> = activations
                    .stops
                    .iter_mut()
                    .filter(|(_, stop)| **stop == Stop::Requested)
                    .map(|(generation, stop)| {
                        *stop = Stop::Running;
                        *generation
                    })
                    .collect();
                let running = activations
                    .stops
                    .values()
                    .any(|stop| *stop == Stop::Running);
                (claimed, running)
            };
            if !claimed.is_empty() {
                for generation in claimed {
                    self.service_stop(generation).await;
                }
                continue;
            }
            if !running {
                return;
            }
            changed.await;
        }
    }

    /// A deferred revocation stop, bound to one activation generation.
    async fn stop_activation(&self, generation: u64) -> bool {
        #[cfg(test)]
        let _ = hold(&self.stop_gate).await;
        let stopped = self.stop_where(|live| live.generation == generation).await;
        #[cfg(test)]
        self.events.lock().unwrap().push("stopped");
        stopped
    }

    /// Called before VM release. Local Job termination is independent of
    /// Cloudflare credentials, `SQLite` writes and outstanding DNS requests.
    pub(crate) async fn stop_local(&self, vm: Option<Id>) -> bool {
        self.stop_where(|live| vm.is_none_or(|id| live.vm == id))
            .await
    }

    async fn stop_where(&self, matches: impl Fn(&Live) -> bool) -> bool {
        let mut local = self.local.lock().await;
        let Some(live) = local.as_mut().filter(|live| matches(live)) else {
            if local.is_none() {
                // No connector is live, so no stop can be outstanding and
                // no failed stop obligation has anything left to stop.
                let mut activations = self.activations();
                activations.unconfirmed = None;
                activations.stops.retain(|_, stop| *stop != Stop::Failed);
            }
            return true;
        };
        let generation = live.generation;
        if !live.connector.stop().await {
            self.activations().unconfirmed = Some(generation);
            return false;
        }
        *local = None;
        let mut activations = self.activations();
        if activations.unconfirmed == Some(generation) {
            activations.unconfirmed = None;
        }
        if activations.stops.get(&generation) == Some(&Stop::Failed) {
            activations.stops.remove(&generation);
        }
        // That activation's connector is confirmed stopped and a worker
        // never restarts it, so its publication's ingress has ended. A
        // registered generation with no connector yet is kept: its
        // cancelled worker still settles it.
        activations
            .current
            .take_if(|current| current.generation == generation);
        true
    }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct Fake {
    pub(crate) credential: std::sync::atomic::AtomicBool,
    pub(crate) credential_reads: std::sync::atomic::AtomicUsize,
    pub(crate) foreign: std::sync::atomic::AtomicBool,
    pub(crate) health: std::sync::atomic::AtomicU8,
    pub(crate) local: std::sync::atomic::AtomicBool,
    /// Connector starts, including failed ones.
    pub(crate) starts: std::sync::atomic::AtomicUsize,
    /// The next N connector stops fail and leave the connector live.
    pub(crate) stop_failures: std::sync::atomic::AtomicUsize,
    /// The next connector start fails with an unremoved ingress residue.
    pub(crate) residue: std::sync::atomic::AtomicBool,
    /// The next connector start fails after spawn with its process still
    /// running and unconfirmed.
    pub(crate) start_held: std::sync::atomic::AtomicBool,
    /// Parks the next connector start before readiness, abortably.
    pub(crate) start_gate: std::sync::Mutex<Option<FakeGate>>,
    /// The next connector stop panics before stopping anything.
    pub(crate) stop_panic: std::sync::atomic::AtomicBool,
    /// The next POST panics its worker after its first byte was accepted.
    pub(crate) panic_after_post: std::sync::atomic::AtomicBool,
    /// Parks the next record removal.
    pub(crate) remove_gate: std::sync::Mutex<Option<FakeGate>>,
    pub(crate) posts: std::sync::atomic::AtomicUsize,
    pub(crate) deletes: std::sync::atomic::AtomicUsize,
    pub(crate) ingress: std::sync::Mutex<Option<String>>,
    pub(crate) record: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) post_gate: std::sync::Mutex<Option<FakeGate>>,
    /// Parks the next create during connection and TLS setup, before its
    /// first write.
    pub(crate) tls_gate: std::sync::Mutex<Option<FakeGate>>,
    /// The next first write fails with zero bytes accepted.
    pub(crate) first_write_error: std::sync::atomic::AtomicBool,
    pub(crate) preflight_gate: std::sync::Mutex<Option<FakeGate>>,
    /// The next POST commits only after release, in a task that outlives
    /// the abandoned request, and never acknowledges.
    pub(crate) late_commit: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    /// The next exact lookup fails after the acknowledged record vanished.
    pub(crate) lose_after_post: std::sync::atomic::AtomicBool,
    /// Every route tuple used for lookup or removal.
    pub(crate) routes: std::sync::Mutex<Vec<String>>,
    /// Multi-host mode: tracks per-hostname ownership, conflicts, failures
    /// and call ordering independently.
    pub(crate) multi_host: std::sync::atomic::AtomicBool,
    /// Owned DNS records per hostname: hostname -> (`route_witness`, `record_id`).
    pub(crate) host_records:
        Arc<std::sync::Mutex<std::collections::BTreeMap<String, (String, String)>>>,
    /// Hostnames currently carrying a foreign/conflicting DNS record.
    pub(crate) host_foreign: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Hostnames whose next POST fails after the first write.
    pub(crate) host_fail_create: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Hostnames whose POST commits only after release and never acknowledges.
    pub(crate) host_late_commit:
        std::sync::Mutex<std::collections::BTreeMap<String, tokio::sync::oneshot::Receiver<()>>>,
    /// Hostnames whose DNS removal currently fails (transient error).
    pub(crate) host_fail_remove: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Hostnames that fail the origin TLS/Host probe before connector start.
    pub(crate) host_origin_mismatch: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Observed origin Host probes, preflight order, create order and remove order.
    pub(crate) starts_at_route_install: std::sync::Mutex<Vec<usize>>,
    pub(crate) upstream_unavailable: std::sync::atomic::AtomicBool,
    pub(crate) origin_probed: std::sync::Mutex<Vec<String>>,
    pub(crate) preflight_order: std::sync::Mutex<Vec<String>>,
    pub(crate) create_order: std::sync::Mutex<Vec<String>>,
    pub(crate) remove_order: std::sync::Mutex<Vec<String>>,
}

#[cfg(test)]
pub(crate) type CommitHook = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

#[cfg(test)]
pub(crate) type FakeGate = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

#[cfg(test)]
async fn hold(gate: &std::sync::Mutex<Option<FakeGate>>) -> Result<(), DnsError> {
    let gate = gate.lock().unwrap().take();
    if let Some((started, release)) = gate {
        let _ = started.send(());
        release.await.map_err(|_| DnsError::Unavailable)?;
    }
    Ok(())
}

#[cfg(test)]
impl Profile {
    pub(crate) fn synthetic(host: Id, name: &str) -> Self {
        Self::drifted(host, name, "publish.example.invalid", &"b".repeat(32))
    }

    /// A replaced owner binding, for drift witnesses.
    pub(crate) fn drifted(host: Id, name: &str, hostname: &str, zone: &str) -> Self {
        Self::synthetic_multi(host, name, &[hostname], None, zone)
    }

    pub(crate) fn synthetic_multi(
        host: Id,
        name: &str,
        hostnames: &[&str],
        zone_name: Option<&str>,
        zone: &str,
    ) -> Self {
        Self {
            hostnames: hostnames
                .iter()
                .map(|value| Hostname::parse(value).unwrap())
                .collect(),
            zone_name: zone_name.map(|value| Hostname::parse(value).unwrap()),
            routes: if hostnames.len() <= 1 {
                Vec::new()
            } else {
                hostnames
                    .iter()
                    .enumerate()
                    .map(|(index, value)| RouteBinding {
                        hostname: Hostname::parse(value).unwrap(),
                        project_id: format!("project-{}", index / 4),
                        service: format!("svc-{}", index % 4),
                        project_slot: u8::try_from(index / 4).unwrap(),
                        service_index: u8::try_from(index % 4).unwrap(),
                        route_slot: u8::try_from(index).unwrap(),
                    })
                    .collect()
            },
            static_name: name.into(),
            host_id: hex::encode(host),
            tunnel_id: "12345678-1234-4321-8234-123456789abc".into(),
            account_id: "a".repeat(32),
            zone_id: zone.into(),
            private_root: "D:/synthetic".into(),
            dns_ciphertext: "D:/synthetic/dns.dpapi".into(),
            tunnel_ciphertext: "D:/synthetic/tunnel.dpapi".into(),
            connector: "D:/synthetic-dist/cloudflared.exe".into(),
            connector_length: 1,
            connector_sha256: "c".repeat(64),
        }
    }

    pub(crate) fn with_routes(mut self, routes: Vec<RouteBinding>) -> Self {
        self.routes = routes;
        self
    }

    pub(crate) fn static_name(&self) -> &str {
        &self.static_name
    }
}

#[cfg(test)]
impl Fake {
    fn ready(&self) -> Result<(), Failure> {
        use std::sync::atomic::Ordering::SeqCst;
        match self.health.load(SeqCst) {
            0 => Ok(()),
            1 => Err(Failure::ConnectorExited),
            _ => Err(Failure::ConnectorUnready),
        }
    }

    fn probe_origin_hosts(&self, hostnames: &[Hostname]) -> Result<(), Failure> {
        let mut probed = self.origin_probed.lock().unwrap();
        let mismatch = self.host_origin_mismatch.lock().unwrap();
        for host in hostnames {
            probed.push(host.as_str().to_owned());
            if mismatch.contains(host.as_str()) {
                return Err(Failure::OriginUnavailable);
            }
        }
        Ok(())
    }

    fn id() -> RecordId {
        RecordId::parse("e".repeat(32)).unwrap()
    }

    fn multi_id(seq: usize) -> RecordId {
        RecordId::parse(format!("{seq:032x}")).unwrap()
    }
}

#[cfg(test)]
impl DnsApi for Fake {
    async fn preflight(&self, route: &Route) -> Result<(), DnsError> {
        use std::sync::atomic::Ordering::SeqCst;
        hold(&self.preflight_gate).await?;
        if self.multi_host.load(SeqCst) {
            self.preflight_order
                .lock()
                .unwrap()
                .push(route.name().as_str().to_owned());
        }
        match self.reconcile(route).await? {
            Reconciled::Absent => Ok(()),
            _ => Err(DnsError::Conflict),
        }
    }

    async fn create(
        &self,
        route: &Route,
        submission: &Submission<'_>,
    ) -> Result<RecordId, DnsError> {
        use std::sync::atomic::Ordering::SeqCst;
        // Connection and TLS setup: nothing is written yet.
        hold(&self.tls_gate).await?;
        // One attempt of the first underlying write.
        let failing = self.first_write_error.swap(false, SeqCst);
        let written = submission.first_write(|| {
            std::task::Poll::Ready(if failing {
                Err(std::io::Error::other("zero-byte first write failure"))
            } else {
                Ok(1)
            })
        });
        if !matches!(written, std::task::Poll::Ready(Ok(_))) {
            return Err(DnsError::Unavailable);
        }
        assert!(
            self.local.load(SeqCst),
            "DNS activated before connector readiness"
        );
        if self.multi_host.load(SeqCst) {
            let name = route.name().as_str().to_owned();
            let witness = route.witness();
            let seq = self.posts.fetch_add(1, SeqCst) + 1;
            self.create_order.lock().unwrap().push(name.clone());
            let id = Self::multi_id(seq);
            let id_str = id.as_str().to_owned();
            let late = self.host_late_commit.lock().unwrap().remove(&name);
            if let Some(release) = late {
                let records = self.host_records.clone();
                tokio::spawn(async move {
                    if release.await.is_ok() {
                        records.lock().unwrap().insert(name, (witness, id_str));
                    }
                });
                return std::future::pending().await;
            }
            if self.host_fail_create.lock().unwrap().remove(&name) {
                return Err(DnsError::Unavailable);
            }
            {
                let mut records = self.host_records.lock().unwrap();
                assert!(!records.contains_key(&name), "repeated POST for {name}");
                records.insert(name, (witness, id_str));
            }
            assert!(
                !self.panic_after_post.swap(false, SeqCst),
                "synthetic worker panic after a possible POST"
            );
            hold(&self.post_gate).await?;
            return Ok(id);
        }
        assert!(!self.record.load(SeqCst), "repeated POST");
        self.posts.fetch_add(1, SeqCst);
        let late = self.late_commit.lock().unwrap().take();
        if let Some(release) = late {
            let record = self.record.clone();
            tokio::spawn(async move {
                if release.await.is_ok() {
                    record.store(true, SeqCst);
                }
            });
            return std::future::pending().await;
        }
        self.record.store(true, SeqCst);
        assert!(
            !self.panic_after_post.swap(false, SeqCst),
            "synthetic worker panic after a possible POST"
        );
        hold(&self.post_gate).await?;
        Ok(Self::id())
    }

    async fn reconcile(&self, route: &Route) -> Result<Reconciled, DnsError> {
        use std::sync::atomic::Ordering::SeqCst;
        let witness = route.witness();
        self.routes.lock().unwrap().push(witness.clone());
        if self.multi_host.load(SeqCst) {
            let name = route.name().as_str();
            let owned =
                self.host_records
                    .lock()
                    .unwrap()
                    .get(name)
                    .and_then(|(stored_witness, id)| {
                        (stored_witness == &witness)
                            .then(|| RecordId::parse(id.clone()).ok())
                            .flatten()
                    });
            let foreign = self.host_foreign.lock().unwrap().contains(name);
            return Ok(match (owned, foreign) {
                (Some(id), false) => Reconciled::Owned(id),
                (Some(id), true) => Reconciled::OwnedWithConflict(id),
                (None, true) => Reconciled::ForeignOrAmbiguous,
                (None, false) => Reconciled::Absent,
            });
        }
        if self.record.load(SeqCst) && self.lose_after_post.swap(false, SeqCst) {
            self.record.store(false, SeqCst);
            return Err(DnsError::Unavailable);
        }
        Ok(
            match (self.record.load(SeqCst), self.foreign.load(SeqCst)) {
                (true, false) => Reconciled::Owned(Self::id()),
                (true, true) => Reconciled::OwnedWithConflict(Self::id()),
                (false, true) => Reconciled::ForeignOrAmbiguous,
                (false, false) => Reconciled::Absent,
            },
        )
    }

    async fn remove(&self, route: &Route, id: &RecordId) -> Result<Removal, DnsError> {
        use std::sync::atomic::Ordering::SeqCst;
        hold(&self.remove_gate).await?;
        let witness = route.witness();
        self.routes.lock().unwrap().push(witness.clone());
        assert!(
            !self.local.load(SeqCst),
            "DNS removed before local connector stopped"
        );
        if self.multi_host.load(SeqCst) {
            let name = route.name().as_str();
            self.remove_order.lock().unwrap().push(name.to_owned());
            if self.host_fail_remove.lock().unwrap().contains(name) {
                return Err(DnsError::Unavailable);
            }
            let removed = {
                let mut records = self.host_records.lock().unwrap();
                match records.get(name) {
                    Some((stored_witness, stored_id))
                        if stored_witness == &witness && stored_id == id.as_str() =>
                    {
                        records.remove(name);
                        true
                    }
                    _ => false,
                }
            };
            if removed {
                self.deletes.fetch_add(1, SeqCst);
            }
            if self.host_foreign.lock().unwrap().contains(name) {
                return Ok(Removal::ForeignOrAmbiguous);
            }
            return Ok(Removal::Absent);
        }
        assert_eq!(*id, Self::id());
        if self.record.swap(false, SeqCst) {
            self.deletes.fetch_add(1, SeqCst);
        }
        if self.foreign.load(SeqCst) {
            Ok(Removal::ForeignOrAmbiguous)
        } else {
            Ok(Removal::Absent)
        }
    }
}

/// The first DNS transport write runs under one activation's permit. Each
/// cancellation source either precedes it and withholds it, or waits for
/// an in-flight first write and then finds the POST possibly sent.
#[cfg(test)]
mod authority;
