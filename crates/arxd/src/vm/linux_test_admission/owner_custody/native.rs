//! Sealed native production issuer for Linux TEST installing-owner custody.
//!
//! All witness implementations, internal sources, and the direct-parent child
//! registry stay private beneath `owner_custody`. Siblings in `crate::vm`
//! receive only opaque handles and checked proof operations.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap, fs::File, io::Read, os::unix::net::UnixStream, path::Path, sync::Mutex,
};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};

use super::{
    super::{Binding, EndpointBinding, Id, Refusal, Result},
    EndpointProof, InstalledOwnerScope, OwnerChildProof,
};
use crate::vm::linux_cgroup_spawn::native::Child as SpawnedChild;

mod child;
mod endpoints;
mod scope;
#[cfg(test)]
mod tests;

pub(in crate::vm) use child::{AttemptKey, ChildToken, SpawnPolicy};
pub(in crate::vm) use endpoints::EndpointObservationStage;

use child::{ChildSnapshotSource, KernelChildSource, RegisteredChild, RegisteredChildWitness};
use endpoints::{
    ConnectedEndpoints, EndpointObserver, GUEST_SOCKET_NAME, KernelEndpointObserver,
    NativeEndpointWitness, QMP_SOCKET_NAME, derive_endpoints, pin_connected_stream,
};
use scope::{KernelScopeObserver, ScopeObserver, ScopeProbe};

struct RegistryState {
    children: BTreeMap<AttemptKey, RegisteredChild>,
    endpoints: BTreeMap<AttemptKey, ConnectedEndpoints>,
}

impl RegistryState {
    fn new() -> Self {
        Self {
            children: BTreeMap::new(),
            endpoints: BTreeMap::new(),
        }
    }
}

/// Opaque installed issuer owning protected enrollment custody and the
/// direct-parent child and endpoint registries.
pub(in crate::vm) struct InstalledIssuer {
    scope_observer: Box<dyn ScopeObserver>,
    child_source: Box<dyn ChildSnapshotSource>,
    endpoint_observer: Box<dyn EndpointObserver>,
    registry: Mutex<RegistryState>,
}

impl InstalledIssuer {
    /// Independently open and verify the pinned installation root and
    /// authenticated manager-started service/actor session using `peer` only
    /// as a transport candidate. Refuses before acquisition when unavailable.
    pub(in crate::vm) fn open_installed(peer: &UnixStream) -> Result<Self> {
        let scope_observer = KernelScopeObserver::open_installed(peer)?;
        let procfs = scope_observer.procfs()?;
        Ok(Self {
            scope_observer: Box::new(scope_observer),
            child_source: Box::new(KernelChildSource::new(procfs)),
            endpoint_observer: Box::new(KernelEndpointObserver),
            registry: Mutex::new(RegistryState::new()),
        })
    }

    #[cfg(test)]
    fn from_parts(
        scope_observer: Box<dyn ScopeObserver>,
        child_source: Box<dyn ChildSnapshotSource>,
        endpoint_observer: Box<dyn EndpointObserver>,
    ) -> Self {
        Self {
            scope_observer,
            child_source,
            endpoint_observer,
            registry: Mutex::new(RegistryState::new()),
        }
    }

    /// Re-attest the enrolled and live service/actor scope from protected
    /// sources. Usable by both guest admission and qualifier scope checks.
    pub(in crate::vm) fn scope(&self) -> Result<InstalledOwnerScope> {
        let probe = ScopeProbe::new(self.scope_observer.as_ref());
        InstalledOwnerScope::attest(&probe)
    }

    /// Independently derive the disjoint monitor and guest endpoint IDs for
    /// `binding` from the currently attested scope and pinned runtime root.
    pub(in crate::vm) fn derive_endpoints(&self, binding: &Binding) -> Result<EndpointBinding> {
        let scope = self.scope()?;
        scope.check(binding)?;
        let (_, runtime_identity) = self.scope_observer.runtime_directory()?;
        derive_endpoints(&scope.identity(), binding.subject, runtime_identity)
    }

    /// Register a genuine direct-parent child obtained from atomic placement
    /// (`linux_cgroup_spawn::native::spawn`) and return its non-cloneable token.
    pub(in crate::vm) fn register_spawned_child(
        &self,
        binding: &Binding,
        child: SpawnedChild,
        policy: SpawnPolicy<'_>,
    ) -> Result<ChildToken> {
        let scope = self.scope()?;
        scope.check(binding)?;
        let procfs = self.scope_observer.procfs()?;
        let entry = RegisteredChild::from_spawned(binding, child, &procfs, policy)?;
        let key = entry.key;
        let token = ChildToken::new(entry.identity, key);
        let mut guard = self.registry.lock().map_err(|_| Refusal::Child)?;
        if guard.children.contains_key(&key) {
            return Err(Refusal::Child);
        }
        guard.children.insert(key, entry);
        Ok(token)
    }

    /// Observe the registered direct child for `attempt_key` under live pidfd
    /// liveness bracketing and issue an `OwnerChildProof`.
    pub(in crate::vm) fn child(
        &self,
        binding: &Binding,
        attempt_key: AttemptKey,
    ) -> Result<OwnerChildProof> {
        if !attempt_key.valid() || AttemptKey::from_subject(binding.subject) != attempt_key {
            return Err(Refusal::Child);
        }
        let scope = self.scope()?;
        scope.check(binding)?;
        let guard = self.registry.lock().map_err(|_| Refusal::Child)?;
        let entry = guard.children.get(&attempt_key).ok_or(Refusal::Child)?;
        let witness = RegisteredChildWitness {
            scope,
            entry,
            source: self.child_source.as_ref(),
        };
        OwnerChildProof::observe(binding, &witness)
    }

    /// Connect both private role Unix sockets once beneath the pinned runtime
    /// directory and bind them to the registered live child.
    pub(in crate::vm) fn connect_registered_endpoints(
        &self,
        binding: &Binding,
        attempt_key: AttemptKey,
        runtime_dir_path: &Path,
    ) -> Result<EndpointBinding> {
        if !attempt_key.valid() || AttemptKey::from_subject(binding.subject) != attempt_key {
            return Err(Refusal::Network);
        }
        let scope = self.scope()?;
        scope.check(binding)?;
        let (runtime_dir, runtime_identity) = self.scope_observer.runtime_directory()?;
        let derived = derive_endpoints(&scope.identity(), binding.subject, runtime_identity)?;
        let owner = scope.identity().owner;
        endpoints::verify_runtime_directory(&runtime_dir, runtime_identity, owner)?;
        let monitor_stream = UnixStream::connect(runtime_dir_path.join(QMP_SOCKET_NAME))
            .map_err(|_| Refusal::Network)?;
        let guest_stream = UnixStream::connect(runtime_dir_path.join(GUEST_SOCKET_NAME))
            .map_err(|_| Refusal::Network)?;
        let monitor = pin_connected_stream(&runtime_dir, monitor_stream, QMP_SOCKET_NAME, owner)?;
        let guest = pin_connected_stream(&runtime_dir, guest_stream, GUEST_SOCKET_NAME, owner)?;
        let mut guard = self.registry.lock().map_err(|_| Refusal::Network)?;
        if guard.endpoints.contains_key(&attempt_key) {
            return Err(Refusal::Network);
        }
        let child = guard.children.get(&attempt_key).ok_or(Refusal::Network)?;
        let connected = ConnectedEndpoints {
            key: attempt_key,
            child_pid: child.pid,
            child_identity: child.identity,
            runtime_identity,
            monitor: Some(monitor),
            guest: Some(guest),
        };
        guard.endpoints.insert(attempt_key, connected);
        Ok(derived)
    }

    /// Observe the private or connected endpoints for `attempt_key` and issue
    /// an `EndpointProof`.
    pub(in crate::vm) fn endpoints(
        &self,
        binding: &Binding,
        stage: EndpointObservationStage,
        attempt_key: AttemptKey,
    ) -> Result<EndpointProof> {
        if !attempt_key.valid() || AttemptKey::from_subject(binding.subject) != attempt_key {
            return Err(Refusal::Network);
        }
        let scope = self.scope()?;
        scope.check(binding)?;
        let (runtime_dir, runtime_identity) = self.scope_observer.runtime_directory()?;
        let derived = derive_endpoints(&scope.identity(), binding.subject, runtime_identity)?;
        let guard = self.registry.lock().map_err(|_| Refusal::Network)?;
        match stage {
            EndpointObservationStage::PreExec => {
                let witness = NativeEndpointWitness {
                    scope,
                    subject: binding.subject,
                    endpoints: derived,
                    stage,
                    runtime_dir: &runtime_dir,
                    runtime_identity,
                    observer: self.endpoint_observer.as_ref(),
                    child_source: self.child_source.as_ref(),
                    child: None,
                    connected: None,
                };
                EndpointProof::observe(
                    binding,
                    derived,
                    None::<&RegisteredChildWitness<'_>>,
                    &witness,
                )
            }
            EndpointObservationStage::Connected => {
                let entry = guard.children.get(&attempt_key).ok_or(Refusal::Network)?;
                let connected = guard.endpoints.get(&attempt_key).ok_or(Refusal::Network)?;
                let child_witness = RegisteredChildWitness {
                    scope,
                    entry,
                    source: self.child_source.as_ref(),
                };
                let witness = NativeEndpointWitness {
                    scope,
                    subject: binding.subject,
                    endpoints: derived,
                    stage,
                    runtime_dir: &runtime_dir,
                    runtime_identity,
                    observer: self.endpoint_observer.as_ref(),
                    child_source: self.child_source.as_ref(),
                    child: Some(entry),
                    connected: Some(connected),
                };
                EndpointProof::observe(binding, derived, Some(&child_witness), &witness)
            }
        }
    }

    /// Remove an attempt's child and endpoint entries from the actor registry
    /// during teardown.
    pub(in crate::vm) fn retire_attempt(&self, attempt_key: AttemptKey) {
        if let Ok(mut guard) = self.registry.lock() {
            guard.endpoints.remove(&attempt_key);
            guard.children.remove(&attempt_key);
        }
    }
}

const PROC_OPEN_RO: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

fn bind_err<E>(_: E) -> Refusal {
    Refusal::Binding
}

fn open_proc_file(dir: &File, name: &str) -> Result<File> {
    rfs::openat(dir, name, PROC_OPEN_RO, Mode::empty())
        .map(File::from)
        .map_err(bind_err)
}

fn read_text(file: File, limit: u64) -> Result<String> {
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(bind_err)?;
    (bytes.len() <= usize::try_from(limit).map_err(bind_err)?)
        .then_some(())
        .ok_or(Refusal::Binding)?;
    String::from_utf8(bytes).map_err(bind_err)
}

fn read_ns(dir: &File, name: &str) -> Result<Id> {
    let ino = rfs::statat(dir, name, AtFlags::empty())
        .map_err(bind_err)?
        .st_ino;
    (ino != 0)
        .then(|| u128::from(ino).to_le_bytes())
        .ok_or(Refusal::Binding)
}

fn parse_proc_stat(text: &str) -> Result<(u32, u64, u32)> {
    let fields: Vec<&str> = text
        .rsplit_once(") ")
        .ok_or(Refusal::Binding)?
        .1
        .split_ascii_whitespace()
        .collect();
    let get = |i: usize| fields.get(i).copied().ok_or(Refusal::Binding);
    if matches!(get(0)?, "X" | "Z" | "x") {
        return Err(Refusal::Binding);
    }
    let (p, s, pol) = (
        get(1)?.parse().map_err(bind_err)?,
        get(19)?.parse().map_err(bind_err)?,
        get(38)?.parse().map_err(bind_err)?,
    );
    (s != 0).then_some((p, s, pol)).ok_or(Refusal::Binding)
}

fn status_field<'a>(text: &'a str, key: &str) -> Result<&'a str> {
    let mut m = text.lines().filter_map(|l| l.strip_prefix(key));
    let first = m.next().ok_or(Refusal::Binding)?.trim();
    m.next().is_none().then_some(first).ok_or(Refusal::Binding)
}
