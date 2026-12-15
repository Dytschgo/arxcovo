//! Sealed native production issuer for Linux TEST installing-owner custody.
#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    os::unix::net::UnixStream,
    sync::Mutex,
    time::Instant,
};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};

use super::{
    super::{Binding, EndpointBinding, Id, Refusal, Result},
    EndpointProof, InstalledOwnerScope, OwnerChildProof,
};
use crate::vm::linux_cgroup_spawn::{WaitOutcome, native::Child as SpawnedChild};

mod child;
mod endpoints;
mod installed;
mod scope;
#[cfg(test)]
mod tests;
mod transfer;

pub(in crate::vm) use child::{AttemptKey, ChildClosureReceipt, ChildToken, SpawnPolicy};
pub(in crate::vm) use endpoints::EndpointObservationStage;
#[cfg(test)]
pub(in crate::vm) use transfer::tests as transfer_tests;
pub(in crate::vm) use transfer::{AsyncLease, EndpointLeases, EndpointRetirement, LeasedStream};

use child::{ChildSnapshotSource, KernelChildSource, RegisteredChild, RegisteredChildWitness};
use endpoints::{
    ConnectedEndpoints, EndpointObserver, GUEST_SOCKET_NAME, KernelEndpointObserver,
    NativeEndpointWitness, QMP_SOCKET_NAME, connect_pinned_stream, derive_endpoints,
};
use scope::{KernelScopeObserver, ScopeObserver, ScopeProbe, pidfd_live};

enum EndpointSlot {
    Connecting,
    Connected(Box<ConnectedEndpoints>),
}

struct RegistryState {
    children: BTreeMap<AttemptKey, RegisteredChild>,
    endpoints: BTreeMap<AttemptKey, EndpointSlot>,
    leases: BTreeSet<AttemptKey>,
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
    /// `authority_peer` is the dedicated service authority socket (one reader per protocol).
    pub(in crate::vm) fn open_installed(
        peer: &UnixStream,
        authority_peer: &UnixStream,
    ) -> Result<Self> {
        let authority = installed::ServiceAuthority::connect(authority_peer, peer)?;
        let scope_observer = KernelScopeObserver::open_installed(peer, authority.clone())?;
        let producers = installed::ProcChildProducers::open(scope_observer.procfs()?, authority)?;
        let procfs = scope_observer.procfs()?;
        Ok(Self {
            scope_observer: Box::new(scope_observer),
            child_source: Box::new(KernelChildSource::new(procfs, Box::new(producers))),
            endpoint_observer: Box::new(KernelEndpointObserver),
            registry: Mutex::new(RegistryState {
                children: BTreeMap::new(),
                endpoints: BTreeMap::new(),
                leases: BTreeSet::new(),
            }),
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
            registry: Mutex::new(RegistryState {
                children: BTreeMap::new(),
                endpoints: BTreeMap::new(),
                leases: BTreeSet::new(),
            }),
        }
    }

    pub(in crate::vm) fn scope(&self) -> Result<InstalledOwnerScope> {
        InstalledOwnerScope::attest(&ScopeProbe::new(self.scope_observer.as_ref()))
    }

    pub(in crate::vm) fn derive_endpoints(&self, binding: &Binding) -> Result<EndpointBinding> {
        let scope = self.scope()?;
        scope.check(binding)?;
        let runtime = self.scope_observer.runtime_directory()?;
        derive_endpoints(&scope.identity(), binding.subject, runtime.identity)
    }

    pub(in crate::vm) fn register_spawned_child(
        &self,
        binding: &Binding,
        child: SpawnedChild,
        policy: SpawnPolicy<'_>,
    ) -> std::result::Result<ChildToken, (Refusal, SpawnedChild)> {
        let key = AttemptKey::from_subject(binding.subject);
        let pre = (|| {
            self.scope()?.check(binding)?;
            key.valid().then_some(()).ok_or(Refusal::Child)?;
            self.scope_observer.procfs()
        })();
        let procfs = match pre {
            Ok(p) => p,
            Err(e) => return Err((e, child)),
        };
        let entry = RegisteredChild::from_spawned(binding, child, &procfs, policy)?;
        let token = ChildToken::new(entry.identity, key);
        let Ok(mut guard) = self.registry.lock() else {
            return Err((Refusal::Child, entry.handle.expect("child handle")));
        };
        if guard.children.contains_key(&key) {
            return Err((Refusal::Child, entry.handle.expect("child handle")));
        }
        guard.children.insert(key, entry);
        Ok(token)
    }

    pub(in crate::vm) fn child(
        &self,
        binding: &Binding,
        attempt_key: AttemptKey,
    ) -> Result<OwnerChildProof> {
        if !attempt_key.valid() || AttemptKey::from_subject(binding.subject) != attempt_key {
            return Err(Refusal::Child);
        }
        // ADR 0101 A.2: bind the operation before scope and every wait. The frozen producer's
        // proof stays provisional until the same guard holds after it is complete.
        let issuer = std::ptr::from_ref(self).addr();
        let op = crate::service::linux_test_installed::peer::use_time::ChildUse::begin(
            issuer,
            attempt_key.spawn_attempt_id(),
        )
        .map_err(|_| Refusal::Child)?;
        let scope = self.scope()?;
        scope.check(binding)?;
        let guard = op.lock(&self.registry).map_err(|_| Refusal::Child)?;
        let entry = guard.children.get(&attempt_key).ok_or(Refusal::Child)?;
        let proof = OwnerChildProof::observe(
            binding,
            &RegisteredChildWitness {
                scope,
                entry,
                source: self.child_source.as_ref(),
            },
        )?;
        drop(guard);
        op.complete(issuer).map_err(|_| Refusal::Child)?;
        Ok(proof)
    }

    pub(in crate::vm) fn connect_registered_endpoints(
        &self,
        binding: &Binding,
        attempt_key: AttemptKey,
    ) -> Result<EndpointBinding> {
        if !attempt_key.valid() || AttemptKey::from_subject(binding.subject) != attempt_key {
            return Err(Refusal::Network);
        }
        let scope = self.scope()?;
        scope.check(binding)?;
        let (child_pid, child_identity) = {
            let mut guard = self.registry.lock().map_err(|_| Refusal::Network)?;
            if guard.endpoints.contains_key(&attempt_key) {
                return Err(Refusal::Network);
            }
            let child = guard.children.get(&attempt_key).ok_or(Refusal::Network)?;
            if !self
                .child_source
                .is_live(child)
                .map_err(|_| Refusal::Network)?
            {
                return Err(Refusal::Network);
            }
            let pair = (child.pid, child.identity);
            guard
                .endpoints
                .insert(attempt_key, EndpointSlot::Connecting);
            pair
        };
        let res = self.finish_connect(binding, attempt_key, &scope, child_pid, child_identity);
        if res.is_err()
            && let Ok(mut g) = self.registry.lock()
            && matches!(
                g.endpoints.get(&attempt_key),
                Some(EndpointSlot::Connecting)
            )
        {
            g.endpoints.remove(&attempt_key);
        }
        res
    }

    fn finish_connect(
        &self,
        binding: &Binding,
        key: AttemptKey,
        scope: &InstalledOwnerScope,
        child_pid: u32,
        child_identity: Id,
    ) -> Result<EndpointBinding> {
        let runtime = self.scope_observer.runtime_directory()?;
        let procfs = self.scope_observer.procfs()?;
        let owner = scope.identity().owner;
        let derived = derive_endpoints(&scope.identity(), binding.subject, runtime.identity)?;
        let monitor = connect_pinned_stream(&runtime, &procfs, QMP_SOCKET_NAME, child_pid, owner)?;
        let guest = connect_pinned_stream(&runtime, &procfs, GUEST_SOCKET_NAME, child_pid, owner)?;
        if monitor.local_inode == guest.local_inode
            || monitor.listener_inode == guest.listener_inode
        {
            return Err(Refusal::Network);
        }
        let after = self.scope()?;
        after.check(binding)?;
        if after != *scope {
            return Err(Refusal::Network);
        }
        let mut guard = self.registry.lock().map_err(|_| Refusal::Network)?;
        let child = guard.children.get(&key).ok_or(Refusal::Network)?;
        if (child.pid, child.identity) != (child_pid, child_identity)
            || !self
                .child_source
                .is_live(child)
                .map_err(|_| Refusal::Network)?
            || !matches!(guard.endpoints.get(&key), Some(EndpointSlot::Connecting))
        {
            return Err(Refusal::Network);
        }
        guard.endpoints.insert(
            key,
            EndpointSlot::Connected(Box::new(ConnectedEndpoints {
                key,
                child_pid,
                child_identity,
                runtime_identity: runtime.identity,
                runtime_mount_id: runtime.mount_id,
                monitor: Some(monitor),
                guest: Some(guest),
            })),
        );
        Ok(derived)
    }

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
        let runtime = self.scope_observer.runtime_directory()?;
        let derived = derive_endpoints(&scope.identity(), binding.subject, runtime.identity)?;
        let guard = self.registry.lock().map_err(|_| Refusal::Network)?;
        let (child, connected) = match stage {
            EndpointObservationStage::PreExec => (None, None),
            EndpointObservationStage::Connected => {
                let entry = guard.children.get(&attempt_key).ok_or(Refusal::Network)?;
                let Some(EndpointSlot::Connected(conn)) = guard.endpoints.get(&attempt_key) else {
                    return Err(Refusal::Network);
                };
                (Some(entry), Some(conn.as_ref()))
            }
        };
        let witness = NativeEndpointWitness {
            scope,
            subject: binding.subject,
            endpoints: derived,
            stage,
            runtime: &runtime,
            observer: self.endpoint_observer.as_ref(),
            child_source: self.child_source.as_ref(),
            child,
            connected,
        };
        let cw = child.map(|entry| RegisteredChildWitness {
            scope,
            entry,
            source: self.child_source.as_ref(),
        });
        EndpointProof::observe(binding, derived, cw.as_ref(), &witness)
    }

    pub(in crate::vm) fn wait_and_retire(
        &self,
        key: AttemptKey,
        until: Instant,
    ) -> Result<ChildClosureReceipt> {
        if !key.valid() {
            return Err(Refusal::CleanupUnconfirmed);
        }
        let mut guard = self
            .registry
            .lock()
            .map_err(|_| Refusal::CleanupUnconfirmed)?;
        let entry = guard
            .children
            .get_mut(&key)
            .ok_or(Refusal::CleanupUnconfirmed)?;
        let handle = entry.handle.as_mut().ok_or(Refusal::CleanupUnconfirmed)?;
        let outcome = handle
            .wait(until)
            .map_err(|_| Refusal::CleanupUnconfirmed)?;
        if !matches!(
            outcome,
            WaitOutcome::Exited(_) | WaitOutcome::Killed(_) | WaitOutcome::Dumped(_)
        ) || pidfd_live(handle.pidfd()).map_err(|_| Refusal::CleanupUnconfirmed)?
        {
            return Err(Refusal::CleanupUnconfirmed);
        }
        let receipt = ChildClosureReceipt::new(entry, outcome);
        guard.endpoints.remove(&key);
        guard.children.remove(&key);
        Ok(receipt)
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
