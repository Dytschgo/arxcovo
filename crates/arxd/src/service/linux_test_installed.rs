//! The installed listener and TEST lifecycle share one selection and writer fence.
#![forbid(unsafe_code)]

// Part 1 seam: production Linux builds gain the release gate once Part 2 composes it.
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod actor;
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod bootstrap;
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod clock;
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod control;
#[cfg(any(test, target_os = "linux"))]
mod grants;
// Dormant effects port kept only as a test double since F-3b removed it from production.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod authority;
#[cfg(test)]
#[path = "linux_test_installed/tests/dormant.rs"]
mod dormant;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod filesystem;
#[cfg(any(test, target_os = "linux"))]
mod inverse;
/// ADR 0101 M1 launch glue (D2-2 C2).
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod launch;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod native;
/// ADR 0101 (c) peer authentication and A transport of the registered pair (D2-2 C3).
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) mod peer;
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod protocol;
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
mod qualification;
#[cfg(any(test, target_os = "linux"))]
mod reconcile;
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod release;
#[cfg(any(test, target_os = "linux"))]
mod release_store;
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod runtime;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod session;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod shipping_record;
#[cfg(any(test, target_os = "linux"))]
mod slot;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod witness;
#[cfg(any(test, target_os = "linux"))]
pub(crate) use control::{
    InstalledControlEntry, LazyEffectsFactory, StagePin, StagedEffects, StagedPeerCheck,
};
#[cfg(test)]
pub(crate) use dormant::NativeDormantEffects;
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use grants::RuntimeGuestAuthorization;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use native::{open_native_effects, open_staged_effects, provisioning_stage, stage_peer};
#[cfg(any(test, target_os = "linux"))]
pub(crate) use runtime::{InstalledTestEffects, InstalledTestRuntime};
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use witness::{host_boot_id, service_invocation};
/// The joined session and its published-record ACL for the B2 service witness (ADR 0100
/// Decision 3); the module, its fields and `assemble` stay private.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use {filesystem::record_acl, session::ActorSession};
#[cfg(test)]
pub(crate) use {
    grants::GrantRegistry,
    qualification::provenance as qualification_provenance,
    release_store::{Preparation, PublicPreimage},
};

use super::linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment;
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::watch;

type SharedEnr = Arc<ValidatedLinuxTestVmEnrollment>;

/// Shared installed Linux TEST selection slot serialized by `writer`.
/// Lock order: `F-1 session state -> VM DB -> ReleaseGate -> selection.writer -> watch`.
/// `closed` is the terminal fence every listener read observes without taking `writer`.
pub(crate) struct InstalledLinuxSelection {
    closed: AtomicBool,
    #[cfg(any(test, target_os = "linux"))]
    public_release_fenced: AtomicBool,
    writer: Mutex<()>,
    tx: watch::Sender<Selection>,
    #[cfg(test)]
    after_withdrawal: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Default for InstalledLinuxSelection {
    fn default() -> Self {
        let (closed, writer) = (AtomicBool::new(false), Mutex::new(()));
        let tx = watch::channel(Selection::default()).0;
        Self {
            closed,
            #[cfg(any(test, target_os = "linux"))]
            public_release_fenced: AtomicBool::new(false),
            writer,
            tx,
            #[cfg(test)]
            after_withdrawal: Mutex::default(),
        }
    }
}

/// Holder of `writer`, the only path that mutates the selection.
pub(crate) struct SelectionWriteGuard<'a> {
    _g: MutexGuard<'a, ()>,
    sel: &'a InstalledLinuxSelection,
}

/// Short listener borrow whose admission and ACK checks re-read the terminal fence.
pub(crate) struct SelectionView<'a>(watch::Ref<'a, Selection>, &'a InstalledLinuxSelection);

#[derive(Clone, Default)]
pub(crate) struct Selection {
    enrollment: Option<SharedEnr>,
    incarnation: u64,
    bound_uid: Option<u32>,
    public_release: Option<u64>,
    stopped: bool,
}

pub(crate) struct IntakeBinding {
    incarnation: u64,
    peer: Option<SelectedPeer>,
}

struct SelectedPeer {
    enrollment: SharedEnr,
    uid: u32,
    gid: u32,
    principal: String,
}

impl IntakeBinding {
    pub(crate) fn is_strict(&self) -> bool {
        self.peer.is_some()
    }
}

#[cfg(any(test, target_os = "linux"))]
impl IntakeBinding {
    pub(crate) fn incarnation(&self) -> u64 {
        self.incarnation
    }
}

/// Test view of the selection with the terminal fence folded into `stopped`.
#[cfg(any(test, target_os = "linux"))]
pub(crate) type SelectionSnapshot = Selection;

fn binding_matches(stopped: bool, inc: u64, enr: Option<&SharedEnr>, b: &IntakeBinding) -> bool {
    !stopped
        && inc == b.incarnation
        && match (enr, b.peer.as_ref()) {
            (Some(e), Some(p)) => {
                Arc::ptr_eq(e, &p.enrollment) && e.matches_peer(p.uid, p.gid, &p.principal)
            }
            (None, None) => true,
            _ => false,
        }
}

impl Selection {
    pub(crate) fn matches(&self, b: &IntakeBinding) -> bool {
        binding_matches(self.stopped, self.incarnation, self.enrollment.as_ref(), b)
    }
    #[cfg(any(test, target_os = "linux"))]
    fn snapshot(&self, closed: bool) -> Self {
        let mut s = self.clone();
        s.stopped |= closed;
        s.public_release = s.public_release.filter(|_| !s.stopped);
        s
    }
}

impl SelectionView<'_> {
    fn stopped(&self) -> bool {
        self.1.is_closed() || self.0.stopped
    }
    pub(crate) fn authenticate(
        &self,
        creds: Option<(u32, u32)>,
        principal: &str,
    ) -> anyhow::Result<IntakeBinding> {
        anyhow::ensure!(!self.stopped(), "linux-test-intake-closed");
        let peer = self.0.enrollment.clone().map(|enrollment| {
            let (uid, gid) = creds.ok_or_else(|| anyhow::anyhow!("linux-test-peer-rejected"))?;
            let principal = principal.to_owned();
            anyhow::ensure!(
                enrollment.matches_peer(uid, gid, &principal),
                "linux-test-peer-rejected"
            );
            Ok(SelectedPeer {
                enrollment,
                uid,
                gid,
                principal,
            })
        });
        let (incarnation, peer) = (self.0.incarnation, peer.transpose()?);
        Ok(IntakeBinding { incarnation, peer })
    }
    pub(crate) fn matches(&self, b: &IntakeBinding) -> bool {
        !self.stopped() && self.0.matches(b)
    }
    #[cfg(test)]
    pub(crate) fn permits_public(&self, b: &IntakeBinding) -> bool {
        !self.1.public_release_fenced.load(Ordering::SeqCst)
            && b.is_strict()
            && self.0.public_release == Some(b.incarnation)
            && self.matches(b)
    }
}

impl SelectionWriteGuard<'_> {
    pub(crate) fn replace_locked(
        &self,
        expected: Option<u64>,
        enr: Option<SharedEnr>,
    ) -> anyhow::Result<u64> {
        anyhow::ensure!(!self.sel.is_closed(), "selection closed");
        let mut next = None;
        let ok = self.sel.tx.send_if_modified(|s| {
            let Some(inc) = s.incarnation.checked_add(1) else {
                return false;
            };
            let uid_ok = s
                .bound_uid
                .zip(enr.as_ref())
                .is_none_or(|(u, c)| u == c.uid());
            if s.stopped || expected.is_some_and(|e| s.incarnation != e) || !uid_ok {
                return false;
            }
            (s.enrollment, s.incarnation, s.public_release, next) = (enr, inc, None, Some(inc));
            true
        });
        anyhow::ensure!(ok, "selection replace refused");
        next.ok_or_else(|| anyhow::anyhow!("selection incarnation unavailable"))
    }
    pub(crate) fn bind_client_locked(&self, client: &str) -> anyhow::Result<()> {
        let uid: u32 = client.parse()?;
        anyhow::ensure!(
            uid.to_string() == client && !self.sel.is_closed(),
            "bad client"
        );
        let ok = self.sel.tx.send_if_modified(|s| {
            let free = !s.stopped && s.bound_uid.is_none();
            let ok = free && s.enrollment.as_ref().is_none_or(|e| e.uid() == uid);
            s.bound_uid = if ok { Some(uid) } else { s.bound_uid };
            ok
        });
        anyhow::ensure!(ok, "selection bind refused");
        Ok(())
    }
}

#[cfg(any(test, target_os = "linux"))]
impl SelectionWriteGuard<'_> {
    pub(crate) fn snapshot(&self) -> SelectionSnapshot {
        self.sel.snapshot()
    }
    pub(crate) fn can_replace(
        &self,
        expected: u64,
        enr: Option<&ValidatedLinuxTestVmEnrollment>,
    ) -> bool {
        let s = self.sel.tx.borrow();
        !self.sel.is_closed()
            && !s.stopped
            && s.incarnation == expected
            && s.incarnation.checked_add(1).is_some()
            && s.bound_uid.zip(enr).is_none_or(|(u, c)| u == c.uid())
    }
    pub(crate) fn publish_release_locked(&self, inc: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.sel.is_closed() && !self.sel.public_release_fenced.load(Ordering::SeqCst),
            "selection closed"
        );
        let ok = self.sel.tx.send_if_modified(|s| {
            let ok = !s.stopped && s.incarnation == inc && s.enrollment.is_some();
            s.public_release = if ok { Some(inc) } else { s.public_release };
            ok
        });
        anyhow::ensure!(ok, "release publish refused");
        Ok(())
    }
    pub(crate) fn clear_release_locked(&self, expected: Option<u64>) {
        self.sel.tx.send_if_modified(|s| {
            let hit = expected.is_none_or(|e| s.public_release == Some(e));
            hit && s.public_release.take().is_some()
        });
        #[cfg(test)]
        if self.snapshot().public_release.is_none() {
            self.sel.notify_withdrawal();
        }
    }
    /// Restore `pre` closed: same `Arc` keeps its incarnation, anything else turns over.
    pub(crate) fn restore_preimage_closed_locked(
        &self,
        pre: Option<SharedEnr>,
    ) -> anyhow::Result<u64> {
        self.clear_release_locked(None);
        let snap = self.snapshot();
        match (&snap.enrollment, &pre) {
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => Ok(snap.incarnation),
            (None, None) => Ok(snap.incarnation),
            _ => self.replace_locked(None, pre),
        }
    }
}

impl InstalledLinuxSelection {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    #[cfg(test)]
    pub(crate) fn on_withdrawal(&self, observe: impl FnOnce() + Send + 'static) {
        *self.after_withdrawal.lock().unwrap() = Some(Box::new(observe));
    }
    #[cfg(test)]
    fn notify_withdrawal(&self) {
        let observe = self.after_withdrawal.lock().unwrap().take();
        if let Some(observe) = observe {
            observe();
        }
    }
    pub(crate) fn read(&self) -> SelectionView<'_> {
        SelectionView(self.tx.borrow(), self)
    }
    pub(crate) fn lock_writer(&self) -> anyhow::Result<SelectionWriteGuard<'_>> {
        let lock = self
            .writer
            .lock()
            .map_err(|_| anyhow::anyhow!("selection writer unavailable"))?;
        Ok(SelectionWriteGuard {
            _g: lock,
            sel: self,
        })
    }
    pub(crate) fn bind_client(&self, client: &str) -> anyhow::Result<()> {
        self.lock_writer()?.bind_client_locked(client)
    }
    pub(crate) fn replace(&self, e: Option<SharedEnr>) -> anyhow::Result<()> {
        self.lock_writer()?.replace_locked(None, e).map(drop)
    }
    /// Publish the terminal state before contending for `writer`, then serialize it again.
    /// The installed runtime seals its registry and waits out the final guard before calling
    /// this. With no runtime, there are no release grants to drain.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        #[cfg(test)]
        self.notify_withdrawal();
        let stop = |s: &mut Selection| {
            let changed = !s.stopped || s.public_release.is_some();
            (s.stopped, s.public_release) = (true, None);
            changed
        };
        self.tx.send_if_modified(stop);
        let _g = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.tx.send_if_modified(stop);
    }
    pub(crate) async fn invalidated(&self, b: &IntakeBinding) {
        let _ = self.tx.subscribe().wait_for(|s| !s.matches(b)).await;
    }
    /// The currently selected enrollment, for installed runtime fixtures.
    #[cfg(test)]
    pub(crate) fn enrollment(&self) -> Option<SharedEnr> {
        self.tx.borrow().enrollment.clone()
    }
}

#[cfg(any(test, target_os = "linux"))]
impl InstalledLinuxSelection {
    pub(crate) fn snapshot(&self) -> SelectionSnapshot {
        let mut snapshot = self.tx.borrow().snapshot(self.is_closed());
        if self.public_release_fenced.load(Ordering::SeqCst) {
            snapshot.public_release = None;
        }
        snapshot
    }
    /// Hide public release for this lifetime after the checkpoint registry has drained.
    /// Recovery control can still use the enrolled selection.
    fn fence_public_release(&self) {
        self.public_release_fenced.store(true, Ordering::SeqCst);
    }
    /// The writer mutex protects unit data. Retain poison for every ordinary writer.
    fn lock_writer_for_withdrawal(&self) -> (SelectionWriteGuard<'_>, bool) {
        let lock = self.writer.lock();
        let poisoned = lock.is_err();
        let guard = SelectionWriteGuard {
            _g: lock.unwrap_or_else(PoisonError::into_inner),
            sel: self,
        };
        (guard, poisoned)
    }
    pub(crate) fn try_lock_writer(&self) -> Option<SelectionWriteGuard<'_>> {
        let g = self.writer.try_lock().ok()?;
        Some(SelectionWriteGuard { _g: g, sel: self })
    }
    #[cfg(test)]
    pub(crate) fn publish_release(&self, inc: u64) -> anyhow::Result<()> {
        self.lock_writer()?.publish_release_locked(inc)
    }
    #[cfg(test)]
    pub(crate) fn clear_release(&self) {
        if let Ok(g) = self.lock_writer() {
            g.clear_release_locked(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::linux_test_vm_enrollment::tests::{GID, PRINCIPAL, UID, active_for_peer};
    use std::{sync::mpsc, time::Duration};

    #[tokio::test]
    async fn replacement_preserves_socket_uid_and_revokes_only_old_tickets() {
        let slot = InstalledLinuxSelection::default();
        slot.bind_client(&UID.to_string()).unwrap();
        let ord = slot.read().authenticate(None, "ordinary").unwrap();
        let enr = Arc::new(active_for_peer(UID, GID));
        slot.replace(Some(enr.clone())).unwrap();
        let auth = || slot.read().authenticate(Some((UID, GID)), PRINCIPAL);
        let public = |b: &IntakeBinding| slot.read().permits_public(b);
        let sel = auth().unwrap();
        assert!(Arc::ptr_eq(&enr, &sel.peer.as_ref().unwrap().enrollment) && !public(&sel));
        slot.publish_release(sel.incarnation()).unwrap();
        assert!(public(&sel) && !public(&ord));
        let other = Some(Arc::new(active_for_peer(UID + 1, GID)));
        assert!(slot.replace(other).is_err() && public(&sel));
        slot.replace(Some(enr)).unwrap();
        slot.invalidated(&sel).await;
        let cur = auth().unwrap();
        assert!(!public(&sel) && !public(&cur));
        slot.close();
        slot.invalidated(&cur).await;
        assert!(slot.is_closed() && slot.replace(None).is_err() && auth().is_err());
    }

    /// Listener admission and in-flight ACKs observe the terminal fence while a transition
    /// still holds `writer`; shutdown completes once that holder releases.
    #[tokio::test]
    async fn terminal_fence_reaches_listener_while_writer_is_held() {
        let slot = Arc::new(InstalledLinuxSelection::default());
        slot.bind_client(&UID.to_string()).unwrap();
        slot.replace(Some(Arc::new(active_for_peer(UID, GID))))
            .unwrap();
        let acked = slot
            .read()
            .authenticate(Some((UID, GID)), PRINCIPAL)
            .unwrap();
        let (held, (done_tx, done_rx)) = (slot.lock_writer().unwrap(), mpsc::channel());
        let closer = slot.clone();
        let close = std::thread::spawn(move || (closer.close(), done_tx.send(())));
        let bound = Duration::from_secs(5);
        tokio::time::timeout(bound, slot.invalidated(&acked))
            .await
            .expect("fence");
        let view = slot.read();
        assert!(!view.matches(&acked) && view.authenticate(Some((UID, GID)), PRINCIPAL).is_err());
        drop(view);
        assert!(done_rx.try_recv().is_err() && slot.try_lock_writer().is_none());
        drop(held);
        done_rx.recv_timeout(bound).expect("bounded shutdown");
        close.join().unwrap().1.unwrap();
        assert!(slot.snapshot().stopped && slot.replace(None).is_err());
    }
}
