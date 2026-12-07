//! The installed listener and TEST lifecycle share one selection and writer fence.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), allow(dead_code, reason = "consumed by F-2b Part 2"))]

pub(crate) mod release;

use super::linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment;
#[cfg(test)]
use std::sync::TryLockError;
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::watch;

type SharedEnr = Arc<ValidatedLinuxTestVmEnrollment>;

/// Shared installed Linux TEST selection slot serialized by `writer`.
/// Lock order: `F-1 session state -> VM DB -> ReleaseGate -> selection.writer -> watch`.
pub(crate) struct InstalledLinuxSelection {
    closed: AtomicBool,
    writer: Mutex<()>,
    tx: watch::Sender<Selection>,
}

impl Default for InstalledLinuxSelection {
    fn default() -> Self {
        let tx = watch::channel(Selection::default()).0;
        Self {
            closed: AtomicBool::new(false),
            writer: Mutex::new(()),
            tx,
        }
    }
}

pub(crate) struct SelectionWriteGuard<'a> {
    _lock: MutexGuard<'a, ()>,
    selection: &'a InstalledLinuxSelection,
}

#[derive(Default)]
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

#[derive(Clone)]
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
    pub(crate) fn incarnation(&self) -> u64 {
        self.incarnation
    }
    pub(crate) fn clone_for_dispatch(&self) -> Self {
        Self {
            incarnation: self.incarnation,
            peer: self.peer.clone(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct SelectionSnapshot {
    pub(crate) enrollment: Option<SharedEnr>,
    pub(crate) incarnation: u64,
    pub(crate) public_release: Option<u64>,
    pub(crate) stopped: bool,
}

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

impl SelectionSnapshot {
    pub(crate) fn matches(&self, b: &IntakeBinding) -> bool {
        binding_matches(self.stopped, self.incarnation, self.enrollment.as_ref(), b)
    }
}

impl Selection {
    pub(crate) fn snapshot(&self, closed: bool) -> SelectionSnapshot {
        let stopped = closed || self.stopped;
        let public_release = (!stopped).then_some(self.public_release).flatten();
        SelectionSnapshot {
            enrollment: self.enrollment.clone(),
            incarnation: self.incarnation,
            public_release,
            stopped,
        }
    }
    pub(crate) fn enrollment(&self) -> Option<SharedEnr> {
        self.enrollment.clone()
    }
    pub(crate) fn authenticate(
        &self,
        creds: Option<(u32, u32)>,
        principal: &str,
    ) -> anyhow::Result<IntakeBinding> {
        anyhow::ensure!(!self.stopped, "linux-test-intake-closed");
        let peer = if let Some(enrollment) = self.enrollment() {
            let (uid, gid) = creds.ok_or_else(|| anyhow::anyhow!("linux-test-peer-rejected"))?;
            anyhow::ensure!(
                enrollment.matches_peer(uid, gid, principal),
                "linux-test-peer-rejected"
            );
            Some(SelectedPeer {
                enrollment,
                uid,
                gid,
                principal: principal.into(),
            })
        } else {
            None
        };
        Ok(IntakeBinding {
            incarnation: self.incarnation,
            peer,
        })
    }
    pub(crate) fn matches(&self, b: &IntakeBinding) -> bool {
        binding_matches(self.stopped, self.incarnation, self.enrollment.as_ref(), b)
    }
    #[cfg(test)]
    fn permits_public(&self, b: &IntakeBinding) -> bool {
        b.is_strict() && self.public_release == Some(b.incarnation) && self.matches(b)
    }
}

impl SelectionWriteGuard<'_> {
    pub(crate) fn snapshot(&self) -> SelectionSnapshot {
        self.selection.snapshot()
    }
    pub(crate) fn can_replace(
        &self,
        expected: u64,
        enr: Option<&ValidatedLinuxTestVmEnrollment>,
    ) -> bool {
        if self.selection.is_closed() {
            return false;
        }
        let s = self.selection.tx.borrow();
        !s.stopped
            && s.incarnation == expected
            && s.incarnation.checked_add(1).is_some()
            && s.bound_uid.zip(enr).is_none_or(|(u, c)| u == c.uid())
    }
    pub(crate) fn replace_locked(
        &self,
        expected: Option<u64>,
        enr: Option<SharedEnr>,
    ) -> anyhow::Result<u64> {
        anyhow::ensure!(!self.selection.is_closed(), "selection closed");
        let mut next = None;
        let ok = self.selection.tx.send_if_modified(|s| {
            let Some(inc) = s.incarnation.checked_add(1) else {
                return false;
            };
            let uid_bad = s
                .bound_uid
                .zip(enr.as_ref())
                .is_some_and(|(u, c)| u != c.uid());
            if s.stopped || expected.is_some_and(|e| s.incarnation != e) || uid_bad {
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
            uid.to_string() == client && !self.selection.is_closed(),
            "bad client"
        );
        let ok = self.selection.tx.send_if_modified(|s| {
            if s.stopped
                || s.bound_uid.is_some()
                || s.enrollment.as_ref().is_some_and(|e| e.uid() != uid)
            {
                return false;
            }
            s.bound_uid = Some(uid);
            true
        });
        anyhow::ensure!(ok, "selection bind refused");
        Ok(())
    }
    pub(crate) fn publish_release_locked(&self, inc: u64) -> anyhow::Result<()> {
        anyhow::ensure!(!self.selection.is_closed(), "selection closed");
        let ok = self.selection.tx.send_if_modified(|s| {
            if s.stopped || s.incarnation != inc || s.enrollment.is_none() {
                return false;
            }
            s.public_release = Some(inc);
            true
        });
        anyhow::ensure!(ok, "release publish refused");
        Ok(())
    }
    pub(crate) fn clear_release_locked(&self, expected: Option<u64>) {
        self.selection.tx.send_if_modified(|s| {
            let clear =
                expected.map_or(s.public_release.is_some(), |e| s.public_release == Some(e));
            if clear {
                s.public_release = None;
            }
            clear
        });
    }
    pub(crate) fn restore_preimage_closed_locked(
        &self,
        pre: Option<SharedEnr>,
    ) -> anyhow::Result<u64> {
        self.clear_release_locked(None);
        let snap = self.snapshot();
        let same = match (&snap.enrollment, &pre) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if same {
            Ok(snap.incarnation)
        } else {
            self.replace_locked(None, pre)
        }
    }
}

impl InstalledLinuxSelection {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    pub(crate) fn read(&self) -> watch::Ref<'_, Selection> {
        self.tx.borrow()
    }
    pub(crate) fn snapshot(&self) -> SelectionSnapshot {
        self.tx.borrow().snapshot(self.is_closed())
    }
    pub(crate) fn lock_writer(&self) -> anyhow::Result<SelectionWriteGuard<'_>> {
        let lock = self
            .writer
            .lock()
            .map_err(|_| anyhow::anyhow!("selection writer unavailable"))?;
        Ok(SelectionWriteGuard {
            _lock: lock,
            selection: self,
        })
    }
    #[cfg(test)]
    pub(crate) fn try_lock_writer(
        &self,
    ) -> std::result::Result<SelectionWriteGuard<'_>, TryLockError<MutexGuard<'_, ()>>> {
        self.writer.try_lock().map(|lock| SelectionWriteGuard {
            _lock: lock,
            selection: self,
        })
    }
    pub(crate) fn bind_client(&self, client: &str) -> anyhow::Result<()> {
        self.lock_writer()?.bind_client_locked(client)
    }
    pub(crate) fn replace(&self, e: Option<SharedEnr>) -> anyhow::Result<()> {
        self.lock_writer()?.replace_locked(None, e)?;
        Ok(())
    }
    pub(crate) fn publish_release(&self, inc: u64) -> anyhow::Result<()> {
        self.lock_writer()?.publish_release_locked(inc)
    }
    pub(crate) fn clear_release(&self) {
        if let Ok(g) = self.lock_writer() {
            g.clear_release_locked(None);
        }
    }
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _g = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.tx.send_if_modified(|s| {
            let changed = !s.stopped || s.public_release.is_some();
            (s.stopped, s.public_release) = (true, None);
            changed
        });
    }
    pub(crate) async fn invalidated(&self, b: &IntakeBinding) {
        let _ = self.tx.subscribe().wait_for(|s| !s.matches(b)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::linux_test_vm_enrollment::tests::{GID, PRINCIPAL, UID, active_for_peer};

    #[tokio::test]
    async fn replacement_preserves_socket_uid_and_revokes_only_old_tickets() {
        let slot = InstalledLinuxSelection::default();
        slot.bind_client(&UID.to_string()).unwrap();
        let ord = slot.read().authenticate(None, "ordinary").unwrap();
        let enr = Arc::new(active_for_peer(UID, GID));
        slot.replace(Some(enr.clone())).unwrap();
        let auth = || slot.read().authenticate(Some((UID, GID)), PRINCIPAL);
        let sel = auth().unwrap();
        assert!(
            Arc::ptr_eq(&enr, &sel.peer.as_ref().unwrap().enrollment)
                && !slot.read().permits_public(&sel)
        );
        slot.publish_release(sel.incarnation()).unwrap();
        assert!(slot.read().permits_public(&sel) && !slot.read().permits_public(&ord));
        assert!(
            slot.replace(Some(Arc::new(active_for_peer(UID + 1, GID))))
                .is_err()
        );
        assert!(slot.read().permits_public(&sel));
        slot.replace(Some(enr)).unwrap();
        slot.invalidated(&sel).await;
        assert!(!slot.read().permits_public(&sel));
        let cur = auth().unwrap();
        assert!(!slot.read().permits_public(&cur));
        slot.close();
        assert!(slot.is_closed());
        slot.invalidated(&cur).await;
        assert!(slot.replace(None).is_err() && auth().is_err());
    }
}
