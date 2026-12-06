//! The installed listener and TEST lifecycle share one selection and writer fence.
#![forbid(unsafe_code)]

use super::linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment;
use std::sync::Arc;
use tokio::sync::watch;

pub(crate) struct InstalledLinuxSelection(watch::Sender<Selection>);

impl Default for InstalledLinuxSelection {
    fn default() -> Self {
        Self(watch::channel(Selection::default()).0)
    }
}

#[derive(Default)]
pub(crate) struct Selection {
    enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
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
    enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
    uid: u32,
    gid: u32,
    principal: String,
}

impl IntakeBinding {
    pub(crate) fn is_strict(&self) -> bool {
        self.peer.is_some()
    }
}

impl Selection {
    pub(crate) fn enrollment(&self) -> Option<Arc<ValidatedLinuxTestVmEnrollment>> {
        self.enrollment.clone()
    }

    pub(crate) fn authenticate(
        &self,
        credentials: Option<(u32, u32)>,
        principal: &str,
    ) -> anyhow::Result<IntakeBinding> {
        anyhow::ensure!(!self.stopped, "linux-test-intake-closed");
        let peer = if let Some(enrollment) = self.enrollment() {
            let (uid, gid) =
                credentials.ok_or_else(|| anyhow::anyhow!("linux-test-peer-rejected"))?;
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

    pub(crate) fn matches(&self, binding: &IntakeBinding) -> bool {
        !self.stopped
            && self.incarnation == binding.incarnation
            && match (&self.enrollment, &binding.peer) {
                (Some(enrollment), Some(peer)) => {
                    Arc::ptr_eq(enrollment, &peer.enrollment)
                        && enrollment.matches_peer(peer.uid, peer.gid, &peer.principal)
                }
                (None, None) => true,
                _ => false,
            }
    }

    #[cfg(test)]
    fn permits_public(&self, binding: &IntakeBinding) -> bool {
        binding.is_strict()
            && self.public_release == Some(binding.incarnation)
            && self.matches(binding)
    }
}

impl InstalledLinuxSelection {
    pub(crate) fn read(&self) -> watch::Ref<'_, Selection> {
        self.0.borrow()
    }

    /// Pin the UID enforced by the listener for all subsequent replacements.
    pub(crate) fn bind_client(&self, client: &str) -> anyhow::Result<()> {
        let uid: u32 = client.parse()?;
        anyhow::ensure!(uid.to_string() == client, "invalid installed client");
        let bound = self.0.send_if_modified(|state| {
            if state.stopped
                || state.bound_uid.is_some()
                || state
                    .enrollment
                    .as_ref()
                    .is_some_and(|enrollment| enrollment.uid() != uid)
            {
                return false;
            }
            state.bound_uid = Some(uid);
            true
        });
        anyhow::ensure!(bound, "invalid installed selection binding");
        Ok(())
    }

    pub(crate) fn replace(
        &self,
        enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    ) -> anyhow::Result<()> {
        let replaced = self.0.send_if_modified(|state| {
            let Some(incarnation) = state.incarnation.checked_add(1) else {
                return false;
            };
            if state.stopped
                || state
                    .bound_uid
                    .zip(enrollment.as_ref())
                    .is_some_and(|(uid, enrollment)| uid != enrollment.uid())
            {
                return false;
            }
            state.enrollment = enrollment;
            state.incarnation = incarnation;
            state.public_release = None;
            true
        });
        anyhow::ensure!(replaced, "installed selection replacement refused");
        Ok(())
    }

    pub(crate) fn close(&self) {
        self.0.send_if_modified(|state| {
            let changed = !state.stopped;
            state.stopped = true;
            state.public_release = None;
            changed
        });
    }

    pub(crate) async fn invalidated(&self, binding: &IntakeBinding) {
        let _ = self
            .0
            .subscribe()
            .wait_for(|state| !state.matches(binding))
            .await;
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
        let ordinary = slot.read().authenticate(None, "ordinary").unwrap();

        let enrollment = Arc::new(active_for_peer(UID, GID));
        slot.replace(Some(enrollment.clone())).unwrap();
        let selected = slot
            .read()
            .authenticate(Some((UID, GID)), PRINCIPAL)
            .unwrap();
        assert!(Arc::ptr_eq(
            &enrollment,
            &selected.peer.as_ref().unwrap().enrollment
        ));
        assert!(!slot.read().permits_public(&selected));
        // Simulate release publication by the future checked private route.
        slot.0
            .send_modify(|state| state.public_release = Some(state.incarnation));
        assert!(slot.read().permits_public(&selected));
        assert!(!slot.read().permits_public(&ordinary));

        assert!(
            slot.replace(Some(Arc::new(active_for_peer(UID + 1, GID))))
                .is_err()
        );
        assert!(slot.read().permits_public(&selected));
        slot.replace(Some(enrollment)).unwrap();
        slot.invalidated(&selected).await;
        assert!(!slot.read().permits_public(&selected));
        let current = slot
            .read()
            .authenticate(Some((UID, GID)), PRINCIPAL)
            .unwrap();
        assert!(!slot.read().permits_public(&current));
        slot.close();
        slot.invalidated(&current).await;
        assert!(slot.replace(None).is_err());
        assert!(
            slot.read()
                .authenticate(Some((UID, GID)), PRINCIPAL)
                .is_err()
        );
    }
}
