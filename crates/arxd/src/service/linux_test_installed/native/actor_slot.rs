//! The pre-route actor proxy is inert and binds exactly once during P2.
#![forbid(unsafe_code)]

use crate::{
    service::linux_test_installed::protocol::{Scope, Verb},
    vm::linux_installed::{ActorRpc, JournalServer},
};
use anyhow::{Result, anyhow};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Default)]
pub(super) struct ActorSlot(Mutex<Option<Arc<dyn ActorRpc>>>);

impl ActorSlot {
    /// Hold the slot closed through the final journal commit. A refused commit leaves
    /// it empty, and a bound actor can never be replaced, even after it fails.
    pub(super) fn bind_after<G>(
        &self,
        actor: Arc<dyn ActorRpc>,
        commit: impl FnOnce() -> Result<G>,
        finish: impl FnOnce(),
    ) -> Result<()> {
        let mut held = self.0.lock().map_err(|_| anyhow!("actor slot lock"))?;
        anyhow::ensure!(held.is_none(), "actor route already bound");
        let publication = commit()?;
        *held = Some(actor);
        finish();
        drop(held);
        drop(publication);
        Ok(())
    }

    #[cfg(test)]
    fn bind(&self, actor: Arc<dyn ActorRpc>) -> Result<()> {
        self.bind_after(actor, || Ok(()), || {})
    }

    #[cfg(test)]
    pub(super) fn is_bound(&self) -> bool {
        self.0.try_lock().unwrap().is_some()
    }

    fn actor(&self) -> Result<Arc<dyn ActorRpc>> {
        self.0
            .lock()
            .map_err(|_| anyhow!("actor slot lock"))?
            .clone()
            .ok_or_else(|| anyhow!("GateClosed"))
    }
}

impl ActorRpc for ActorSlot {
    fn call(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)> {
        self.actor()?.call(verb, scope, body, timeout, journal)
    }

    fn control(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<(Verb, Vec<u8>)> {
        self.actor()?.control(verb, scope, body, timeout)
    }

    fn alive(&self) -> bool {
        self.actor().is_ok_and(|actor| actor.alive())
    }

    fn peer(&self) -> Option<([u8; 16], u64)> {
        self.actor().ok()?.peer()
    }

    fn lost(&self) -> bool {
        self.actor().ok().is_none_or(|actor| actor.lost())
    }

    fn contain_loss(&self) -> Result<()> {
        self.actor()?.contain_loss()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Actor(AtomicBool);

    impl ActorRpc for Actor {
        fn call(
            &self,
            verb: Verb,
            _: Scope,
            body: Vec<u8>,
            _: Duration,
            _: Option<&dyn JournalServer>,
        ) -> Result<(Verb, Vec<u8>)> {
            Ok((verb, body))
        }

        fn control(
            &self,
            verb: Verb,
            _: Scope,
            body: Vec<u8>,
            _: Duration,
        ) -> Result<(Verb, Vec<u8>)> {
            Ok((verb, body))
        }

        fn alive(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn both_lanes_refuse_before_bind_and_a_failed_actor_cannot_be_replaced() {
        let slot = ActorSlot::default();
        let timeout = Duration::from_secs(1);
        let scope = Scope::default();
        assert!(!slot.alive() && !slot.is_bound());
        assert_eq!(
            slot.call(Verb::Status, scope, vec![], timeout, None)
                .unwrap_err()
                .to_string(),
            "GateClosed"
        );
        assert_eq!(
            slot.control(Verb::Status, scope, vec![], timeout)
                .unwrap_err()
                .to_string(),
            "GateClosed"
        );
        let actor = Arc::new(Actor(AtomicBool::new(true)));
        slot.bind(actor.clone()).unwrap();
        assert_eq!(
            slot.call(Verb::Status, scope, vec![1], timeout, None)
                .unwrap()
                .1,
            [1]
        );
        assert_eq!(
            slot.control(Verb::Status, scope, vec![2], timeout)
                .unwrap()
                .1,
            [2]
        );
        assert!(slot.alive() && slot.is_bound());
        actor.0.store(false, Ordering::SeqCst);
        assert!(slot.bind(Arc::new(Actor(AtomicBool::new(true)))).is_err());
        assert!(!slot.alive());
    }
}
