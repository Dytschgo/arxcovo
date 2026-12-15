//! The pre-route actor proxy is inert and binds exactly once during P2.
#![forbid(unsafe_code)]

use crate::{
    service::linux_test_installed::protocol::{Scope, Verb},
    vm::linux_installed::{ActorRpc, JournalServer},
};
use anyhow::{Result, anyhow};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

#[derive(Default)]
pub(super) struct ActorSlot(OnceLock<Arc<dyn ActorRpc>>);

impl ActorSlot {
    pub(super) fn bind(&self, actor: Arc<dyn ActorRpc>) -> Result<()> {
        self.0
            .set(actor)
            .map_err(|_| anyhow!("actor route already bound"))
    }

    /// Whether an actor was ever bound (a refused join leaves its closed session here).
    pub(super) fn is_bound(&self) -> bool {
        self.0.get().is_some()
    }

    fn actor(&self) -> Result<&dyn ActorRpc> {
        self.0
            .get()
            .map(Arc::as_ref)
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
        self.0.get().is_some_and(|actor| actor.alive())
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
