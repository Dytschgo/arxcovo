//! The armed one-shot grant mint (alignment §4.5): the installed delivery fence arms one mint
//! from its held `ReleaseCommitGuard` for exactly the duration of one synchronous transfer on
//! one thread; [`issue_armed`] spends it once. The thread-local is disarmed on every exit,
//! including unwinding, so a mint never outlives the guard that armed it.
#![forbid(unsafe_code)]

use super::{
    super::release::ReleaseCommitGuard, EffectGrant, GrantKind, GrantRegistry, GrantRequest,
};
use std::{cell::RefCell, sync::Arc};

/// One-shot issuing capability derived from a held release guard (see [`armed`]).
pub(super) struct Mint {
    pub(super) registry: Arc<GrantRegistry>,
    pub(super) activation_digest: [u8; 32],
    pub(super) receipts_expire_mono_ms: u64,
    pub(super) now_mono_ms: u64,
}

thread_local! {
    pub(super) static ARMED: RefCell<Option<Mint>> = const { RefCell::new(None) };
}

/// Disarms on every exit, including unwinding, so a mint never outlives its transfer.
pub(super) struct Disarm;

impl Drop for Disarm {
    fn drop(&mut self) {
        ARMED.with(|slot| slot.borrow_mut().take());
    }
}

/// Runs `transfer` with one grant mint armed from `held` on this thread. The guard stays
/// borrowed (and therefore held) for the whole call.
pub(in crate::service::linux_test_installed) fn armed<R>(
    held: &ReleaseCommitGuard<'_>,
    registry: &Arc<GrantRegistry>,
    now_mono_ms: u64,
    transfer: impl FnOnce() -> R,
) -> R {
    let mint = Mint {
        registry: Arc::clone(registry),
        activation_digest: held.proof.activation_digest,
        receipts_expire_mono_ms: held.receipts_expire_mono_ms(u64::MAX),
        now_mono_ms,
    };
    ARMED.with(|slot| *slot.borrow_mut() = Some(mint));
    let _disarm = Disarm;
    transfer()
}

/// Spends the armed mint of the current transfer for one guest grant bound to `boot` (also
/// its operation), or refuses when no transfer is armed on this thread.
pub(crate) fn issue_armed(boot: [u8; 16], kind: GrantKind, by_mono_ms: u64) -> Option<EffectGrant> {
    let mint = ARMED.with(|slot| slot.borrow_mut().take())?;
    mint.registry.issue(
        GrantRequest {
            boot,
            operation: boot,
            kind,
            activation_digest: mint.activation_digest,
            by_mono_ms,
            receipts_expire_mono_ms: mint.receipts_expire_mono_ms,
        },
        mint.now_mono_ms,
    )
}
