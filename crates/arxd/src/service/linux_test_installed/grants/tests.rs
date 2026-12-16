#![forbid(unsafe_code)]
use super::*;
use std::sync::Arc;

const NOW: u64 = 1_000_000;
fn request(kind: GrantKind) -> GrantRequest {
    GrantRequest {
        boot: [1; 16],
        operation: [2; 16],
        kind,
        activation_digest: [3; 32],
        by_mono_ms: NOW + 60_000,
        receipts_expire_mono_ms: NOW + 600_000,
    }
}

#[test]
fn issue_caps_deadline_at_lease_operation_and_receipt_expiry() {
    let reg = GrantRegistry::new(7).unwrap();
    let g = reg.issue(request(GrantKind::Start), NOW).unwrap();
    assert_eq!(g.deadline_mono_ms(), NOW + LEASE_MS);
    let mut short = request(GrantKind::Stop);
    short.by_mono_ms = NOW + 500;
    assert_eq!(reg.issue(short, NOW).unwrap().deadline_mono_ms(), NOW + 500);
    short.receipts_expire_mono_ms = NOW + 100;
    assert_eq!(reg.issue(short, NOW).unwrap().deadline_mono_ms(), NOW + 100);
    short.receipts_expire_mono_ms = NOW;
    assert!(reg.issue(short, NOW).is_none(), "equality is expired");
    for bad in [
        GrantRequest {
            boot: [0; 16],
            ..request(GrantKind::Clone)
        },
        GrantRequest {
            operation: [0; 16],
            ..request(GrantKind::Clone)
        },
        GrantRequest {
            activation_digest: [0; 32],
            ..request(GrantKind::Clone)
        },
    ] {
        assert!(reg.issue(bad, NOW).is_none());
    }
    let wire = g.wire();
    assert_eq!((&wire[..4], wire[52]), (&MAGIC[..], GrantKind::Start as u8));
    assert_eq!(wire[4..20], g.grant_id());
    assert_eq!(wire[93..101], (NOW + LEASE_MS).to_le_bytes());
    assert!(GrantRegistry::new(0).is_none());
}

#[test]
fn grant_lease_expires_without_actor_contact() {
    let reg = GrantRegistry::new(1).unwrap();
    let g = reg.issue(request(GrantKind::Clone), NOW).unwrap();
    assert_eq!(
        reg.live_ids(),
        vec![g.grant_id()],
        "the heartbeat renews it"
    );
    assert!(reg.admits(&g, NOW + LEASE_MS - 1));
    assert!(!reg.admits(&g, NOW + LEASE_MS));
    // A heartbeat inside the lease extends it, never past the cap.
    let renewed = reg.renew(g.grant_id(), NOW + 1_500).unwrap();
    assert_eq!(renewed.deadline_mono_ms(), NOW + 1_500 + LEASE_MS);
    // Silence: no renewal and no revoke still retires it.
    assert_eq!(reg.expire(NOW + 1_499 + LEASE_MS), 0);
    assert_eq!(reg.expire(NOW + 1_500 + LEASE_MS), 1);
    assert!(reg.renew(g.grant_id(), NOW + 1_600).is_none());
    assert!(
        reg.live_ids().is_empty(),
        "a lapsed grant is never renewed again"
    );
    assert!(!reg.admits(&g, NOW));
    let mut capped = request(GrantKind::Stop);
    capped.by_mono_ms = NOW + 2_500;
    let c = reg.issue(capped, NOW).unwrap();
    assert_eq!(
        reg.renew(c.grant_id(), NOW + 1_900)
            .unwrap()
            .deadline_mono_ms(),
        NOW + 2_500
    );
    assert!(reg.renew(c.grant_id(), NOW + 2_500).is_none());
}

#[test]
fn effect_after_close_is_reported_uncertain_and_charged() {
    let reg = GrantRegistry::new(9).unwrap();
    let a = reg.issue(request(GrantKind::Start), NOW).unwrap();
    let b = reg.issue(request(GrantKind::Stop), NOW).unwrap();
    reg.close();
    assert!(reg.issue(request(GrantKind::Clone), NOW).is_none());
    assert!(reg.renew(a.grant_id(), NOW + 10).is_none());
    assert!(!reg.admits(&a, NOW + 10));
    assert_eq!(reg.take_revoke(), Some(9));
    assert_eq!(reg.take_revoke(), None);
    // A possible write between service close and actor revoke stays charged.
    let ack = RevokeAck {
        epoch: 9,
        effects: vec![
            (a.grant_id(), EffectReport::Delivered),
            (b.grant_id(), EffectReport::Uncertain),
        ],
    };
    assert_eq!(
        reg.accept_ack(&ack),
        RevokeOutcome::Unconfirmed {
            charged: vec![b.grant_id()]
        }
    );
    // A later all-delivered ACK cannot erase the retained uncertain charge.
    let only_a = RevokeAck {
        epoch: 9,
        effects: vec![(a.grant_id(), EffectReport::Delivered)],
    };
    assert!(matches!(
        reg.accept_ack(&only_a),
        RevokeOutcome::Unconfirmed { charged } if charged == vec![b.grant_id()]
    ));
}

#[test]
fn revoked_only_after_matching_complete_ack() {
    let reg = GrantRegistry::new(4).unwrap();
    let a = reg.issue(request(GrantKind::Start), NOW).unwrap();
    let ack = |epoch| RevokeAck {
        epoch,
        effects: vec![(a.grant_id(), EffectReport::Delivered)],
    };
    // Before close, or for another epoch, an ACK confirms nothing.
    assert!(matches!(
        reg.accept_ack(&ack(4)),
        RevokeOutcome::Unconfirmed { .. }
    ));
    reg.close();
    assert!(matches!(
        reg.accept_ack(&ack(3)),
        RevokeOutcome::Unconfirmed { .. }
    ));
    let forged = RevokeAck {
        epoch: 4,
        effects: vec![([0xee; 16], EffectReport::Delivered)],
    };
    assert!(matches!(
        reg.accept_ack(&forged),
        RevokeOutcome::Unconfirmed { charged } if charged == vec![[0xee; 16]]
    ));
    let fresh = GrantRegistry::new(4).unwrap();
    let g = fresh.issue(request(GrantKind::Start), NOW).unwrap();
    fresh.close();
    let done = RevokeAck {
        epoch: 4,
        effects: vec![(g.grant_id(), EffectReport::Delivered)],
    };
    assert_eq!(fresh.accept_ack(&done), RevokeOutcome::Revoked);
    assert!(!fresh.admits(&g, NOW));
}

#[test]
fn close_queues_revoke_exactly_once_under_racing_closers() {
    let reg = std::sync::Arc::new(GrantRegistry::new(5).unwrap());
    let closers: Vec<_> = (0..8)
        .map(|_| {
            let reg = reg.clone();
            std::thread::spawn(move || reg.close())
        })
        .collect();
    for closer in closers {
        closer.join().unwrap();
    }
    assert_eq!(reg.take_revoke(), Some(5));
    // A later close (clock latch after shutdown) never re-queues the taken revoke.
    reg.close();
    assert_eq!(reg.take_revoke(), None);
}

#[test]
fn admits_only_the_exact_registered_grant() {
    let (a, b) = (
        GrantRegistry::new(2).unwrap(),
        GrantRegistry::new(3).unwrap(),
    );
    let ga = a.issue(request(GrantKind::Clone), NOW).unwrap();
    let gb = b.issue(request(GrantKind::Clone), NOW).unwrap();
    assert!(a.admits(&ga, NOW) && b.admits(&gb, NOW));
    // Another epoch's grant (even one sharing every requested field) admits nothing here.
    assert!(!a.admits(&gb, NOW) && !b.admits(&ga, NOW));
    assert_eq!(a.expire(NOW + LEASE_MS), 1);
    assert!(!a.admits(&ga, NOW));
}

#[test]
fn retire_activation_revokes_held_tokens_of_that_epoch_only() {
    let reg = GrantRegistry::new(6).unwrap();
    let a = reg.issue(request(GrantKind::Clone), NOW).unwrap();
    let mut other = request(GrantKind::Clone);
    other.activation_digest = [9; 32];
    let b = reg.issue(other, NOW).unwrap();
    assert_eq!(reg.retire_activation([3; 32]), 1);
    assert!(!reg.admits(&a, NOW) && reg.admits(&b, NOW));
}

#[test]
fn armed_mint_issues_one_guest_grant_only_inside_its_transfer() {
    assert_eq!(GrantKind::guest(2), Some(GrantKind::Start));
    assert_eq!(GrantKind::guest(3), Some(GrantKind::Stop));
    assert_eq!(
        GrantKind::guest(1),
        None,
        "clone grants never cross to the actor"
    );
    // Outside an armed transfer nothing issues.
    assert!(issue_armed([4; 16], GrantKind::Start, NOW + 60_000).is_none());
    let reg = Arc::new(GrantRegistry::new(9).unwrap());
    let mint = Mint {
        registry: Arc::clone(&reg),
        activation_digest: [3; 32],
        receipts_expire_mono_ms: NOW + 600_000,
        now_mono_ms: NOW,
    };
    {
        ARMED.with(|slot| *slot.borrow_mut() = Some(mint));
        let _disarm = Disarm;
        let g = issue_armed([4; 16], GrantKind::Start, NOW + 60_000).unwrap();
        assert!(reg.admits(&g, NOW));
        assert_eq!(g.deadline_mono_ms(), NOW + LEASE_MS);
        // The mint is spent once.
        assert!(issue_armed([4; 16], GrantKind::Stop, NOW + 60_000).is_none());
        let other = Mint {
            registry: Arc::clone(&reg),
            activation_digest: [3; 32],
            receipts_expire_mono_ms: NOW + 600_000,
            now_mono_ms: NOW,
        };
        ARMED.with(|slot| *slot.borrow_mut() = Some(other));
    }
    // Disarm cleared the unspent mint at the end of the transfer.
    assert!(issue_armed([4; 16], GrantKind::Stop, NOW + 60_000).is_none());
    // A closed registry refuses even an armed mint.
    reg.close();
    ARMED.with(|slot| {
        *slot.borrow_mut() = Some(Mint {
            registry: Arc::clone(&reg),
            activation_digest: [3; 32],
            receipts_expire_mono_ms: NOW + 600_000,
            now_mono_ms: NOW,
        });
    });
    let _disarm = Disarm;
    assert!(issue_armed([4; 16], GrantKind::Start, NOW + 60_000).is_none());
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[test]
fn nested_guest_requires_the_current_activation_and_registered_boot() {
    let reg = GrantRegistry::new(7).unwrap();
    let mut req = request(GrantKind::Start);
    req.operation = req.boot;
    let grant = reg.issue(req, NOW).unwrap();
    let wire = grant.wire();
    let check =
        |token: &[u8], now| reg.guest_admitted(req.boot, 2, token, req.activation_digest, now);
    assert!(check(&wire, NOW));
    assert!(!check(&wire[..93], NOW));
    assert!(!check(&wire, grant.deadline_mono_ms()));
    assert!(!reg.guest_admitted(req.boot, 3, &wire, req.activation_digest, NOW));
    assert!(!reg.guest_admitted([1; 16], 2, &wire, [4; 32], NOW));
    let mut other = wire;
    other[20] ^= 1;
    assert!(!check(&other, NOW));
    let mut future = wire;
    future[93..].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(!check(&future, NOW));
    reg.close();
    assert!(!check(&wire, NOW));
}
