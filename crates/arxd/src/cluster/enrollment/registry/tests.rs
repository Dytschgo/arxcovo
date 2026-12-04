use super::super::{Command, JoinCode, LogPos};
use super::*;
use crate::cluster::membership::Membership;
use std::cell::Cell;

const CLUSTER: ClusterId = [0x11; 16];
const OTHER_CLUSTER: ClusterId = [0x22; 16];

fn node(id: u64) -> NodeId {
    NodeId::new(id).unwrap()
}

fn key(tag: u8) -> KeyDigest {
    KeyDigest::of_spki(&[0x30, tag]).unwrap()
}

fn pos(index: u64) -> LogPos {
    LogPos {
        term: 1,
        leader: 1,
        index,
    }
}

fn found_cmd(pairs: Vec<(NodeId, KeyDigest)>, proposed_at_ms: u64) -> Command {
    Command::Found {
        cluster: CLUSTER,
        members: FoundMembers::new(pairs).unwrap(),
        proposed_at_ms,
    }
}

#[test]
fn founded_and_next_node_id_track_lifecycle_without_mutation() {
    let mut state = EnrollmentState::new(CLUSTER, node(5));
    let before = state.clone();
    assert!(!state.founded());
    assert_eq!(state.next_node_id(), node(5));
    assert_eq!(state, before);

    // Rejected founding leaves founded() == false and next_node_id() unchanged.
    assert_eq!(
        state.apply(&found_cmd(vec![], 10), pos(1), None),
        Outcome::Rejected(Reject::BadFounders)
    );
    assert!(!state.founded());
    assert_eq!(state.next_node_id(), node(5));

    // Valid founding flips founded() to true without advancing next_node_id().
    assert_eq!(
        state.apply(
            &found_cmd(vec![(node(1), key(1)), (node(3), key(3))], 20),
            pos(2),
            None
        ),
        Outcome::Founded { replay: false }
    );
    let after_found = state.clone();
    assert!(state.founded());
    assert_eq!(state.next_node_id(), node(5));
    assert_eq!(state, after_found);

    // Enrolling a new member advances next_node_id() while keeping founded() true.
    let membership = Membership::new(
        vec![[1, 3].into()],
        [(1, "n1".into()), (3, "n3".into())].into(),
    )
    .unwrap();
    let anchor = state.voter_anchor(&membership).unwrap();
    let code = JoinCode::generate(CLUSTER, [0x44; 32], anchor, |bytes| {
        bytes.fill(7);
        Ok::<_, ()>(())
    })
    .unwrap();
    let mint = Command::Mint {
        cluster: CLUSTER,
        actor: [0x55; 16],
        request: [0x66; 16],
        code: code.code_id(),
        verifier: code.verifier(),
        proposed_at_ms: 30,
    };
    assert!(matches!(
        state.apply(&mint, pos(3), Some(&membership)),
        Outcome::Minted { replay: false, .. }
    ));
    let redeem = Command::redeem(
        CLUSTER,
        [0x77; 16],
        code.code_id(),
        &code.proof(),
        key(5),
        anchor,
        30,
    );
    assert!(matches!(
        state.apply(&redeem, pos(4), Some(&membership)),
        Outcome::Enrolled(_)
    ));
    assert!(state.founded());
    assert_eq!(state.next_node_id(), node(6));
}

#[test]
fn bound_key_and_authorize_peer_enforce_cluster_member_and_key_precedence() {
    let mut state = EnrollmentState::new(CLUSTER, node(10));
    assert_eq!(
        state.bound_key(OTHER_CLUSTER, node(1)),
        Err(PeerRefusal::WrongCluster)
    );
    assert_eq!(
        state.bound_key(CLUSTER, node(1)),
        Err(PeerRefusal::NotMember)
    );

    assert_eq!(
        state.apply(
            &found_cmd(vec![(node(1), key(11)), (node(2), key(22))], 100),
            pos(1),
            None
        ),
        Outcome::Founded { replay: false }
    );
    let snapshot = state.clone();

    // Exact active member bindings succeed and return the exact stored KeyDigest.
    assert_eq!(state.bound_key(CLUSTER, node(1)), Ok(key(11)));
    assert_eq!(state.bound_key(CLUSTER, node(2)), Ok(key(22)));
    assert_eq!(state.authorize_peer(CLUSTER, node(1), key(11)), Ok(()));
    assert_eq!(state.authorize_peer(CLUSTER, node(2), key(22)), Ok(()));

    // Wrong cluster takes precedence over both active members and missing nodes.
    assert_eq!(
        state.bound_key(OTHER_CLUSTER, node(1)),
        Err(PeerRefusal::WrongCluster)
    );
    assert_eq!(
        state.bound_key(OTHER_CLUSTER, node(9)),
        Err(PeerRefusal::WrongCluster)
    );
    assert_eq!(
        state.authorize_peer(OTHER_CLUSTER, node(1), key(11)),
        Err(PeerRefusal::WrongCluster)
    );
    assert_eq!(
        state.authorize_peer(OTHER_CLUSTER, node(1), key(99)),
        Err(PeerRefusal::WrongCluster)
    );
    assert_eq!(
        state.authorize_peer(OTHER_CLUSTER, node(9), key(99)),
        Err(PeerRefusal::WrongCluster)
    );

    // Same cluster with missing node or mismatched key is refused distinctly.
    assert_eq!(
        state.bound_key(CLUSTER, node(9)),
        Err(PeerRefusal::NotMember)
    );
    assert_eq!(
        state.authorize_peer(CLUSTER, node(9), key(11)),
        Err(PeerRefusal::NotMember)
    );
    assert_eq!(
        state.authorize_peer(CLUSTER, node(1), key(22)),
        Err(PeerRefusal::KeyMismatch)
    );
    assert_eq!(state, snapshot);

    // Removing a member immediately revokes both bound_key and authorize_peer.
    assert_eq!(
        state.apply(
            &Command::Remove {
                cluster: CLUSTER,
                node: node(2),
                proposed_at_ms: 100,
            },
            pos(2),
            None
        ),
        Outcome::Removed { replay: false }
    );
    assert_eq!(
        state.bound_key(CLUSTER, node(2)),
        Err(PeerRefusal::NotMember)
    );
    assert_eq!(
        state.authorize_peer(CLUSTER, node(2), key(22)),
        Err(PeerRefusal::NotMember)
    );
    assert_eq!(state.bound_key(CLUSTER, node(1)), Ok(key(11)));
}

#[test]
fn found_members_wire_limit_preserves_exact_pairs_and_stops_at_65th_pull() {
    let exact: Vec<(NodeId, KeyDigest)> =
        (1u8..=64).map(|i| (node(u64::from(i)), key(i))).collect();
    let bounded = FoundMembers::new(exact.clone()).unwrap();
    assert_eq!(bounded.as_slice(), exact.as_slice());

    let pulls = Cell::new(0usize);
    let over = FoundMembers::new((1u8..=65).map(|i| {
        pulls.set(pulls.get() + 1);
        (node(u64::from(i)), key(i))
    }));
    assert_eq!(over, Err(FoundTooLarge));
    assert_eq!(pulls.get(), MAX_FOUND_WIRE + 1);
}

#[test]
fn found_and_remove_enforce_strict_bounds_non_adjacent_duplicates_and_partial_replays() {
    let mut state = EnrollmentState::new(CLUSTER, node(10));

    // Strictly greater than next_node_id (not merely equal) and non-adjacent duplicate keys.
    for bad in [
        vec![(node(11), key(1))],
        vec![(node(1), key(1)), (node(11), key(2))],
        vec![(node(1), key(1)), (node(2), key(2)), (node(3), key(1))],
        vec![(node(1), key(1)), (node(3), key(3)), (node(2), key(2))],
    ] {
        let before = state.clone();
        assert_eq!(
            state.apply(&found_cmd(bad, 0), pos(1), None),
            Outcome::Rejected(Reject::BadFounders)
        );
        assert_eq!(state, before);
        assert!(!state.founded());
    }

    assert_eq!(
        state.apply(
            &found_cmd(vec![(node(1), key(1)), (node(2), key(2))], 10),
            pos(2),
            None
        ),
        Outcome::Founded { replay: false }
    );
    assert_eq!(
        state.apply(
            &found_cmd(vec![(node(1), key(1)), (node(2), key(2))], 10),
            pos(3),
            None
        ),
        Outcome::Founded { replay: true }
    );
    // Partial mismatch or absent node on replay is rejected as AlreadyFounded.
    for mismatch in [
        vec![(node(1), key(1)), (node(2), key(99))],
        vec![(node(1), key(1)), (node(3), key(3))],
        vec![(node(3), key(3))],
    ] {
        let before = state.clone();
        assert_eq!(
            state.apply(&found_cmd(mismatch, 10), pos(4), None),
            Outcome::Rejected(Reject::AlreadyFounded)
        );
        assert_eq!(state, before);
    }

    // Remove rejects nodes strictly greater than next_node_id as UnknownNode,
    // replays absent nodes below next_node_id, and refuses removing the last member.
    for unknown in [node(10), node(11), node(u64::MAX)] {
        let before = state.clone();
        assert_eq!(
            state.apply(
                &Command::Remove {
                    cluster: CLUSTER,
                    node: unknown,
                    proposed_at_ms: 10,
                },
                pos(5),
                None
            ),
            Outcome::Rejected(Reject::UnknownNode)
        );
        assert_eq!(state, before);
    }
    assert_eq!(
        state.apply(
            &Command::Remove {
                cluster: CLUSTER,
                node: node(5),
                proposed_at_ms: 10,
            },
            pos(6),
            None
        ),
        Outcome::Removed { replay: true }
    );
    assert_eq!(
        state.apply(
            &Command::Remove {
                cluster: CLUSTER,
                node: node(2),
                proposed_at_ms: 10,
            },
            pos(7),
            None
        ),
        Outcome::Removed { replay: false }
    );
    let before_last = state.clone();
    assert_eq!(
        state.apply(
            &Command::Remove {
                cluster: CLUSTER,
                node: node(1),
                proposed_at_ms: 10,
            },
            pos(8),
            None
        ),
        Outcome::Rejected(Reject::LastMember)
    );
    assert_eq!(state, before_last);
}
