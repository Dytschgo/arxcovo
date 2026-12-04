use super::super::{Command, JoinCode, LogPos, Outcome};
use super::*;

fn wire(n: u8) -> Vec<u8> {
    let mut b = vec![n];
    for i in 1..=n {
        b.extend(u64::from(i).to_be_bytes());
        b.extend([i; 32]);
    }
    b
}

#[test]
fn canonical_bounds_and_order() {
    for n in 1..=16 {
        let b = wire(n);
        assert_eq!(BoundVoters::decode(&b).unwrap().encode(), b);
        for end in 0..b.len() {
            assert!(BoundVoters::decode(&b[..end]).is_err());
        }
        let mut suffix = b;
        suffix.push(0);
        assert!(BoundVoters::decode(&suffix).is_err());
    }
    for b in [wire(0), wire(17), vec![0; 642]] {
        assert!(BoundVoters::decode(&b).is_err());
    }
    for id in [0u64, 1] {
        let mut b = wire(2);
        b[41..49].copy_from_slice(&id.to_be_bytes());
        assert!(BoundVoters::decode(&b).is_err());
    }
    let mut b = wire(2);
    b[49..81].fill(1);
    assert!(BoundVoters::decode(&b).is_err());
    let mut b = wire(2);
    b[1..9].copy_from_slice(&3u64.to_be_bytes());
    assert!(BoundVoters::decode(&b).is_err());
}

#[test]
fn observation_excludes_addresses_and_learners() {
    let mut state = EnrollmentState::new([1; 16], NodeId::new(3).unwrap());
    state
        .members
        .insert(NodeId::new(1).unwrap(), KeyDigest([1; 32]));
    let membership =
        |configs| Membership::new(configs, [(1, "a".into()), (2, "b".into())].into()).unwrap();
    let m = membership(vec![[1].into()]);
    let a = BoundVoters::observe(&state, &m).unwrap().encode();
    let changed = Membership::new(vec![[1].into()], [(1, "changed".into())].into()).unwrap();
    assert_eq!(BoundVoters::observe(&state, &changed).unwrap().encode(), a);
    assert!(BoundVoters::observe(&state, &membership(vec![[1].into(), [1].into()])).is_err());
    assert!(BoundVoters::observe(&state, &membership(vec![[1, 2].into()])).is_err());
    let hash = BoundVoters::decode(&a).unwrap().anchor([1; 16]);
    state
        .members
        .insert(NodeId::new(1).unwrap(), KeyDigest([2; 32]));
    assert_ne!(
        BoundVoters::observe(&state, &m).unwrap().anchor([1; 16]),
        hash
    );
    assert_ne!(BoundVoters::decode(&a).unwrap().anchor([2; 16]), hash);
}

#[test]
fn anchor_query_refused_display_is_uniform() {
    let refused = AnchorQueryRefused;
    assert_eq!(refused.to_string(), "anchor query refused");
    assert_eq!(format!("{refused}"), "anchor query refused");
}

#[test]
fn pending_voters_enforces_max_time_ms_upper_boundary() {
    let cluster = [7; 16];
    let mut state = EnrollmentState::new(cluster, NodeId::new(2).unwrap());
    let membership = Membership::new(vec![[1].into()], [(1, "a".into())].into()).unwrap();
    state.founded = true;
    state
        .members
        .insert(NodeId::new(1).unwrap(), KeyDigest([3; 32]));
    let expected = BoundVoters::observe(&state, &membership).unwrap().encode();
    let anchor = BoundVoters::observe(&state, &membership)
        .unwrap()
        .anchor(cluster);
    let code = JoinCode::generate(cluster, [4; 32], anchor, |bytes| {
        bytes.fill(5);
        Ok::<_, ()>(())
    })
    .unwrap();
    assert!(matches!(
        state.apply(
            &Command::Mint {
                cluster,
                actor: [6; 16],
                request: [8; 16],
                code: code.code_id(),
                verifier: code.verifier(),
                proposed_at_ms: MAX_TIME_MS,
            },
            LogPos {
                term: 1,
                leader: 1,
                index: 0,
            },
            Some(&membership),
        ),
        Outcome::Minted { replay: false, .. }
    ));

    // At now_ms == MAX_TIME_MS (and down to MAX_TIME_MS - SKEW_MS), the code is still
    // well before expires_ms = MAX_TIME_MS + CODE_TTL_MS and must be observed cleanly.
    for valid_now in [MAX_TIME_MS - SKEW_MS, MAX_TIME_MS] {
        let before = state.clone();
        let observed = state
            .pending_voters(cluster, code.code_id(), valid_now, Some(&membership))
            .unwrap();
        assert_eq!(observed.encode(), expected);
        assert_eq!(state, before);
    }

    // Just below the skew floor or strictly above MAX_TIME_MS (even while still below
    // expires_ms - 2 * SKEW_MS) must be refused uniformly without mutating state.
    for invalid_now in [
        MAX_TIME_MS - SKEW_MS - 1,
        MAX_TIME_MS + 1,
        MAX_TIME_MS + 2,
        u64::MAX,
    ] {
        let before = state.clone();
        let Err(err) =
            state.pending_voters(cluster, code.code_id(), invalid_now, Some(&membership))
        else {
            panic!("expected refusal for now_ms={invalid_now}");
        };
        assert_eq!(err, AnchorQueryRefused);
        assert_eq!(err.to_string(), "anchor query refused");
        assert_eq!(state, before);
    }
}

#[test]
fn bound_voters_contains_requires_exact_node_and_key_pair() {
    let n1 = NodeId::new(1).unwrap();
    let n2 = NodeId::new(2).unwrap();
    let n3 = NodeId::new(3).unwrap();
    let k1 = KeyDigest([1; 32]);
    let k2 = KeyDigest([2; 32]);
    let k9 = KeyDigest([9; 32]);

    let mut state = EnrollmentState::new([1; 16], n3);
    state.members.insert(n1, k1);
    state.members.insert(n2, k2);
    let membership = Membership::new(
        vec![[1, 2].into()],
        [(1, "a".into()), (2, "b".into())].into(),
    )
    .unwrap();

    let observed = BoundVoters::observe(&state, &membership).unwrap();
    let decoded = BoundVoters::decode(&observed.encode()).unwrap();
    for voters in [&observed, &decoded] {
        assert!(voters.contains(n1, k1));
        assert!(voters.contains(n2, k2));
        // Swapped keys, unknown node with known key, known node with unknown key, and both unknown.
        assert!(!voters.contains(n1, k2));
        assert!(!voters.contains(n2, k1));
        assert!(!voters.contains(n3, k1));
        assert!(!voters.contains(n1, k9));
        assert!(!voters.contains(n3, k9));
    }
}

#[test]
fn observe_rejects_duplicate_keys_and_anchor_matches_domain_sha256() {
    let n1 = NodeId::new(1).unwrap();
    let n2 = NodeId::new(2).unwrap();
    let n3 = NodeId::new(3).unwrap();
    let dup = KeyDigest([0xAA; 32]);
    let other = KeyDigest([0xBB; 32]);

    let mut state = EnrollmentState::new([0x11; 16], n3);
    state.members.insert(n1, dup);
    state.members.insert(n2, dup);
    let membership = Membership::new(
        vec![[1, 2].into()],
        [(1, "a".into()), (2, "b".into())].into(),
    )
    .unwrap();
    assert!(matches!(
        BoundVoters::observe(&state, &membership),
        Err(Reject::AnchorChanged)
    ));

    // Distinct keys succeed and anchor matches direct domain-separated SHA-256.
    state.members.insert(n2, other);
    let voters = BoundVoters::observe(&state, &membership).unwrap();
    let cluster = [0x42; 16];
    let expected: [u8; 32] = Sha256::new()
        .chain_update(b"arxcovo/join/anchor/v1")
        .chain_update(cluster)
        .chain_update([2u8])
        .chain_update(1u64.to_be_bytes())
        .chain_update(dup.as_bytes())
        .chain_update(2u64.to_be_bytes())
        .chain_update(other.as_bytes())
        .finalize()
        .into();
    assert_eq!(voters.anchor(cluster).as_bytes(), &expected);
}
