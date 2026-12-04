use super::*;

const CLUSTER: ClusterId = [0x5a; 16];

fn node(id: u64) -> NodeId {
    NodeId::new(id).unwrap()
}

fn key(tag: u8) -> KeyDigest {
    KeyDigest([tag; 32])
}

fn code_id(tag: u8) -> CodeId {
    let mut id = [0u8; 16];
    id[15] = tag;
    id
}

fn verifier(tag: u8) -> CodeVerifier {
    CodeVerifier::from_bytes([tag; 32])
}

fn pending_record(tag: u8, expires_ms: u64) -> CodeRecord {
    CodeRecord {
        actor: [0xa0; 16],
        request: [tag; 16],
        verifier: verifier(tag),
        expires_ms,
        consumed: None,
    }
}

fn consumed_record(
    tag: u8,
    expires_ms: u64,
    consumed_node: NodeId,
    consumed_key: KeyDigest,
    origin: LogPos,
    original_applied_ms: u64,
) -> CodeRecord {
    CodeRecord {
        actor: [0xb0; 16],
        request: [tag; 16],
        verifier: verifier(tag),
        expires_ms,
        consumed: Some(Consumption {
            request: [tag.wrapping_add(1); 16],
            key: consumed_key,
            node: consumed_node,
            anchor: JoinAnchor([tag.wrapping_add(2); 32]),
            origin,
            original_applied_ms,
        }),
    }
}

fn founded_state(next_id: u64, committed_ms: u64, members: &[(u64, u8)]) -> EnrollmentState {
    let mut state = EnrollmentState::new(CLUSTER, node(next_id));
    state.founded = true;
    state.committed_ms = committed_ms;
    for &(id, tag) in members {
        state.members.insert(node(id), key(tag));
    }
    state
}

fn encode_state(state: &EnrollmentState) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode(state, &mut bytes);
    bytes
}

fn round_trip_state(state: &EnrollmentState) -> EnrollmentState {
    let bytes = encode_state(state);
    assert!(!bytes.is_empty());
    let mut reader = Reader(&bytes);
    let decoded = decode(&mut reader).unwrap();
    assert!(reader.0.is_empty());
    assert_eq!(decoded, *state);
    decoded
}

fn write_raw_record(buf: &mut Vec<u8>, id: CodeId, record: &CodeRecord) {
    buf.extend(id);
    buf.extend(record.actor);
    buf.extend(record.request);
    buf.extend(record.verifier.bytes());
    buf.extend(record.expires_ms.to_be_bytes());
    buf.push(u8::from(record.consumed.is_some()));
    if let Some(consumed) = &record.consumed {
        buf.extend(consumed.request);
        buf.extend(consumed.key.0);
        buf.extend(consumed.node.get().to_be_bytes());
        buf.extend(consumed.anchor.0);
        super::super::super::state_store::put_pos(buf, consumed.origin);
        buf.extend(consumed.original_applied_ms.to_be_bytes());
    }
}

fn raw_state_wire(
    cluster_id: ClusterId,
    next_node_id: u64,
    committed_ms: u64,
    records: &[(CodeId, CodeRecord)],
    founded: bool,
    members: &[(u64, KeyDigest)],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend(cluster_id);
    buf.extend(next_node_id.to_be_bytes());
    buf.extend(committed_ms.to_be_bytes());
    buf.extend(u16::try_from(records.len()).unwrap().to_be_bytes());
    for (id, record) in records {
        write_raw_record(&mut buf, *id, record);
    }
    buf.push(u8::from(founded));
    buf.push(u8::try_from(members.len()).unwrap());
    for &(id, member_key) in members {
        buf.extend(id.to_be_bytes());
        buf.extend(member_key.0);
    }
    buf
}

#[test]
fn reader_reads_exact_slices_integers_and_flags_and_rejects_short_or_invalid_bytes() {
    let mut reader = Reader(&[0xab, 0xcd, 0xef]);
    assert_eq!(reader.bytes(2), Ok(&[0xab, 0xcd][..]));
    assert_eq!(reader.bytes(1), Ok(&[0xef][..]));
    assert_eq!(reader.bytes(0), Ok(&[][..]));
    assert_eq!(reader.bytes(1), Err(StoreError::Corrupt));

    let mut arr_reader = Reader(&[2, 3, 4, 5, 6]);
    assert_eq!(arr_reader.array::<4>(), Ok([2, 3, 4, 5]));
    assert_eq!(arr_reader.array::<2>(), Err(StoreError::Corrupt));

    let value_u64 = 0x0102_0304_0506_0708_u64;
    let mut u64_reader = Reader(&value_u64.to_be_bytes());
    assert_eq!(u64_reader.u64(), Ok(value_u64));
    assert_eq!(Reader(&[1; 7]).u64(), Err(StoreError::Corrupt));

    let value_u16 = 0x1234_u16;
    let mut u16_reader = Reader(&value_u16.to_be_bytes());
    assert_eq!(u16_reader.u16(), Ok(value_u16));
    assert_eq!(Reader(&[1]).u16(), Err(StoreError::Corrupt));

    let mut flag_reader = Reader(&[0, 1, 2, 255]);
    assert_eq!(flag_reader.flag(), Ok(false));
    assert_eq!(flag_reader.flag(), Ok(true));
    assert_eq!(flag_reader.flag(), Err(StoreError::Corrupt));
    assert_eq!(flag_reader.flag(), Err(StoreError::Corrupt));
    assert_eq!(flag_reader.flag(), Err(StoreError::Corrupt));

    let state = EnrollmentState::new(CLUSTER, node(5));
    assert_eq!(cluster(&state), CLUSTER);
}

#[test]
fn state_encode_decode_round_trips_and_enforces_time_and_record_count_bounds() {
    let unfounded = EnrollmentState::new(CLUSTER, node(5));
    round_trip_state(&unfounded);

    let at_max_time = founded_state(5, MAX_TIME_MS, &[(1, 1)]);
    round_trip_state(&at_max_time);

    let past_max_time = raw_state_wire(CLUSTER, 5, MAX_TIME_MS + 1, &[], true, &[(1, key(1))]);
    assert_eq!(
        decode(&mut Reader(&past_max_time)),
        Err(StoreError::Corrupt)
    );

    let zero_next_node = raw_state_wire(CLUSTER, 0, 0, &[], false, &[]);
    assert_eq!(
        decode(&mut Reader(&zero_next_node)),
        Err(StoreError::Corrupt)
    );

    let mut one_record = founded_state(5, 0, &[(1, 1)]);
    one_record
        .records
        .insert(code_id(1), pending_record(1, CODE_TTL_MS));
    round_trip_state(&one_record);

    // 55 expired-but-retained records fit the 16,384-byte bound (4866 + 55 * 209 = 16361).
    let mut max_fitting = founded_state(5, CODE_TTL_MS, &[(1, 1)]);
    for tag in 1..=55_u8 {
        max_fitting
            .records
            .insert(code_id(tag), pending_record(tag, CODE_TTL_MS));
    }
    round_trip_state(&max_fitting);

    // 56 records exceed the 16,384-byte bound (4866 + 56 * 209 = 16570); 65 also exceeds MAX_RECORDS.
    for over_count in [56_u8, 65_u8] {
        let records: Vec<_> = (1..=over_count)
            .map(|tag| (code_id(tag), pending_record(tag, CODE_TTL_MS)))
            .collect();
        let wire = raw_state_wire(CLUSTER, 5, CODE_TTL_MS, &records, true, &[(1, key(1))]);
        assert_eq!(decode(&mut Reader(&wire)), Err(StoreError::Corrupt));
    }
}

#[test]
fn decode_enforces_record_order_owner_uniqueness_and_expiry_tombstone_windows() {
    let mut ascending = founded_state(5, 0, &[(1, 1)]);
    ascending
        .records
        .insert(code_id(1), pending_record(1, CODE_TTL_MS));
    ascending
        .records
        .insert(code_id(2), pending_record(2, CODE_TTL_MS));
    round_trip_state(&ascending);

    // Exact upper expiry boundary (committed_ms + CODE_TTL_MS).
    let mut upper_expiry = founded_state(5, 1_000_000, &[(1, 1)]);
    upper_expiry
        .records
        .insert(code_id(1), pending_record(1, 1_000_000 + CODE_TTL_MS));
    round_trip_state(&upper_expiry);

    // Exact 1ms inside tombstone retention window (expires_ms + TOMBSTONE_MS == committed_ms + 1).
    let mut inside_tombstone = founded_state(5, CODE_TTL_MS + TOMBSTONE_MS - 1, &[(1, 1)]);
    inside_tombstone
        .records
        .insert(code_id(1), pending_record(1, CODE_TTL_MS));
    round_trip_state(&inside_tombstone);

    let duplicate_id = raw_state_wire(
        CLUSTER,
        5,
        0,
        &[
            (code_id(1), pending_record(1, CODE_TTL_MS)),
            (code_id(1), pending_record(2, CODE_TTL_MS)),
        ],
        true,
        &[(1, key(1))],
    );
    assert_eq!(decode(&mut Reader(&duplicate_id)), Err(StoreError::Corrupt));

    let descending_id = raw_state_wire(
        CLUSTER,
        5,
        0,
        &[
            (code_id(2), pending_record(1, CODE_TTL_MS)),
            (code_id(1), pending_record(2, CODE_TTL_MS)),
        ],
        true,
        &[(1, key(1))],
    );
    assert_eq!(
        decode(&mut Reader(&descending_id)),
        Err(StoreError::Corrupt)
    );

    let duplicate_owner = raw_state_wire(
        CLUSTER,
        5,
        0,
        &[
            (code_id(1), pending_record(1, CODE_TTL_MS)),
            (code_id(2), pending_record(1, CODE_TTL_MS)),
        ],
        true,
        &[(1, key(1))],
    );
    assert_eq!(
        decode(&mut Reader(&duplicate_owner)),
        Err(StoreError::Corrupt)
    );

    // Below lower expiry bound (tombstone check itself is false).
    let below_min_expiry = raw_state_wire(
        CLUSTER,
        5,
        1_000,
        &[(code_id(1), pending_record(1, CODE_TTL_MS - 1))],
        true,
        &[(1, key(1))],
    );
    assert_eq!(
        decode(&mut Reader(&below_min_expiry)),
        Err(StoreError::Corrupt)
    );

    // Above upper expiry bound (tombstone check itself is false).
    let above_max_expiry = raw_state_wire(
        CLUSTER,
        5,
        1_000,
        &[(code_id(1), pending_record(1, 1_000 + CODE_TTL_MS + 1))],
        true,
        &[(1, key(1))],
    );
    assert_eq!(
        decode(&mut Reader(&above_max_expiry)),
        Err(StoreError::Corrupt)
    );

    // Exact tombstone expiry boundary (expires_ms is within range, expires_ms + TOMBSTONE_MS == committed_ms).
    let at_tombstone_cutoff = raw_state_wire(
        CLUSTER,
        5,
        CODE_TTL_MS + TOMBSTONE_MS,
        &[(code_id(1), pending_record(1, CODE_TTL_MS))],
        true,
        &[(1, key(1))],
    );
    assert_eq!(
        decode(&mut Reader(&at_tombstone_cutoff)),
        Err(StoreError::Corrupt)
    );
}

#[test]
fn decode_accepts_valid_consumed_records_and_enforces_consumed_node_invariants() {
    let max_index = i64::MAX.cast_unsigned();
    let mut valid = founded_state(5, CODE_TTL_MS + 2_000, &[(1, 1), (2, 2)]);
    valid.records.insert(
        code_id(1),
        consumed_record(
            1,
            CODE_TTL_MS + 1_000,
            node(2),
            key(2),
            LogPos {
                term: 1,
                leader: 1,
                index: 1,
            },
            1_000,
        ),
    );
    // Exact upper boundaries: origin.index == i64::MAX, original_applied_ms == committed_ms,
    // original_applied_ms + 2 * SKEW_MS == expires_ms - 1, and removed node (not in members).
    valid.records.insert(
        code_id(2),
        consumed_record(
            2,
            CODE_TTL_MS + 2_000 + 2 * SKEW_MS + 1,
            node(4),
            key(4),
            LogPos {
                term: 2,
                leader: 1,
                index: max_index,
            },
            CODE_TTL_MS + 2_000,
        ),
    );
    round_trip_state(&valid);

    let good_origin = LogPos {
        term: 1,
        leader: 1,
        index: 1,
    };

    // node == next_node_id (unique consumed node, all timestamps valid).
    let node_at_next = raw_state_wire(
        CLUSTER,
        5,
        2_000,
        &[(
            code_id(1),
            consumed_record(1, CODE_TTL_MS + 1_000, node(5), key(5), good_origin, 1_000),
        )],
        true,
        &[(1, key(1))],
    );
    assert_eq!(decode(&mut Reader(&node_at_next)), Err(StoreError::Corrupt));

    // Duplicate consumed node across two records (both < next_node_id).
    let duplicate_node = raw_state_wire(
        CLUSTER,
        5,
        2_000,
        &[
            (
                code_id(1),
                consumed_record(1, CODE_TTL_MS + 1_000, node(2), key(2), good_origin, 1_000),
            ),
            (
                code_id(2),
                consumed_record(2, CODE_TTL_MS + 1_000, node(2), key(2), good_origin, 1_000),
            ),
        ],
        true,
        &[(1, key(1)), (2, key(2))],
    );
    assert_eq!(
        decode(&mut Reader(&duplicate_node)),
        Err(StoreError::Corrupt)
    );
}

#[test]
fn decode_enforces_consumed_origin_and_skew_boundaries() {
    let max_index = i64::MAX.cast_unsigned();
    let good_origin = LogPos {
        term: 1,
        leader: 1,
        index: 1,
    };

    // origin.index == i64::MAX + 1 only.
    let origin_index_overflow = raw_state_wire(
        CLUSTER,
        5,
        2_000,
        &[(
            code_id(1),
            consumed_record(
                1,
                CODE_TTL_MS + 1_000,
                node(2),
                key(2),
                LogPos {
                    term: 1,
                    leader: 1,
                    index: max_index + 1,
                },
                1_000,
            ),
        )],
        true,
        &[(1, key(1)), (2, key(2))],
    );
    assert_eq!(
        decode(&mut Reader(&origin_index_overflow)),
        Err(StoreError::Corrupt)
    );

    // original_applied_ms == committed_ms + 1 only (skew + 2 * SKEW_MS still < expires_ms).
    let applied_past_committed = raw_state_wire(
        CLUSTER,
        5,
        1_000,
        &[(
            code_id(1),
            consumed_record(1, 1_000 + CODE_TTL_MS, node(2), key(2), good_origin, 1_001),
        )],
        true,
        &[(1, key(1)), (2, key(2))],
    );
    assert_eq!(
        decode(&mut Reader(&applied_past_committed)),
        Err(StoreError::Corrupt)
    );

    // original_applied_ms + 2 * SKEW_MS == expires_ms only (origin.index <= i64::MAX and
    // original_applied_ms <= committed_ms both hold).
    let applied_at_skew_cutoff = raw_state_wire(
        CLUSTER,
        5,
        CODE_TTL_MS,
        &[(
            code_id(1),
            consumed_record(
                1,
                CODE_TTL_MS,
                node(2),
                key(2),
                good_origin,
                CODE_TTL_MS - 2 * SKEW_MS,
            ),
        )],
        true,
        &[(1, key(1)), (2, key(2))],
    );
    assert_eq!(
        decode(&mut Reader(&applied_at_skew_cutoff)),
        Err(StoreError::Corrupt)
    );
}

#[test]
fn decode_enforces_pending_window_and_max_pending_boundary() {
    let committed_ms = CODE_TTL_MS - 2 * SKEW_MS;
    // 8 live pending records (expires_ms = committed_ms + 2 * SKEW_MS + 1) plus 1 record
    // right on the skew cutoff (expires_ms = committed_ms + 2 * SKEW_MS), which is not pending.
    let mut at_limit = founded_state(5, committed_ms, &[(1, 1)]);
    for tag in 1..=8_u8 {
        at_limit
            .records
            .insert(code_id(tag), pending_record(tag, CODE_TTL_MS + 1));
    }
    at_limit
        .records
        .insert(code_id(9), pending_record(9, CODE_TTL_MS));
    round_trip_state(&at_limit);

    // 9 live pending records exceed MAX_PENDING (8).
    let over_records: Vec<_> = (1..=9_u8)
        .map(|tag| (code_id(tag), pending_record(tag, CODE_TTL_MS + 1)))
        .collect();
    let over_limit = raw_state_wire(
        CLUSTER,
        5,
        committed_ms,
        &over_records,
        true,
        &[(1, key(1))],
    );
    assert_eq!(decode(&mut Reader(&over_limit)), Err(StoreError::Corrupt));
}

#[test]
fn decode_enforces_member_bounds_ordering_keys_and_founded_consistency() {
    let max_members: Vec<_> = (1..=16_u8).map(|i| (u64::from(i), i)).collect();
    let full_members = founded_state(17, 1_000, &max_members);
    round_trip_state(&full_members);

    let seventeen_members: Vec<_> = (1..=17_u8).map(|i| (u64::from(i), key(i))).collect();
    let too_many = raw_state_wire(CLUSTER, 20, 1_000, &[], true, &seventeen_members);
    assert_eq!(decode(&mut Reader(&too_many)), Err(StoreError::Corrupt));

    let zero_member = raw_state_wire(CLUSTER, 5, 1_000, &[], true, &[(0, key(1))]);
    assert_eq!(decode(&mut Reader(&zero_member)), Err(StoreError::Corrupt));

    let member_at_next = raw_state_wire(CLUSTER, 5, 1_000, &[], true, &[(5, key(1))]);
    assert_eq!(
        decode(&mut Reader(&member_at_next)),
        Err(StoreError::Corrupt)
    );

    let descending_members =
        raw_state_wire(CLUSTER, 5, 1_000, &[], true, &[(2, key(1)), (1, key(2))]);
    assert_eq!(
        decode(&mut Reader(&descending_members)),
        Err(StoreError::Corrupt)
    );

    let duplicate_member_node =
        raw_state_wire(CLUSTER, 5, 1_000, &[], true, &[(1, key(1)), (1, key(2))]);
    assert_eq!(
        decode(&mut Reader(&duplicate_member_node)),
        Err(StoreError::Corrupt)
    );

    let duplicate_member_key =
        raw_state_wire(CLUSTER, 5, 1_000, &[], true, &[(1, key(1)), (2, key(1))]);
    assert_eq!(
        decode(&mut Reader(&duplicate_member_key)),
        Err(StoreError::Corrupt)
    );

    // Founded with zero members.
    let founded_empty = raw_state_wire(CLUSTER, 5, 0, &[], true, &[]);
    assert_eq!(
        decode(&mut Reader(&founded_empty)),
        Err(StoreError::Corrupt)
    );

    // Unfounded with members and no records.
    let unfounded_members = raw_state_wire(CLUSTER, 5, 0, &[], false, &[(1, key(1))]);
    assert_eq!(
        decode(&mut Reader(&unfounded_members)),
        Err(StoreError::Corrupt)
    );

    // Unfounded with records and no members.
    let unfounded_records = raw_state_wire(
        CLUSTER,
        5,
        0,
        &[(code_id(1), pending_record(1, CODE_TTL_MS))],
        false,
        &[],
    );
    assert_eq!(
        decode(&mut Reader(&unfounded_records)),
        Err(StoreError::Corrupt)
    );

    // Founded with a consumed record whose node is present in members with a different key.
    let key_mismatch = raw_state_wire(
        CLUSTER,
        5,
        2_000,
        &[(
            code_id(1),
            consumed_record(
                1,
                CODE_TTL_MS + 1_000,
                node(2),
                key(9),
                LogPos {
                    term: 1,
                    leader: 1,
                    index: 1,
                },
                1_000,
            ),
        )],
        true,
        &[(1, key(1)), (2, key(2))],
    );
    assert_eq!(decode(&mut Reader(&key_mismatch)), Err(StoreError::Corrupt));
}

#[test]
fn command_codec_round_trips_all_variants_and_enforces_tags_and_found_wire_limit() {
    let max_pairs: Vec<_> = (1..=64_u8).map(|i| (node(u64::from(i)), key(i))).collect();
    let commands = [
        (
            4_u8,
            Command::Found {
                cluster: CLUSTER,
                members: FoundMembers::new([(node(1), key(1))]).unwrap(),
                proposed_at_ms: 123_456,
            },
        ),
        (
            4_u8,
            Command::Found {
                cluster: CLUSTER,
                members: FoundMembers::new(max_pairs).unwrap(),
                proposed_at_ms: 234_567,
            },
        ),
        (
            5_u8,
            Command::Remove {
                cluster: CLUSTER,
                node: node(7),
                proposed_at_ms: 345_678,
            },
        ),
        (
            1_u8,
            Command::Mint {
                cluster: CLUSTER,
                actor: [0x11; 16],
                request: [0x22; 16],
                code: [0x33; 16],
                verifier: verifier(0x44),
                proposed_at_ms: 456_789,
            },
        ),
        (
            6_u8,
            Command::Redeem {
                cluster: CLUSTER,
                request: [0x55; 16],
                code: [0x66; 16],
                presented: verifier(0x77),
                key: key(0x88),
                anchor: JoinAnchor([0x99; 32]),
                proposed_at_ms: 567_890,
            },
        ),
    ];

    for (expected_tag, command) in commands {
        let mut bytes = Vec::new();
        encode_command(&command, &mut bytes);
        assert_eq!(bytes[0], expected_tag);
        let mut reader = Reader(&bytes[1..]);
        assert_eq!(decode_command(expected_tag, &mut reader), Ok(command));
        assert!(reader.0.is_empty());
    }

    // Legacy tag 2 is explicitly rejected as Unsupported rather than Corrupt.
    assert_eq!(
        decode_command(2, &mut Reader(&[])),
        Err(StoreError::Unsupported)
    );
    for unknown_tag in [0_u8, 3, 7, 255] {
        assert_eq!(
            decode_command(unknown_tag, &mut Reader(&[])),
            Err(StoreError::Corrupt)
        );
    }

    // Found count > MAX_FOUND_WIRE (64) is rejected even when 65 pairs are present.
    let mut over_found = Vec::new();
    over_found.extend(CLUSTER);
    over_found.extend(1_000_u64.to_be_bytes());
    over_found.push(65);
    for i in 1..=65_u8 {
        over_found.extend(u64::from(i).to_be_bytes());
        over_found.extend([i; 32]);
    }
    assert_eq!(
        decode_command(4, &mut Reader(&over_found)),
        Err(StoreError::Corrupt)
    );

    // Zero node ID in Found and Remove commands is rejected.
    let mut zero_found = Vec::new();
    zero_found.extend(CLUSTER);
    zero_found.extend(1_000_u64.to_be_bytes());
    zero_found.push(1);
    zero_found.extend(0_u64.to_be_bytes());
    zero_found.extend([1; 32]);
    assert_eq!(
        decode_command(4, &mut Reader(&zero_found)),
        Err(StoreError::Corrupt)
    );

    let mut zero_remove = Vec::new();
    zero_remove.extend(CLUSTER);
    zero_remove.extend(0_u64.to_be_bytes());
    zero_remove.extend(1_000_u64.to_be_bytes());
    assert_eq!(
        decode_command(5, &mut Reader(&zero_remove)),
        Err(StoreError::Corrupt)
    );
}

#[test]
fn validate_origins_enforces_applied_index_term_and_exact_position_match() {
    let mut unconsumed = founded_state(5, 1_000, &[(1, 1)]);
    unconsumed
        .records
        .insert(code_id(1), pending_record(1, 1_000 + CODE_TTL_MS));
    assert_eq!(validate_origins(&unconsumed, None), Ok(()));

    let state_with_origin = |origin: LogPos| {
        let mut state = founded_state(5, 2_000, &[(1, 1), (2, 2)]);
        state.records.insert(
            code_id(1),
            consumed_record(1, CODE_TTL_MS + 1_000, node(2), key(2), origin, 1_000),
        );
        state
    };

    let applied = LogPos {
        term: 5,
        leader: 2,
        index: 10,
    };

    // Missing applied position when any consumed record exists is corrupt.
    assert_eq!(
        validate_origins(&state_with_origin(applied), None),
        Err(StoreError::Corrupt)
    );

    // Valid origins: strictly earlier index (earlier or equal term) and exact applied match.
    for valid_origin in [
        LogPos {
            term: 3,
            leader: 1,
            index: 7,
        },
        LogPos {
            term: 5,
            leader: 1,
            index: 7,
        },
        applied,
    ] {
        assert_eq!(
            validate_origins(&state_with_origin(valid_origin), Some(applied)),
            Ok(())
        );
    }

    // Corrupt origins, each isolating one disjunction arm:
    // 1) index > applied.index only; 2) term > applied.term only;
    // 3) index == applied.index with different leader; 4) index == applied.index with earlier term.
    for bad_origin in [
        LogPos {
            term: 3,
            leader: 2,
            index: 11,
        },
        LogPos {
            term: 6,
            leader: 2,
            index: 7,
        },
        LogPos {
            term: 5,
            leader: 9,
            index: 10,
        },
        LogPos {
            term: 4,
            leader: 2,
            index: 10,
        },
    ] {
        assert_eq!(
            validate_origins(&state_with_origin(bad_origin), Some(applied)),
            Err(StoreError::Corrupt)
        );
    }
}
