use super::*;
use serde_json::json;

const GREETING: &[u8] = b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n";
const CAPABILITIES: &[u8] = b"{\"return\":{},\"id\":1}\r\n";

fn record(
    site: u8,
    protocol: u8,
    sequence: u32,
    at: u64,
    binding: Option<(u32, u32)>,
) -> [u8; RECORD_BYTES] {
    let mut record = [0; RECORD_BYTES];
    record[..4].copy_from_slice(&[site, 4, protocol, 0]);
    record[4..8].copy_from_slice(&sequence.to_be_bytes());
    record[8..16].copy_from_slice(&at.to_be_bytes());
    let (row, flow) = binding.unwrap_or((UNBOUND, UNBOUND));
    record[84..88].copy_from_slice(&row.to_be_bytes());
    record[88..92].copy_from_slice(&flow.to_be_bytes());
    record
}

fn wire(records: &[[u8; RECORD_BYTES]], schedule: &str) -> Value {
    json!({
        "version": WIRE_VERSION,
        "records": hex::encode(records.as_flattened()),
        "schedule": schedule,
    })
}

#[test]
fn requires_complete_ordered_bounded_refusals_inside_the_window() {
    let tcp = record(6, 6, 1, 10, None);
    let udp = record(5, 17, 2, 11, None);
    let trace = RefusalTrace::decode(wire(&[tcp, udp], "")).unwrap();
    assert!(trace.within(10..12));
    assert!(!trace.within(10..11));
    assert!(!trace.within(11..12));
    assert!(trace.schedule().is_none());
    assert!(RefusalTrace::decode(wire(&[], "")).unwrap().is_empty());
    assert!(RefusalTrace::decode(wire(&[udp], "")).is_err());
    assert!(RefusalTrace::decode(wire(&[tcp, tcp], "")).is_err());
    assert!(RefusalTrace::decode(wire(&[tcp, record(1, 17, 2, 9, None)], "")).is_err());
    assert!(RefusalTrace::decode(wire(&vec![tcp; MAX_RECORDS + 1], "")).is_err());
    let legacy = json!({"version": 1, "records": hex::encode(tcp), "schedule": ""});
    assert!(RefusalTrace::decode(legacy).is_err());
    let short = json!({"version": 2, "records": hex::encode(&tcp[..84]), "schedule": ""});
    assert!(RefusalTrace::decode(short).is_err());
    assert!(RefusalTrace::decode(json!({"version": 2, "records": "1", "schedule": ""})).is_err());
    assert!(RefusalTrace::decode(json!({"version": 2, "records": ""})).is_err());
}

#[test]
fn drift_records_bind_their_row_flow_and_armed_schedule() {
    let digest = "ab".repeat(32);
    let held = record(HELD, 6, 1, 10, Some((3, 7)));
    let dropped = record(HELD_DROP, 6, 2, 11, Some((3, 7)));
    let refused = record(TCP_GATE, 6, 3, 12, Some((3, 7)));
    let later = record(TCP_GATE, 6, 4, 13, None);
    let trace = RefusalTrace::decode(wire(&[held, dropped, refused, later], &digest)).unwrap();
    assert_eq!(trace.schedule(), Some(&[0xab; 32]));
    assert!(trace.within(10..14));

    // A bound record needs an armed schedule; a hold or drop is always
    // bound; any other site never is.
    assert!(RefusalTrace::decode(wire(&[held], "")).is_err());
    assert!(RefusalTrace::decode(wire(&[record(HELD, 6, 1, 10, None)], &digest)).is_err());
    assert!(RefusalTrace::decode(wire(&[record(HELD_DROP, 17, 1, 10, None)], &digest)).is_err());
    assert!(RefusalTrace::decode(wire(&[record(6, 6, 1, 10, Some((3, 7)))], &digest)).is_err());
    assert!(RefusalTrace::decode(wire(&[record(3, 17, 1, 10, Some((3, 7)))], &digest)).is_err());
    // Gate refusals keep their transport.
    assert!(
        RefusalTrace::decode(wire(&[record(UDP_GATE, 6, 1, 10, Some((5, 8)))], &digest)).is_err()
    );
    assert!(RefusalTrace::decode(wire(&[record(HELD, 1, 1, 10, Some((5, 8)))], &digest)).is_err());
    let mut half = held;
    half[88..92].copy_from_slice(&UNBOUND.to_be_bytes());
    assert!(RefusalTrace::decode(wire(&[half], &digest)).is_err());

    for schedule in [
        "AB".repeat(32),
        "ab".repeat(31),
        "ab".repeat(33),
        "zz".repeat(32),
    ] {
        assert!(RefusalTrace::decode(wire(&[held], &schedule)).is_err());
    }
}

fn port(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).unwrap()
}

fn holds() -> Vec<DriftHold> {
    let peer = Ipv4Addr::new(192, 168, 1, 10);
    vec![
        DriftHold {
            row: 3,
            flow: 7,
            target: SocketAddrV4::new(peer, 80),
            retry: DriftRetry::Tcp {
                source_port: port(40002),
            },
        },
        DriftHold {
            row: 5,
            flow: 8,
            target: SocketAddrV4::new(peer, 53),
            retry: DriftRetry::Udp {
                tag: [0x7a; 16],
                source_port: None,
            },
        },
    ]
}

#[test]
fn drift_arm_carries_only_typed_rows_from_the_enrollment() {
    let minute = Duration::from_mins(1);
    let arm = DriftArm::new([0xd1; 32], &holds(), minute).unwrap();
    assert_eq!(
        arm.arguments(),
        &json!({
            "schedule": "d1".repeat(32),
            "ttl-ms": 60_000,
            "holds": [
                {"row": 3, "flow": 7, "transport": "tcp", "address": "192.168.1.10",
                 "port": 80, "source-port": 40002},
                {"row": 5, "flow": 8, "transport": "udp", "address": "192.168.1.10",
                 "port": 53, "tag": "7a".repeat(16)},
            ],
        })
    );
    let mut fixed = holds();
    fixed[1].retry = DriftRetry::Udp {
        tag: [0x7a; 16],
        source_port: Some(port(40003)),
    };
    let arm = DriftArm::new([0xd1; 32], &fixed, minute).unwrap();
    assert_eq!(arm.arguments()["holds"][1]["source-port"], 40003);
    // The same target may carry one retry per transport.
    fixed[1].target = fixed[0].target;
    assert!(DriftArm::new([0xd1; 32], &fixed, minute).is_some());

    let refused = |edit: &dyn Fn(&mut Vec<DriftHold>), ttl: Duration| {
        let mut rows = holds();
        edit(&mut rows);
        DriftArm::new([0xd1; 32], &rows, ttl).is_none()
    };
    let keep = |_: &mut Vec<DriftHold>| {};
    assert!(refused(&|rows| rows.clear(), minute));
    assert!(refused(&keep, Duration::ZERO));
    assert!(refused(&keep, Duration::from_micros(1500)));
    assert!(refused(&keep, Duration::from_secs(601)));
    assert!(!refused(&keep, Duration::from_mins(10)));
    assert!(refused(&|rows| rows.swap(0, 1), minute));
    assert!(refused(&|rows| rows[1].row = 3, minute));
    assert!(refused(&|rows| rows[1].row = UNBOUND, minute));
    assert!(refused(&|rows| rows[0].flow = UNBOUND, minute));
    assert!(refused(&|rows| rows[0].target.set_port(0), minute));
    assert!(refused(
        &|rows| rows[0].target.set_ip(Ipv4Addr::UNSPECIFIED),
        minute
    ));
    assert!(refused(
        &|rows| rows[0].target.set_ip(Ipv4Addr::new(10, 0, 2, 2)),
        minute
    ));
    assert!(refused(
        &|rows| rows[1].retry = DriftRetry::Udp {
            tag: [0; 16],
            source_port: None,
        },
        minute
    ));
    assert!(refused(
        &|rows| {
            rows[1].target = rows[0].target;
            rows[1].retry = rows[0].retry;
        },
        minute
    ));
    let many = |rows: &mut Vec<DriftHold>| {
        let count = u16::try_from(MAX_DRIFT_HOLDS).unwrap();
        *rows = (0..=count)
            .map(|index| DriftHold {
                row: index.into(),
                flow: index.into(),
                target: SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 1000 + index),
                retry: DriftRetry::Tcp {
                    source_port: port(40000 + index),
                },
            })
            .collect();
    };
    assert!(refused(&many, minute));
    let full = |rows: &mut Vec<DriftHold>| {
        many(rows);
        rows.pop();
    };
    assert!(!refused(&full, minute));
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test]
async fn read_only_query_rejects_loss_on_the_correlated_channel() {
    let replies = [
        GREETING,
        CAPABILITIES,
        b"{\"error\":{\"class\":\"GenericError\",\"desc\":\"trace incomplete\"},\"id\":2}\r\n",
    ]
    .concat();
    let mut writes = Vec::new();
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
        .await
        .unwrap();
    assert!(matches!(
        qmp.refusal_trace(&cancel, deadline()).await,
        Err(ChannelError::Remote)
    ));
    assert!(qmp.stream.is_some());
    drop(qmp);
    assert!(writes.ends_with(b"{\"execute\":\"x-query-arx-refusal-trace\",\"id\":2}\r\n"));
}

#[tokio::test]
async fn drift_arm_sends_the_validated_rows_and_checks_the_reply() {
    let replies = [
        GREETING,
        CAPABILITIES,
        b"{\"return\":{},\"id\":2}\r\n",
        b"{\"error\":{\"class\":\"GenericError\",\"desc\":\"Arxcovo drift checkpoint refused\"},\"id\":3}\r\n",
        b"{\"return\":{\"held\":1},\"id\":4}\r\n",
    ]
    .concat();
    let arm = DriftArm::new([0xd1; 32], &holds(), Duration::from_mins(1)).unwrap();
    let mut writes = Vec::new();
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
        .await
        .unwrap();
    assert_eq!(qmp.drift_arm(&cancel, deadline(), &arm).await, Ok(()));
    // The backend's single-use refusal keeps the channel for the drain.
    assert_eq!(
        qmp.drift_arm(&cancel, deadline(), &arm).await,
        Err(ChannelError::Remote)
    );
    assert!(qmp.stream.is_some());
    // An unexpected reply consumes the channel.
    assert_eq!(
        qmp.drift_arm(&cancel, deadline(), &arm).await,
        Err(ChannelError::Invalid)
    );
    assert_eq!(
        qmp.drift_arm(&cancel, deadline(), &arm).await,
        Err(ChannelError::Closed)
    );
    drop(qmp);
    let expected = format!(
        "{{\"execute\":\"x-arx-drift-arm\",\"id\":2,\"arguments\":{}}}\r\n",
        arm.arguments()
    );
    assert!(String::from_utf8(writes).unwrap().contains(&expected));
}

#[tokio::test]
async fn drift_release_requires_a_paused_guest_and_never_resumes_it() {
    let replies = [
        GREETING,
        CAPABILITIES,
        b"{\"return\":{\"running\":true,\"status\":\"running\"},\"id\":2}\r\n",
        b"{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":3}\r\n",
        b"{\"return\":{},\"id\":4}\r\n",
        b"{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":5}\r\n",
        b"{\"error\":{\"class\":\"GenericError\",\"desc\":\"Arxcovo drift release refused\"},\"id\":6}\r\n",
    ]
    .concat();
    let mut writes = Vec::new();
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
        .await
        .unwrap();
    assert_eq!(
        qmp.drift_release(&cancel, deadline()).await,
        Err(ChannelError::Refused)
    );
    assert_eq!(qmp.drift_release(&cancel, deadline()).await, Ok(()));
    // A second release is the backend's to refuse; the channel survives.
    assert_eq!(
        qmp.drift_release(&cancel, deadline()).await,
        Err(ChannelError::Remote)
    );
    assert!(qmp.stream.is_some());
    drop(qmp);
    let text = String::from_utf8(writes).unwrap();
    assert!(text.contains(
        "{\"execute\":\"query-status\",\"id\":2}\r\n\
         {\"execute\":\"query-status\",\"id\":3}\r\n\
         {\"execute\":\"x-arx-drift-release\",\"id\":4}\r\n"
    ));
    assert_eq!(text.matches("x-arx-drift-release").count(), 2);
    assert!(!text.contains("\"cont\""));
}

#[tokio::test]
async fn cancelled_drift_commands_consume_the_channel() {
    let replies = [GREETING, CAPABILITIES].concat();
    let mut writes = Vec::new();
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
        .await
        .unwrap();
    cancel.cancel();
    assert_eq!(
        qmp.drift_release(&cancel, deadline()).await,
        Err(ChannelError::Cancelled)
    );
    assert!(qmp.stream.is_none());
    assert!(matches!(
        qmp.refusal_trace(&cancel, deadline()).await,
        Err(ChannelError::Closed)
    ));
}
