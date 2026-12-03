use super::*;
use crate::vm::qmp::guarded_stdin::{
    ClockSource, GuardedStdinCmd, GuardedStdinQueue, GuardedWriteError, GuardedWriteOutcome,
    MAX_GUARDED_FRAME_BYTES, TrialCutoff, write_guarded_pipe,
};
use serde_json::json;
use sha2::Digest as _;
use std::{
    future::Future,
    io::{self, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Wake, Waker},
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

const GREETING: &[u8] = b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n";
const CAPABILITIES: &[u8] = b"{\"return\":{},\"id\":1}\r\n";
const PRELAUNCH_STATUS: &[u8] =
    b"{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":2}\r\n";
const CONT_OK: &[u8] = b"{\"return\":{},\"id\":3}\r\n";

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

fn cutoff() -> TrialCutoff {
    TrialCutoff::monotonic(deadline())
}

struct LiveTokioClock(AtomicU64);

impl LiveTokioClock {
    fn new(uptime_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(uptime_ms)))
    }
}

impl ClockSource for LiveTokioClock {
    fn tokio_now(&self) -> Instant {
        Instant::now()
    }

    fn uptime_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

struct ManualClocks {
    tokio_now: Mutex<Instant>,
    uptime_ms: AtomicU64,
}

impl ManualClocks {
    fn new(now: Instant, uptime_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            tokio_now: Mutex::new(now),
            uptime_ms: AtomicU64::new(uptime_ms),
        })
    }

    fn set_tokio(&self, now: Instant) {
        *self.tokio_now.lock().expect("clock mutex") = now;
    }

    fn set_uptime(&self, uptime_ms: u64) {
        self.uptime_ms.store(uptime_ms, Ordering::Release);
    }
}

impl ClockSource for ManualClocks {
    fn tokio_now(&self) -> Instant {
        *self.tokio_now.lock().expect("clock mutex")
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_ms.load(Ordering::Acquire)
    }
}

struct SharedBufPipe {
    written: Arc<Mutex<Vec<u8>>>,
    max_write: Option<usize>,
    after_write: Option<Box<dyn FnMut() + Send>>,
}

impl Write for SharedBufPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = self.max_write.map_or(buf.len(), |cap| buf.len().min(cap));
        self.written
            .lock()
            .expect("written mutex")
            .extend_from_slice(&buf[..len]);
        if let Some(hook) = self.after_write.as_mut() {
            hook();
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs a minimal in-process guarded stdin worker backed by `write_guarded_pipe`
/// so cross-platform QMP tests exercise the real guarded channel contract.
fn spawn_buf_guarded_worker(
    mut queue: GuardedStdinQueue,
    cancel: Shutdown,
    mut pipe: SharedBufPipe,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut in_guarded = false;
        while let Some(cmd) = queue.rx.recv().await {
            match cmd {
                GuardedStdinCmd::EnterGuarded { ack } => {
                    if cancel.is_cancelled() {
                        let _ = ack.send(Err(GuardedWriteError::Cancelled));
                        break;
                    }
                    if queue.poisoned.load(Ordering::Acquire) {
                        let _ = ack.send(Err(GuardedWriteError::Poisoned));
                        break;
                    }
                    in_guarded = true;
                    if ack.send(Ok(())).is_err() {
                        queue.poisoned.store(true, Ordering::Release);
                        break;
                    }
                }
                GuardedStdinCmd::WriteGuarded {
                    frame, cutoff, ack, ..
                } => {
                    if !in_guarded || queue.poisoned.load(Ordering::Acquire) {
                        queue.poisoned.store(true, Ordering::Release);
                        let _ = ack.send(Err(GuardedWriteError::Poisoned));
                        break;
                    }
                    let outcome = write_guarded_pipe(
                        &mut pipe,
                        &frame,
                        cutoff,
                        &*queue.clocks,
                        &queue.poisoned,
                        &cancel,
                        || ack.is_closed(),
                    );
                    match outcome {
                        GuardedWriteOutcome::Written => {
                            if queue.poisoned.load(Ordering::Acquire) || ack.send(Ok(())).is_err() {
                                queue.poisoned.store(true, Ordering::Release);
                                break;
                            }
                        }
                        GuardedWriteOutcome::ExpiredBeforeWrite => {
                            let _ = ack.send(Err(GuardedWriteError::Expired));
                            break;
                        }
                        GuardedWriteOutcome::CancelledBeforeWrite => {
                            let _ = ack.send(Err(GuardedWriteError::Cancelled));
                            break;
                        }
                        GuardedWriteOutcome::Poisoned => {
                            queue.poisoned.store(true, Ordering::Release);
                            let _ = ack.send(Err(GuardedWriteError::Poisoned));
                            break;
                        }
                    }
                }
            }
        }
    })
}

async fn guarded_qmp_over_replies(
    replies: &'static [u8],
    cancel: &Shutdown,
    clocks: Arc<dyn ClockSource>,
    max_write: Option<usize>,
    after_write: Option<Box<dyn FnMut() + Send>>,
) -> (
    Qmp<&'static [u8], Vec<u8>>,
    Arc<Mutex<Vec<u8>>>,
    Arc<AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    let written = Arc::new(Mutex::new(Vec::new()));
    let (stdin, queue) = GuardedStdinQueue::pair(clocks);
    let poisoned = Arc::clone(&queue.poisoned);
    let worker = spawn_buf_guarded_worker(
        queue,
        cancel.clone(),
        SharedBufPipe {
            written: Arc::clone(&written),
            max_write,
            after_write,
        },
    );
    let mut qmp = Qmp {
        stream: Some(Stream {
            reader: tokio::io::BufReader::new(replies),
            writer: Vec::new(),
            next_id: 2,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    qmp.enter_guarded_mode(stdin, cancel, cutoff())
        .await
        .unwrap();
    (qmp, written, poisoned, worker)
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
        qmp.refusal_trace(&cancel, cutoff()).await,
        Err(ChannelError::Remote)
    ));
    assert!(qmp.stream.is_some());
    drop(qmp);
    assert!(writes.ends_with(b"{\"execute\":\"x-query-arx-refusal-trace\",\"id\":2}\r\n"));
}

#[tokio::test]
async fn unguarded_channel_refuses_drift_arm_release_and_post_cont_refusal_trace() {
    let replies = [GREETING, CAPABILITIES, PRELAUNCH_STATUS, CONT_OK].concat();
    let arm = DriftArm::new([0xd1; 32], &holds(), Duration::from_mins(1)).unwrap();
    let mut writes = Vec::new();
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
        .await
        .unwrap();
    // Before startup `cont`, drift arm/release are refused without writing.
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff(), &arm).await,
        Err(ChannelError::Unexpected)
    );
    assert_eq!(
        qmp.drift_release(&cancel, cutoff()).await,
        Err(ChannelError::Unexpected)
    );
    qmp.release_startup_hold(&cancel, || true).await.unwrap();
    // After `cont` without entering guarded mode, drift arm/release and
    // post-`cont` refusal_trace are all refused without writing unguarded bytes.
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff(), &arm).await,
        Err(ChannelError::Unexpected)
    );
    assert_eq!(
        qmp.drift_release(&cancel, cutoff()).await,
        Err(ChannelError::Unexpected)
    );
    assert!(matches!(
        qmp.refusal_trace(&cancel, cutoff()).await,
        Err(ChannelError::Unexpected)
    ));
    drop(qmp);
    let text = String::from_utf8(writes).unwrap();
    assert!(text.contains("\"cont\""));
    assert!(!text.contains("x-arx-drift-arm"));
    assert!(!text.contains("x-arx-drift-release"));
    assert!(!text.contains("x-query-arx-refusal-trace"));
}

#[tokio::test]
async fn enter_guarded_mode_poisons_on_wrong_phase_or_expired_cutoff() {
    let cancel = Shutdown::default();
    let clocks = LiveTokioClock::new(1_000);
    // Before `started`, entering guarded mode refuses and poisons the handle.
    let (stdin, queue) = GuardedStdinQueue::pair(clocks.clone());
    let poisoned = Arc::clone(&queue.poisoned);
    let replies = [GREETING, CAPABILITIES].concat();
    let mut writes = Vec::new();
    let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
        .await
        .unwrap();
    assert_eq!(
        qmp.enter_guarded_mode(stdin, &cancel, cutoff()).await,
        Err(ChannelError::Unexpected)
    );
    assert!(poisoned.load(Ordering::Acquire));
    assert!(qmp.stream.is_none());
    drop(queue);

    // At or after the cutoff deadline, entering guarded mode refuses and poisons.
    let (stdin, queue) = GuardedStdinQueue::pair(clocks);
    let poisoned = Arc::clone(&queue.poisoned);
    let mut qmp = Qmp {
        stream: Some(Stream {
            reader: tokio::io::BufReader::new(b"".as_slice()),
            writer: Vec::new(),
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    let expired = TrialCutoff::monotonic(Instant::now());
    assert_eq!(
        qmp.enter_guarded_mode(stdin, &cancel, expired).await,
        Err(ChannelError::Timeout)
    );
    assert!(poisoned.load(Ordering::Acquire));
    assert!(qmp.stream.is_none());
    drop(queue);
}

#[tokio::test]
async fn enter_guarded_mode_poisons_and_consumes_when_uptime_expired_while_tokio_open() {
    struct SpyClocks {
        tokio_now: Instant,
        uptime_ms: u64,
        order: Mutex<Vec<&'static str>>,
    }
    impl ClockSource for SpyClocks {
        fn tokio_now(&self) -> Instant {
            self.order.lock().expect("order").push("tokio_now");
            self.tokio_now
        }

        fn uptime_ms(&self) -> u64 {
            self.order.lock().expect("order").push("uptime_ms");
            self.uptime_ms
        }
    }

    let cancel = Shutdown::default();
    let now = Instant::now();
    // Tokio monotonic deadline is far in the future (+30s), while boot uptime
    // has already reached the exact cutoff (5_000 >= 5_000).
    let open_tokio_expired_uptime = TrialCutoff::capture(now + Duration::from_secs(30), 5_000);
    let spy = Arc::new(SpyClocks {
        tokio_now: now,
        uptime_ms: 5_000,
        order: Mutex::new(Vec::new()),
    });
    let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&spy) as Arc<dyn ClockSource>);
    let poisoned = Arc::clone(&queue.poisoned);
    let worker = spawn_buf_guarded_worker(
        queue,
        cancel.clone(),
        SharedBufPipe {
            written: Arc::new(Mutex::new(Vec::new())),
            max_write: None,
            after_write: None,
        },
    );
    let mut qmp = Qmp {
        stream: Some(Stream {
            reader: tokio::io::BufReader::new(b"".as_slice()),
            writer: Vec::new(),
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    assert_eq!(
        qmp.enter_guarded_mode(stdin, &cancel, open_tokio_expired_uptime)
            .await,
        Err(ChannelError::Timeout)
    );
    assert!(poisoned.load(Ordering::Acquire));
    assert!(qmp.stream.is_none());
    assert!(qmp.guarded.is_none());
    assert_eq!(*spy.order.lock().unwrap(), vec!["uptime_ms"]);
    drop(qmp);
    worker.await.unwrap();

    // When both axes are open, verify uptime is sampled before monotonic last.
    let open_spy = Arc::new(SpyClocks {
        tokio_now: now,
        uptime_ms: 4_999,
        order: Mutex::new(Vec::new()),
    });
    let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&open_spy) as Arc<dyn ClockSource>);
    let poisoned = Arc::clone(&queue.poisoned);
    let worker = spawn_buf_guarded_worker(
        queue,
        cancel.clone(),
        SharedBufPipe {
            written: Arc::new(Mutex::new(Vec::new())),
            max_write: None,
            after_write: None,
        },
    );
    let mut qmp = Qmp {
        stream: Some(Stream {
            reader: tokio::io::BufReader::new(b"".as_slice()),
            writer: Vec::new(),
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    assert_eq!(
        qmp.enter_guarded_mode(stdin, &cancel, open_tokio_expired_uptime)
            .await,
        Ok(())
    );
    assert!(!poisoned.load(Ordering::Acquire));
    assert!(qmp.stream.is_some());
    assert!(qmp.guarded.is_some());
    let reads = open_spy.order.lock().unwrap().clone();
    assert!(!reads.is_empty() && reads.len().is_multiple_of(2));
    for pair in reads.chunks_exact(2) {
        assert_eq!(pair, ["uptime_ms", "tokio_now"]);
    }
    drop(qmp);
    worker.await.unwrap();
}

#[tokio::test]
async fn drift_arm_sends_the_validated_rows_and_checks_the_reply() {
    const REPLIES: &[u8] = b"{\"return\":{},\"id\":2}\r\n\
{\"error\":{\"class\":\"GenericError\",\"desc\":\"Arxcovo drift checkpoint refused\"},\"id\":3}\r\n\
{\"return\":{\"held\":1},\"id\":4}\r\n";
    let arm = DriftArm::new([0xd1; 32], &holds(), Duration::from_mins(1)).unwrap();
    let cancel = Shutdown::default();
    let (mut qmp, writes, poisoned, worker) =
        guarded_qmp_over_replies(REPLIES, &cancel, LiveTokioClock::new(1_000), None, None).await;
    assert_eq!(qmp.drift_arm(&cancel, cutoff(), &arm).await, Ok(()));
    // The backend's single-use refusal keeps the channel for the drain.
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff(), &arm).await,
        Err(ChannelError::Remote)
    );
    assert!(qmp.stream.is_some());
    // An unexpected reply consumes the channel.
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff(), &arm).await,
        Err(ChannelError::Invalid)
    );
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff(), &arm).await,
        Err(ChannelError::Closed)
    );
    assert!(!poisoned.load(Ordering::Acquire));
    drop(qmp);
    worker.await.unwrap();
    let expected = format!(
        "{{\"execute\":\"x-arx-drift-arm\",\"id\":2,\"arguments\":{}}}\r\n",
        arm.arguments()
    );
    assert!(
        String::from_utf8(writes.lock().unwrap().clone())
            .unwrap()
            .contains(&expected)
    );
}

#[tokio::test]
async fn drift_arm_full_16_row_group_fits_guarded_frame_bound() {
    const REPLIES: &[u8] = b"{\"return\":{},\"id\":2}\r\n";
    let max_holds: Vec<DriftHold> = (0..u16::try_from(MAX_DRIFT_HOLDS).unwrap())
        .map(|index| DriftHold {
            row: u32::MAX - 100 + u32::from(index),
            flow: u32::MAX - 200 + u32::from(index),
            target: SocketAddrV4::new(Ipv4Addr::new(192, 168, 250, 250), 60_000 + index),
            retry: DriftRetry::Udp {
                tag: [0xef; 16],
                source_port: Some(port(50_000 + index)),
            },
        })
        .collect();
    let arm = DriftArm::new([0xff; 32], &max_holds, Duration::from_mins(10)).unwrap();
    let cancel = Shutdown::default();
    let (mut qmp, writes, poisoned, worker) =
        guarded_qmp_over_replies(REPLIES, &cancel, LiveTokioClock::new(1_000), None, None).await;
    assert_eq!(qmp.drift_arm(&cancel, cutoff(), &arm).await, Ok(()));
    assert!(!poisoned.load(Ordering::Acquire));
    drop(qmp);
    worker.await.unwrap();
    let written = writes.lock().unwrap().clone();
    assert!(!written.is_empty() && written.len() <= MAX_GUARDED_FRAME_BYTES);
}

#[tokio::test]
async fn drift_release_requires_a_paused_guest_and_never_resumes_it() {
    const REPLIES: &[u8] = b"{\"return\":{\"running\":true,\"status\":\"running\"},\"id\":2}\r\n\
{\"error\":{\"class\":\"GenericError\",\"desc\":\"Arxcovo drift release refused\"},\"id\":3}\r\n\
{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":4}\r\n\
{\"return\":{},\"id\":5}\r\n\
{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":6}\r\n\
{\"error\":{\"class\":\"GenericError\",\"desc\":\"Arxcovo drift release refused\"},\"id\":7}\r\n";
    let cancel = Shutdown::default();
    let (mut qmp, writes, poisoned, worker) =
        guarded_qmp_over_replies(REPLIES, &cancel, LiveTokioClock::new(1_000), None, None).await;
    // A running guest is refused, but the release still reaches the backend
    // so that it consumes and discards the group.
    assert_eq!(
        qmp.drift_release(&cancel, cutoff()).await,
        Err(ChannelError::Refused)
    );
    assert_eq!(qmp.drift_release(&cancel, cutoff()).await, Ok(()));
    // A repeated release is the backend's to refuse; the channel survives.
    assert_eq!(
        qmp.drift_release(&cancel, cutoff()).await,
        Err(ChannelError::Remote)
    );
    assert!(qmp.stream.is_some());
    assert!(!poisoned.load(Ordering::Acquire));
    drop(qmp);
    worker.await.unwrap();
    let text = String::from_utf8(writes.lock().unwrap().clone()).unwrap();
    assert!(text.contains(
        "{\"execute\":\"query-status\",\"id\":2}\r\n\
         {\"execute\":\"x-arx-drift-release\",\"id\":3}\r\n\
         {\"execute\":\"query-status\",\"id\":4}\r\n\
         {\"execute\":\"x-arx-drift-release\",\"id\":5}\r\n"
    ));
    assert_eq!(text.matches("x-arx-drift-release").count(), 3);
    assert!(!text.contains("\"cont\""));
}

/// Pipe setup: `peer_rx` receives every frame written by the guarded
/// worker, and `peer_tx` feeds replies directly into `Qmp`'s reader.
async fn guarded_pipe_pair(
    clocks: Arc<dyn ClockSource>,
    cancel: &Shutdown,
) -> (
    Qmp<tokio::io::DuplexStream, tokio::io::DuplexStream>,
    tokio::io::BufReader<tokio::io::DuplexStream>,
    tokio::io::DuplexStream,
    Arc<AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    let (host_read, peer_tx) = tokio::io::duplex(4096);
    let (host_startup_write, _unused_startup_read) = tokio::io::duplex(64);
    let (peer_rx, mut worker_out) = tokio::io::duplex(4096);
    let (stdin, mut queue) = GuardedStdinQueue::pair(clocks);
    let poisoned = Arc::clone(&queue.poisoned);
    let worker_cancel = cancel.clone();
    let worker = tokio::spawn(async move {
        let mut in_guarded = false;
        while let Some(cmd) = queue.rx.recv().await {
            match cmd {
                GuardedStdinCmd::EnterGuarded { ack } => {
                    if worker_cancel.is_cancelled() {
                        let _ = ack.send(Err(GuardedWriteError::Cancelled));
                        break;
                    }
                    in_guarded = true;
                    if ack.send(Ok(())).is_err() {
                        queue.poisoned.store(true, Ordering::Release);
                        break;
                    }
                }
                GuardedStdinCmd::WriteGuarded {
                    frame, cutoff, ack, ..
                } => {
                    if !in_guarded || queue.poisoned.load(Ordering::Acquire) {
                        queue.poisoned.store(true, Ordering::Release);
                        let _ = ack.send(Err(GuardedWriteError::Poisoned));
                        break;
                    }
                    let mut staging = Vec::new();
                    let outcome = write_guarded_pipe(
                        &mut staging,
                        &frame,
                        cutoff,
                        &*queue.clocks,
                        &queue.poisoned,
                        &worker_cancel,
                        || ack.is_closed(),
                    );
                    match outcome {
                        GuardedWriteOutcome::Written => {
                            if worker_out.write_all(&staging).await.is_err()
                                || worker_out.flush().await.is_err()
                                || queue.poisoned.load(Ordering::Acquire)
                                || ack.send(Ok(())).is_err()
                            {
                                queue.poisoned.store(true, Ordering::Release);
                                break;
                            }
                        }
                        GuardedWriteOutcome::ExpiredBeforeWrite => {
                            let _ = ack.send(Err(GuardedWriteError::Expired));
                            break;
                        }
                        GuardedWriteOutcome::CancelledBeforeWrite => {
                            let _ = ack.send(Err(GuardedWriteError::Cancelled));
                            break;
                        }
                        GuardedWriteOutcome::Poisoned => {
                            queue.poisoned.store(true, Ordering::Release);
                            let _ = ack.send(Err(GuardedWriteError::Poisoned));
                            break;
                        }
                    }
                }
            }
        }
    });
    let mut qmp = Qmp {
        stream: Some(Stream {
            reader: tokio::io::BufReader::new(host_read),
            writer: host_startup_write,
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    qmp.enter_guarded_mode(stdin, cancel, cutoff())
        .await
        .unwrap();
    (
        qmp,
        tokio::io::BufReader::new(peer_rx),
        peer_tx,
        poisoned,
        worker,
    )
}

#[tokio::test(start_paused = true)]
async fn a_reply_ready_at_the_deadline_never_lets_the_release_be_written() {
    let cancel = Shutdown::default();
    let (mut qmp, mut peer_rx, mut peer_tx, poisoned, worker) =
        guarded_pipe_pair(LiveTokioClock::new(1_000), &cancel).await;
    let stop_at = Instant::now() + Duration::from_secs(1);
    let trial = TrialCutoff::capture(stop_at, 2_000);
    let simulate = async {
        let mut command = String::new();
        peer_rx.read_line(&mut command).await.unwrap();
        assert_eq!(command, "{\"execute\":\"query-status\",\"id\":1}\r\n");
        // The paused reply becomes ready exactly as the deadline passes, so
        // the timeout polls a ready command future first.
        tokio::time::sleep_until(stop_at).await;
        peer_tx
            .write_all(b"{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":1}\r\n")
            .await
            .unwrap();
    };
    let ((), released) = tokio::join!(simulate, qmp.drift_release(&cancel, trial));
    assert_eq!(released, Err(ChannelError::Timeout));
    assert!(qmp.stream.is_none());
    assert!(!poisoned.load(Ordering::Acquire));
    drop(qmp);
    worker.await.unwrap();
    let mut rest = String::new();
    assert_eq!(peer_rx.read_line(&mut rest).await.unwrap(), 0, "{rest}");
}

#[tokio::test(start_paused = true)]
async fn no_drift_command_is_written_at_or_after_its_deadline() {
    let arm = DriftArm::new([0xd1; 32], &holds(), Duration::from_mins(1)).unwrap();
    let cancel = Shutdown::default();
    for command in 0..3 {
        let (mut qmp, mut peer_rx, _peer_tx, poisoned, worker) =
            guarded_pipe_pair(LiveTokioClock::new(1_000), &cancel).await;
        let stop_at = TrialCutoff::capture(Instant::now(), 1_000);
        let result = match command {
            0 => qmp.drift_arm(&cancel, stop_at, &arm).await,
            1 => qmp.drift_release(&cancel, stop_at).await,
            _ => qmp.refusal_trace(&cancel, stop_at).await.map(|_| ()),
        };
        assert_eq!(result, Err(ChannelError::Timeout));
        assert!(!poisoned.load(Ordering::Acquire));
        drop(qmp);
        worker.await.unwrap();
        let mut written = String::new();
        assert_eq!(
            peer_rx.read_line(&mut written).await.unwrap(),
            0,
            "{written}"
        );
    }
}

#[tokio::test]
async fn drift_release_queued_frame_expired_by_worker_writes_zero_bytes() {
    // Exercise worker-side expiry between `query-status` and `x-arx-drift-release`
    // on BOTH the boot-uptime clock and the monotonic clock while the caller's
    // `Instant::now()` is still strictly before `cutoff.deadline()`.
    for expire_uptime in [false, true] {
        let now = Instant::now();
        let trial = TrialCutoff::capture(now + Duration::from_secs(30), 5_000);
        let clocks = ManualClocks::new(now, 1_000);
        let cancel = Shutdown::default();
        let (mut qmp, mut peer_rx, mut peer_tx, poisoned, worker) =
            guarded_pipe_pair(Arc::clone(&clocks) as Arc<dyn ClockSource>, &cancel).await;
        let simulate = async {
            let mut command = String::new();
            peer_rx.read_line(&mut command).await.unwrap();
            assert_eq!(command, "{\"execute\":\"query-status\",\"id\":1}\r\n");
            if expire_uptime {
                clocks.set_uptime(5_000);
            } else {
                clocks.set_tokio(trial.deadline());
            }
            peer_tx
                .write_all(b"{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":1}\r\n")
                .await
                .unwrap();
        };
        let ((), released) = tokio::join!(simulate, qmp.drift_release(&cancel, trial));
        assert_eq!(released, Err(ChannelError::Timeout));
        assert!(qmp.stream.is_none());
        assert!(!poisoned.load(Ordering::Acquire));
        drop(qmp);
        worker.await.unwrap();
        let mut rest = String::new();
        assert_eq!(peer_rx.read_line(&mut rest).await.unwrap(), 0, "{rest}");
    }
}

struct WakeFlag(Arc<AtomicBool>);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[tokio::test]
async fn drift_arm_and_release_unconsumed_ack_poison_channel() {
    let arm = DriftArm::new([0xd1; 32], &holds(), Duration::from_mins(1)).unwrap();
    for send_release in [false, true] {
        let cancel = Shutdown::default();
        let clocks = LiveTokioClock::new(1_000);
        let (stdin, mut queue) = GuardedStdinQueue::pair(clocks);
        let poisoned = Arc::clone(&queue.poisoned);
        let (host_read, _peer_tx) = tokio::io::duplex(256);
        let (host_startup_write, _unused) = tokio::io::duplex(64);
        let mut qmp = Qmp {
            stream: Some(Stream {
                reader: tokio::io::BufReader::new(host_read),
                writer: host_startup_write,
                next_id: 1,
                pending: Vec::new(),
            }),
            started: true,
            installer: None,
            guarded: Some(stdin),
        };
        let woken = Arc::new(AtomicBool::new(false));
        let waker = Waker::from(Arc::new(WakeFlag(Arc::clone(&woken))));
        let mut cx = Context::from_waker(&waker);
        let trial = cutoff();
        let mut fut: std::pin::Pin<Box<dyn Future<Output = Result<(), ChannelError>> + '_>> =
            if send_release {
                Box::pin(qmp.drift_release(&cancel, trial))
            } else {
                Box::pin(qmp.drift_arm(&cancel, trial, &arm))
            };
        // First poll enqueues the guarded command and arms `PoisonOnUnconsumedAck`.
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        let Some(GuardedStdinCmd::WriteGuarded { frame, ack, .. }) = queue.rx.recv().await else {
            panic!("expected guarded drift write");
        };
        assert!(!frame.is_empty());
        // Worker publishes `Ok(())` on the oneshot ack, waking the caller.
        ack.send(Ok(())).unwrap();
        assert!(woken.load(Ordering::Acquire));
        // Caller drops the future WITHOUT polling the ready ack.
        drop(fut);
        assert!(poisoned.load(Ordering::Acquire));
        assert!(qmp.stream.is_none());
    }
}

#[tokio::test]
async fn drift_arm_short_write_or_late_completion_poisons_channel() {
    const REPLIES: &[u8] = b"{\"return\":{},\"id\":2}\r\n";
    let arm = DriftArm::new([0xd1; 32], &holds(), Duration::from_mins(1)).unwrap();

    // Case 1: short write during `x-arx-drift-arm` immediately poisons.
    let cancel = Shutdown::default();
    let (mut qmp, writes, poisoned, worker) =
        guarded_qmp_over_replies(REPLIES, &cancel, LiveTokioClock::new(1_000), Some(8), None).await;
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff(), &arm).await,
        Err(ChannelError::Io)
    );
    assert!(poisoned.load(Ordering::Acquire));
    assert!(qmp.stream.is_none());
    assert_eq!(writes.lock().unwrap().len(), 8);
    drop(qmp);
    worker.await.unwrap();

    // Case 2: write completes at/after cutoff -> post-write recheck poisons.
    let now = Instant::now();
    let trial = TrialCutoff::capture(now + Duration::from_secs(30), 5_000);
    let clocks = ManualClocks::new(now, 1_000);
    let bump = Arc::clone(&clocks);
    let calls = Arc::new(AtomicUsize::new(0));
    let bump_calls = Arc::clone(&calls);
    let (mut qmp, _writes, poisoned, worker) = guarded_qmp_over_replies(
        REPLIES,
        &cancel,
        Arc::clone(&clocks) as Arc<dyn ClockSource>,
        None,
        Some(Box::new(move || {
            bump_calls.fetch_add(1, Ordering::AcqRel);
            bump.set_tokio(trial.deadline());
        })),
    )
    .await;
    assert_eq!(
        qmp.drift_arm(&cancel, trial, &arm).await,
        Err(ChannelError::Io)
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(poisoned.load(Ordering::Acquire));
    assert!(qmp.stream.is_none());
    drop(qmp);
    worker.await.unwrap();
}

#[tokio::test]
async fn guarded_powerdown_routes_through_guarded_stdin_and_respects_cutoff() {
    let cancel = Shutdown::default();
    let now = Instant::now();
    let trial = TrialCutoff::capture(now + Duration::from_secs(10), 5_000);
    let clocks = ManualClocks::new(now, 1_000);
    let (qmp, mut peer_rx, mut peer_tx, poisoned, worker) =
        guarded_pipe_pair(Arc::clone(&clocks) as Arc<dyn ClockSource>, &cancel).await;
    let simulate = async {
        let mut command = String::new();
        peer_rx.read_line(&mut command).await.unwrap();
        assert_eq!(command, "{\"execute\":\"system_powerdown\",\"id\":1}\r\n");
        peer_tx
            .write_all(
                b"{\"return\":{},\"id\":1}\r\n\
                  {\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
            )
            .await
            .unwrap();
    };
    let ((), result) = tokio::join!(simulate, qmp.powerdown_by(&cancel, trial));
    assert_eq!(result, Ok(()));
    assert!(!poisoned.load(Ordering::Acquire));
    worker.await.unwrap();

    // Expired uptime cutoff skips writing `system_powerdown`.
    clocks.set_uptime(5_000);
    let (qmp, mut peer_rx, _peer_tx, poisoned, worker) =
        guarded_pipe_pair(Arc::clone(&clocks) as Arc<dyn ClockSource>, &cancel).await;
    assert_eq!(
        qmp.powerdown_by(&cancel, trial).await,
        Err(ChannelError::Timeout)
    );
    assert!(!poisoned.load(Ordering::Acquire));
    worker.await.unwrap();
    let mut written = String::new();
    assert_eq!(
        peer_rx.read_line(&mut written).await.unwrap(),
        0,
        "{written}"
    );
}

/// The libslirp harness produces these records byte for byte
/// (`assert_golden` in `arx-egress-test.c`, uptime set to 1): the held TCP
/// retry of row 3 and the held UDP retry of row 5.
const GOLDEN_TCP: &str = "070406020000000100000000000000010a00020f000000000000000000000000c0a8010a0000000000000000000000009c42005011223344000000000000000000000000000000000000000000000000000000000000000300000007";
const GOLDEN_UDP: &str = "070411000000000200000000000000010a00020f000000000000000000000000c0a8010a0000000000000000000000009c430035fe3e6ab9f94efd88eab2c6fd266699c970d10b57262df84c34e164df6b91723a0000000500000008";

#[test]
fn c_produced_golden_records_decode_field_for_field() {
    const PATCH: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/arxcovo-refusal-trace.patch"
    ));
    assert!(PATCH.contains(GOLDEN_TCP) && PATCH.contains(GOLDEN_UDP));
    let schedule = "d12f7e".to_owned() + &"00".repeat(29);
    let value = json!({
        "version": WIRE_VERSION,
        "records": format!("{GOLDEN_TCP}{GOLDEN_UDP}"),
        "schedule": schedule,
    });
    let trace = RefusalTrace::decode(value).unwrap();
    assert_eq!(&trace.schedule().unwrap()[..3], &[0xd1, 0x2f, 0x7e]);
    let records: Vec<&[u8]> = trace.as_ref().chunks_exact(RECORD_BYTES).collect();
    let [tcp, udp] = records[..] else {
        panic!("two records")
    };
    let guest = [10, 0, 2, 15];
    let peer = [192, 168, 1, 10];
    for (record, site_protocol_flags, sequence, ports, row, flow) in [
        (tcp, [HELD, 4, 6, 0x02], 1, [0x9c, 0x42, 0x00, 0x50], 3, 7),
        (udp, [HELD, 4, 17, 0x00], 2, [0x9c, 0x43, 0x00, 0x35], 5, 8),
    ] {
        assert_eq!(record[..4], site_protocol_flags);
        assert_eq!(be32(record, 4), sequence);
        assert_eq!(timestamp(record), 1);
        assert_eq!(record[16..20], guest);
        assert!(record[20..32].iter().all(|byte| *byte == 0));
        assert_eq!(record[32..36], peer);
        assert!(record[36..48].iter().all(|byte| *byte == 0));
        assert_eq!(record[48..52], ports);
        assert_eq!((be32(record, 84), be32(record, 88)), (row, flow));
    }
    // TCP carries its sequence number; UDP the SHA-256 of its payload.
    assert_eq!(tcp[52..56], [0x11, 0x22, 0x33, 0x44]);
    assert!(tcp[56..84].iter().all(|byte| *byte == 0));
    let mut tag = [0_u8; 16];
    tag[..6].copy_from_slice(&[0x7a, 0x67, 1, 2, 3, 4]);
    let digest: [u8; 32] = sha2::Sha256::digest(tag).into();
    assert_eq!(udp[52..84], digest);
}

#[tokio::test]
async fn cancelled_drift_commands_consume_the_channel() {
    let cancel = Shutdown::default();
    let (mut qmp, _writes, poisoned, worker) =
        guarded_qmp_over_replies(b"", &cancel, LiveTokioClock::new(1_000), None, None).await;
    cancel.cancel();
    assert_eq!(
        qmp.drift_release(&cancel, cutoff()).await,
        Err(ChannelError::Cancelled)
    );
    assert!(qmp.stream.is_none());
    assert!(matches!(
        qmp.refusal_trace(&cancel, cutoff()).await,
        Err(ChannelError::Closed)
    ));
    assert!(!poisoned.load(Ordering::Acquire));
    drop(qmp);
    worker.await.unwrap();
}

#[tokio::test]
async fn enter_guarded_mode_poisons_and_consumes_when_cancelled_during_final_uptime_sample() {
    struct CancelOnThirdUptime {
        tokio_now: Instant,
        calls: AtomicUsize,
        cancel: Shutdown,
    }
    impl ClockSource for CancelOnThirdUptime {
        fn tokio_now(&self) -> Instant {
            self.tokio_now
        }

        fn uptime_ms(&self) -> u64 {
            // 1: pre-enqueue check, 2: post-ack check inside `bounded`,
            // 3: final commit check after `bounded` returned `Ok(())`.
            if self.calls.fetch_add(1, Ordering::AcqRel) == 2 {
                self.cancel.cancel();
            }
            1_000
        }
    }

    let cancel = Shutdown::default();
    let now = Instant::now();
    let trial = TrialCutoff::capture(now + Duration::from_secs(30), 5_000);
    let clocks = Arc::new(CancelOnThirdUptime {
        tokio_now: now,
        calls: AtomicUsize::new(0),
        cancel: cancel.clone(),
    });
    let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&clocks) as Arc<dyn ClockSource>);
    let poisoned = Arc::clone(&queue.poisoned);
    let worker = spawn_buf_guarded_worker(
        queue,
        Shutdown::default(),
        SharedBufPipe {
            written: Arc::new(Mutex::new(Vec::new())),
            max_write: None,
            after_write: None,
        },
    );
    let mut qmp = Qmp {
        stream: Some(Stream {
            reader: tokio::io::BufReader::new(b"".as_slice()),
            writer: Vec::new(),
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    assert_eq!(
        qmp.enter_guarded_mode(stdin, &cancel, trial).await,
        Err(ChannelError::Cancelled)
    );
    assert!(poisoned.load(Ordering::Acquire));
    assert!(qmp.stream.is_none());
    assert!(qmp.guarded.is_none());
    assert_eq!(clocks.calls.load(Ordering::Acquire), 3);
    drop(qmp);
    worker.await.unwrap();
}
