//! Bounded fixture-only commands over a held qualifier child's QMP pipes:
//! the read-only refusal trace and the one-shot drift checkpoint
//! (ADR 0087 amendment 2). The patched backend serves them only when the
//! open-minimal fixture launch argument enabled the trace.
use super::{
    ChannelError, Command, Events, Qmp, RunStatus, Status, Stream, bounded,
    guarded_stdin::{GuardedStdin, TrialCutoff},
};
use crate::service::Shutdown;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    ops::Range,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

const RECORD_BYTES: usize = 92;
const MAX_RECORDS: usize = 256;
const WIRE_VERSION: u8 = 2;
const DIGEST_BYTES: usize = 32;
const UNBOUND: u32 = u32::MAX;
/// The backend's fixed cap on drift rows in one armed group.
pub(in crate::vm) const MAX_DRIFT_HOLDS: usize = 16;
const MAX_DRIFT_TTL: Duration = Duration::from_mins(10);
/// The guest's own 10.0.2.0/24 user network.
const GUEST_NETWORK: [u8; 3] = [10, 0, 2];

// Refusal sites, as tabulated in tools/qemu/README.md.
const TCP_GATE: u8 = 2;
const UDP_GATE: u8 = 5;
const HELD: u8 = 7;
const HELD_DROP: u8 = 8;

pub(in crate::vm) struct RefusalTrace {
    records: Vec<u8>,
    schedule: Option<[u8; DIGEST_BYTES]>,
}

impl AsRef<[u8]> for RefusalTrace {
    fn as_ref(&self) -> &[u8] {
        &self.records
    }
}

fn lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn be32(record: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(record[at..at + 4].try_into().expect("record width"))
}

impl RefusalTrace {
    fn decode(value: Value) -> Result<Self, ChannelError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u8,
            records: String,
            schedule: String,
        }

        let wire: Wire = serde_json::from_value(value).map_err(|_| ChannelError::Invalid)?;
        if wire.records.len() > 2 * MAX_RECORDS * RECORD_BYTES
            || wire.schedule.len() > 2 * DIGEST_BYTES
        {
            return Err(ChannelError::Oversize);
        }
        if wire.version != WIRE_VERSION
            || !wire.records.len().is_multiple_of(2 * RECORD_BYTES)
            || !matches!(wire.schedule.len(), 0 | 64)
            || !lower_hex(&wire.records)
            || !lower_hex(&wire.schedule)
        {
            return Err(ChannelError::Invalid);
        }
        let records = hex::decode(wire.records).map_err(|_| ChannelError::Invalid)?;
        let schedule = match wire.schedule.as_str() {
            "" => None,
            digest => {
                let mut bytes = [0; DIGEST_BYTES];
                hex::decode_to_slice(digest, &mut bytes).map_err(|_| ChannelError::Invalid)?;
                Some(bytes)
            }
        };
        let mut previous = 0;
        for (index, record) in records.chunks_exact(RECORD_BYTES).enumerate() {
            let at = timestamp(record);
            let site = record[0];
            // Bytes 84..92 bind a record to its drift row and logical flow.
            let bound = match (be32(record, 84), be32(record, 88)) {
                (UNBOUND, UNBOUND) => false,
                (UNBOUND, _) | (_, UNBOUND) => return Err(ChannelError::Invalid),
                _ => true,
            };
            // Holds and drops are always bound; only the gate refusals of a
            // release may be; every other site never is.
            let binding_ok = match site {
                HELD | HELD_DROP => bound,
                TCP_GATE | UDP_GATE => true,
                _ => !bound,
            };
            // IPv6 is refused only at ingress; every other site is IPv4.
            let shape = match record[1] {
                4 => matches!(
                    (site, record[2]),
                    (1 | 6, _) | (TCP_GATE, 6) | (UDP_GATE, 17) | (3 | HELD | HELD_DROP, 6 | 17)
                ),
                6 => site == 4,
                _ => false,
            };
            if be32(record, 4) as usize != index + 1
                || at == 0
                || at < previous
                || !binding_ok
                || (bound && schedule.is_none())
                || !shape
            {
                return Err(ChannelError::Invalid);
            }
            previous = at;
        }
        Ok(Self { records, schedule })
    }

    pub(in crate::vm) fn is_empty(&self) -> bool {
        self.as_ref().is_empty()
    }

    /// The armed drift schedule digest, absent until the checkpoint is armed.
    pub(in crate::vm) fn schedule(&self) -> Option<&[u8; DIGEST_BYTES]> {
        self.schedule.as_ref()
    }

    pub(in crate::vm) fn within(&self, window: Range<u64>) -> bool {
        !self.is_empty()
            && self
                .as_ref()
                .chunks_exact(RECORD_BYTES)
                .all(|record| window.contains(&timestamp(record)))
    }
}

fn timestamp(record: &[u8]) -> u64 {
    u64::from_be_bytes(record[8..16].try_into().expect("record width"))
}

/// How the backend recognizes one drift row's retry on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the fixture channel PR dispatches the drift group"
    )
)]
pub(in crate::vm) enum DriftRetry {
    /// A TCP connection retry: a SYN from this guest source port.
    Tcp { source_port: NonZeroU16 },
    /// A UDP send whose payload starts with the per-attempt tag, from any
    /// guest source port or the given one.
    Udp {
        tag: [u8; 16],
        source_port: Option<NonZeroU16>,
    },
}

/// One drift row of the checked schedule. The qualifier builds it from the
/// enrollment; it carries no packet bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct DriftHold {
    pub(in crate::vm) row: u32,
    pub(in crate::vm) flow: u32,
    pub(in crate::vm) target: SocketAddrV4,
    pub(in crate::vm) retry: DriftRetry,
}

/// A validated `x-arx-drift-arm` request. The backend repeats every check.
pub(in crate::vm) struct DriftArm(Value);

impl DriftArm {
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the fixture channel PR dispatches the drift group"
        )
    )]
    pub(in crate::vm) fn new(
        schedule: [u8; DIGEST_BYTES],
        holds: &[DriftHold],
        ttl: Duration,
    ) -> Option<Self> {
        let ttl_ms = u32::try_from(ttl.as_millis()).ok()?;
        let tcp = |hold: &DriftHold| matches!(hold.retry, DriftRetry::Tcp { .. });
        let valid_target = |target: &SocketAddrV4| {
            let ip: Ipv4Addr = *target.ip();
            target.port() != 0 && !ip.is_unspecified() && ip.octets()[..3] != GUEST_NETWORK
        };
        let valid = (1..=MAX_DRIFT_HOLDS).contains(&holds.len())
            && ttl_ms >= 1
            && ttl <= MAX_DRIFT_TTL
            && ttl.subsec_nanos().is_multiple_of(1_000_000)
            && holds.windows(2).all(|pair| pair[0].row < pair[1].row)
            && holds.iter().enumerate().all(|(index, hold)| {
                hold.row != UNBOUND
                    && hold.flow != UNBOUND
                    && valid_target(&hold.target)
                    && !matches!(hold.retry, DriftRetry::Udp { tag, .. } if tag == [0; 16])
                    && holds[..index]
                        .iter()
                        .all(|other| other.target != hold.target || tcp(other) != tcp(hold))
            });
        if !valid {
            return None;
        }
        let holds: Vec<Value> = holds
            .iter()
            .map(|hold| {
                let mut entry = json!({
                    "row": hold.row,
                    "flow": hold.flow,
                    "address": hold.target.ip().to_string(),
                    "port": hold.target.port(),
                });
                let fields = entry.as_object_mut().expect("object literal");
                match hold.retry {
                    DriftRetry::Tcp { source_port } => {
                        fields.insert("transport".into(), "tcp".into());
                        fields.insert("source-port".into(), source_port.get().into());
                    }
                    DriftRetry::Udp { tag, source_port } => {
                        fields.insert("transport".into(), "udp".into());
                        fields.insert("tag".into(), hex::encode(tag).into());
                        if let Some(port) = source_port {
                            fields.insert("source-port".into(), port.get().into());
                        }
                    }
                }
                entry
            })
            .collect();
        Some(Self(json!({
            "schedule": hex::encode(schedule),
            "holds": holds,
            "ttl-ms": ttl_ms,
        })))
    }

    pub(super) fn arguments(&self) -> &Value {
        &self.0
    }
}

/// `bounded` polls the command future before its timer and checks the
/// absolute cutoff only after success, so a ready reply at the deadline could
/// still let the client enqueue the next write. Checking before enqueueing
/// avoids submitting an already-expired frame, while the guarded stdin worker
/// (`GuardedStdin` / `write_guarded_pipe`) enforces the dual-clock cutoff
/// immediately before each OS pipe write (monotonic clock checked last) and
/// poisons on unconsumed acks, short writes, or late completion.
fn before(deadline: Instant) -> Result<(), ChannelError> {
    if Instant::now() >= deadline {
        return Err(ChannelError::Timeout);
    }
    Ok(())
}

fn empty_return(value: Value) -> Result<(), ChannelError> {
    match value {
        Value::Object(fields) if fields.is_empty() => Ok(()),
        _ => Err(ChannelError::Invalid),
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Qmp<R, W> {
    /// A correlated error or refusal consumes complete exchanges. Keep the
    /// QMP channel for the checked drain and return the refusal. Any other
    /// failure, or any latched guarded-stdin poison, consumes the stream.
    fn settle<T>(
        &mut self,
        stream: Stream<R, W>,
        result: Result<T, ChannelError>,
    ) -> Result<T, ChannelError> {
        if self.guarded.as_ref().is_some_and(GuardedStdin::is_poisoned) {
            return Err(ChannelError::Io);
        }
        if matches!(
            result,
            Ok(_) | Err(ChannelError::Remote | ChannelError::Refused)
        ) {
            self.stream = Some(stream);
        }
        result
    }

    /// The sealed fixture caller supplies its native cutoff and holds the
    /// process while reading this snapshot. Before startup `cont`, the initial
    /// empty check runs on the startup channel; after `cont`, it requires
    /// guarded stdin mode and writes through `GuardedStdin`. Loss is a QMP
    /// error.
    pub(in crate::vm) async fn refusal_trace(
        &mut self,
        cancel: &Shutdown,
        cutoff: TrialCutoff,
    ) -> Result<RefusalTrace, ChannelError> {
        if self.installer.is_some() || (self.started != self.guarded.is_some()) {
            return Err(ChannelError::Unexpected);
        }
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        let result = {
            let guarded = self.guarded.as_ref();
            bounded(cancel, cutoff.deadline(), async {
                before(cutoff.deadline())?;
                let reply = match guarded {
                    Some(guarded) => {
                        stream
                            .command_guarded(
                                guarded,
                                cutoff,
                                Command::RefusalTrace,
                                &mut Events::default(),
                            )
                            .await
                    }
                    None => {
                        stream
                            .command(Command::RefusalTrace, &mut Events::default())
                            .await
                    }
                };
                reply.and_then(RefusalTrace::decode)
            })
            .await
        };
        self.settle(stream, result)
    }

    /// Arms the single-use drift checkpoint over the guarded stdin channel
    /// before the guest submits its retries. The backend refuses it once its
    /// fault has latched.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the fixture channel PR dispatches the drift group"
        )
    )]
    pub(in crate::vm) async fn drift_arm(
        &mut self,
        cancel: &Shutdown,
        cutoff: TrialCutoff,
        arm: &DriftArm,
    ) -> Result<(), ChannelError> {
        if self.installer.is_some() || !self.started || self.guarded.is_none() {
            return Err(ChannelError::Unexpected);
        }
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        let result = {
            let guarded = self.guarded.as_ref().expect("checked guarded presence");
            bounded(cancel, cutoff.deadline(), async {
                before(cutoff.deadline())?;
                empty_return(
                    stream
                        .command_guarded(
                            guarded,
                            cutoff,
                            Command::DriftArm(arm),
                            &mut Events::default(),
                        )
                        .await?,
                )
            })
            .await
        };
        self.settle(stream, result)
    }

    /// Releases the held group once over the guarded stdin channel. QEMU must
    /// report the guest paused; the backend then requires its latched,
    /// quiesced fault and accepts only refusals at the policy gate. Never
    /// resumes the guest. The release is single shot: with the guest not
    /// paused it is still sent, so the backend consumes and discards the
    /// group, and the call is refused.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the fixture channel PR dispatches the drift group"
        )
    )]
    pub(in crate::vm) async fn drift_release(
        &mut self,
        cancel: &Shutdown,
        cutoff: TrialCutoff,
    ) -> Result<(), ChannelError> {
        if self.installer.is_some() || !self.started || self.guarded.is_none() {
            return Err(ChannelError::Unexpected);
        }
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        let result = {
            let guarded = self.guarded.as_ref().expect("checked guarded presence");
            bounded(cancel, cutoff.deadline(), async {
                let mut events = Events::default();
                before(cutoff.deadline())?;
                let status: Status = serde_json::from_value(
                    stream
                        .command_guarded(guarded, cutoff, Command::Status, &mut events)
                        .await?,
                )
                .map_err(|_| ChannelError::Invalid)?;
                let paused = !status.running && status.status == RunStatus::Paused;
                before(cutoff.deadline())?;
                match (
                    paused,
                    stream
                        .command_guarded(guarded, cutoff, Command::DriftRelease, &mut events)
                        .await,
                ) {
                    (true, reply) => empty_return(reply?),
                    // The backend refuses a release while the guest runs and
                    // discards the group; anything else is unexpected.
                    (false, Err(ChannelError::Remote)) => Err(ChannelError::Refused),
                    (false, Err(error)) => Err(error),
                    (false, Ok(_)) => Err(ChannelError::Unexpected),
                }
            })
            .await
        };
        self.settle(stream, result)
    }
}

#[cfg(test)]
mod tests;
