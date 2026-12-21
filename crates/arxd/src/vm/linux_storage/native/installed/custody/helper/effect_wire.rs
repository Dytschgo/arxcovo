//! Operation records on an already authenticated writer connection.
#![forbid(unsafe_code)]

use super::{peer::LivePeer, wire};
use crate::{
    store::vm::linux_test::ReleaseOwner,
    vm::{
        Id,
        linux_preparation::{Checkpoint, PreparationLeaf},
        linux_storage::{
            clone::writer::Allocation,
            native::{installed::UNCONFIRMED, lease::GrantFacts},
            preparation::PreparationPhase,
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    event::PollFlags,
    time::{ClockId, clock_gettime},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    os::fd::{AsFd, OwnedFd},
    time::{Duration, Instant},
};

const HEADER: usize = 208;
pub(super) const RESTART: u8 = 13;
pub(super) const BIRTH: u8 = 14;
pub(super) const MEASURE: u8 = 15;
const TAG: &[u8; 8] = b"ARXWFX01";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct Activation {
    pub(in crate::vm::linux_storage) epoch: i64,
    pub(in crate::vm::linux_storage) lease: Id,
    pub(in crate::vm::linux_storage) generation: u64,
    pub(in crate::vm::linux_storage) previous_boot: Option<Id>,
    pub(in crate::vm::linux_storage) cleanup: Option<CleanupAuthority>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct CleanupAuthority {
    pub(in crate::vm::linux_storage) preparation: Id,
    pub(in crate::vm::linux_storage) predecessor:
        crate::store::vm::linux_test::qualification::WriterPin,
    pub(in crate::vm::linux_storage) journal: [u8; 32],
    pub(in crate::vm::linux_storage) allocation: Allocation,
    pub(in crate::vm::linux_storage) scope: Id,
    pub(in crate::vm::linux_storage) anchor: Id,
    pub(in crate::vm::linux_storage) challenge: Id,
    pub(in crate::vm::linux_storage) supervisor: Id,
    pub(in crate::vm::linux_storage) deadline: u64,
    pub(in crate::vm::linux_storage) owner: ReleaseOwner,
}

impl Activation {
    pub(in crate::vm::linux_storage) fn validate(self) -> Result<()> {
        ensure!(
            self.epoch > 0
                && self.generation > 0
                && self.lease != [0; 16]
                && self.previous_boot != Some([0; 16]),
            UNCONFIRMED
        );
        if let Some(cleanup) = self.cleanup {
            ensure!(
                self.previous_boot.is_none()
                    && self.epoch == cleanup.predecessor.epoch
                    && self.lease != cleanup.predecessor.lease
                    && self.generation > cleanup.predecessor.generation
                    && cleanup.predecessor.helper != [0; 16]
                    && cleanup.predecessor.boot != [0; 16]
                    && cleanup.predecessor.binding != [0; 32]
                    && cleanup.predecessor.lease != [0; 16]
                    && cleanup.journal != [0; 32]
                    && ![
                        cleanup.preparation,
                        cleanup.scope,
                        cleanup.anchor,
                        cleanup.challenge,
                        cleanup.supervisor
                    ]
                    .contains(&[0; 16])
                    && cleanup.owner.route == crate::store::vm::linux_test::ReleaseRoute::Staging
                    && cleanup.owner.activity > 0
                    && cleanup.owner.boot.is_none()
                    && cleanup.deadline > monotonic_ms()?,
                UNCONFIRMED
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::vm::linux_storage) enum PreparedStep {
    Seed,
    Vars,
    Disk,
    Slot,
}

/// Names are derived from allocation IDs and closed role enums in the helper.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::vm::linux_storage) enum Effect {
    StageFlat,
    PublishFlat {
        object: Id,
    },
    WriteFlat {
        object: Id,
        length: u64,
        sha256: [u8; 32],
    },
    InspectFlat,
    InspectProbe {
        check: ProbeCheck,
    },
    RemoveFlat {
        object: Id,
    },
    SyncFlatAbsence,
    RemovePrepared {
        step: PreparedStep,
    },
    SyncPreparedAbsence,
    InspectPreparationRoot,
    CreatePreparedSlot,
    CreatePreparedLeaf {
        role: PreparationLeaf,
        length: u64,
        sha256: [u8; 32],
    },
    FinishPrepared,
    BirthMedia {
        seed: crate::vm::paths::ArtifactPin,
    },
    RestartMedia {
        seed: crate::vm::paths::ArtifactPin,
    },
    /// ADR 0101 B08-B. Identifiers only, never a path or descriptor. The writer
    /// resolves `prepare-<generation>/cidata.iso` from its own pinned allocation
    /// and replies with the 32-byte fs-verity measurement alone.
    MeasureSeed {
        generation: Id,
        volume: u64,
        file: Id,
        size: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::vm::linux_storage) enum ProbeCheck {
    Admission { bytes: u64, objects: u64 },
    Baseline { bytes: u64, oversized: u64 },
    Observation,
}

pub(in crate::vm::linux_storage) const UNASSIGNED: Allocation = Allocation {
    operation: [0; 16],
    generation: [0; 16],
    activity: 0,
    vars: [0; 16],
    key: [0; 16],
};

impl Effect {
    pub(in crate::vm::linux_storage) fn is_preparation(&self) -> bool {
        matches!(
            self,
            Self::InspectPreparationRoot
                | Self::CreatePreparedSlot
                | Self::CreatePreparedLeaf { .. }
                | Self::FinishPrepared
        )
    }

    pub(in crate::vm::linux_storage) fn opcode(&self) -> u8 {
        match self {
            Self::StageFlat => 1,
            Self::PublishFlat { .. } => 2,
            Self::WriteFlat { .. } => 3,
            Self::InspectFlat | Self::InspectProbe { .. } => 4,
            Self::RemoveFlat { .. } => 5,
            Self::SyncFlatAbsence => 6,
            Self::RemovePrepared { .. } => 7,
            Self::SyncPreparedAbsence => 8,
            Self::InspectPreparationRoot => 9,
            Self::CreatePreparedSlot => 10,
            Self::CreatePreparedLeaf { .. } => 11,
            Self::FinishPrepared => 12,
            Self::RestartMedia { .. } => RESTART,
            Self::BirthMedia { .. } => BIRTH,
            Self::MeasureSeed { .. } => MEASURE,
        }
    }

    pub(super) fn takes_input(&self) -> bool {
        matches!(
            self,
            Self::WriteFlat { .. } | Self::CreatePreparedLeaf { .. }
        )
    }

    pub(in crate::vm::linux_storage) fn check(&self, activation: Activation) -> Result<()> {
        let recovery = matches!(
            self,
            Self::InspectFlat
                | Self::RemoveFlat { .. }
                | Self::SyncFlatAbsence
                | Self::RemovePrepared { .. }
                | Self::SyncPreparedAbsence
        );
        ensure!(
            if activation.cleanup.is_some() {
                matches!(
                    self,
                    Self::InspectFlat | Self::RemoveFlat { .. } | Self::SyncFlatAbsence
                )
            } else if activation.previous_boot.is_some() {
                recovery
            } else {
                !matches!(self, Self::SyncFlatAbsence)
            },
            UNCONFIRMED
        );
        match self {
            Self::RestartMedia { seed } | Self::BirthMedia { seed } => {
                ensure!(
                    (1..=64 * 1024 * 1024).contains(&seed.size) && seed.sha256 != [0; 32],
                    UNCONFIRMED
                );
            }
            Self::MeasureSeed { .. } => {
                ensure!(self.seed_identifiers_valid(), UNCONFIRMED);
            }
            Self::PublishFlat { object } | Self::RemoveFlat { object } => {
                ensure!(*object != [0; 16], UNCONFIRMED);
            }
            Self::WriteFlat {
                object,
                length,
                sha256,
            } => {
                ensure!(
                    *object != [0; 16] && *length > 0 && *sha256 != [0; 32],
                    UNCONFIRMED
                );
            }
            Self::CreatePreparedLeaf { length, sha256, .. } => {
                ensure!(*length > 0 && *sha256 != [0; 32], UNCONFIRMED);
            }
            _ => {}
        }
        Ok(())
    }

    /// `MeasureSeed` identifiers: a nonzero generation and device, a nonzero inode
    /// that a Linux `u64` `st_ino` can hold (zero-extended little-endian) and a
    /// bounded seed size. Callers check this before queueing, so a malformed
    /// request never reaches, or costs, a healthy writer session.
    pub(in crate::vm::linux_storage) fn seed_identifiers_valid(&self) -> bool {
        match self {
            Self::MeasureSeed {
                generation,
                volume,
                file,
                size,
            } => {
                *generation != [0; 16]
                    && *volume != 0
                    && file[..8] != [0; 8]
                    && file[8..] == [0; 8]
                    && (1..=64 * 1024 * 1024).contains(size)
            }
            _ => false,
        }
    }

    pub(in crate::vm::linux_storage) fn accepts(&self, reply: &Reply) -> bool {
        match (self, reply) {
            (Self::StageFlat, Reply::Staged { object }) => *object != [0; 16],
            (Self::MeasureSeed { .. }, Reply::Measured { verity }) => *verity != [0; 32],
            (Self::InspectFlat, Reply::Flat { object, .. }) => *object != Some([0; 16]),
            (
                Self::InspectProbe {
                    check: ProbeCheck::Admission { .. },
                },
                Reply::Complete,
            ) => true,
            (Self::InspectProbe { .. }, Reply::Flat { object, .. }) => *object != Some([0; 16]),
            (
                Self::PublishFlat { .. }
                | Self::WriteFlat { .. }
                | Self::RemoveFlat { .. }
                | Self::SyncFlatAbsence
                | Self::RemovePrepared { .. }
                | Self::SyncPreparedAbsence
                | Self::FinishPrepared,
                Reply::Complete,
            ) => true,
            (
                Self::InspectPreparationRoot,
                Reply::Member {
                    checkpoint: Checkpoint::Root(_),
                    incarnation,
                },
            )
            | (
                Self::CreatePreparedSlot,
                Reply::Member {
                    checkpoint: Checkpoint::Slot(_),
                    incarnation,
                },
            ) => *incarnation != [0; 16],
            (
                Self::CreatePreparedLeaf { role, .. },
                Reply::Member {
                    checkpoint: Checkpoint::Leaf(actual, _),
                    incarnation,
                },
            ) => role == actual && *incarnation != [0; 16],
            _ => false,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct PreparedReadback {
    pub(in crate::vm::linux_storage) phase: PreparationPhase,
    pub(in crate::vm::linux_storage) target: Checkpoint,
    pub(in crate::vm::linux_storage) members: Vec<(Checkpoint, Id)>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct Work {
    pub(in crate::vm::linux_storage) effect: Effect,
    pub(in crate::vm::linux_storage) allocation: Allocation,
    pub(in crate::vm::linux_storage) grant: GrantFacts,
    pub(in crate::vm::linux_storage) owner: Option<ReleaseOwner>,
    pub(in crate::vm::linux_storage) prepared: Option<PreparedReadback>,
}

impl Work {
    pub(super) fn assignment(&self) -> Result<Option<Allocation>> {
        if matches!(
            self.effect,
            Effect::InspectProbe {
                check: ProbeCheck::Admission { .. }
            }
        ) {
            ensure!(self.allocation == UNASSIGNED, UNCONFIRMED);
            Ok(None)
        } else {
            ensure!(self.allocation != UNASSIGNED, UNCONFIRMED);
            Ok(Some(self.allocation))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::vm::linux_storage) enum Reply {
    Refused,
    Media,
    Complete,
    Staged {
        object: Id,
    },
    Member {
        checkpoint: Checkpoint,
        incarnation: Id,
    },
    Flat {
        object: Option<Id>,
        live_objects: u64,
        charged_bytes: u64,
        named_bytes: u64,
    },
    Measured {
        verity: [u8; 32],
    },
}

#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub(super) qualification: &'a wire::Qualification,
    pub(super) activation: Activation,
}

#[derive(Clone, Copy)]
pub(super) struct Sequence(u64);

impl Sequence {
    pub(super) const fn qualified() -> Self {
        Self(1)
    }

    pub(super) fn next(&mut self) -> Result<u64> {
        self.0 = self.0.checked_add(1).ok_or(UNCONFIRMED)?;
        Ok(self.0)
    }
}

pub(super) struct Record<T> {
    pub(super) operation: u8,
    pub(super) sequence: u64,
    pub(super) deadline: u64,
    pub(super) body: T,
}

impl Context<'_> {
    pub(super) fn ready(self) -> Result<[u8; HEADER]> {
        let mut record = self.header(true, 1, 2, 0, 0)?;
        record[..8].copy_from_slice(b"ARXWRDY1");
        Ok(record)
    }

    pub(super) fn await_ready(
        self,
        socket: &impl AsFd,
        peer: &LivePeer,
        by: Instant,
    ) -> Result<()> {
        wire::wait(socket, PollFlags::IN, by)?;
        peer.check()?;
        let mut record = [0; HEADER];
        let (length, _) = wire::packet(socket, peer.credentials, &mut record, 0)?;
        ensure!(
            length == HEADER && record == self.ready()? && Instant::now() < by,
            UNCONFIRMED
        );
        peer.check()
    }

    fn header(
        self,
        reply: bool,
        operation: u8,
        sequence: u64,
        deadline: u64,
        len: usize,
    ) -> Result<[u8; HEADER]> {
        self.activation.validate()?;
        ensure!(
            sequence > 1 && (1..=MEASURE).contains(&operation) && len <= wire::MAX_BODY,
            UNCONFIRMED
        );
        let mut head = [0; HEADER];
        head[..116].copy_from_slice(&self.qualification.identity_header());
        head[..8].copy_from_slice(TAG);
        head[8] = operation;
        head[9] = 1 + u8::from(reply);
        head[10..12].copy_from_slice(&u16::try_from(len)?.to_le_bytes());
        head[16..24].copy_from_slice(&sequence.to_le_bytes());
        head[116..124].copy_from_slice(&self.activation.epoch.to_le_bytes());
        head[124..140].copy_from_slice(&self.activation.lease);
        head[140..148].copy_from_slice(&self.activation.generation.to_le_bytes());
        head[148..156].copy_from_slice(&deadline.to_le_bytes());
        if let Some(previous) = self.activation.previous_boot {
            head[156..172].copy_from_slice(&previous);
        }
        if let Some(cleanup) = self.activation.cleanup {
            ensure!(
                cleanup.scope == self.qualification.scope.id
                    && cleanup.supervisor == self.qualification.supervisor
                    && cleanup.predecessor.helper != self.qualification.helper
                    && (deadline == 0 || deadline <= cleanup.deadline),
                UNCONFIRMED
            );
            head[176..208].copy_from_slice(&Sha256::digest(serde_json::to_vec(&cleanup)?));
        }
        Ok(head)
    }

    pub(super) fn encode<T: Serialize>(self, record: &Record<T>, reply: bool) -> Result<Vec<u8>> {
        let body = serde_json::to_vec(&record.body)?;
        let head = self.header(
            reply,
            record.operation,
            record.sequence,
            record.deadline,
            body.len(),
        )?;
        ensure!(monotonic_ms()? < record.deadline, UNCONFIRMED);
        let mut packet = Vec::with_capacity(HEADER + body.len());
        packet.extend(head);
        packet.extend(body);
        Ok(packet)
    }

    pub(super) fn decode<T: DeserializeOwned>(
        self,
        packet: &[u8],
        reply: bool,
        sequence: u64,
    ) -> Result<Record<T>> {
        ensure!(
            (HEADER + 2..=HEADER + wire::MAX_BODY).contains(&packet.len()),
            UNCONFIRMED
        );
        let (head, body) = packet.split_at(HEADER);
        let deadline = u64::from_le_bytes(head[148..156].try_into()?);
        let operation = head[8];
        ensure!(
            monotonic_ms()? < deadline
                && deadline <= monotonic_ms()?.saturating_add(5_000)
                && head == self.header(reply, operation, sequence, deadline, body.len())?
                && body.first() == Some(&b'{')
                && body.last() == Some(&b'}'),
            UNCONFIRMED
        );
        Ok(Record {
            operation,
            sequence,
            deadline,
            body: serde_json::from_slice(body)?,
        })
    }

    pub(super) fn receive<T: DeserializeOwned>(
        self,
        socket: &impl AsFd,
        peer: &LivePeer,
        reply: bool,
        sequence: u64,
        by: Instant,
    ) -> Result<(Record<T>, Vec<OwnedFd>)> {
        self.receive_bounded(socket, peer, reply, sequence, by, usize::from(!reply))
    }

    pub(super) fn receive_bounded<T: DeserializeOwned>(
        self,
        socket: &impl AsFd,
        peer: &LivePeer,
        reply: bool,
        sequence: u64,
        by: Instant,
        limit: usize,
    ) -> Result<(Record<T>, Vec<OwnedFd>)> {
        wire::wait(socket, PollFlags::IN, by)?;
        peer.check()?;
        let mut bytes = [0; HEADER + wire::MAX_BODY];
        let (length, fds) = wire::packet(socket, peer.credentials, &mut bytes, limit)?;
        let record = self.decode(&bytes[..length], reply, sequence)?;
        peer.check()?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok((record, fds))
    }
}

/// Below the 5 s wire lease, so rounding on either clock stays inside it.
const WIRE_STEP: Duration = Duration::from_millis(4_950);

/// The deadline of one wire step inside a workflow that ends at `by`.
/// It never outlives the workflow, and an expired workflow gets no step.
pub(in super::super) fn wire_step_deadline(by: Instant) -> Result<Instant> {
    let now = Instant::now();
    ensure!(now < by, UNCONFIRMED);
    Ok(by.min(now + WIRE_STEP))
}

pub(in super::super) fn deadline(by: Instant) -> Result<u64> {
    // Sample the wire clock first. Time spent between samples shortens the lease.
    encode_deadline(by, monotonic_ms()?, Instant::now())
}

fn encode_deadline(by: Instant, wire_now: u64, sampled: Instant) -> Result<u64> {
    let remaining = by.saturating_duration_since(sampled).as_millis();
    ensure!((1..=5_000).contains(&remaining), UNCONFIRMED);
    Ok(wire_now
        .checked_add(remaining.try_into()?)
        .ok_or(UNCONFIRMED)?)
}

pub(super) fn remaining(deadline: u64) -> Result<Duration> {
    remaining_at(deadline, monotonic()?)
}

fn remaining_at(deadline: u64, elapsed: Duration) -> Result<Duration> {
    // The receiver charges every started millisecond against the wire deadline.
    let elapsed_ms = u64::try_from(elapsed.as_nanos().div_ceil(1_000_000))?;
    let ms = deadline.checked_sub(elapsed_ms).ok_or(UNCONFIRMED)?;
    ensure!((1..=5_000).contains(&ms), UNCONFIRMED);
    Ok(Duration::from_millis(ms))
}

fn monotonic_ms() -> Result<u64> {
    Ok(monotonic()?.as_millis().try_into()?)
}

fn monotonic() -> Result<Duration> {
    let now = clock_gettime(ClockId::Monotonic);
    Ok(Duration::new(
        now.tv_sec.try_into()?,
        now.tv_nsec.try_into()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::linux_storage::{DirectoryIdentity, clone::writer::ClaimScope};

    #[test]
    fn delayed_deadline_sample_cannot_extend_the_wire_lease() {
        let start = Instant::now();
        let by = start + Duration::from_millis(100);
        let encode = |delay| encode_deadline(by, 1000, start + Duration::from_millis(delay));
        assert_eq!(encode(0).unwrap(), 1100);
        assert_eq!(encode(60).unwrap(), 1040);
        assert!(encode(100).is_err());

        let by = start + Duration::from_micros(1_500_600);
        let encode = |wire_now, sample| {
            encode_deadline(by, wire_now, start + Duration::from_micros(sample)).unwrap()
        };
        assert_eq!(encode(1000, 1_000_800), 1499);
        assert_eq!(encode(1001, 1_001_200), 1500);
    }

    #[test]
    fn wire_step_never_outlives_its_workflow_or_the_wire_lease() {
        assert!(wire_step_deadline(Instant::now()).is_err());

        let near = Instant::now() + Duration::from_secs(4);
        assert_eq!(wire_step_deadline(near).unwrap(), near);

        let far = Instant::now() + Duration::from_secs(20);
        assert!(deadline(far).is_err());
        let before = Instant::now();
        let step = wire_step_deadline(far).unwrap();
        assert!(before + WIRE_STEP <= step && step <= Instant::now() + WIRE_STEP);
        let left = remaining(deadline(step).unwrap()).unwrap();
        assert!((1..=5_000).contains(&left.as_millis()));
    }

    #[test]
    fn rebuilt_deadline_charges_partial_milliseconds_and_checks_limits() {
        let ms = Duration::from_millis;
        let ns = Duration::from_nanos;
        for (elapsed, left) in [
            (Duration::ZERO, 5),
            (ns(1), 4),
            (ns(999_999), 4),
            (ms(1), 4),
            (ms(1) + ns(1), 3),
        ] {
            assert_eq!(remaining_at(5, elapsed).unwrap(), ms(left));
        }
        assert_eq!(remaining_at(5_000, Duration::ZERO).unwrap(), ms(5_000));
        assert!(remaining_at(5_001, Duration::ZERO).is_err());
        assert!(remaining_at(0, Duration::ZERO).is_err());
        assert!(remaining_at(5, ms(4) + ns(1)).is_err());
        assert_eq!(remaining_at(u64::MAX, ms(u64::MAX - 1)).unwrap(), ms(1));
        assert!(remaining_at(u64::MAX, ms(u64::MAX) + ns(1)).is_err());
        assert!(remaining_at(u64::MAX, Duration::MAX).is_err());
    }

    #[test]
    fn insists_on_epoch_lease_generation_assignment_sequence_and_deadline() {
        let qualification = wire::Qualification {
            supervisor: [1; 16],
            helper: [2; 16],
            scope: ClaimScope {
                id: [3; 16],
                gid: 3001,
                anchor: [4; 16],
                baseline_objects: 1,
                baseline_bytes: 4096,
            },
            anchor: DirectoryIdentity {
                mount: 9,
                device: (7, 2),
                inode: 10,
            },
        };
        let active = Activation {
            epoch: 6,
            lease: [7; 16],
            generation: 8,
            previous_boot: Some([9; 16]),
            cleanup: None,
        };
        let context = Context {
            qualification: &qualification,
            activation: active,
        };
        let record = Record {
            operation: Effect::SyncFlatAbsence.opcode(),
            sequence: 2,
            deadline: deadline(Instant::now() + Duration::from_secs(4)).unwrap(),
            body: Effect::SyncFlatAbsence,
        };
        let packet = context.encode(&record, false).unwrap();
        assert_eq!(
            context.decode::<Effect>(&packet, false, 2).unwrap().body,
            record.body
        );
        assert!(context.decode::<Effect>(&packet, false, 3).is_err());
        assert!(context.decode::<Effect>(&packet, true, 2).is_err());
        for offset in [24, 40, 56, 72, 76, 92, 108, 116, 124, 140, 156] {
            let mut substituted = packet.clone();
            substituted[offset] ^= 1;
            assert!(context.decode::<Effect>(&substituted, false, 2).is_err());
        }
        let mut late = packet.clone();
        late[148..156].fill(0);
        assert!(context.decode::<Effect>(&late, false, 2).is_err());
        let mut trailing = packet;
        trailing.push(0);
        assert!(context.decode::<Effect>(&trailing, false, 2).is_err());
        assert!(
            context
                .decode::<Effect>(&[0; HEADER + wire::MAX_BODY + 1], false, 2)
                .is_err()
        );
        assert!(Effect::StageFlat.check(active).is_err());
        assert!(
            Effect::SyncFlatAbsence
                .check(Activation {
                    previous_boot: None,
                    ..active
                })
                .is_err()
        );
    }

    #[test]
    fn measure_seed_carries_identifiers_only_and_accepts_only_a_measurement() {
        let effect = Effect::MeasureSeed {
            generation: [1; 16],
            volume: 2,
            file: 3_u128.to_le_bytes(),
            size: 4096,
        };
        let active = Activation {
            epoch: 6,
            lease: [7; 16],
            generation: 8,
            previous_boot: None,
            cleanup: None,
        };
        effect.check(active).unwrap();
        assert!(effect.seed_identifiers_valid());
        assert!(!Effect::StageFlat.seed_identifiers_valid());
        assert_eq!(effect.opcode(), MEASURE);
        assert!(!effect.takes_input() && !effect.is_preparation());
        let body = serde_json::to_value(&effect).unwrap();
        let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["file", "generation", "operation", "size", "volume"]);
        assert_eq!(body["operation"], "measure_seed");
        let text = serde_json::to_string(&effect).unwrap();
        for name in ["/", "prepare", "cidata"] {
            assert!(!text.contains(name), "{text}");
        }
        let with = |generation, volume, file, size| Effect::MeasureSeed {
            generation,
            volume,
            file,
            size,
        };
        let inode = 3_u128.to_le_bytes();
        for wrong in [
            with([0; 16], 2, inode, 4096),
            // A zero device.
            with([1; 16], 0, inode, 4096),
            // A zero inode, and inodes no Linux u64 st_ino can hold.
            with([1; 16], 2, [0; 16], 4096),
            with([1; 16], 2, (1_u128 << 64).to_le_bytes(), 4096),
            with([1; 16], 2, ((1_u128 << 64) | 1).to_le_bytes(), 4096),
            with([1; 16], 2, u128::MAX.to_le_bytes(), 4096),
            with([1; 16], 2, inode, 0),
            with([1; 16], 2, inode, 64 * 1024 * 1024 + 1),
        ] {
            assert!(!wrong.seed_identifiers_valid());
            assert!(wrong.check(active).is_err());
        }
        assert!(
            with([1; 16], 2, u128::from(u64::MAX).to_le_bytes(), 4096)
                .check(active)
                .is_ok()
        );
        // Recovery leases never measure.
        assert!(
            effect
                .check(Activation {
                    previous_boot: Some([9; 16]),
                    ..active
                })
                .is_err()
        );
        assert!(effect.accepts(&Reply::Measured { verity: [5; 32] }));
        for reply in [
            Reply::Measured { verity: [0; 32] },
            Reply::Complete,
            Reply::Media,
            Reply::Refused,
        ] {
            assert!(!effect.accepts(&reply));
        }
        assert!(!Effect::StageFlat.accepts(&Reply::Measured { verity: [5; 32] }));

        let qualification = wire::Qualification {
            supervisor: [1; 16],
            helper: [2; 16],
            scope: ClaimScope {
                id: [3; 16],
                gid: 3001,
                anchor: [4; 16],
                baseline_objects: 1,
                baseline_bytes: 4096,
            },
            anchor: DirectoryIdentity {
                mount: 9,
                device: (7, 2),
                inode: 10,
            },
        };
        let context = Context {
            qualification: &qualification,
            activation: active,
        };
        let record = Record {
            operation: MEASURE,
            sequence: 2,
            deadline: deadline(Instant::now() + Duration::from_secs(4)).unwrap(),
            body: effect.clone(),
        };
        let packet = context.encode(&record, false).unwrap();
        assert_eq!(
            context.decode::<Effect>(&packet, false, 2).unwrap().body,
            effect
        );
        let reply = Record {
            operation: record.operation,
            sequence: record.sequence,
            deadline: record.deadline,
            body: Reply::Measured { verity: [5; 32] },
        };
        let packet = context.encode(&reply, true).unwrap();
        assert_eq!(
            context.decode::<Reply>(&packet, true, 2).unwrap().body,
            Reply::Measured { verity: [5; 32] }
        );
        let mut unknown = packet;
        unknown[8] = MEASURE + 1;
        assert!(context.decode::<Reply>(&unknown, true, 2).is_err());
    }
}
