//! Persist the preparation checkpoints and disposal watermark under the claim's fence.

use crate::store::vm::linux_test::{self, BootEpoch, BootRequest, ReleaseOwner};
use crate::vm::linux_preparation::{
    Checkpoint, CleanupClaim, DisposalProgress, ObjectIdentity, PreparationCleanup,
    PreparationEffects, PreparationJournal, PreparationKey, PreparationLeaf, RecoveryRecord,
    ReleasedPreparation,
};
use crate::vm::{
    ArtifactEvidence, Id, PairSlots,
    linux_storage::clone::writer::{
        Allocation, ClaimScope, Denied, HeldClaim, REFUSED, StorageEffects, StorageWriter,
        load_claim, receipt,
    },
    paths::{ArtifactPin, FileIdentity},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use std::{
    cell::Cell,
    io,
    time::{Duration, UNIX_EPOCH},
};

#[path = "release_claim.rs"]
mod release_claim;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm::linux_storage) use release_claim::{ClaimTransactions, claim_released};

pub(super) const CLAIM_INODES: u64 = 4;

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
pub(in crate::vm::linux_storage) enum PreparationPhase {
    Create,
    InProgress,
    Complete,
}

pub(in crate::vm::linux_storage) trait PreparedStorage:
    StorageEffects
{
    /// Verify the named held descriptor, scope, role and incarnation.
    fn inspect_prepared(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        change: Checkpoint,
        phase: PreparationPhase,
    ) -> Result<Id, Denied>;

    /// Compare the exact held members with independent inode and byte accounting.
    fn check_preparation_usage(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        members: &[(Checkpoint, Id)],
        phase: PreparationPhase,
    ) -> Result<(), Denied>;

    fn verify_prepared_artifact(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        role: PreparationLeaf,
        evidence: ArtifactEvidence,
    ) -> Result<(), Denied>;

    /// Independently verify the recorded worker, boot and transport for
    /// this stop/recovery/expiry owner. A live worker or channel must refuse.
    fn verify_release_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied>;

    /// Require the slot absent and synchronize its held parent. This also
    /// handles the boundary before the first slot checkpoint.
    fn sync_preparation_absence(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<(), Denied>;
}

#[path = "boot.rs"]
pub(super) mod boot;

type EncodedMember = [u8; 52];

#[derive(Clone, Copy)]
struct Member {
    identity: ObjectIdentity,
    incarnation: Id,
}

impl Member {
    fn encode(self) -> Result<EncodedMember> {
        let created = self.identity.created.duration_since(UNIX_EPOCH)?;
        let mut bytes = [0; 52];
        bytes[..8].copy_from_slice(&self.identity.volume.to_le_bytes());
        bytes[8..24].copy_from_slice(&self.identity.file);
        bytes[24..32].copy_from_slice(&created.as_secs().to_le_bytes());
        bytes[32..36].copy_from_slice(&created.subsec_nanos().to_le_bytes());
        bytes[36..].copy_from_slice(&self.incarnation);
        Ok(bytes)
    }

    fn decode(bytes: EncodedMember) -> Result<Self> {
        let nanos = u32::from_le_bytes(bytes[32..36].try_into()?);
        let incarnation = bytes[36..].try_into()?;
        ensure!(nanos < 1_000_000_000 && incarnation != [0; 16], REFUSED);
        let created = UNIX_EPOCH
            .checked_add(Duration::new(
                u64::from_le_bytes(bytes[24..32].try_into()?),
                nanos,
            ))
            .ok_or(REFUSED)?;
        Ok(Self {
            identity: ObjectIdentity {
                volume: u64::from_le_bytes(bytes[..8].try_into()?),
                file: bytes[8..24].try_into()?,
                created,
            },
            incarnation,
        })
    }
}

const ROLES: [PreparationLeaf; 3] = [
    PreparationLeaf::Seed,
    PreparationLeaf::Vars,
    PreparationLeaf::Disk,
];

struct RecordedPreparation {
    root: Option<Member>,
    slot: Option<Member>,
    leaves: [Option<Member>; 3],
    progress: DisposalProgress,
}

impl RecordedPreparation {
    fn load(db: &Connection, scope: ClaimScope) -> Result<Self> {
        let (members, progress) = db.query_row(
            "SELECT root,slot,seed,vars,disk,progress FROM linux_test_preparation_v1 WHERE scope_id=?1",
            [scope.id],
            |row| Ok(([
                row.get::<_, Option<EncodedMember>>(0)?, row.get(1)?, row.get(2)?, row.get(3)?,
                row.get(4)?,
            ], row.get::<_, u8>(5)?)),
        )?;
        let [root, slot, seed, vars, disk] =
            members.map(|member| member.map(Member::decode).transpose());
        Ok(Self {
            root: root?,
            slot: slot?,
            leaves: [seed?, vars?, disk?],
            progress: decode_progress(progress)?,
        })
    }
}

/// Verify that `linux_test_preparation_v1` for `scope_id` decodes cleanly through the
/// native F-2a `RecordedPreparation::load` decoder (requiring nonzero incarnations,
/// valid timestamps, and all five member slots).
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn verify_recorded_preparation(db: &Connection, scope_id: Id) -> Result<()> {
    let scope = ClaimScope {
        id: scope_id,
        gid: 1,
        anchor: [1; 16],
        baseline_objects: 1,
        baseline_bytes: 0,
    };
    let record = RecordedPreparation::load(db, scope)?;
    ensure!(
        record.root.is_some()
            && record.slot.is_some()
            && record.leaves.iter().all(Option::is_some)
            && record.progress == DisposalProgress::NotStarted,
        REFUSED
    );
    Ok(())
}

impl RecordedPreparation {
    fn checkpoints(&self) -> impl Iterator<Item = (Checkpoint, Member)> + '_ {
        self.root
            .map(|member| (Checkpoint::Root(member.identity), member))
            .into_iter()
            .chain(
                self.slot
                    .map(|member| (Checkpoint::Slot(member.identity), member)),
            )
            .chain(
                ROLES
                    .into_iter()
                    .zip(self.leaves)
                    .filter_map(|(role, member)| {
                        member.map(|entry| (Checkpoint::Leaf(role, entry.identity), entry))
                    }),
            )
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm::linux_storage) fn restart_members(
    db: &Connection,
    scope: ClaimScope,
) -> Result<[(Checkpoint, Id); 5]> {
    let record = RecordedPreparation::load(db, scope)?;
    ensure!(
        record.progress == DisposalProgress::NotStarted
            && record
                .root
                .is_some_and(|root| root.incarnation == scope.anchor),
        REFUSED
    );
    record
        .checkpoints()
        .map(|(checkpoint, member)| (checkpoint, member.incarnation))
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| REFUSED.into())
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl release_claim::ClaimedPreparation {
    pub(in crate::vm::linux_storage) fn readback(
        &self,
        step: DisposalProgress,
    ) -> Result<
        crate::vm::linux_storage::native::installed::custody::helper::effect_wire::PreparedReadback,
    > {
        use crate::vm::linux_storage::native::installed::custody::helper::effect_wire::PreparedReadback;

        let record = &self.stored;
        ensure!(record.progress <= step, REFUSED);
        let members: Vec<_> = record
            .checkpoints()
            .filter(|(checkpoint, _)| disposal_step(*checkpoint).is_none_or(|found| found >= step))
            .map(|(checkpoint, member)| (checkpoint, member.incarnation))
            .collect();
        let target = members
            .iter()
            .map(|&(checkpoint, _)| checkpoint)
            .find(|&checkpoint| disposal_step(checkpoint) == Some(step))
            .ok_or(REFUSED)?;
        Ok(PreparedReadback {
            phase: self.phase,
            target,
            members,
        })
    }
}

pub(super) fn remaining_inodes(
    db: &Connection,
    writer: &StorageWriter<'_, impl PreparedStorage>,
    allocation: Allocation,
    pending: Option<Checkpoint>,
) -> Result<u64> {
    let claim = load_claim(db, allocation, writer.enrollment.journal_binding())?;
    let record = RecordedPreparation::load(db, claim.scope)?;
    let mut materialized = u64::from(record.slot.is_some());
    for leaf in record.leaves {
        materialized += u64::from(leaf.is_some());
    }
    // Checkpoints run after the create. Only the exact new identity can
    // consume this discount, and it is reconciled before the ledger commits.
    if record.missing(pending) {
        materialized += 1;
    }
    CLAIM_INODES
        .checked_sub(materialized)
        .ok_or_else(|| REFUSED.into())
}

impl RecordedPreparation {
    fn missing(&self, checkpoint: Option<Checkpoint>) -> bool {
        match checkpoint {
            Some(Checkpoint::Slot(_)) => self.slot.is_none(),
            Some(Checkpoint::Leaf(role, _)) => ROLES
                .iter()
                .zip(self.leaves)
                .any(|(&candidate, leaf)| candidate == role && leaf.is_none()),
            _ => false,
        }
    }

    fn check_usage(
        &self,
        writer: &impl PreparedStorage,
        allocation: Allocation,
        scope: ClaimScope,
        phase: PreparationPhase,
    ) -> Result<()> {
        let members: Vec<_> = self
            .checkpoints()
            .map(|(edge, member)| (edge, member.incarnation))
            .collect();
        writer.check_preparation_usage(allocation, scope, &members, phase)?;
        Ok(())
    }
}

type PreparationEdge<'a> =
    dyn Fn(Option<Checkpoint>, &mut dyn FnMut(&Connection) -> Result<()>) -> Result<()> + 'a;

pub(in crate::vm::linux_storage) struct PreparationSession<'session, 'writer, G> {
    writer: &'session StorageWriter<'writer, G>,
    allocation: Allocation,
    now: i64,
    checked_out: Cell<bool>,
    executing: Cell<bool>,
    authorize: Option<Box<PreparationEdge<'session>>>,
}

impl<'session, 'writer, G: PreparedStorage> PreparationSession<'session, 'writer, G> {
    pub(in crate::vm::linux_storage) fn new(
        writer: &'session StorageWriter<'writer, G>,
        allocation: Allocation,
        now: i64,
    ) -> Self {
        Self {
            writer,
            allocation,
            now,
            checked_out: Cell::new(false),
            executing: Cell::new(false),
            authorize: None,
        }
    }

    pub(in crate::vm::linux_storage) fn with_authorizer(
        mut self,
        authorize: impl Fn(Option<Checkpoint>, &mut dyn FnMut(&Connection) -> Result<()>) -> Result<()>
        + 'session,
    ) -> Self {
        self.authorize = Some(Box::new(authorize));
        self
    }

    fn run_authorized(
        &self,
        checkpoint: Option<Checkpoint>,
        edge: &mut dyn FnMut(&Connection) -> Result<()>,
    ) -> Result<()> {
        let authorize = self.authorize.as_ref().ok_or(REFUSED)?;
        ensure!(
            !self.checked_out.get() && !self.executing.replace(true),
            REFUSED
        );
        let _reset = EdgeReset(&self.executing);
        authorize(checkpoint, edge)
    }

    pub(in crate::vm::linux_storage) fn matches(
        &self,
        writer: &StorageWriter<'_, G>,
        allocation: Allocation,
    ) -> bool {
        std::ptr::eq(self.writer, writer) && self.allocation == allocation
    }

    pub(in crate::vm::linux_storage) fn key(&self) -> PreparationKey {
        PreparationKey {
            operation: self.allocation.operation,
            activity: self.allocation.activity,
            generation: self.allocation.generation,
        }
    }

    fn claim(&self, db: &Connection) -> Result<HeldClaim> {
        self.writer.check_in(db, self.writer.epoch())?;
        let claim = load_claim(
            db,
            self.allocation,
            self.writer.enrollment.journal_binding(),
        )?;
        ensure!(
            matches!(claim.state.as_str(), "preparing" | "prepared"),
            REFUSED
        );
        self.writer
            .guard
            .check_scope(self.allocation, claim.scope)?;
        Ok(claim)
    }

    fn require_released(
        &self,
        db: &Connection,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<()> {
        let claim = self.claim(db)?;
        ensure!(claim.recovering && claim.scope == scope, REFUSED);
        linux_test::require_disposal_release(db, self.allocation.operation, scope.id, owner)?;
        self.writer.guard.check_released(self.allocation, scope)?;
        self.writer
            .guard
            .verify_release_owner(self.allocation, scope, owner)?;
        Ok(())
    }

    fn verify_member(
        &self,
        scope: ClaimScope,
        change: Checkpoint,
        member: Member,
        phase: PreparationPhase,
    ) -> Result<()> {
        let actual = self
            .writer
            .guard
            .inspect_prepared(self.allocation, scope, change, phase)?;
        ensure!(actual == member.incarnation, REFUSED);
        Ok(())
    }

    pub(in crate::vm::linux_storage) fn finish(
        &self,
        db: &Connection,
        pair: PairSlots,
        evidence: [ArtifactEvidence; 2],
        launch_seed: Option<ArtifactPin>,
        live_now: impl FnOnce() -> Result<i64>,
    ) -> Result<()> {
        let claim = self.claim(db)?;
        ensure!(
            claim.state == "preparing"
                && !claim.recovering
                && pair.disk.generation == self.allocation.generation
                && pair.disk.key == self.allocation.key
                && pair.vars.key == self.allocation.vars,
            REFUSED
        );
        self.writer
            .guard
            .check_released(self.allocation, claim.scope)?;
        let record = RecordedPreparation::load(db, claim.scope)?;
        let slot = record.slot.ok_or(REFUSED)?.identity;
        let [seed, vars, disk] = record.leaves;
        if let Some(pin) = launch_seed {
            let member = seed.ok_or(REFUSED)?;
            self.writer.guard.verify_prepared_artifact(
                self.allocation,
                claim.scope,
                PreparationLeaf::Seed,
                ArtifactEvidence {
                    identity: FileIdentity {
                        volume: member.identity.volume,
                        file: member.identity.file,
                    },
                    directory: slot.file,
                    pin,
                },
            )?;
        }
        for (role, member, proof) in [
            (PreparationLeaf::Disk, disk.ok_or(REFUSED)?, evidence[0]),
            (PreparationLeaf::Vars, vars.ok_or(REFUSED)?, evidence[1]),
        ] {
            ensure!(
                proof.identity
                    == (FileIdentity {
                        volume: member.identity.volume,
                        file: member.identity.file
                    })
                    && proof.directory == slot.file,
                REFUSED
            );
            self.writer.guard.verify_prepared_artifact(
                self.allocation,
                claim.scope,
                role,
                proof,
            )?;
        }
        self.verify_retained(claim.scope, &record)?;
        crate::store::vm::linux_test::finish_prepared(
            db,
            self.allocation.operation,
            pair,
            evidence,
            live_now()?,
        )
    }

    /// Register a dispatched start before the worker or transport can run.
    pub(in crate::vm::linux_storage) fn register_boot(
        &self,
        request: BootRequest,
    ) -> Result<BootEpoch> {
        ensure!(!self.executing.get() && !self.checked_out.get(), REFUSED);
        self.writer.store.transact(|db| {
            let claim = self.claim(db)?;
            ensure!(claim.state == "prepared" && !claim.recovering, REFUSED);
            linux_test::record_boot(db, self.allocation.operation, claim.scope.id, request)
        })
    }

    pub(in crate::vm::linux_storage) fn settle_boot_release(
        &self,
        owner: ReleaseOwner,
    ) -> Result<()> {
        ensure!(!self.executing.get() && !self.checked_out.get(), REFUSED);
        self.writer.store.transact(|db| {
            let claim = self.claim(db)?;
            ensure!(claim.state == "prepared" && !claim.recovering, REFUSED);
            ensure!(
                owner.boot.is_some() && linux_test::current_boot(db, claim.scope.id)? == owner.boot,
                REFUSED
            );
            self.writer
                .guard
                .check_released(self.allocation, claim.scope)?;
            self.writer
                .guard
                .verify_release_owner(self.allocation, claim.scope, owner)?;
            let record = RecordedPreparation::load(db, claim.scope)?;
            self.verify_retained(claim.scope, &record)?;
            linux_test::release_boot(
                db,
                self.allocation.operation,
                claim.scope.id,
                owner,
                self.now,
            )
        })
    }

    fn verify_retained(&self, scope: ClaimScope, record: &RecordedPreparation) -> Result<()> {
        let mut survivors = Vec::new();
        for (checkpoint, member) in record.checkpoints() {
            self.verify_member(scope, checkpoint, member, PreparationPhase::Complete)?;
            if !matches!(checkpoint, Checkpoint::Root(_)) {
                ensure!(!survivors.contains(&member.identity), REFUSED);
                survivors.push(member.identity);
            }
        }
        record.check_usage(
            &self.writer.guard,
            self.allocation,
            scope,
            PreparationPhase::Complete,
        )?;
        let allocation = self
            .writer
            .guard
            .observe_allocation(self.allocation, scope)?;
        ensure!(
            usize::try_from(allocation.live_objects)? == survivors.len(),
            REFUSED
        );
        Ok(())
    }

    fn settle_empty(&self, db: &Connection, scope: ClaimScope, owner: ReleaseOwner) -> Result<()> {
        self.require_released(db, scope, owner)?;
        self.writer
            .guard
            .sync_preparation_absence(self.allocation, scope)?;
        let accounting = self
            .writer
            .guard
            .observe_allocation(self.allocation, scope)?;
        ensure!(
            accounting.live_objects == 0 && accounting.charged_bytes == 0,
            REFUSED
        );
        linux_test::settle_released(db, self.allocation.operation, owner, self.now)
    }
}

impl<G: PreparedStorage> PreparationJournal for PreparationSession<'_, '_, G> {
    fn checkpoint(&self, key: PreparationKey, change: Checkpoint) -> io::Result<()> {
        ensure_io(key == self.key())?;
        self.run_authorized(Some(change), &mut |db| {
            let claim = self.claim(db)?;
            ensure!(claim.state == "preparing" && !claim.recovering, REFUSED);
            let (field, identity) = match change {
                Checkpoint::Root(identity) => ("root", identity),
                Checkpoint::Slot(identity) => ("slot", identity),
                Checkpoint::Leaf(PreparationLeaf::Seed, identity) => ("seed", identity),
                Checkpoint::Leaf(PreparationLeaf::Vars, identity) => ("vars", identity),
                Checkpoint::Leaf(PreparationLeaf::Disk, identity) => ("disk", identity),
            };
            let incarnation = self.writer.guard.inspect_prepared(
                self.allocation,
                claim.scope,
                change,
                PreparationPhase::Create,
            )?;
            ensure!(incarnation != [0; 16], REFUSED);
            let encoded = Member {
                identity,
                incarnation,
            }
            .encode()?;
            ensure!(
                db.execute(
                    &format!(
                        "UPDATE linux_test_preparation_v1 SET {field}=?1
                          WHERE scope_id=?2 AND ({field} IS NULL OR {field}=?1) AND progress=0"
                    ),
                    params![encoded, claim.scope.id],
                )? == 1,
                REFUSED
            );
            RecordedPreparation::load(db, claim.scope)?.check_usage(
                &self.writer.guard,
                self.allocation,
                claim.scope,
                PreparationPhase::InProgress,
            )
        })
        .map_err(|_| refused())
    }
}

struct EdgeReset<'a>(&'a Cell<bool>);

impl Drop for EdgeReset<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl<G: PreparedStorage> PreparationEffects for PreparationSession<'_, '_, G> {
    fn effect(
        &self,
        key: PreparationKey,
        run: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        ensure_io(key == self.key())?;
        self.run_authorized(None, &mut |db| {
            let claim = self.claim(db)?;
            ensure!(claim.state == "preparing" && !claim.recovering, REFUSED);
            RecordedPreparation::load(db, claim.scope)?.check_usage(
                &self.writer.guard,
                self.allocation,
                claim.scope,
                PreparationPhase::InProgress,
            )?;
            run()?;
            Ok(())
        })
        .map_err(|error| error.downcast::<io::Error>().unwrap_or_else(|_| refused()))
    }
}

impl<'s, 'w, G: PreparedStorage> PreparationCleanup for PreparationSession<'s, 'w, G> {
    type Fence<'a>
        = ReleasedFence<'a, 's, 'w, G>
    where
        Self: 'a;

    fn claim_released(&self, key: PreparationKey) -> io::Result<CleanupClaim<Self::Fence<'_>>> {
        if key != self.key() || self.checked_out.get() || self.executing.get() {
            return Ok(CleanupClaim::Refused);
        }
        let claimed = release_claim::claim_released(
            self.writer.store,
            self.allocation,
            self.writer.enrollment.journal_binding(),
            self.now,
            |db, selected| {
                let claim = self.claim(db)?;
                if let Some((scope, owner)) = selected {
                    ensure!(scope == claim.scope, REFUSED);
                    self.writer
                        .guard
                        .verify_release_owner(self.allocation, scope, owner)?;
                } else {
                    self.writer
                        .guard
                        .check_released(self.allocation, claim.scope)?;
                }
                Ok(claim)
            },
        )
        .map_err(|_| refused())?;
        let release_claim::ClaimedPreparation {
            scope,
            owner,
            stored,
            phase,
        } = match claimed {
            CleanupClaim::Refused => return Ok(CleanupClaim::Refused),
            CleanupClaim::Settled(key) => return Ok(CleanupClaim::Settled(key)),
            CleanupClaim::Released(claim) => claim,
        };
        let Some((root, slot)) = stored.root.zip(stored.slot) else {
            self.writer
                .store
                .transact(|db| self.settle_empty(db, scope, owner))
                .map_err(|_| refused())?;
            return Ok(CleanupClaim::Settled(key));
        };
        self.checked_out.set(true);
        Ok(CleanupClaim::Released(ReleasedFence {
            session: self,
            record: RecoveryRecord {
                key,
                root: root.identity,
                slot: Some(slot.identity),
                leaves: stored
                    .leaves
                    .map(|member| member.map(|entry| entry.identity)),
            },
            scope,
            owner,
            stored,
            phase,
        }))
    }
}

pub(in crate::vm::linux_storage) struct ReleasedFence<'a, 's, 'w, G> {
    session: &'a PreparationSession<'s, 'w, G>,
    record: RecoveryRecord,
    scope: ClaimScope,
    owner: ReleaseOwner,
    stored: RecordedPreparation,
    phase: PreparationPhase,
}

impl<G> Drop for ReleasedFence<'_, '_, '_, G> {
    fn drop(&mut self) {
        self.session.checked_out.set(false);
    }
}

impl<G: PreparedStorage> ReleasedFence<'_, '_, '_, G> {
    fn reconcile(&self, db: &Connection, survivors: &[ObjectIdentity]) -> Result<()> {
        self.session.require_released(db, self.scope, self.owner)?;
        for (index, survivor) in survivors.iter().enumerate() {
            ensure!(!survivors[..index].contains(survivor), REFUSED);
        }
        let mut members = Vec::new();
        let mut known_survivors = 0;
        for (checkpoint, member) in self.stored.checkpoints() {
            if let Some(step) = disposal_step(checkpoint) {
                if !survivors.contains(&member.identity) {
                    ensure!(step <= self.stored.progress, REFUSED);
                    continue;
                }
                known_survivors += 1;
            }
            members.push((checkpoint, member.incarnation));
        }
        ensure!(known_survivors == survivors.len(), REFUSED);
        self.session.writer.guard.check_preparation_usage(
            self.session.allocation,
            self.scope,
            &members,
            self.phase,
        )?;
        Ok(())
    }

    fn require_target(&self, step: DisposalProgress, survivors: &[ObjectIdentity]) -> Result<()> {
        ensure!(
            self.stored.checkpoints().any(|(checkpoint, member)| {
                disposal_step(checkpoint) == Some(step) && survivors.contains(&member.identity)
            }),
            REFUSED
        );
        Ok(())
    }
}

impl<G: PreparedStorage> ReleasedPreparation for ReleasedFence<'_, '_, '_, G> {
    fn record(&self) -> &RecoveryRecord {
        &self.record
    }

    fn progress(&self) -> DisposalProgress {
        self.stored.progress
    }

    fn verify_allocation(&self, survivors: &[ObjectIdentity]) -> io::Result<()> {
        self.session
            .writer
            .store
            .read_only(|db| self.reconcile(db, survivors))
            .map_err(|_| refused())
    }

    fn begin_disposal(
        &mut self,
        next: DisposalProgress,
        survivors: &[ObjectIdentity],
    ) -> io::Result<()> {
        ensure_io(next > self.stored.progress)?;
        self.session.writer.store.transact(|db| {
            self.require_target(next, survivors)?;
            self.reconcile(db, survivors)?;
            for (checkpoint, _) in self.stored.checkpoints() {
                let Some(step) = disposal_step(checkpoint) else { continue; };
                ensure!(step <= self.stored.progress || step >= next, REFUSED);
            }
            if next == DisposalProgress::Slot {
                ensure!(survivors.len() == 1, REFUSED);
            }
            ensure!(db.execute(
                "UPDATE linux_test_preparation_v1 SET progress=?1 WHERE scope_id=?2 AND progress=?3",
                params![encode_progress(next), self.scope.id, encode_progress(self.stored.progress)],
            )? == 1, REFUSED);
            Ok(())
        }).map_err(|_| refused())?;
        self.stored.progress = next;
        Ok(())
    }

    fn disposal_effect(
        &mut self,
        step: DisposalProgress,
        survivors: &[ObjectIdentity],
        effect: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        ensure_io(step != DisposalProgress::NotStarted && step <= self.stored.progress)?;
        self.session.writer.store.transact(|db| {
            self.require_target(step, survivors)?;
            self.reconcile(db, survivors)?;
            let progress: u8 = db.query_row(
                "SELECT progress FROM linux_test_preparation_v1 WHERE scope_id=?1 AND cleanup_owner=?2",
                params![self.scope.id, self.owner.activity], |r| r.get(0),
            )?;
            ensure!(progress == encode_progress(self.stored.progress), REFUSED);
            effect()?;
            Ok(())
        }).map_err(|_| refused())
    }

    fn settle(self) -> io::Result<()> {
        ensure_io(self.stored.progress == DisposalProgress::Slot)?;
        self.session
            .writer
            .store
            .transact(|db| self.session.settle_empty(db, self.scope, self.owner))
            .map_err(|_| refused())
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm::linux_storage) fn next_disposal_checkpoint(
    db: &Connection,
    scope: ClaimScope,
    acknowledged: Option<u8>,
) -> Result<Option<DisposalProgress>> {
    let record = RecordedPreparation::load(db, scope)?;
    let progress = encode_progress(record.progress);
    if let Some(acknowledged) = acknowledged {
        ensure!(acknowledged == progress, REFUSED);
    }
    let checkpoint = record
        .checkpoints()
        .filter_map(|(checkpoint, _)| disposal_step(checkpoint))
        .filter(|step| {
            let code = encode_progress(*step);
            code >= progress && acknowledged.is_none_or(|previous| code > previous)
        })
        .min_by_key(|step| encode_progress(*step));
    // A durable watermark names the exact checkpoint authorized before an
    // interrupted exchange. It cannot jump a missing or unknown member.
    if progress > 0 && acknowledged.is_none() {
        ensure!(
            checkpoint.is_some_and(|step| encode_progress(step) == progress),
            REFUSED
        );
    }
    Ok(checkpoint)
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm::linux_storage) fn disposal_progress(
    db: &Connection,
    scope: ClaimScope,
) -> Result<u8> {
    Ok(encode_progress(
        RecordedPreparation::load(db, scope)?.progress,
    ))
}

fn disposal_step(checkpoint: Checkpoint) -> Option<DisposalProgress> {
    match checkpoint {
        Checkpoint::Root(_) => None,
        Checkpoint::Slot(_) => Some(DisposalProgress::Slot),
        Checkpoint::Leaf(role, _) => Some(DisposalProgress::Leaf(role)),
    }
}

fn encode_progress(progress: DisposalProgress) -> u8 {
    match progress {
        DisposalProgress::NotStarted => 0,
        DisposalProgress::Leaf(PreparationLeaf::Seed) => 1,
        DisposalProgress::Leaf(PreparationLeaf::Vars) => 2,
        DisposalProgress::Leaf(PreparationLeaf::Disk) => 3,
        DisposalProgress::Slot => 4,
    }
}

fn decode_progress(code: u8) -> Result<DisposalProgress> {
    Ok(match code {
        0 => DisposalProgress::NotStarted,
        1..=3 => DisposalProgress::Leaf(ROLES[usize::from(code - 1)]),
        4 => DisposalProgress::Slot,
        _ => return Err(REFUSED.into()),
    })
}

fn refused() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn ensure_io(condition: bool) -> io::Result<()> {
    condition.then_some(()).ok_or_else(refused)
}
