//! Service-side access to the lease journal on the shared VM connection.
#![forbid(unsafe_code)]

mod readbacks;

use self::readbacks::{disposal_intent, prior_boot, released};
#[cfg(test)]
use crate::vm::linux_storage::clone::writer::WriterEpoch;
use crate::{
    store::vm::VmStore,
    vm::{
        Id,
        linux_storage::{
            DirectoryIdentity,
            clone::writer::{Allocation, ClaimAllocation, ClaimScope, Denied, load_claim},
            native::{
                effects::owner_authority::contract::{
                    Assignment, DisposalIntent, EnrollmentPin, LeasePin, PriorBoot, QuotaLimits,
                    Released,
                },
                installed::UNCONFIRMED,
                lease::{GrantFacts, VolumeFacts, require_volume},
            },
        },
    },
};
use anyhow::{Result, ensure};
#[cfg(test)]
use rusqlite::params;
use rusqlite::{Connection, Row, named_params};

/// The helper's frame-local journal never receives this type.
#[derive(Clone, Copy)]
pub(super) struct StorageTx<'c>(Option<&'c Connection>);

impl<'c> StorageTx<'c> {
    pub(super) const fn within(db: &'c Connection) -> Self {
        Self(Some(db))
    }

    pub(super) const fn open() -> Self {
        Self(None)
    }

    fn read<T>(
        self,
        store: &VmStore,
        read: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T, Denied> {
        match self.0 {
            Some(db) => read(db),
            None => store.read_only(|db| read(db)),
        }
        .map_err(|_| UNCONFIRMED)
    }

    fn write<T>(
        self,
        store: &VmStore,
        write: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T, Denied> {
        match self.0 {
            Some(db) => write(db),
            None => store.transact(|db| write(db)),
        }
        .map_err(|_| UNCONFIRMED)
    }
}

/// Prepared using read-only measurements before entering a store transaction.
/// The quota transport is owned separately by the confined peers.
#[derive(Clone, Copy)]
pub(super) struct GrantCandidate {
    pub(super) pin: LeasePin,
    pub(super) facts: GrantFacts,
    pub(super) volume: VolumeFacts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct GrantRecord {
    pub(super) pin: LeasePin,
    pub(super) facts: GrantFacts,
    pub(super) bound_writer_epoch: Option<i64>,
}

pub(super) struct SupervisorJournal<'a>(pub(super) &'a VmStore);

impl SupervisorJournal<'_> {
    pub(super) fn next_generation(
        &self,
        tx: StorageTx<'_>,
        journal: [u8; 32],
    ) -> Result<u64, Denied> {
        tx.read(self.0, |db| next_generation(db, journal))
    }

    pub(super) fn grant(
        &self,
        tx: StorageTx<'_>,
        expected: &Assignment,
        candidate: GrantCandidate,
    ) -> Result<GrantRecord, Denied> {
        tx.write(self.0, |db| {
            let GrantCandidate { pin, facts, volume } = candidate;
            validate(pin.assignment, facts)?;
            ensure!(
                pin.assignment == *expected
                    && pin.lease != [0; 16]
                    && pin.generation == next_generation(db, expected.enrollment.journal)?,
                UNCONFIRMED
            );
            require_volume(&volume, expected, &facts)?;
            require_held_scope(db, &pin)?;
            insert(db, &pin, &facts)?;
            Ok(GrantRecord {
                pin,
                facts,
                bound_writer_epoch: None,
            })
        })
    }

    pub(super) fn current(&self, tx: StorageTx<'_>, lease: Id) -> Result<GrantRecord, Denied> {
        tx.read(self.0, |db| current(db, lease))
    }

    // Installed-create Tx 1 adds the production caller.
    #[cfg(test)]
    pub(super) fn bind(
        &self,
        tx: StorageTx<'_>,
        lease: Id,
        epoch: WriterEpoch,
        allocation: Allocation,
    ) -> Result<GrantRecord, Denied> {
        tx.write(self.0, |db| {
            let mut record = current(db, lease)?;
            let assignment = &mut record.pin.assignment;
            ensure!(assignment.allocation.is_none(), UNCONFIRMED);
            assignment.allocation = Some(allocation);
            validate(*assignment, record.facts)?;
            require_held_scope(db, &record.pin)?;
            let enrollment = record.pin.assignment.enrollment;
            ensure!(epoch.binding == enrollment.binding, UNCONFIRMED);
            ensure!(
                db.execute(
                    "UPDATE linux_test_grant_v1
                     SET alloc_operation=?2,alloc_generation=?3,alloc_activity=?4,alloc_vars=?5,
                         alloc_key=?6,bound_writer_epoch=?7
                     WHERE lease=?1 AND alloc_operation IS NULL
                       AND generation=(SELECT max(generation) FROM linux_test_grant_v1 WHERE journal=?9)
                       AND EXISTS (
                         SELECT 1 FROM linux_test_writer_v1 w WHERE w.singleton=1
                           AND w.binding=?8 AND w.epoch=?7 AND w.journal=?9 AND w.boot_id=?10)",
                    params![
                        lease,
                        allocation.operation,
                        allocation.generation,
                        allocation.activity,
                        allocation.vars,
                        allocation.key,
                        epoch.number,
                        epoch.binding,
                        enrollment.journal,
                        enrollment.boot
                    ],
                )? == 1,
                UNCONFIRMED
            );
            record.bound_writer_epoch = Some(epoch.number);
            Ok(record)
        })
    }

    pub(super) fn released(&self, tx: StorageTx<'_>, lease: Id) -> Result<Released, Denied> {
        tx.read(self.0, |db| released(db, current(db, lease)?.pin))
    }

    pub(super) fn disposal_intent(
        &self,
        tx: StorageTx<'_>,
        lease: Id,
    ) -> Result<DisposalIntent, Denied> {
        tx.read(self.0, |db| disposal_intent(db, current(db, lease)?.pin))
    }

    pub(super) fn prior_boot(
        &self,
        tx: StorageTx<'_>,
        lease: Id,
        measured_uuid: Id,
    ) -> Result<PriorBoot, Denied> {
        tx.read(self.0, |db| {
            prior_boot(db, current(db, lease)?.pin, measured_uuid)
        })
    }
}

fn next_generation(db: &Connection, journal: [u8; 32]) -> Result<u64> {
    let last: i64 = db.query_row(
        "SELECT coalesce(max(generation),0) FROM linux_test_grant_v1 WHERE journal=?1",
        [journal],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(last.checked_add(1).ok_or(UNCONFIRMED)?)?)
}

fn validate(assignment: Assignment, facts: GrantFacts) -> Result<()> {
    Assignment::new(
        assignment.enrollment,
        assignment.allocation,
        assignment.scope,
        assignment.limits,
    )?;
    facts.require(&assignment)?;
    Ok(())
}

/// Admission and qualification may have no allocation row. If a claim is
/// already held, the selected allocation and complete scope must match it.
fn require_held_scope(db: &Connection, pin: &LeasePin) -> Result<()> {
    let assignment = pin.assignment;
    if let Some(allocation) = assignment.allocation {
        let held: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1
               WHERE state<>'settled' OR held_generation IS NOT NULL)",
            [],
            |row| row.get(0),
        )?;
        if held {
            let claim = load_claim(db, allocation, assignment.enrollment.journal)?;
            ensure!(claim.scope == assignment.scope, UNCONFIRMED);
        }
    }
    Ok(())
}

fn insert(db: &Connection, pin: &LeasePin, facts: &GrantFacts) -> Result<()> {
    let Assignment {
        enrollment,
        scope,
        allocation,
        limits,
    } = pin.assignment;
    ensure!(
        db.execute(
            "INSERT INTO linux_test_grant_v1 (
                lease,generation,pin_binding,journal,pin_issuer,pin_invocation,pin_boot,
                ws_mount,ws_major,ws_minor,ws_inode,outer_mount,outer_major,outer_minor,outer_inode,
                outer_fsid,metadata_profile,ext4_uuid,ws_incarnation,pin_owner,pin_primary_gid,
                scope_id,scope_gid,scope_anchor,scope_baseline_objects,scope_baseline_bytes,
                alloc_operation,alloc_generation,alloc_activity,alloc_vars,alloc_key,
                limit_objects,limit_bytes,unlinked_bytes,reserved_bytes,live_inodes,
                peak_live_objects,peak_charged_bytes,legacy_mount_workspace,legacy_mount_outer,backing
             ) VALUES (
                :lease,:gen,:binding,:journal,:issuer,:invocation,:boot,
                :ws_mount,:ws_major,:ws_minor,:ws_inode,:out_mount,:out_major,:out_minor,:out_inode,
                :fsid,:metadata,:uuid,:incarnation,:owner,:primary_gid,
                :scope,:gid,:anchor,:base_objects,:base_bytes,:op,:allocation_gen,:activity,
                :vars,:key,:max_objects,:max_bytes,:unlinked,:reserved,:live,
                :peak_objects,:peak_bytes,:legacy_ws,:legacy_out,:backing
             )",
            named_params! {
                ":lease": pin.lease, ":gen": i64::try_from(pin.generation)?,
                ":binding": enrollment.binding, ":journal": enrollment.journal,
                ":issuer": enrollment.issuer, ":invocation": enrollment.invocation,
                ":boot": enrollment.boot,
                ":ws_mount": i64::try_from(enrollment.workspace.mount)?,
                ":ws_major": i64::from(enrollment.workspace.device.0),
                ":ws_minor": i64::from(enrollment.workspace.device.1),
                ":ws_inode": i64::try_from(enrollment.workspace.inode)?,
                ":out_mount": i64::try_from(enrollment.outer.mount)?,
                ":out_major": i64::from(enrollment.outer.device.0),
                ":out_minor": i64::from(enrollment.outer.device.1),
                ":out_inode": i64::try_from(enrollment.outer.inode)?,
                ":fsid": enrollment.outer_fsid, ":metadata": i64::try_from(enrollment.metadata_profile)?,
                ":uuid": enrollment.ext4_uuid, ":incarnation": enrollment.workspace_incarnation,
                ":owner": i64::from(enrollment.owner), ":primary_gid": i64::from(enrollment.primary_gid),
                ":scope": scope.id, ":gid": i64::from(scope.gid), ":anchor": scope.anchor,
                ":base_objects": i64::try_from(scope.baseline_objects)?,
                ":base_bytes": i64::try_from(scope.baseline_bytes)?,
                ":op": allocation.map(|a| a.operation), ":allocation_gen": allocation.map(|a| a.generation),
                ":activity": allocation.map(|a| a.activity), ":vars": allocation.map(|a| a.vars),
                ":key": allocation.map(|a| a.key),
                ":max_objects": i64::try_from(limits.objects)?, ":max_bytes": i64::try_from(limits.bytes)?,
                ":unlinked": i64::try_from(facts.unlinked_bytes)?, ":reserved": i64::try_from(facts.reserved_bytes)?,
                ":live": i64::try_from(facts.live_inodes)?,
                ":peak_objects": i64::try_from(facts.peak.live_objects)?,
                ":peak_bytes": i64::try_from(facts.peak.charged_bytes)?,
                ":legacy_ws": i64::try_from(facts.legacy_mounts[0])?,
                ":legacy_out": i64::try_from(facts.legacy_mounts[1])?,
                ":backing": facts.backing,
            }
        )? == 1,
        UNCONFIRMED
    );
    Ok(())
}

fn current(db: &Connection, lease: Id) -> Result<GrantRecord> {
    let record = db.query_row(
        "SELECT * FROM linux_test_grant_v1 WHERE lease=?1",
        [lease],
        |row| Ok(decode(row)),
    )??;
    let GrantRecord {
        pin,
        facts,
        bound_writer_epoch,
    } = record;
    ensure!(
        pin.lease != [0; 16]
            && pin.generation > 0
            && bound_writer_epoch
                .is_none_or(|epoch| epoch > 0 && pin.assignment.allocation.is_some()),
        UNCONFIRMED
    );
    validate(pin.assignment, facts)?;
    Ok(record)
}

fn decode(row: &Row<'_>) -> Result<GrantRecord> {
    let u64_col = |key| Ok::<_, anyhow::Error>(u64::try_from(row.get::<_, i64>(key)?)?);
    let u32_col = |key| Ok::<_, anyhow::Error>(u32::try_from(row.get::<_, i64>(key)?)?);
    let allocation = match (
        row.get("alloc_operation")?,
        row.get("alloc_generation")?,
        row.get("alloc_activity")?,
        row.get("alloc_vars")?,
        row.get("alloc_key")?,
    ) {
        (None, None, None, None, None) => None,
        (Some(operation), Some(generation), Some(activity), Some(vars), Some(key)) => {
            Some(Allocation {
                operation,
                generation,
                activity,
                vars,
                key,
            })
        }
        _ => return Err(UNCONFIRMED.into()),
    };
    let enrollment = EnrollmentPin {
        binding: row.get("pin_binding")?,
        journal: row.get("journal")?,
        issuer: row.get("pin_issuer")?,
        invocation: row.get("pin_invocation")?,
        boot: row.get("pin_boot")?,
        workspace: DirectoryIdentity {
            mount: u64_col("ws_mount")?,
            device: (u32_col("ws_major")?, u32_col("ws_minor")?),
            inode: u64_col("ws_inode")?,
        },
        outer: DirectoryIdentity {
            mount: u64_col("outer_mount")?,
            device: (u32_col("outer_major")?, u32_col("outer_minor")?),
            inode: u64_col("outer_inode")?,
        },
        outer_fsid: row.get("outer_fsid")?,
        metadata_profile: u64_col("metadata_profile")?,
        ext4_uuid: row.get("ext4_uuid")?,
        workspace_incarnation: row.get("ws_incarnation")?,
        owner: u32_col("pin_owner")?,
        primary_gid: u32_col("pin_primary_gid")?,
    };
    let scope = ClaimScope {
        id: row.get("scope_id")?,
        gid: u32_col("scope_gid")?,
        anchor: row.get("scope_anchor")?,
        baseline_objects: u64_col("scope_baseline_objects")?,
        baseline_bytes: u64_col("scope_baseline_bytes")?,
    };
    Ok(GrantRecord {
        pin: LeasePin {
            assignment: Assignment {
                enrollment,
                allocation,
                scope,
                limits: QuotaLimits {
                    objects: u64_col("limit_objects")?,
                    bytes: u64_col("limit_bytes")?,
                },
            },
            lease: row.get("lease")?,
            generation: u64_col("generation")?,
        },
        facts: GrantFacts {
            unlinked_bytes: u64_col("unlinked_bytes")?,
            reserved_bytes: u64_col("reserved_bytes")?,
            live_inodes: u64_col("live_inodes")?,
            peak: ClaimAllocation {
                live_objects: u64_col("peak_live_objects")?,
                charged_bytes: u64_col("peak_charged_bytes")?,
            },
            legacy_mounts: [
                u64_col("legacy_mount_workspace")?,
                u64_col("legacy_mount_outer")?,
            ],
            backing: row.get("backing")?,
        },
        bound_writer_epoch: row.get("bound_writer_epoch")?,
    })
}

#[cfg(test)]
pub(super) mod tests;
