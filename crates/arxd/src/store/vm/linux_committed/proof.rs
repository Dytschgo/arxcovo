use super::super::{count, disk_bytes, require_headroom};
use crate::vm::{
    ArtifactEvidence, ArtifactSlot, DiskClaim, Id, MAX_UTC_MS, PairSlots,
    paths::{ArtifactPin, FileIdentity},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, params};

/// An authenticated reference that survives pruning of the retry and audit ledgers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CommittedClone {
    pub(crate) vm: Id,
    pub(crate) operation: Id,
    pub(crate) activity: i64,
    pub(crate) scope: Id,
    pub(crate) request: Id,
    pub(crate) template: Id,
    pub(crate) golden: Id,
    pub(crate) slots: PairSlots,
    pub(crate) pair: [ArtifactEvidence; 2],
    pub(crate) disk: DiskClaim,
    pub(crate) seed: ArtifactPin,
    principal: String,
}

impl CommittedClone {
    pub(crate) fn read(
        db: &Connection,
        principal: &str,
        vm: Id,
        generation: Id,
        operation: Id,
        now: i64,
    ) -> Result<Option<Self>> {
        ensure!((0..=MAX_UTC_MS).contains(&now), "invalid Linux TEST clock");
        Ok(db
            .query_row(
                READ_SQL,
                params![principal, vm, generation, operation, now],
                |row| Self::from_row(row, principal, vm, generation, operation),
            )
            .optional()?)
    }

    fn from_row(
        row: &Row<'_>,
        principal: &str,
        vm: Id,
        generation: Id,
        operation: Id,
    ) -> rusqlite::Result<Self> {
        let persistent = row.get::<_, u64>(5)?;
        let images = row.get::<_, u64>(7)?;
        let pair = [artifact(row, 10)?, artifact(row, 15)?];
        let volume = u64::from_le_bytes(row.get(22)?);
        if pair.iter().any(|proof| proof.identity.volume != volume) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Self {
            principal: principal.to_owned(),
            vm,
            operation,
            activity: row.get(0)?,
            scope: row.get(1)?,
            request: row.get(2)?,
            template: row.get(3)?,
            golden: row.get(4)?,
            disk: DiskClaim {
                images,
                metadata: persistent
                    .checked_sub(images)
                    .ok_or(rusqlite::Error::InvalidQuery)?,
                staging: row.get(6)?,
            },
            slots: PairSlots {
                disk: ArtifactSlot {
                    generation,
                    role: "disk",
                    key: row.get(8)?,
                },
                vars: ArtifactSlot {
                    generation,
                    role: "vars",
                    key: row.get(9)?,
                },
            },
            pair,
            seed: ArtifactPin {
                size: row.get(20)?,
                sha256: row.get(21)?,
            },
        })
    }

    /// First boot uses the initial pins. Once any run is registered, a release
    /// receipt alone cannot establish the contents left by that run.
    pub(crate) fn boot_charge(&self, db: &Connection, now: i64) -> Result<u64> {
        ensure!(
            self.is_current(db, now)?
                && count(
                    db,
                    "SELECT count(*) FROM linux_test_run_v1 WHERE scope_id=?1",
                    [self.scope]
                )? == 0,
            "Linux TEST first-boot custody unavailable"
        );
        Self::retained_charge(db)
    }

    pub(crate) fn restart_charge(
        &self,
        db: &Connection,
        prior: super::super::linux_test::BootEpoch,
        now: i64,
    ) -> Result<u64> {
        ensure!(
            self.is_current(db, now)?,
            "Linux TEST clone custody unavailable"
        );
        super::super::linux_test::require_released_boot(db, self.scope, prior)?;
        Self::retained_charge(db)
    }

    fn is_current(&self, db: &Connection, now: i64) -> Result<bool> {
        Ok(Self::read(
            db,
            &self.principal,
            self.vm,
            self.slots.disk.generation,
            self.operation,
            now,
        )?
        .as_ref()
            == Some(self))
    }

    fn retained_charge(db: &Connection) -> Result<u64> {
        disk_bytes(db)?.ok_or_else(|| anyhow::anyhow!("invalid Linux TEST storage charges"))
    }

    pub(crate) fn golden_pair(
        &self,
        db: &Connection,
    ) -> Result<(PairSlots, [ArtifactEvidence; 2])> {
        Ok(db.query_row(
            "SELECT d.object_key,f.object_key,
                    d.volume_id,d.directory_id,d.file_id,d.bytes,d.content_digest,
                    f.volume_id,f.directory_id,f.file_id,f.bytes,f.content_digest
             FROM vm_templates t
             JOIN vm_build_intents b ON b.template_id=t.id AND b.state='sealed'
             JOIN vm_generations g ON g.id=?2 AND g.build_id=b.id AND g.active=1
             JOIN vm_artifacts d ON d.generation_id=g.id AND d.role='disk' AND d.state='sealed'
             JOIN vm_artifacts f ON f.generation_id=g.id AND f.role='vars' AND f.state='sealed'
             WHERE t.id=?1 AND t.guest=1 AND t.disk_digest=d.content_digest
               AND t.vars_digest=f.content_digest",
            params![self.template, self.golden],
            |row| {
                Ok((
                    PairSlots {
                        disk: ArtifactSlot {
                            generation: self.golden,
                            role: "disk",
                            key: row.get(0)?,
                        },
                        vars: ArtifactSlot {
                            generation: self.golden,
                            role: "vars",
                            key: row.get(1)?,
                        },
                    },
                    [artifact(row, 2)?, artifact(row, 7)?],
                ))
            },
        )?)
    }
}

fn artifact(row: &Row<'_>, start: usize) -> rusqlite::Result<ArtifactEvidence> {
    Ok(ArtifactEvidence {
        identity: FileIdentity {
            volume: u64::from_be_bytes(row.get(start)?),
            file: row.get(start + 2)?,
        },
        directory: row.get(start + 1)?,
        pin: ArtifactPin {
            size: row.get(start + 3)?,
            sha256: row.get(start + 4)?,
        },
    })
}

const READ_SQL: &str = "SELECT p.activity_id,p.scope_id,p.request_key,p.template,p.golden,
        p.persistent,p.staging,p.images,p.disk_key,p.vars_key,
        d.volume_id,d.directory_id,d.file_id,d.bytes,d.content_digest,
        f.volume_id,f.directory_id,f.file_id,f.bytes,f.content_digest,p.seed_size,p.seed_pin,
        substr(j.slot,1,8)
    FROM linux_test_clone_origin p
    JOIN vm_generations g ON g.id=p.generation AND g.active=1 AND g.static_id IS NULL
    JOIN vm_instances v ON v.id=g.vm_id AND v.template=p.template
    JOIN vm_templates t ON t.id=p.template AND t.guest=1
    JOIN linux_test_allocation_v1 a ON a.held_generation=g.id AND a.generation=g.id
        AND a.vm=v.id AND a.principal=p.principal AND v.principal=p.principal AND a.operation=p.operation
        AND a.activity_id=p.activity_id AND a.scope_id=p.scope_id
        AND a.object_key=p.disk_key AND a.vars_key=p.vars_key
    JOIN linux_test_preparation_v1 j ON j.scope_id=a.scope_id
    JOIN vm_disk_claims c ON c.vm=v.id AND c.activity_id=p.activity_id
    JOIN vm_artifacts d ON d.generation_id=g.id AND d.role='disk' AND d.object_key=a.object_key
    JOIN vm_artifacts f ON f.generation_id=g.id AND f.role='vars' AND f.object_key=a.vars_key
    WHERE v.principal=?1 AND v.id=?2 AND p.generation=?3 AND p.operation=?4
      AND v.state=1 AND v.expires_ms>?5 AND v.cleanup_id IS NULL AND v.cleanup_route IS NULL
      AND a.state='prepared' AND a.recovering=0 AND j.seed IS NOT NULL
      AND j.progress=0 AND j.cleanup_owner IS NULL AND j.root IS NOT NULL
      AND c.snapshot IS NULL AND c.persistent=p.persistent AND c.staging=p.staging
      AND d.state='active' AND f.state='active'
      AND d.directory_id=substr(j.slot,9,16) AND f.directory_id=d.directory_id
      AND d.file_id=substr(j.disk,9,16) AND f.file_id=substr(j.vars,9,16)
      AND d.file_id<>f.file_id AND d.volume_id=f.volume_id
      AND substr(j.disk,1,8)=substr(j.slot,1,8) AND substr(j.vars,1,8)=substr(j.slot,1,8)
      AND d.bytes=p.disk_size AND f.bytes=p.vars_size
      AND d.content_digest=p.disk_pin AND f.content_digest=p.vars_pin
      AND NOT EXISTS(SELECT 1 FROM vm_disk_claims x WHERE x.vm=v.id
                     AND x.snapshot IS NULL AND x.activity_id<>p.activity_id)
      AND NOT EXISTS(SELECT 1 FROM vm_operations o WHERE o.operation_id=p.operation
         AND (o.request_key IS NOT p.request_key OR o.activity_id IS NOT p.activity_id
              OR o.vm IS NOT v.id OR o.principal IS NOT v.principal OR o.subject_id IS NOT p.template
              OR o.action IS NOT 1 OR o.status IS NOT 1 OR o.binding_kind IS NOT 'template'))";

/// Record provenance after LH-03 publishes the pair, before its transaction commits.
pub(crate) fn publish(
    db: &Connection,
    operation: Id,
    activity: i64,
    request: Id,
    golden: Id,
    disk: DiskClaim,
    seed: ArtifactPin,
) -> Result<()> {
    ensure!(
        db.execute(
            "INSERT INTO linux_test_clone_origin
                (generation,activity_id,operation,principal,request_key,scope_id,template,golden,
                 disk_key,vars_key,persistent,staging,images,disk_size,vars_size,disk_pin,vars_pin,
                 seed_size,seed_pin)
             SELECT a.generation,a.activity_id,a.operation,o.principal,o.request_key,a.scope_id,v.template,?4,
                    a.object_key,a.vars_key,c.persistent,c.staging,?5,
                    d.bytes,f.bytes,d.content_digest,f.content_digest,?8,?9
             FROM linux_test_allocation_v1 a
             JOIN vm_disk_claims c ON c.vm=a.vm AND c.activity_id=a.activity_id
             JOIN vm_instances v ON v.id=a.vm AND v.principal=a.principal
             JOIN vm_operations o ON o.operation_id=a.operation AND o.activity_id=a.activity_id
                 AND o.vm=a.vm AND o.principal=a.principal AND o.subject_id=v.template
             JOIN vm_artifacts d ON d.generation_id=a.generation AND d.role='disk'
                 AND d.object_key=a.object_key AND d.state='active'
             JOIN vm_artifacts f ON f.generation_id=a.generation AND f.role='vars'
                 AND f.object_key=a.vars_key AND f.state='active'
             WHERE a.operation=?1 AND a.activity_id=?2 AND o.request_key=?3 AND o.action=1
               AND o.status=1 AND o.binding_kind='template' AND a.state='prepared'
               AND a.held_generation=a.generation AND a.recovering=0
               AND c.snapshot IS NULL AND c.persistent=?6 AND c.staging=?7",
            params![
                operation,
                activity,
                request,
                golden,
                disk.images,
                disk.persistent(),
                disk.staging,
                seed.size,
                seed.sha256,
            ],
        )? == 1,
        "Linux TEST publication origin changed"
    );
    require_headroom(db)
}
