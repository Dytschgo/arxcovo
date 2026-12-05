//! Selection-independent custody for the ordinary TEST recovery sweep.
#[cfg(test)]
use super::{Duration, GENERATION_LEASE, LocalSid, WorkspaceBinding, custody};
use super::{
    GenerationGuards, Hash, Instant, LedgerDisposal, NativeDisposal, NativeRefusal, PSID, PathPin,
    ReleaseTargets, ReleasedGeneration, StopDisposition, WorkspaceCustody, boot, current_user,
    disposal, file_identity, has_exact_leaf, hold_workspace_under, inventory, io, local, sink,
    user_sid,
};
use crate::store::vm::{
    VmStore,
    native::recovery::{self, Origin},
};
use crate::vm::{
    ClockReading,
    reaper::{ArtifactCustody, CleanupKind, CleanupWork},
};

enum RecoveryOwner {
    TokenUser(Vec<usize>),
    #[cfg(test)]
    Fixture(std::sync::Arc<LocalSid>),
}

impl RecoveryOwner {
    fn current() -> Result<Self, NativeRefusal> {
        current_user()
            .map(Self::TokenUser)
            .map_err(|_| NativeRefusal::PathCustodyUnverified)
    }

    fn sid(&self) -> PSID {
        match self {
            Self::TokenUser(user) => user_sid(user),
            #[cfg(test)]
            Self::Fixture(owner) => owner.0,
        }
    }
}

pub(super) struct StorePins {
    database: PathPin,
    lock: PathPin,
}

impl StorePins {
    pub(super) fn open(production: &PathPin) -> Result<Self, NativeRefusal> {
        let owner = RecoveryOwner::current()?;
        Self::open_for_owner(production, owner.sid())
    }

    #[cfg(test)]
    pub(super) fn open_with_owner(
        production: &PathPin,
        owner: &LocalSid,
    ) -> Result<Self, NativeRefusal> {
        Self::open_for_owner(production, owner.0)
    }

    fn open_for_owner(production: &PathPin, owner: PSID) -> Result<Self, NativeRefusal> {
        let reason = NativeRefusal::PathCustodyUnverified;
        inventory::binding(production)?;
        let pin = |name| {
            let path = production.path.join(name).map_err(|_| reason)?;
            let pin = PathPin::open(&path, false, true)?;
            if !has_exact_leaf(&pin.leaf, name)
                || !pin.ancestors.last().is_some_and(|parent| {
                    file_identity(parent, true).is_ok_and(|(id, _)| id == production.identity)
                })
            {
                return Err(reason);
            }
            if !sink::held_private(&pin.leaf, owner) {
                return Err(reason);
            }
            Ok(pin)
        };
        Ok(Self {
            database: pin("activity.sqlite3")?,
            lock: pin("activity.lock")?,
        })
    }

    pub(super) fn origin(&self, store: &VmStore, boot: Hash) -> Result<Origin, NativeRefusal> {
        super::super::test::read_guarded_host(store, &self.database, &self.lock)
            .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
        Ok(Origin {
            boot,
            database: self.database.identity,
            lock: self.lock.identity,
        })
    }
}

/// Non-launch authority. The root must be the supervisor's held production
/// state root. No dossier, recipe selection, or capability to run a process.
pub(crate) struct NativeRecovery<'a> {
    store: &'a VmStore,
    production: PathPin,
    files: StorePins,
    owner: RecoveryOwner,
    guards: &'a GenerationGuards,
}

impl<'a> NativeRecovery<'a> {
    pub(crate) fn open(
        store: &'a VmStore,
        root: &std::path::Path,
        guards: &'a GenerationGuards,
    ) -> Result<Self, NativeRefusal> {
        Self::open_for_owner(store, root, RecoveryOwner::current()?, guards)
    }

    #[cfg(test)]
    pub(super) fn open_with_owner(
        store: &'a VmStore,
        root: &std::path::Path,
        owner: &std::sync::Arc<LocalSid>,
        guards: &'a GenerationGuards,
    ) -> Result<Self, NativeRefusal> {
        Self::open_for_owner(store, root, RecoveryOwner::Fixture(owner.clone()), guards)
    }

    fn open_for_owner(
        store: &'a VmStore,
        root: &std::path::Path,
        owner: RecoveryOwner,
        guards: &'a GenerationGuards,
    ) -> Result<Self, NativeRefusal> {
        let reason = NativeRefusal::PathCustodyUnverified;
        let root = local(root.to_str().ok_or(reason)?)?;
        let production = PathPin::open(&root, true, false)?;
        if root.is_drive_root() || !sink::held_private(&production.leaf, owner.sid()) {
            return Err(reason);
        }
        let files = StorePins::open_for_owner(&production, owner.sid())?;
        files.origin(store, boot::marker()?)?;
        Ok(Self {
            store,
            production,
            files,
            owner,
            guards,
        })
    }

    /// The store lock excludes an earlier daemon, and the workspace lease and
    /// exact media writer exclusions rule out a surviving writer. No path in
    /// this proof can remove or replace a file.
    pub(crate) fn with_static_release(
        &self,
        claim: crate::store::vm::static_vm::StaticRecovery,
        deadline: Instant,
        settle: &mut dyn FnMut() -> bool,
    ) -> bool {
        let held = || -> Result<_, NativeRefusal> {
            let path = NativeRefusal::PathCustodyUnverified;
            self.files.origin(self.store, boot::marker()?)?;
            let (scope, slots, evidence) = self
                .store
                .read_only(|db| crate::store::vm::static_vm::native::recovery(db, claim))
                .map_err(|_| path)?
                .ok_or(path)?;
            let workspace = hold_workspace_under(
                &self.production,
                self.owner.sid(),
                disposal::binding_from_scope(scope),
            )?;
            let [disk, vars] = [slots.disk, slots.vars].map(|slot| {
                let index = usize::from(slot == slots.vars);
                let pin = workspace.pin_slot(slot, evidence[index].identity, false)?;
                if !has_exact_leaf(&pin.leaf, &disposal::leaf_name(slot))
                    || !sink::held_private(&pin.leaf, self.owner.sid())
                {
                    return Err(path);
                }
                pin.reopen_without_writer().map_err(|_| path)
            });
            Ok((workspace, disk?, vars?))
        };
        let Ok(_held) = held() else { return false };
        Instant::now() < deadline && settle()
    }

    fn recover(
        &self,
        work: &CleanupWork,
        deadline: Instant,
        clock: &dyn Fn() -> ClockReading,
    ) -> anyhow::Result<()> {
        let path = || anyhow::anyhow!("unconfirmed TEST restart custody");
        anyhow::ensure!(Instant::now() < deadline, "TEST release expired");
        let origin = self
            .files
            .origin(self.store, boot::marker().map_err(|_| path())?)
            .map_err(|_| path())?;
        let expected = self
            .store
            .try_native_transaction(|db| recovery::orphan(db, work.kind, origin))?
            .ok_or_else(path)?;
        let _claim = self
            .guards
            .acquire(expected.target.generation)
            .map_err(|_| path())?;
        let owner = self.owner.sid();
        let workspace = hold_workspace_under(
            &self.production,
            owner,
            disposal::binding_from_scope(expected.scope),
        )
        .map_err(|_| path())?;
        let slots = [expected.slots.disk, expected.slots.vars];
        let pair_pin = |index: usize| -> anyhow::Result<PathPin> {
            let slot = slots[index];
            let pin = workspace
                .pin_slot(slot, expected.identities[index], false)
                .map_err(|_| path())?;
            anyhow::ensure!(
                has_exact_leaf(&pin.leaf, &disposal::leaf_name(slot))
                    && sink::held_private(&pin.leaf, owner),
                "unconfirmed TEST slot custody"
            );
            Ok(pin)
        };
        let pins = std::sync::Arc::<[PathPin]>::from([pair_pin(0)?, pair_pin(1)?]);
        let writers = pins
            .iter()
            .map(PathPin::reopen_without_writer)
            .collect::<io::Result<Vec<_>>>()?;
        let mut proof = ReleasedGeneration::checked(
            workspace.binding(),
            ReleaseTargets::Pair {
                pair: expected.slots,
                ids: expected.identities,
            },
            WorkspaceCustody::production(&workspace.root, &workspace.lease).map_err(|_| path())?,
            (pins, writers),
        )
        .ok_or_else(path)?;
        // Without a crossed creation edge nothing ran, and the ledger settles
        // only the unchanged recorded pair, so the release may be clean.
        proof.stop_disposition = Some(if expected.created {
            StopDisposition::DirtyRelease
        } else {
            StopDisposition::CleanRelease
        });
        let observation = proof
            .observe_test_release(expected.target, deadline, &|| false)
            .map_err(|_| path())?;
        self.store.try_native_transaction(|db| {
            anyhow::ensure!(
                clock().monotonic < deadline && Instant::now() < deadline,
                "TEST release expired"
            );
            recovery::commit(
                db,
                work.kind,
                origin,
                &expected,
                observation.observed(),
                clock,
            )?;
            anyhow::ensure!(
                clock().monotonic < deadline && Instant::now() < deadline,
                "TEST release expired"
            );
            Ok(())
        })
    }
}

impl ArtifactCustody for NativeRecovery<'_> {
    fn release_orphan(
        &self,
        work: &CleanupWork,
        deadline: Instant,
        clock: &dyn Fn() -> ClockReading,
    ) -> bool {
        self.recover(work, deadline, clock).is_ok()
    }

    fn reconcile(&self, work: &CleanupWork, deadline: Instant) -> bool {
        let Ok(origin) = boot::marker().and_then(|boot| self.files.origin(self.store, boot)) else {
            return false;
        };
        // Build, staging and copy rollback must prove the previous writer
        // protocol as well. Unknown, migrated work stays charged.
        let staged = matches!(
            work.kind,
            CleanupKind::Build(_) | CleanupKind::Staging { .. } | CleanupKind::Snapshot { .. }
        );
        if staged {
            let mut generations = work
                .artifacts
                .iter()
                .map(|item| item.generation)
                .collect::<Vec<_>>();
            if let CleanupKind::Snapshot { generation, .. } = work.kind {
                generations.push(generation);
            }
            generations.sort_unstable();
            generations.dedup();
            if !matches!(
                self.store.try_native_transaction(|db| {
                    for generation in generations {
                        if !recovery::staged_released(db, generation, origin)?
                            && !matches!(
                                crate::store::vm::native::disposal::generation_state(
                                    db, generation
                                )?,
                                crate::store::vm::native::disposal::GenerationState::Unreserved {
                                    has_identified_artifact: false
                                }
                            )
                        {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }),
                Ok(true)
            ) {
                return false;
            }
        }
        let ledger = LedgerDisposal { store: self.store };
        NativeDisposal::under(&self.production, self.owner.sid(), &ledger, self.guards)
            .reconcile(work, deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn static_restart_requires_exact_lease_and_writer_exclusions_without_deleting_media()
    -> anyhow::Result<()> {
        use crate::store::vm::{backup_owner_fixture, static_vm};
        use rusqlite::params;
        use std::fs::{self, OpenOptions};

        let (root, store, target, generation) = backup_owner_fixture()?;
        let path = |p: &std::path::Path, is_dir| {
            PathPin::open(&local(p.to_str().unwrap()).unwrap(), is_dir, false).unwrap()
        };
        let production = path(root.path(), true);
        let directory = root.path().join(hex::encode(generation));
        fs::create_dir(&directory)?;
        crate::dashboard::tests::set_owner_private(&directory);
        let workspace = path(&directory, true);
        let lease = directory.join(GENERATION_LEASE);
        fs::write(&lease, [])?;
        crate::dashboard::tests::set_owner_private(&lease);
        let lease_id = path(&lease, false).identity;
        let binding = WorkspaceBinding {
            generation,
            production: production.identity,
            workspace: workspace.identity,
            lease: lease_id,
        };
        let (slots, _) = store.transact(|db| {
            db.execute(
                "UPDATE vm_static_instances SET state=1 WHERE id=?1",
                [target.vm],
            )?;
            Ok(static_vm::active_pair(db, "alice", target.vm)?.unwrap())
        })?;
        let leaves = [slots.disk, slots.vars].map(|slot| directory.join(disposal::leaf_name(slot)));
        for (leaf, bytes) in leaves.iter().zip([b"disk", b"vars"]) {
            fs::write(leaf, bytes)?;
            crate::dashboard::tests::set_owner_private(leaf);
        }
        let file_ids = leaves.each_ref().map(|leaf| path(leaf, false).identity);
        let [claim]: [_; 1] = store.transact(|db| {
            for (slot, id) in [slots.disk, slots.vars].into_iter().zip(file_ids) {
                db.execute(
                    "UPDATE vm_artifacts SET volume_id=?1,directory_id=?2,file_id=?3 WHERE object_key=?4",
                    params![id.volume.to_be_bytes(), workspace.identity.file, id.file, slot.key],
                )?;
            }
            static_vm::native::bind(db, custody::scope(binding))?;
            db.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1", [target.vm])?;
            static_vm::native::runtime_lost(db, target.vm, 100)?;
            Ok(static_vm::recovery_claims(db)?.try_into().unwrap())
        })?;
        let guards = GenerationGuards::default();
        let recovery = NativeRecovery::open(&store, root.path(), &guards).expect("private store");
        let deadline = || Instant::now() + Duration::from_secs(2);
        let owned = hold_workspace_under(&production, recovery.owner.sid(), binding)
            .expect("owned workspace");
        assert!(!recovery.with_static_release(claim, deadline(), &mut || panic!("live lease")));
        drop(owned);
        let writer = OpenOptions::new().write(true).open(&leaves[0])?;
        assert!(!recovery.with_static_release(claim, deadline(), &mut || panic!("live writer")));
        drop(writer);
        assert!(recovery.with_static_release(claim, deadline(), &mut || {
            assert!(OpenOptions::new().write(true).open(&leaves[1]).is_err());
            store
                .transact(|db| static_vm::settle_recovery(db, claim, true, 100))
                .unwrap()
        }));
        assert_eq!(fs::read(&leaves[0])?, b"disk");
        assert_eq!(fs::read(&leaves[1])?, b"vars");
        assert!(lease.is_file());
        Ok(())
    }

    #[test]
    fn production_recovery_requires_token_user_on_the_exact_store() {
        let root = crate::service::application::tests::private_temp();
        let store = VmStore::open(root.path(), 100).unwrap();
        for path in [
            root.path(),
            &root.path().join("activity.sqlite3"),
            &root.path().join("activity.lock"),
        ] {
            crate::dashboard::tests::set_owner_private(path);
        }
        let production =
            PathPin::open(&local(root.path().to_str().unwrap()).unwrap(), true, false).unwrap();
        let guards = GenerationGuards::default();
        let pins = StorePins::open(&production).unwrap();
        pins.origin(&store, boot::marker().unwrap()).unwrap();
        NativeRecovery::open(&store, root.path(), &guards).unwrap();

        // Administrators may appear in the allowed DACL and can be the
        // default TokenOwner on an elevated runner. It still cannot stand
        // in for the TokenUser that owns these particular objects.
        let administrators = Arc::new(LocalSid::parse("S-1-5-32-544").unwrap());
        assert!(matches!(
            StorePins::open_with_owner(&production, &administrators),
            Err(NativeRefusal::PathCustodyUnverified)
        ));
        assert!(matches!(
            NativeRecovery::open_with_owner(&store, root.path(), &administrators, &guards),
            Err(NativeRefusal::PathCustodyUnverified)
        ));
    }
}
