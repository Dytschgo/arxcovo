//! Typed model of one claim's quota domain behind the store-backed fixture.
//! Like the native supervisor readback, it answers cleanup-owner and
//! disposal-intent checks only from a separate read-only connection to the
//! committed journal, so a removal without durable intent is refused.
#![forbid(unsafe_code)]

use crate::{
    store::vm::linux_test::ReleaseOwner,
    vm::{
        Id, Refusal,
        linux_storage::{
            DirectoryIdentity,
            clone::writer::{
                Allocation, ClaimAllocation, ClaimScope, Denied, ObjectIdentity, Presence,
                StorageEffects, WriterCustody, WriterEpoch,
            },
        },
        template::linux_prepare::slot_path,
    },
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::{
    cell::{Cell, RefCell},
    fs, io,
    path::PathBuf,
    rc::Rc,
    time::Duration,
};

/// Remaining `(bytes, objects)` the enforcing limit grants above a baseline.
pub(in crate::vm::linux_storage) const HEADROOM: (u64, u64) = (4 * 1024 * 1024, 4);
pub(super) const WORKSPACE: DirectoryIdentity = DirectoryIdentity {
    mount: 1,
    device: (7, 1),
    inode: 2,
};
pub(super) const REFUSED: Denied = Denied(Refusal::CleanupUnconfirmed);

/// The deterministic, pre-provisioned quota scope of one allocation.
pub(in crate::vm::linux_storage) fn scope_of(allocation: Allocation) -> ClaimScope {
    ClaimScope {
        id: allocation.operation,
        gid: u32::try_from(allocation.activity).unwrap(),
        anchor: allocation.generation,
        baseline_objects: 1,
        baseline_bytes: 4096,
    }
}

/// The named disk leaf. Written bytes stay delayed-allocation reservations,
/// which the quota observation charges until the leaf is removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct Named {
    pub(in crate::vm::linux_storage) allocation: Allocation,
    pub(in crate::vm::linux_storage) identity: ObjectIdentity,
    pub(in crate::vm::linux_storage) reserved: u64,
}

/// One claim's quota domain plus every guard call and the scope it named.
pub(in crate::vm::linux_storage) struct Model {
    journal: PathBuf,
    live: Cell<bool>,
    /// Custody was lost: every guard check refuses.
    pub(in crate::vm::linux_storage) lost: Cell<bool>,
    /// The worker or a writable reference is still live.
    pub(in crate::vm::linux_storage) busy: Cell<bool>,
    pub(in crate::vm::linux_storage) unenforced: Cell<bool>,
    /// The leaf name now resolves to a different inode.
    pub(in crate::vm::linux_storage) substitute: Cell<bool>,
    /// A leaked descriptor keeps a removed leaf's bytes charged.
    pub(in crate::vm::linux_storage) keep_unlinked: Cell<bool>,
    pub(in crate::vm::linux_storage) failing: RefCell<Vec<&'static str>>,
    pub(in crate::vm::linux_storage) named: Cell<Option<Named>>,
    pub(in crate::vm::linux_storage) unlinked: Cell<u64>,
    pub(in crate::vm::linux_storage) calls: RefCell<Vec<(&'static str, Id)>>,
    pub(in crate::vm::linux_storage) headroom_requests: RefCell<Vec<u64>>,
    pub(in crate::vm::linux_storage) removals: RefCell<Vec<(ObjectIdentity, ReleaseOwner)>>,
    pub(in crate::vm::linux_storage) preparation_root: RefCell<Option<PathBuf>>,
    staged: Rc<Cell<u64>>,
    next: Cell<u8>,
}

impl Model {
    pub(super) fn new(journal: PathBuf) -> Self {
        Self {
            journal,
            live: Cell::new(false),
            lost: Cell::new(false),
            busy: Cell::new(false),
            unenforced: Cell::new(false),
            substitute: Cell::new(false),
            keep_unlinked: Cell::new(false),
            failing: RefCell::new(Vec::new()),
            named: Cell::new(None),
            unlinked: Cell::new(0),
            calls: RefCell::new(Vec::new()),
            headroom_requests: RefCell::new(Vec::new()),
            removals: RefCell::new(Vec::new()),
            preparation_root: RefCell::new(None),
            staged: Rc::new(Cell::new(0)),
            next: Cell::new(1),
        }
    }

    /// The supervisor expired the held lease, so a later writer may acquire.
    pub(in crate::vm::linux_storage) fn expire_custody(&self) {
        self.live.set(false);
    }

    /// Every scope any guard call named, sorted and deduplicated.
    pub(in crate::vm::linux_storage) fn scopes_touched(&self) -> Vec<Id> {
        let mut scopes: Vec<Id> = self.calls.borrow().iter().map(|&(_, id)| id).collect();
        scopes.sort_unstable();
        scopes.dedup();
        scopes
    }

    fn side(&self) -> Option<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(&self.journal, flags).ok()?;
        db.busy_timeout(Duration::from_millis(250)).ok()?;
        Some(db)
    }

    /// The committed designated cleanup activity of the operation's VM.
    fn cleanup_owner(&self, operation: Id) -> Option<i64> {
        self.side()?
            .query_row(
                "SELECT v.cleanup_id FROM linux_test_allocation_v1 a
                 JOIN vm_instances v ON v.id=a.vm WHERE a.operation=?1",
                [operation],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()
            .ok()??
    }

    /// The committed disposal intent `(owner, object)`, as the supervisor's
    /// `DisposalIntent` readback reports it to the native fence.
    pub(in crate::vm::linux_storage) fn disposal_intent(
        &self,
        operation: Id,
    ) -> Option<(i64, ObjectIdentity)> {
        let (intent, owner, recovering, object) = self
            .side()?
            .query_row(
                "SELECT dispose_intent,flat_cleanup_owner,recovering,identity
                 FROM linux_test_allocation_v1
                 WHERE operation=?1 AND held_generation IS NOT NULL",
                [operation],
                |row| {
                    Ok((
                        row.get::<_, bool>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, Option<Id>>(3)?,
                    ))
                },
            )
            .ok()?;
        (intent && recovering).then_some((owner?, ObjectIdentity(object?)))
    }

    /// The committed writer epoch, as the supervisor journal records it.
    pub(in crate::vm::linux_storage) fn writer_epoch(&self) -> Option<WriterEpoch> {
        self.side()?
            .query_row(
                "SELECT binding,epoch FROM linux_test_writer_v1 WHERE singleton=1",
                [],
                |row| {
                    Ok(WriterEpoch {
                        binding: row.get(0)?,
                        number: row.get(1)?,
                    })
                },
            )
            .ok()
    }

    fn owns(&self, allocation: Allocation, owner: ReleaseOwner) -> Result<(), Denied> {
        let current = self.cleanup_owner(allocation.operation);
        (!self.busy.get() && current == Some(owner.activity))
            .then_some(())
            .ok_or(REFUSED)
    }

    fn preparation_usage(&self, allocation: Allocation) -> Result<(u64, u64), Denied> {
        let Some(root) = self.preparation_root.borrow().clone() else {
            return Ok((0, 0));
        };
        let slot = slot_path(&root, allocation.generation).map_err(|_| REFUSED)?;
        let mut entries = match fs::read_dir(slot) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(_) => return Err(REFUSED),
        };
        entries.try_fold((1_u64, 0_u64), |(count, bytes), entry| {
            let meta = entry
                .and_then(|item| item.metadata())
                .map_err(|_| REFUSED)?;
            Ok((count + 1, bytes + meta.len()))
        })
    }
}

/// An anonymous staged object, charged until its descriptor closes.
pub(in crate::vm::linux_storage) struct Staged(Rc<Cell<u64>>);

impl Drop for Staged {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

pub(in crate::vm::linux_storage) struct Guard<'a> {
    model: &'a Model,
    binding: [u8; 32],
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.model.live.set(false);
    }
}

impl<'a> WriterCustody for &'a Model {
    type Guard = Guard<'a>;

    fn acquire(
        &self,
        workspace: DirectoryIdentity,
        binding: [u8; 32],
    ) -> Result<Guard<'a>, Denied> {
        if workspace != WORKSPACE || self.live.replace(true) {
            return Err(Denied(Refusal::Busy));
        }
        Ok(Guard {
            model: self,
            binding,
        })
    }
}

impl Guard<'_> {
    fn op(&self, name: &'static str, scope: Id) -> Result<(), Denied> {
        self.check(self.binding)?;
        self.model.calls.borrow_mut().push((name, scope));
        if self.model.failing.borrow().contains(&name) {
            return Err(REFUSED);
        }
        Ok(())
    }

    pub(super) fn scoped(
        &self,
        name: &'static str,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<(), Denied> {
        self.op(name, scope.id)?;
        (scope == scope_of(allocation)).then_some(()).ok_or(REFUSED)
    }

    pub(super) fn slot(&self, allocation: Allocation) -> Result<(PathBuf, PathBuf), Denied> {
        let root = self
            .model
            .preparation_root
            .borrow()
            .clone()
            .ok_or(REFUSED)?;
        let slot = slot_path(&root, allocation.generation).map_err(|_| REFUSED)?;
        Ok((root, slot))
    }

    pub(super) fn owns(&self, allocation: Allocation, owner: ReleaseOwner) -> Result<(), Denied> {
        self.model.owns(allocation, owner)
    }
}

impl StorageEffects for Guard<'_> {
    type Staged = Staged;

    fn check(&self, binding: [u8; 32]) -> Result<(), Denied> {
        (binding == self.binding && !self.model.lost.get())
            .then_some(())
            .ok_or(REFUSED)
    }

    fn stage_empty(&mut self, scope: ClaimScope) -> Result<(Staged, ObjectIdentity), Denied> {
        self.op("stage", scope.id)?;
        let model = self.model;
        model.staged.set(model.staged.get() + 1);
        let id = model.next.get();
        model.next.set(id + 1);
        Ok((Staged(Rc::clone(&model.staged)), ObjectIdentity([id; 16])))
    }

    fn publish(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        staged: Staged,
        identity: ObjectIdentity,
    ) -> Result<(), Denied> {
        self.scoped("publish", allocation, scope)?;
        if self.model.named.get().is_some() {
            return Err(REFUSED);
        }
        self.model.named.set(Some(Named {
            allocation,
            identity,
            reserved: 0,
        }));
        drop(staged);
        Ok(())
    }

    fn write(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        identity: ObjectIdentity,
        data: &[u8],
    ) -> Result<(), Denied> {
        self.scoped("write", allocation, scope)?;
        let mut named = self.model.named.get().ok_or(REFUSED)?;
        if (named.allocation, named.identity) != (allocation, identity) {
            return Err(REFUSED);
        }
        named.reserved += u64::try_from(data.len()).unwrap().div_ceil(4096) * 4096;
        self.model.named.set(Some(named));
        Ok(())
    }

    fn check_admission(&self) -> Result<(), Denied> {
        self.check(self.binding)
    }

    fn bind_reservation(&self, _: WriterEpoch, _: Allocation) -> Result<(), Denied> {
        self.check(self.binding)
    }

    fn check_headroom(&self, bytes: u64, objects: u64) -> Result<(), Denied> {
        self.op("headroom", [0; 16])?;
        self.model.headroom_requests.borrow_mut().push(bytes);
        let (free_bytes, free_objects) = HEADROOM;
        if !self.model.unenforced.get() && (bytes > free_bytes || objects > free_objects) {
            return Err(Denied(Refusal::Disk));
        }
        Ok(())
    }

    fn check_empty_plan(&self, scope: ClaimScope) -> Result<(), Denied> {
        self.op("empty-plan", scope.id)?;
        self.model
            .named
            .get()
            .is_none()
            .then_some(())
            .ok_or(REFUSED)
    }

    fn select_scope(&self, allocation: Allocation) -> Result<ClaimScope, Denied> {
        Ok(scope_of(allocation))
    }

    fn check_scope(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.scoped("scope", allocation, scope)
    }

    fn check_released(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.scoped("released", allocation, scope)?;
        (!self.model.busy.get()).then_some(()).ok_or(REFUSED)
    }

    fn presence(&self, allocation: Allocation, scope: ClaimScope) -> Result<Presence, Denied> {
        self.scoped("presence", allocation, scope)?;
        Ok(match self.model.named.get() {
            None => Presence::Absent,
            Some(named) if named.allocation == allocation => {
                let found = if self.model.substitute.get() {
                    ObjectIdentity([0xee; 16])
                } else {
                    named.identity
                };
                Presence::Owned(found, named.reserved)
            }
            Some(_) => Presence::Foreign,
        })
    }

    fn observe_allocation(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<ClaimAllocation, Denied> {
        self.check_released(allocation, scope)?;
        let (objects, bytes) = self.model.preparation_usage(allocation)?;
        let named = self
            .model
            .named
            .get()
            .filter(|n| n.allocation == allocation);
        Ok(ClaimAllocation {
            live_objects: self.model.staged.get() + objects + u64::from(named.is_some()),
            charged_bytes: bytes + self.model.unlinked.get() + named.map_or(0, |n| n.reserved),
        })
    }

    /// The native fence verifies the journaled disposal intent for this exact
    /// owner and object before it unlinks; so does the model.
    fn remove(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        expected: ObjectIdentity,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_released(allocation, scope)?;
        self.op("remove", scope.id)?;
        let named = self.model.named.get().ok_or(REFUSED)?;
        if named.allocation != allocation
            || named.identity != expected
            || self.model.substitute.get()
            || self.model.disposal_intent(allocation.operation) != Some((owner.activity, expected))
        {
            return Err(REFUSED);
        }
        self.model.named.set(None);
        if self.model.keep_unlinked.get() {
            self.model
                .unlinked
                .set(self.model.unlinked.get() + named.reserved);
        }
        self.model.removals.borrow_mut().push((expected, owner));
        Ok(())
    }

    fn verify_disposal_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.scoped("disposal-owner", allocation, scope)?;
        self.model.owns(allocation, owner)
    }

    fn sync_parent(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.scoped("sync", allocation, scope)
    }
}
