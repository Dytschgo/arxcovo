use super::*;
use crate::{
    service::application::tests::private_temp,
    store::vm::LiveAccess,
    vm::{
        BuildAdmission, BuildRequest, ClockReading, Id, Operation, RequestId, Status, VmPolicy,
        linux_storage::{Counters, Directory, DirectoryIdentity, FilesystemScope, HeldDirectories},
        paths::{ArtifactPin, FileIdentity},
        runtime::{FRESHNESS, NativeRefusal},
    },
};
use rusqlite::params;
use std::{
    cell::Cell,
    num::NonZeroU64,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MIB: u64 = 1024 * 1024;
const NOW: i64 = 1_800_000_000_000;
const OWNER: &str = "fixture";
const DISK: DiskClaim = DiskClaim {
    images: MIB,
    metadata: 4096,
    staging: MIB,
};
const WORKSPACE: DirectoryIdentity = DirectoryIdentity {
    mount: 1,
    device: (7, 1),
    inode: 2,
};
const OUTER: DirectoryIdentity = DirectoryIdentity {
    mount: 2,
    device: (8, 1),
    inode: 3,
};

struct Workspace<'a> {
    bytes: u64,
    outer: Cell<DirectoryIdentity>,
    identity_reads: Cell<u32>,
    during_identity: Cell<Option<&'a dyn Fn()>>,
}

impl HeldDirectories for Workspace<'_> {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal> {
        self.identity_reads.set(self.identity_reads.get() + 1);
        if let Some(probe) = self.during_identity.get() {
            probe();
        }
        Ok(match directory {
            Directory::Workspace => WORKSPACE,
            Directory::Outer => self.outer.get(),
        })
    }

    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal> {
        let bytes = match directory {
            Directory::Workspace => self.bytes,
            Directory::Outer => self.bytes + VmPolicy::default().free_floor,
        };
        Ok(Counters {
            fragment_bytes: 1,
            blocks: bytes,
            blocks_free: bytes,
            blocks_available: bytes,
            inodes: 16,
            inodes_free: 8,
            inodes_available: 8,
            read_only: false,
        })
    }
}

#[derive(Clone)]
struct TestClock(Arc<Mutex<ClockReading>>);

impl Clock for TestClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().unwrap()
    }
}

const HOST: HostObservation = HostObservation {
    owner_idle: Some(true),
    logical_cpus: Some(8),
    available_ram: Some(32 * 1024 * MIB),
    capacity: None,
};
const RESOURCES: Resources = Resources {
    vcpus: 1,
    guest_ram: 512 * MIB,
    overhead_ram: 128 * MIB,
};

fn key(nonce: u8) -> RequestId {
    RequestId::parse(&format!("{NOW:016x}{nonce:016x}")).unwrap()
}

fn seal_fixture(controller: &VmController<TestClock>) -> (Id, PairSlots, [ArtifactEvidence; 2]) {
    let build = BuildRequest {
        principal: OWNER,
        key: key(0),
        recipe: "e03a3012c18d20b8691490b580ab41e9",
        digest: [10; 32],
        retained: DiskClaim { staging: 0, ..DISK },
        transient: DISK,
    };
    let BuildAdmission::Fresh(slots, worker, _) = controller
        .admit_build(
            build,
            HostObservation {
                capacity: Some(crate::vm::Capacity {
                    managed_bytes: 0,
                    free_bytes: 100 * 1024 * MIB,
                }),
                ..HOST
            },
            RESOURCES,
            |_, _| unreachable!(),
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected fresh fixture build");
    };
    let staged = [
        slots.pair.disk,
        slots.pair.vars,
        slots.seed,
        slots.verification.disk,
        slots.verification.vars,
    ];
    let evidence = [1, 2, 3, 4, 5].map(|tag| ArtifactEvidence {
        identity: FileIdentity {
            volume: 1,
            file: [tag; 16],
        },
        directory: [6; 16],
        pin: ArtifactPin {
            size: 1,
            sha256: [tag; 32],
        },
    });
    let entries: Vec<_> = staged
        .into_iter()
        .zip(evidence)
        .flat_map(|(slot, proof)| [(slot, None), (slot, Some(proof))])
        .collect();
    controller
        .build_evidence(&worker, slots.id, &entries)
        .unwrap();
    let pair = [evidence[0], evidence[1]];
    assert_eq!(
        controller
            .finish_build(&worker, *slots, build, pair)
            .unwrap(),
        Status::Succeeded
    );
    (slots.id, slots.pair, pair)
}

#[test]
fn linked_claim_keeps_its_exact_charge_when_the_held_storage_check_fails() {
    let root = private_temp();
    let start = ClockReading {
        utc_ms: NOW,
        monotonic: Instant::now(),
    };
    let policy = VmPolicy::default();
    let clock = TestClock(Arc::new(Mutex::new(start)));
    let controller = VmController::open(root.path(), policy, clock.clone()).unwrap();
    let (template, golden, evidence) = seal_fixture(&controller);
    let request = |nonce| Request {
        principal: OWNER,
        request_id: key(nonce),
        vm: [0; 16],
        operation: Operation::Clone {
            template,
            lease_seconds: None,
        },
        disk: DISK,
    };
    let workspace = Workspace {
        bytes: 9 * MIB + DISK.persistent().unwrap() + DISK.total().unwrap(),
        outer: Cell::new(OUTER),
        identity_reads: Cell::new(0),
        during_identity: Cell::new(None),
    };
    let observation = FilesystemObservation::read(
        &workspace,
        FilesystemScope {
            workspace: WORKSPACE,
            outer: OUTER,
            filesystem_bytes: NonZeroU64::new(workspace.bytes).unwrap(),
            workspace_inode_floor: NonZeroU64::new(8).unwrap(),
        },
        start.monotonic,
    )
    .unwrap();
    let ledger_locked = || {
        assert!(matches!(
            controller.compose_store().try_live_connection(),
            Err(LiveAccess::Contended)
        ));
    };
    let reserve = |nonce| {
        observation
            .reserve_clone(
                &controller,
                request(nonce),
                HOST,
                RESOURCES,
                golden,
                evidence,
            )
            .unwrap()
    };
    let late = ClockReading {
        monotonic: start.monotonic + FRESHNESS + Duration::from_nanos(1),
        ..start
    };
    let expire_during_check = || {
        ledger_locked();
        *clock.0.lock().unwrap() = late;
    };
    workspace.during_identity.set(Some(&expire_during_check));
    assert!(matches!(reserve(1), Err(Refusal::UnknownHost)));
    *clock.0.lock().unwrap() = start;
    workspace.during_identity.set(Some(&ledger_locked));

    let StorageAdmission::Fresh(mut reserved) = reserve(1).unwrap() else {
        panic!("expected fresh clone reservation");
    };
    assert_eq!(reserved.check_before_effect().unwrap(), Ok(()));

    assert_claim_binding(&mut reserved);

    workspace.outer.set(DirectoryIdentity { mount: 3, ..OUTER });
    assert_eq!(
        reserved.check_before_effect().unwrap(),
        Err(Refusal::DiskCeilingUnverified)
    );
    workspace.outer.set(OUTER);
    workspace.during_identity.set(Some(&expire_during_check));
    assert_eq!(
        reserved.check_before_effect().unwrap(),
        Err(Refusal::DiskCeilingUnverified)
    );
    let before_replay = workspace.identity_reads.get();
    let operation = reserved.operation;
    let slots = reserved.slots;
    assert!(matches!(reserve(1), Ok(StorageAdmission::Existing(prior)) if prior == operation));
    assert_eq!(workspace.identity_reads.get(), before_replay);

    let vm = controller
        .operation_status(OWNER, operation.id)
        .unwrap()
        .unwrap()
        .vm
        .unwrap();
    drop(reserved);
    workspace.during_identity.set(None);
    drop(controller);
    let controller = VmController::open(root.path(), policy, clock).unwrap();
    assert_recovered_claim(&controller, operation, vm, slots);
}

fn assert_claim_binding(reserved: &mut ReservedClone<'_, TestClock>) {
    let slots = reserved.slots;
    reserved.slots.disk.key = reserved.slots.vars.key;
    assert_eq!(
        reserved.check_before_effect().unwrap(),
        Err(Refusal::CleanupUnconfirmed)
    );
    reserved.slots = slots;

    reserved.disk.staging = 0;
    assert_eq!(
        reserved.check_before_effect().unwrap(),
        Err(Refusal::CleanupUnconfirmed)
    );
    reserved.disk = DISK;
}

fn assert_recovered_claim(
    controller: &VmController<TestClock>,
    operation: OperationRef,
    vm: Id,
    slots: PairSlots,
) {
    let receipt = controller
        .operation_status(OWNER, operation.id)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.vm, Some(vm));
    assert_eq!(receipt.state, Status::Interrupted);
    controller
        .compose_store()
        .read_only(|db| {
            let charge: (Id, i64, u64, u64) = db.query_row(
                "SELECT vm, activity_id, persistent, staging FROM vm_disk_claims",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            assert_eq!(
                charge,
                (
                    vm,
                    operation.receipt.activity_id,
                    DISK.persistent().unwrap(),
                    DISK.staging
                )
            );
            assert_eq!(
                crate::store::vm::count(db, "SELECT count(*) FROM vm_disk_claims", [])?,
                1
            );
            assert_eq!(crate::store::vm::count(
            db,
            "SELECT count(*) FROM vm_generations g JOIN vm_artifacts a ON a.generation_id=g.id
                 WHERE g.id=?1 AND g.vm_id=?2 AND g.active=0
                   AND a.state='quarantined' AND a.file_id IS NULL
               AND ((a.role='disk' AND a.object_key=?3) OR (a.role='vars' AND a.object_key=?4))",
            params![slots.disk.generation, vm, slots.disk.key, slots.vars.key],
        )?, 2);
            Ok(())
        })
        .unwrap();
}
