use super::{
    fixture_files::{
        Area, inspect_fixture_header, make_fixture_writable, qcow2_fixture, set_readonly,
    },
    *,
};
use crate::{
    service::application::tests::private_temp,
    vm::{ArtifactSlot, PairSlots, qemu_img::CLUSTER},
};
use rusqlite::Connection;
use std::{fs, io, path::PathBuf, sync::Arc};

const OWNER: &str = "fixture-owner";
const SCOPE: Id = [0x53; 16];
const BUILD: Id = [0x42; 16];
const CLONE: Id = [0x43; 16];
const ALTERNATE_GUEST: &[u8] = b"distinct pinned guest";
const VARS: &[u8] = b"synthetic host asset";
const INSTALLED_VARS: &[u8] = b"installed boot vars!";
const LIMITS: Limits = Limits {
    virtual_disk: 64 * 1024,
    disk_metadata: 16 * 1024,
    vars: VARS.len() as u64,
    seed: 1024 * 1024,
    transients: 64 * 1024,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    WrongAsset,
    WrongExtent,
    WrongHelper,
    GuestAfterReserve,
    BaseSeed,
    NoAuthority,
    AfterVars,
    InHelper,
    ImageCap,
    BeforeCommit,
    AfterCommit,
    SealVars,
    Drift {
        at: usize,
        slot: Slot,
        replace: bool,
    },
    WrongVars,
    WrongBacking,
    ExternalData,
    LateOverlayWrite,
    SupersedeBeforeReserve,
    InstallerTimeout,
    LatePoweroff,
    NoPoweroff,
    KvmLost,
    Unreleased,
    ReusedBoot,
    AttachedMedia,
    FailSpawn,
    WrongHello,
    ReplayedInstallerHello,
    PingOnly,
    ReadyTimeout,
    HealthNonzero,
    HealthNoExit,
    HealthTimeout,
    DirtyStop,
    CleanupCrash,
    ParentSync,
}

#[derive(Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct Ledger {
    rows: Vec<Row>,
    goldens: Vec<Golden>,
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Row {
    key: Id,
    claim: Claim,
    slots: Vec<(Slot, Journal)>,
    active: Vec<Process>,
    sealed: Vec<Slot>,
    backing: Option<Golden>,
    retained: Option<u64>,
    settled: bool,
}

impl Row {
    fn entry(&self, slot: Slot) -> Option<Journal> {
        self.slots
            .iter()
            .find_map(|(role, entry)| (*role == slot).then_some(*entry))
    }

    fn outstanding(&self) -> u64 {
        if self.settled {
            0
        } else {
            self.retained.unwrap_or(self.claim.charge.peak)
        }
    }
}

impl Ledger {
    fn selected(&self, scope: Id, recipe: Recipe) -> Option<Golden> {
        self.goldens
            .iter()
            .rev()
            .find(|pair| pair.scope == scope && pair.recipe == recipe)
            .copied()
    }

    fn row(&self, claim: Claim) -> Result<&Row, Error> {
        self.rows
            .iter()
            .find(|row| row.claim == claim)
            .ok_or(Error::Store)
    }

    fn row_mut(&mut self, claim: Claim) -> Result<&mut Row, Error> {
        self.rows
            .iter_mut()
            .find(|row| row.claim == claim)
            .ok_or(Error::Store)
    }
}

struct Fixture {
    db: Connection,
    seed: Area,
    golden: Area,
    linked: Area,
    root: Arc<tempfile::TempDir>,
    recipe: Recipe,
    inputs: [ArtifactPin; 6],
    guest: &'static [u8],
    profile: Profile,
    now: Instant,
    fault: Option<Fault>,
    cancelled: bool,
    uncertain_release: bool,
    bytes_available: u64,
    inodes_available: u64,
    reads: usize,
    restart_hello: Option<Hello>,
    installer_media: Option<InstallerMedia>,
    boots: Vec<Process>,
    stops: Vec<Process>,
    scripts: usize,
    disposals: usize,
}

impl Fixture {
    fn new(recipe: &UbuntuRecipe, guest: &'static [u8]) -> Self {
        let root = Arc::new(private_temp());
        let db = Connection::open(root.path().join("installer.sqlite")).unwrap();
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE ledger(data TEXT NOT NULL);
             INSERT INTO ledger VALUES ('{\"rows\":[],\"goldens\":[]}');
             CREATE TABLE enrolled_areas(seed BLOB, golden BLOB, linked BLOB);",
        )
        .unwrap();
        let pins = [
            recipe.iso,
            recipe.kernel,
            recipe.initrd,
            recipe.firmware_code,
            recipe.firmware_vars,
            recipe.qemu_receipt,
        ];
        let [seed, golden, linked] =
            ["seed", "golden", "linked"].map(|leaf| Area::new(root.path(), leaf));
        db.execute(
            "INSERT INTO enrolled_areas VALUES (?1,?2,?3)",
            [
                seed.identity.as_slice(),
                golden.identity.as_slice(),
                linked.identity.as_slice(),
            ],
        )
        .unwrap();
        Self::open(
            root,
            Recipe::from_inputs(recipe).unwrap(),
            pins.map(|pin| {
                let pin = pin.unwrap();
                ArtifactPin {
                    size: pin.length,
                    sha256: pin.sha256,
                }
            }),
            guest,
        )
    }

    fn open(
        root: Arc<tempfile::TempDir>,
        recipe: Recipe,
        inputs: [ArtifactPin; 6],
        guest: &'static [u8],
    ) -> Self {
        let db = Connection::open(root.path().join("installer.sqlite")).unwrap();
        db.execute_batch("PRAGMA synchronous=FULL").unwrap();
        let ids: [Id; 3] = db
            .query_row("SELECT seed,golden,linked FROM enrolled_areas", [], |row| {
                Ok([row.get(0)?, row.get(1)?, row.get(2)?])
            })
            .unwrap();
        let [seed, golden, linked] = std::array::from_fn(|index| {
            Area::reopen(root.path(), ["seed", "golden", "linked"][index], ids[index])
        });
        Self {
            db,
            seed,
            golden,
            linked,
            root,
            recipe,
            inputs,
            guest,
            profile: Profile::LinuxX86Test,
            now: Instant::now(),
            fault: None,
            cancelled: false,
            uncertain_release: false,
            bytes_available: u64::MAX,
            inodes_available: u64::MAX,
            reads: 0,
            restart_hello: None,
            installer_media: None,
            boots: Vec::new(),
            stops: Vec::new(),
            scripts: 0,
            disposals: 0,
        }
    }

    fn reopen(&mut self) {
        *self = Self::open(Arc::clone(&self.root), self.recipe, self.inputs, self.guest);
    }

    fn ledger(&self) -> Ledger {
        let data: String = self
            .db
            .query_row("SELECT data FROM ledger", [], |row| row.get(0))
            .unwrap();
        serde_json::from_str(&data).unwrap()
    }

    fn update<T>(
        &mut self,
        change: impl FnOnce(&mut Ledger) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let tx = self.db.transaction().map_err(|_| Error::Store)?;
        let text: String = tx
            .query_row("SELECT data FROM ledger", [], |row| row.get(0))
            .map_err(|_| Error::Store)?;
        let mut ledger = serde_json::from_str(&text).map_err(|_| Error::Store)?;
        let result = change(&mut ledger)?;
        let data = serde_json::to_string(&ledger).map_err(|_| Error::Store)?;
        tx.execute("UPDATE ledger SET data=?1", [data])
            .map_err(|_| Error::Store)?;
        tx.commit().map_err(|_| Error::Store)?;
        Ok(result)
    }

    fn trip(&mut self, fault: Fault) -> bool {
        if self.fault == Some(fault) {
            self.fault = None;
            true
        } else {
            false
        }
    }

    fn area(&self, slot: Slot) -> &Area {
        match slot {
            Slot::Seed => &self.seed,
            Slot::GoldenDisk | Slot::GoldenVars => &self.golden,
            Slot::PrivateVars | Slot::Overlay => &self.linked,
        }
    }

    fn slot(id: Id, slot: Slot) -> ArtifactSlot {
        let role = match slot {
            Slot::Seed => "seed",
            Slot::GoldenDisk => "disk",
            Slot::GoldenVars | Slot::PrivateVars => "vars",
            Slot::Overlay => "verification_overlay",
        };
        ArtifactSlot {
            generation: id,
            key: id,
            role,
        }
    }

    fn path(&self, id: Id, slot: Slot) -> PathBuf {
        let role = Self::slot(id, slot);
        self.area(slot)
            .path
            .join(format!("{}-{}", role.role, hex::encode(id)))
    }

    fn read(&self, id: Id, slot: Slot, limit: u64) -> Result<(Object, Vec<u8>), Error> {
        let (record, bytes) = self
            .area(slot)
            .custody
            .as_ref()
            .ok_or(Error::Custody)?
            .read(Self::slot(id, slot), limit)
            .map_err(|_| Error::Custody)?;
        Ok((
            Object {
                file: record.identity.file,
                volume: record.identity.volume,
                directory: record.directory,
                size: record.pin.size,
                digest: record.pin.sha256,
            },
            bytes,
        ))
    }

    fn stage_file(&mut self, claim: Claim, slot: Slot, bytes: &[u8]) -> Result<Object, Error> {
        let id = claim.operation;
        self.area(slot)
            .custody()
            .stage(Self::slot(id, slot), bytes)
            .map_err(|_| Error::Custody)?;
        let path = self.path(id, slot);
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|file| file.sync_all())
            .map_err(|_| Error::Custody)?;
        self.sync_parent(claim, slot)?;
        self.read(id, slot, LIMITS.seed).map(|(object, _)| object)
    }

    fn assert_intent(&self, work: &Work, slot: Slot) {
        let ledger = self.ledger();
        let row = ledger.row(work.claim).unwrap();
        assert_eq!(row.entry(slot), Some(Journal::Intent));
        assert_eq!(row.outstanding(), work.claim.charge.peak);
    }

    fn drift(&mut self, id: Id) -> Result<(), Error> {
        self.reads += 1;
        let Some(Fault::Drift { at, slot, replace }) = self.fault else {
            return Ok(());
        };
        if at == self.reads {
            self.fault = None;
            let (_, mut bytes) = self.read(id, slot, LIMITS.seed)?;
            let path = self.path(id, slot);
            make_fixture_writable(&path).unwrap();
            if replace {
                fs::rename(&path, path.with_extension("original")).unwrap();
            } else {
                let tail = bytes.last_mut().unwrap();
                *tail ^= 1;
            }
            fs::write(&path, bytes).unwrap();
            set_readonly(&path).unwrap();
        }
        Ok(())
    }

    fn receipt_count(&self) -> usize {
        self.ledger()
            .rows
            .iter()
            .filter(|row| row.retained.is_some())
            .count()
    }

    fn claim(&self, kind: Kind) -> Claim {
        self.ledger()
            .rows
            .iter()
            .rev()
            .find(|row| row.claim.kind == kind)
            .unwrap()
            .claim
    }

    fn checked_disk(
        &self,
        id: Id,
        slot: Slot,
        limit: u64,
        backing: Option<Golden>,
    ) -> Result<Disk, Error> {
        let (file, mut bytes) = self.read(id, slot, limit)?;
        let header = bytes.get_mut(..CLUSTER).ok_or(Error::Media)?;
        let expected = backing.map(|golden| self.path(golden.generation, Slot::GoldenDisk));
        let virtual_bytes = inspect_fixture_header(header, expected.as_deref())?;
        Ok(Disk {
            file,
            virtual_bytes,
            backing: backing.map(|golden| golden.pair.disk),
            external_data: false,
        })
    }
}

fn boot_id(operation: Id, process: Process) -> Id {
    let mut id = operation;
    id[15] = if process == Process::Installer { 1 } else { 2 };
    id
}

fn boot_challenge(mut id: Id) -> Id {
    id[14] ^= 0x6f;
    id
}

impl Backend for Fixture {
    fn enrollment(&self) -> Enrollment<'_> {
        Enrollment {
            owner: OWNER,
            profile: self.profile,
            recipe: self.recipe,
            scope: SCOPE,
        }
    }

    fn now(&self) -> Instant {
        self.now
    }

    fn reserve(
        &mut self,
        key: Id,
        kind: Kind,
        recipe: Recipe,
        charge: Charge,
    ) -> Result<Admission, Error> {
        if kind == Kind::Clone && self.trip(Fault::SupersedeBeforeReserve) {
            let (configured, guest) = super::super::ubuntu::test_recipe_fixture();
            let backend = Self::open(Arc::clone(&self.root), recipe, self.inputs, guest);
            LinuxUbuntuInstaller {
                backend,
                recipe: &configured,
                limits: LIMITS,
            }
            .build(request(recipe, [0x44; 16]))?;
        }
        let bytes_available = self.bytes_available;
        let inodes_available = self.inodes_available;
        let deadline = self.now + INSTALL_TIMEOUT + Duration::from_mins(5);
        self.update(|ledger| {
            if let Some(row) = ledger.rows.iter().find(|row| row.key == key) {
                if row.claim.kind != kind || row.claim.recipe != recipe {
                    return Err(Error::Admission);
                }
                if row.retained.is_none() {
                    return Err(Error::Custody);
                }
                return Ok(Admission::Replay(row.claim.operation));
            }
            if ledger
                .rows
                .iter()
                .any(|row| row.retained.is_none() && !row.settled)
            {
                return Err(Error::Custody);
            }
            let remaining = ledger.rows.iter().try_fold(inodes_available, |left, row| {
                left.checked_sub(if row.retained.is_some() { 2 } else { 0 })
            });
            let outstanding = ledger.rows.iter().try_fold(charge.peak, |bytes, row| {
                bytes.checked_add(row.outstanding())
            });
            if outstanding.is_none_or(|bytes| bytes > bytes_available)
                || remaining.is_none_or(|left| left < charge.inodes)
            {
                return Err(Error::Capacity);
            }
            let mut operation = [0x55; 16];
            operation[0] = u8::try_from(ledger.rows.len())
                .ok()
                .and_then(|count| count.checked_add(1))
                .ok_or(Error::Capacity)?;
            let claim = Claim {
                operation,
                kind,
                recipe,
                scope: SCOPE,
                owner: pin(OWNER.as_bytes()).sha256,
                charge,
            };
            ledger.rows.push(Row {
                key,
                claim,
                slots: Vec::new(),
                active: Vec::new(),
                sealed: Vec::new(),
                backing: None,
                retained: None,
                settled: false,
            });
            let build_slots = (kind == Kind::Build).then(|| {
                Box::new(BuildSlots {
                    id: operation,
                    seed: Self::slot(operation, Slot::Seed),
                    pair: PairSlots {
                        disk: Self::slot(operation, Slot::GoldenDisk),
                        vars: Self::slot(operation, Slot::GoldenVars),
                    },
                    verification: PairSlots {
                        disk: Self::slot(operation, Slot::Overlay),
                        vars: Self::slot(operation, Slot::PrivateVars),
                    },
                })
            });
            Ok(Admission::Fresh(Work {
                claim,
                deadline,
                build_slots,
            }))
        })
    }

    fn authorize(&self, work: &Work) -> Result<(), Error> {
        let ledger = self.ledger();
        let row = ledger.row(work.claim)?;
        if self.cancelled
            || self.fault == Some(Fault::NoAuthority)
            || row.settled
            || row.retained.is_some()
            || self.now >= work.deadline
        {
            return Err(Error::Interrupted);
        }
        Ok(())
    }

    fn inputs(&mut self) -> Result<Inputs, Error> {
        let mut pins = self.inputs;
        let mut iso_boot = [pins[1], pins[2]];
        let qemu = pin(b"reviewed qemu");
        let qemu_img = pin(b"reviewed qemu-img");
        let receipt_qemu_img = if self.trip(Fault::WrongHelper) {
            pin(b"different helper")
        } else {
            qemu_img
        };
        if self.trip(Fault::WrongAsset) {
            pins[3].sha256[0] ^= 1;
        }
        if self.trip(Fault::WrongExtent) {
            iso_boot[1].sha256[0] ^= 1;
        }
        let guest =
            if self.fault == Some(Fault::GuestAfterReserve)
                && self.ledger().rows.iter().any(|row| {
                    row.claim.kind == Kind::Clone && row.retained.is_none() && !row.settled
                })
            {
                self.trip(Fault::GuestAfterReserve);
                ALTERNATE_GUEST
            } else {
                self.guest
            };
        Ok(Inputs {
            pins,
            iso_boot,
            qemu,
            qemu_img,
            receipt_qemu: qemu,
            receipt_qemu_img,
            guest: guest.to_vec(),
            vars: VARS.to_vec(),
        })
    }

    fn directories(&mut self, _: &Work) -> Result<Directories, Error> {
        for area in [&self.seed, &self.golden, &self.linked] {
            area.validate()?;
        }
        Ok(Directories {
            seed: self.seed.identity,
            golden: self.golden.identity,
            linked: self.linked.identity,
        })
    }

    fn prepare(
        &mut self,
        slots: &BuildSlots,
        recipe: &UbuntuRecipe,
        inputs: &Inputs,
    ) -> Result<CheckedSeed, Error> {
        // The fixture's held-asset observation stands in for streaming the
        // enrolled Ubuntu ISO. Only the platform-neutral renderer runs here.
        let bytes = recipe
            .render_test_seed(slots.id, &inputs.guest)
            .map_err(|_| Error::Input)?;
        CheckedSeed::bind(recipe, slots, self.recipe, bytes).map_err(|_| Error::Input)
    }

    fn journal(&mut self, claim: Claim, slot: Slot, new: Journal) -> Result<(), Error> {
        self.update(|ledger| {
            let row = ledger.row_mut(claim)?;
            if row.settled || row.retained.is_some() {
                return Err(Error::Custody);
            }
            if let Some((_, old)) = row.slots.iter_mut().find(|(role, _)| *role == slot) {
                *old = new;
            } else {
                row.slots.push((slot, new));
            }
            Ok(())
        })
    }

    fn intent(&mut self, claim: Claim, process: Process) -> Result<(), Error> {
        self.update(|ledger| {
            let row = ledger.row_mut(claim)?;
            assert!(!row.active.contains(&process));
            row.active.push(process);
            Ok(())
        })
    }

    fn write(&mut self, work: &Work, slot: Slot, bytes: &[u8]) -> Result<Object, Error> {
        self.assert_intent(work, slot);
        if slot == Slot::Seed && self.trip(Fault::BaseSeed) {
            let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
            let base = recipe.render_seed(work.claim.operation, guest).unwrap();
            return self.stage_file(work.claim, slot, &base);
        }
        if slot == Slot::Seed {
            let files = super::super::ubuntu_web::cidata_files(bytes).unwrap();
            assert_eq!(
                files[5],
                super::super::ubuntu::nocloud_meta(work.claim.operation).as_bytes()
            );
            assert!(
                std::str::from_utf8(files[6])
                    .unwrap()
                    .contains("60-arxcovo-test.yaml")
            );
        }
        self.stage_file(work.claim, slot, bytes)
    }

    fn claim_disk(&mut self, work: &Work, slot: Slot) -> Result<Object, Error> {
        self.assert_intent(work, slot);
        self.stage_file(work.claim, slot, b"")
    }

    fn run_image(
        &mut self,
        work: &Work,
        slot: Slot,
        backing: Option<Golden>,
        virtual_bytes: u64,
    ) -> Result<Disk, Error> {
        let process = if backing.is_some() {
            Process::OverlayImg
        } else {
            Process::CandidateImg
        };
        let ledger = self.ledger();
        let row = ledger.row(work.claim)?;
        assert!(row.active.contains(&process));
        assert!(matches!(row.entry(slot), Some(Journal::Observed(object)) if object.size == 0));
        if let Some(golden) = backing {
            assert!(matches!(
                row.entry(Slot::PrivateVars),
                Some(Journal::Observed(_))
            ));
            self.update(|ledger| {
                ledger.row_mut(work.claim)?.backing = Some(golden);
                Ok(())
            })?;
            if self.trip(Fault::InHelper) {
                fs::write(
                    self.path(work.claim.operation, slot),
                    b"partial helper output",
                )
                .unwrap();
                self.uncertain_release = true;
                return Err(Error::Interrupted);
            }
            if self.trip(Fault::ImageCap) {
                fs::write(
                    self.path(work.claim.operation, slot),
                    b"quota-limited partial output",
                )
                .unwrap();
                return Err(Error::Capacity);
            }
        }
        let wrong = backing.is_some() && self.trip(Fault::WrongBacking);
        let external_data = backing.is_some() && self.trip(Fault::ExternalData);
        let backing_path = backing.map(|golden| {
            self.path(
                if wrong { [0x99; 16] } else { golden.generation },
                Slot::GoldenDisk,
            )
        });
        let bytes = qcow2_fixture(virtual_bytes, backing_path.as_deref(), external_data);
        let path = self.path(work.claim.operation, slot);
        fs::write(&path, bytes).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .sync_all()
            .unwrap();
        self.checked_disk(work.claim.operation, slot, work.claim.charge.pair, backing)
    }

    fn sync_seal(&mut self, work: &Work, slot: Slot, created: Object) -> Result<Object, Error> {
        if slot == Slot::GoldenVars && self.trip(Fault::SealVars) {
            return Err(Error::Interrupted);
        }
        assert!(
            !self
                .ledger()
                .row(work.claim)?
                .active
                .contains(&Process::Installer)
        );
        let path = self.path(work.claim.operation, slot);
        set_readonly(&path).map_err(|_| Error::Custody)?;
        let (observed, _) = self.read(work.claim.operation, slot, work.claim.charge.pair)?;
        assert!(observed.same_file(created));
        self.sync_parent(work.claim, slot)?;
        self.update(|ledger| {
            ledger.row_mut(work.claim)?.sealed.push(slot);
            Ok(())
        })?;
        Ok(observed)
    }

    fn golden_pair(&mut self, generation: Id, limit: u64) -> Result<Pair, Error> {
        self.drift(generation)?;
        let ledger = self.ledger();
        let row = ledger
            .rows
            .iter()
            .find(|row| row.claim.operation == generation)
            .ok_or(Error::Custody)?;
        if row.sealed != [Slot::GoldenDisk, Slot::GoldenVars] {
            return Err(Error::Custody);
        }
        for slot in [Slot::GoldenDisk, Slot::GoldenVars] {
            if !self
                .path(generation, slot)
                .symlink_metadata()
                .map_err(|_| Error::Custody)?
                .permissions()
                .readonly()
            {
                return Err(Error::Custody);
            }
        }
        let disk = self.checked_disk(generation, Slot::GoldenDisk, limit, None)?;
        Ok(Pair {
            disk: disk.file,
            vars: self.read(generation, Slot::GoldenVars, limit)?.0,
            virtual_bytes: disk.virtual_bytes,
        })
    }

    fn selected(&self, scope: Id, recipe: Recipe) -> Result<Option<Golden>, Error> {
        Ok(self.ledger().selected(scope, recipe))
    }

    fn observe(&mut self, claim: Claim, slot: Slot) -> Result<Observation, Error> {
        let path = self.path(claim.operation, slot);
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(self
                .read(claim.operation, slot, LIMITS.seed)
                .map_or(Observation::Foreign, |(object, _)| {
                    Observation::Present(object)
                })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Observation::Absent),
            Err(_) => Err(Error::Custody),
        }
    }

    fn reread_disk(&mut self, claim: Claim, slot: Slot, limit: u64) -> Result<Disk, Error> {
        let ledger = self.ledger();
        let row = ledger.row(claim)?;
        assert!(row.active.is_empty());
        self.checked_disk(claim.operation, slot, limit, row.backing)
    }

    fn copy_vars(&mut self, work: &Work, golden: Golden) -> Result<Object, Error> {
        self.assert_intent(work, Slot::PrivateVars);
        let (source, mut bytes) =
            self.read(golden.generation, Slot::GoldenVars, work.claim.charge.pair)?;
        assert_eq!(source, golden.pair.vars);
        if self.trip(Fault::WrongVars) {
            bytes[0] ^= 1;
        }
        let vars = self.stage_file(work.claim, Slot::PrivateVars, &bytes)?;
        self.cancelled = self.trip(Fault::AfterVars);
        Ok(vars)
    }

    fn launch_plan(&mut self, _: &Work, requested: &Plan) -> Result<Plan, Error> {
        let mut effective = requested.clone();
        if requested.process() == Process::Detached && self.trip(Fault::AttachedMedia) {
            let media = self
                .installer_media
                .expect("installer media from the prior boot");
            effective.installer = Some(Box::new(media));
        }
        Ok(effective)
    }

    fn start(&mut self, work: &Work, plan: &Plan, cutoff: Instant) -> Result<Started, Error> {
        assert!(self.now < cutoff);
        let process = plan.process();
        assert!(self.ledger().row(work.claim)?.active.contains(&process));
        self.boots.push(process);
        let mut id = boot_id(work.claim.operation, process);
        if process == Process::Installer {
            self.installer_media = plan.installer.as_deref().copied();
            self.restart_hello = Some(Hello {
                boot: id,
                echo: boot_challenge(id),
                v1: true,
                scripts: true,
            });
        } else {
            if self.trip(Fault::FailSpawn) {
                return Err(Error::UnsafeBoot);
            }
            if self.trip(Fault::ReusedBoot) {
                id = boot_id(work.claim.operation, Process::Installer);
            }
        }
        Ok(Started {
            id,
            plan: plan.clone(),
            accepted: self.now,
            private_peers: true,
            kvm_enabled: !self.trip(Fault::KvmLost),
            expected_qmp: true,
        })
    }

    fn poweroff(&mut self, boot: &Started, cutoff: Instant) -> Result<Poweroff, Error> {
        assert_eq!(boot.plan.process(), Process::Installer);
        if self.trip(Fault::InstallerTimeout) {
            self.now = cutoff;
            return Ok(Poweroff::Expired);
        }
        if self.trip(Fault::LatePoweroff) {
            self.now = cutoff;
            return Ok(Poweroff::Guest(self.now));
        }
        if self.trip(Fault::NoPoweroff) {
            return Ok(Poweroff::Missing);
        }
        let claim = self.claim(Kind::Build);
        let mut image = qcow2_fixture(LIMITS.virtual_disk, None, false);
        *image.last_mut().unwrap() = 0x42;
        fs::write(self.path(claim.operation, Slot::GoldenDisk), image).unwrap();
        fs::write(self.path(claim.operation, Slot::GoldenVars), INSTALLED_VARS).unwrap();
        Ok(Poweroff::Guest(self.now))
    }

    fn challenge(&mut self, boot: &Started) -> Result<Id, Error> {
        let challenge = boot_challenge(boot.id);
        let prior = self.restart_hello.as_ref().unwrap();
        assert_ne!(prior.boot, boot.id);
        assert_ne!(prior.echo, challenge);
        Ok(challenge)
    }

    fn hello(&mut self, boot: &Started, challenge: Id, cutoff: Instant) -> Result<Hello, Error> {
        if self.trip(Fault::ReplayedInstallerHello) {
            let hello = self.restart_hello.take().unwrap();
            assert_eq!(hello.echo, boot_challenge(hello.boot));
            assert!(hello.v1 && hello.scripts);
            return Ok(hello);
        }
        if self.trip(Fault::ReadyTimeout) {
            self.now = cutoff;
        }
        let wrong = self.trip(Fault::WrongHello);
        Ok(Hello {
            boot: if wrong { [1; 16] } else { boot.id },
            echo: if wrong { [0; 16] } else { challenge },
            v1: true,
            scripts: !self.trip(Fault::PingOnly),
        })
    }

    fn script(
        &mut self,
        boot: &Started,
        script: &str,
        seconds: u32,
        cutoff: Instant,
    ) -> Result<(ScriptStatus, Option<u32>), Error> {
        let claim = self.claim(Kind::Build);
        assert_eq!(boot.id, boot_id(claim.operation, Process::Detached));
        assert_eq!(script, DETACHED_HEALTH);
        assert_eq!(seconds, HEALTH_TIMEOUT_S);
        assert!(cutoff <= self.now + Duration::from_secs(30));
        self.scripts += 1;
        let backing = self.path(claim.operation, Slot::GoldenDisk);
        let mut overlay = qcow2_fixture(LIMITS.virtual_disk, Some(&backing), false);
        *overlay.last_mut().unwrap() = 0x83;
        fs::write(self.path(claim.operation, Slot::Overlay), overlay).unwrap();
        if self.trip(Fault::HealthTimeout) {
            self.now = cutoff;
        }
        let status = if self.trip(Fault::HealthNoExit) {
            None
        } else {
            Some(u32::from(self.trip(Fault::HealthNonzero)))
        };
        Ok((ScriptStatus::Exited, status))
    }

    fn stop(&mut self, claim: Claim, process: Process, cutoff: Instant) -> StopDisposition {
        assert_eq!(cutoff, self.now + RECOVERY_BUDGET);
        self.stops.push(process);
        if self.uncertain_release || (process == Process::Installer && self.trip(Fault::Unreleased))
        {
            self.uncertain_release = true;
            return StopDisposition::ChargedQuarantine;
        }
        if process == Process::OverlayImg && self.trip(Fault::LateOverlayWrite) {
            let path = self.path(claim.operation, Slot::Overlay);
            let mut bytes = fs::read(&path).unwrap();
            bytes[CLUSTER] ^= 1;
            fs::write(path, bytes).unwrap();
        }
        self.update(|ledger| {
            ledger
                .row_mut(claim)?
                .active
                .retain(|active| *active != process);
            Ok(())
        })
        .unwrap();
        if process == Process::Detached && self.trip(Fault::DirtyStop) {
            return StopDisposition::DirtyRelease;
        }
        StopDisposition::CleanRelease
    }

    fn recover_released(&mut self, claim: Claim, cutoff: Instant) -> Result<(), Error> {
        assert_eq!(cutoff, self.now + RECOVERY_BUDGET);
        let ledger = self.ledger();
        let row = ledger.row(claim)?;
        if self.uncertain_release || row.retained.is_some() || !row.active.is_empty() {
            return Err(Error::Custody);
        }
        // Revalidate enrolled directories even when reserved leaves are absent.
        for area in [&self.seed, &self.golden, &self.linked] {
            area.validate()?;
        }
        Ok(())
    }

    fn entry(&self, claim: Claim, slot: Slot) -> Result<Option<Journal>, Error> {
        Ok(self.ledger().row(claim)?.entry(slot))
    }

    fn remove(&mut self, claim: Claim, slot: Slot, exact: Object) -> Result<(), Error> {
        if self.observe(claim, slot)? != Observation::Present(exact) {
            return Err(Error::Custody);
        }
        let path = self.path(claim.operation, slot);
        make_fixture_writable(&path).map_err(|_| Error::Custody)?;
        fs::remove_file(path).map_err(|_| Error::Custody)?;
        self.disposals += 1;
        if self.trip(Fault::CleanupCrash) {
            return Err(Error::Interrupted);
        }
        self.sync_parent(claim, slot)
    }

    fn sync_parent(&mut self, _: Claim, slot: Slot) -> Result<(), Error> {
        if self.trip(Fault::ParentSync) {
            return Err(Error::Custody);
        }
        let area = self.area(slot);
        area.validate()?;
        let path = &area.path;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            };
            options
                .write(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        }
        options
            .open(path)
            .and_then(|parent| parent.sync_all())
            .map_err(|_| Error::Custody)
    }

    fn settle(&mut self, claim: Claim) -> Result<(), Error> {
        self.update(|ledger| {
            let row = ledger.row_mut(claim)?;
            assert!(row.active.is_empty());
            assert!(
                row.slots
                    .iter()
                    .all(|(_, state)| *state == Journal::Removed)
            );
            row.settled = true;
            Ok(())
        })
    }

    fn commit(&mut self, work: &Work, outcome: &Commit) -> Result<(), Error> {
        if self.trip(Fault::BeforeCommit) {
            return Err(Error::Interrupted);
        }
        self.authorize(work)?;
        let (golden, linked) = match *outcome {
            Commit::Build(golden) => (golden, None),
            Commit::Clone { golden, pair } => (golden, Some(pair)),
        };
        if self.golden_pair(golden.generation, work.claim.charge.pair)? != golden.pair {
            return Err(Error::ChangedGolden);
        }
        self.update(|ledger| {
            if linked.is_some()
                && ledger.selected(work.claim.scope, work.claim.recipe) != Some(golden)
            {
                return Err(Error::ChangedGolden);
            }
            let row = ledger.row_mut(work.claim)?;
            assert!(row.active.is_empty());
            if let Some(pair) = linked {
                assert_eq!(row.backing, Some(golden));
                assert_eq!(row.entry(Slot::Overlay), Some(Journal::Observed(pair.disk)));
                assert_eq!(
                    row.entry(Slot::PrivateVars),
                    Some(Journal::Observed(pair.vars))
                );
            } else {
                assert_eq!(row.sealed, [Slot::GoldenDisk, Slot::GoldenVars]);
                assert!(
                    Slot::TRANSIENTS
                        .into_iter()
                        .all(|slot| row.entry(slot) == Some(Journal::Removed))
                );
                assert_eq!(
                    row.entry(Slot::GoldenDisk),
                    Some(Journal::Observed(golden.pair.disk))
                );
                assert_eq!(
                    row.entry(Slot::GoldenVars),
                    Some(Journal::Observed(golden.pair.vars))
                );
            }
            row.retained = Some(work.claim.charge.pair);
            if linked.is_none() {
                ledger.goldens.push(golden);
            }
            Ok(())
        })?;
        if self.trip(Fault::AfterCommit) {
            return Err(Error::Interrupted);
        }
        Ok(())
    }
}

fn fixture<'a>(
    recipe: &'a UbuntuRecipe,
    guest: &'static [u8],
) -> LinuxUbuntuInstaller<'a, Fixture> {
    LinuxUbuntuInstaller {
        backend: Fixture::new(recipe, guest),
        recipe,
        limits: LIMITS,
    }
}

fn request(recipe: Recipe, key: Id) -> Request<'static> {
    Request {
        owner: OWNER,
        key,
        recipe,
    }
}

fn outcome_id(outcome: Outcome) -> Id {
    match outcome {
        Outcome::Committed(id) => id,
        Outcome::Replay(_) => panic!("expected a new commit"),
    }
}

fn assert_pending(backend: &Fixture, claim: Claim, active: &[Process]) {
    let ledger = backend.ledger();
    let row = ledger.row(claim).unwrap();
    assert_eq!(row.active, active);
    assert_eq!(row.retained, None);
    assert_eq!(row.outstanding(), claim.charge.peak);
}

fn assert_unselected(installer: &mut LinuxUbuntuInstaller<'_, Fixture>, recipe: Recipe) {
    assert_eq!(installer.selected(request(recipe, BUILD)), Ok(None));
    assert_eq!(
        installer.create_clone(request(recipe, CLONE)),
        Err(Error::Admission)
    );
    assert_eq!(installer.backend.receipt_count(), 0);
}

#[test]
fn build_reopen_replay_and_clone_use_one_sealed_pair() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let recipe = installer.backend.recipe;
    let build = request(recipe, BUILD);
    let generation = outcome_id(installer.build(build).unwrap());
    assert_eq!(
        installer.backend.boots,
        [Process::Installer, Process::Detached]
    );
    assert_eq!(
        installer.backend.stops,
        [
            Process::CandidateImg,
            Process::Installer,
            Process::OverlayImg,
            Process::Detached
        ]
    );
    assert_eq!(installer.backend.scripts, 1);
    let golden = installer.selected(build).unwrap().unwrap();
    assert_eq!(golden.generation, generation);
    assert_eq!(golden.pair.vars.pin(), pin(INSTALLED_VARS));
    assert_eq!(installer.backend.receipt_count(), 1);

    installer.backend.reopen();
    assert_eq!(installer.build(build), Ok(Outcome::Replay(generation)));
    assert!(installer.backend.boots.is_empty());
    assert_eq!(installer.backend.ledger().rows.len(), 1);

    let clone_request = request(recipe, CLONE);
    let clone = outcome_id(installer.create_clone(clone_request).unwrap());
    let (private, bytes) = installer
        .backend
        .read(clone, Slot::PrivateVars, LIMITS.vars)
        .unwrap();
    assert_eq!(bytes, INSTALLED_VARS);
    assert!(!private.same_file(golden.pair.vars));
    let (overlay, _) = installer
        .backend
        .read(clone, Slot::Overlay, LIMITS.seed)
        .unwrap();
    assert!(!overlay.same_file(golden.pair.disk));
    fs::write(installer.backend.path(clone, Slot::PrivateVars), VARS).unwrap();
    fs::write(
        installer.backend.path(clone, Slot::Overlay),
        b"changed clone",
    )
    .unwrap();
    assert_eq!(installer.selected(build), Ok(Some(golden)));
    installer.backend.reopen();
    assert_eq!(
        installer.create_clone(clone_request),
        Ok(Outcome::Replay(clone))
    );
    assert_eq!(installer.backend.receipt_count(), 2);
    let ledger = installer.backend.ledger();
    assert_eq!(ledger.rows.len(), 2);
    assert_eq!(ledger.goldens, [golden]);
    assert_eq!(ledger.rows[1].backing, Some(golden));
    assert!(
        ledger
            .rows
            .iter()
            .all(|row| row.outstanding() == row.claim.charge.pair && row.active.is_empty())
    );
}

#[test]
fn wrong_enrollment_and_input_evidence_refuse_before_guest_launch() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    let request = request(current, BUILD);
    for profile in [Profile::Disabled, Profile::Other] {
        installer.backend.profile = profile;
        assert_eq!(installer.build(request), Err(Error::Admission));
    }
    installer.backend.profile = Profile::LinuxX86Test;
    assert_eq!(
        installer.build(Request {
            owner: "stranger",
            ..request
        }),
        Err(Error::Admission)
    );
    let mut wrong = request;
    wrong.recipe.id[0] ^= 1;
    assert_eq!(installer.build(wrong), Err(Error::Admission));
    wrong = request;
    wrong.recipe.digest[31] ^= 1;
    assert_eq!(installer.build(wrong), Err(Error::Admission));
    assert!(installer.backend.ledger().rows.is_empty());

    for (fault, error, has_files) in [
        (Fault::WrongAsset, Error::Input, false),
        (Fault::WrongExtent, Error::Input, false),
        (Fault::WrongHelper, Error::Input, false),
        (Fault::NoAuthority, Error::Interrupted, false),
        (Fault::BaseSeed, Error::Media, true),
    ] {
        let mut installer = fixture(&recipe, guest);
        installer.backend.fault = Some(fault);
        assert_eq!(installer.build(request), Err(error), "{fault:?}");
        let claim = installer.backend.claim(Kind::Build);
        assert_eq!(
            installer.backend.path(claim.operation, Slot::Seed).exists(),
            has_files
        );
        assert_eq!(
            installer
                .backend
                .path(claim.operation, Slot::GoldenDisk)
                .exists(),
            has_files
        );
        assert_eq!(
            installer
                .backend
                .path(claim.operation, Slot::GoldenVars)
                .exists(),
            has_files
        );
        assert!(installer.backend.boots.is_empty());
        assert_unselected(&mut installer, current);
        assert_pending(&installer.backend, claim, &[]);
    }
}

#[test]
fn cancellation_keeps_the_build_or_clone_claim_through_two_reopens() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for kind in [Kind::Build, Kind::Clone] {
        for fault in [Fault::AfterVars, Fault::InHelper, Fault::BeforeCommit] {
            let mut installer = fixture(&recipe, guest);
            let current = installer.backend.recipe;
            let build = request(current, BUILD);
            let clone = request(current, CLONE);
            let golden = if kind == Kind::Clone {
                installer.build(build).unwrap();
                installer.selected(build).unwrap()
            } else {
                None
            };
            installer.backend.fault = Some(fault);
            let result = match kind {
                Kind::Build => installer.build(build),
                Kind::Clone => installer.create_clone(clone),
            };
            assert_eq!(result, Err(Error::Interrupted));
            let claim = installer.backend.claim(kind);
            let active: &[_] = if fault == Fault::InHelper {
                &[Process::OverlayImg]
            } else {
                &[]
            };
            let count = installer.backend.ledger().rows.len();
            let receipts = usize::from(golden.is_some());
            for _ in 0..2 {
                installer.backend.reopen();
                assert_pending(&installer.backend, claim, active);
                let replay = match kind {
                    Kind::Build => installer.build(build),
                    Kind::Clone => installer.create_clone(clone),
                };
                assert_eq!(replay, Err(Error::Custody));
                assert_eq!(installer.backend.ledger().rows.len(), count);
                assert_eq!(installer.backend.disposals, 0);
                assert_eq!(installer.backend.receipt_count(), receipts);
                assert_eq!(installer.selected(build), Ok(golden));
                assert_eq!(
                    installer
                        .backend
                        .path(claim.operation, Slot::PrivateVars)
                        .exists(),
                    kind == Kind::Clone || fault != Fault::BeforeCommit,
                );
                if fault == Fault::AfterVars {
                    assert!(
                        !installer
                            .backend
                            .path(claim.operation, Slot::Overlay)
                            .exists()
                    );
                }
            }
        }
    }
}

#[test]
fn rejects_golden_drift_at_capture_during_verification_and_before_commit() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for slot in [Slot::GoldenDisk, Slot::GoldenVars] {
        for at in [1, 4, 5, 6] {
            for replace in [false, true] {
                let mut installer = fixture(&recipe, guest);
                let current = installer.backend.recipe;
                installer.backend.fault = Some(Fault::Drift { slot, at, replace });
                assert_eq!(
                    installer.build(request(current, BUILD)),
                    Err(Error::ChangedGolden),
                    "{slot:?}, read {at}"
                );
                let claim = installer.backend.claim(Kind::Build);
                assert_eq!(installer.backend.boots.len(), if at >= 5 { 2 } else { 1 });
                installer.backend.reopen();
                assert_unselected(&mut installer, current);
                assert_pending(&installer.backend, claim, &[]);
                assert!(
                    installer
                        .backend
                        .path(claim.operation, Slot::GoldenDisk)
                        .exists()
                );
                assert!(
                    installer
                        .backend
                        .path(claim.operation, Slot::GoldenVars)
                        .exists()
                );
            }
        }
    }
}

#[test]
fn changed_selected_pair_blocks_lookup_and_fresh_clone_but_preserves_replay() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for slot in [Slot::GoldenDisk, Slot::GoldenVars] {
        let mut installer = fixture(&recipe, guest);
        let current = installer.backend.recipe;
        let build = request(current, BUILD);
        let generation = outcome_id(installer.build(build).unwrap());
        installer.backend.reopen();
        installer.backend.fault = Some(Fault::Drift {
            slot,
            at: installer.backend.reads + 1,
            replace: false,
        });
        assert_eq!(installer.selected(build), Err(Error::ChangedGolden));
        assert_eq!(
            installer.create_clone(request(current, CLONE)),
            Err(Error::ChangedGolden)
        );
        assert_eq!(installer.build(build), Ok(Outcome::Replay(generation)));
        assert_eq!(installer.backend.receipt_count(), 1);
        assert_eq!(installer.backend.ledger().rows.len(), 1);
    }
}

#[test]
fn reuse_verifies_the_current_test_recipe_and_held_guest() {
    let (original, guest) = super::super::ubuntu::test_recipe_fixture();
    let (mut alternate, _) = super::super::ubuntu::test_recipe_fixture();
    let (mut invalid, _) = super::super::ubuntu::test_recipe_fixture();
    alternate.guest = Some(crate::vm::template::AssetPin {
        length: pin(ALTERNATE_GUEST).size,
        sha256: pin(ALTERNATE_GUEST).sha256,
    });
    invalid.nocloud_schema = None;
    let mut installer = fixture(&original, guest);
    let current = installer.backend.recipe;
    assert_ne!(Recipe::from_inputs(&alternate).unwrap(), current);
    let build = request(current, BUILD);
    let clone = request(current, CLONE);
    let generation = outcome_id(installer.build(build).unwrap());
    let golden = installer.selected(build).unwrap();
    installer.backend.reopen();
    let committed = installer.backend.ledger();
    for (configured, held_guest) in [
        (&alternate, ALTERNATE_GUEST),
        (&original, ALTERNATE_GUEST),
        (&invalid, guest),
    ] {
        installer.recipe = configured;
        installer.backend.guest = held_guest;
        assert_eq!(installer.selected(build), Err(Error::Input));
        assert_eq!(installer.create_clone(clone), Err(Error::Input));
        assert_eq!(installer.backend.ledger(), committed);
    }
    installer.recipe = &alternate;
    installer.backend.guest = ALTERNATE_GUEST;
    assert_eq!(installer.build(build), Ok(Outcome::Replay(generation)));
    assert_eq!(
        installer.build(request(current, [0x45; 16])),
        Err(Error::Input)
    );
    let claim = installer.backend.ledger().rows[1].claim;
    assert_pending(&installer.backend, claim, &[]);
    assert!(
        installer
            .backend
            .ledger()
            .row(claim)
            .unwrap()
            .slots
            .is_empty()
    );
    installer.recover(claim).unwrap();

    installer.recipe = &original;
    installer.backend.guest = guest;
    installer.backend.fault = Some(Fault::GuestAfterReserve);
    assert_eq!(installer.create_clone(clone), Err(Error::Input));
    let claim = installer.backend.claim(Kind::Clone);
    assert_pending(&installer.backend, claim, &[]);
    assert!(
        installer
            .backend
            .ledger()
            .row(claim)
            .unwrap()
            .slots
            .is_empty()
    );
    assert_eq!(installer.selected(build), Ok(golden));
    assert_eq!(installer.backend.receipt_count(), 1);
    assert!(installer.backend.boots.is_empty() && installer.backend.stops.is_empty());
    assert_eq!(installer.backend.disposals, 0);
}

#[test]
fn clone_reservation_rejects_a_superseded_generation() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    let build = request(current, BUILD);
    installer.build(build).unwrap();
    let old = installer.selected(build).unwrap().unwrap();
    installer.create_clone(request(current, CLONE)).unwrap();
    installer.backend.reopen();
    installer.backend.fault = Some(Fault::SupersedeBeforeReserve);
    assert_eq!(
        installer.create_clone(request(current, [0x46; 16])),
        Err(Error::ChangedGolden)
    );
    let ledger = installer.backend.ledger();
    let claim = ledger.rows[3].claim;
    assert_pending(&installer.backend, claim, &[]);
    assert!(ledger.rows[3].slots.is_empty() && ledger.rows[3].backing.is_none());
    assert_eq!(ledger.rows[1].backing, Some(old));
    assert_eq!(
        installer.backend.golden_pair(old.generation, LIMITS.seed),
        Ok(old.pair)
    );
    assert_eq!(installer.selected(build), Ok(Some(ledger.goldens[1])));
    assert_eq!(installer.backend.receipt_count(), 3);
}

#[test]
fn clone_rejects_changes_at_overlay_release_and_requires_durable_directory_entries() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for (fault, expected, slot) in [
        (Fault::LateOverlayWrite, Error::Media, Slot::Overlay),
        (Fault::ParentSync, Error::Custody, Slot::PrivateVars),
    ] {
        let mut installer = fixture(&recipe, guest);
        let current = installer.backend.recipe;
        let build = request(current, BUILD);
        installer.build(build).unwrap();
        let golden = installer.selected(build).unwrap();
        installer.backend.reopen();
        installer.backend.fault = Some(fault);
        assert_eq!(
            installer.create_clone(request(current, CLONE)),
            Err(expected)
        );
        let claim = installer.backend.claim(Kind::Clone);
        installer.backend.reopen();
        assert_pending(&installer.backend, claim, &[]);
        assert!(installer.backend.path(claim.operation, slot).exists());
        let entry = installer.backend.entry(claim, slot).unwrap();
        if fault == Fault::LateOverlayWrite {
            assert!(matches!(entry, Some(Journal::Observed(file)) if file.size == 0));
        } else {
            assert_eq!(entry, Some(Journal::Intent));
            assert!(
                !installer
                    .backend
                    .path(claim.operation, Slot::Overlay)
                    .exists()
            );
        }
        assert_eq!(installer.selected(build), Ok(golden));
        assert_eq!(installer.backend.receipt_count(), 1);
    }
}

#[test]
fn reuse_rejects_a_golden_outside_current_limits() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    let build = request(current, BUILD);
    installer.build(build).unwrap();
    let golden = installer.selected(build).unwrap();
    installer.backend.reopen();
    let committed = installer.backend.ledger();
    for limits in [
        Limits {
            virtual_disk: LIMITS.virtual_disk - 512,
            ..LIMITS
        },
        Limits {
            virtual_disk: LIMITS.virtual_disk + 512,
            ..LIMITS
        },
        Limits {
            disk_metadata: 0,
            ..LIMITS
        },
    ] {
        installer.limits = limits;
        assert_eq!(installer.selected(build), Err(Error::Media));
        assert_eq!(
            installer.create_clone(request(current, CLONE)),
            Err(Error::Media)
        );
        assert_eq!(installer.backend.ledger(), committed);
    }
    installer.limits = LIMITS;
    assert_eq!(installer.selected(build), Ok(golden));
    assert!(installer.backend.stops.is_empty());
}

#[test]
fn lookup_requires_read_only_disk_and_vars_across_restart() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for slot in [Slot::GoldenDisk, Slot::GoldenVars] {
        let mut installer = fixture(&recipe, guest);
        let current = installer.backend.recipe;
        let build = request(current, BUILD);
        let generation = outcome_id(installer.build(build).unwrap());
        let path = installer.backend.path(generation, slot);
        let before = pin(&fs::read(&path).unwrap());
        assert!(path.metadata().unwrap().permissions().readonly());
        #[cfg(windows)]
        assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
        make_fixture_writable(&path).unwrap();
        installer.backend.reopen();
        assert_eq!(installer.selected(build), Err(Error::Custody));
        assert_eq!(
            installer.create_clone(request(current, CLONE)),
            Err(Error::Custody)
        );
        assert_eq!(pin(&fs::read(&path).unwrap()), before);
    }
}

#[test]
fn rejects_unverified_overlay_or_private_vars_before_verification_boot() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for fault in [Fault::WrongVars, Fault::WrongBacking, Fault::ExternalData] {
        let mut installer = fixture(&recipe, guest);
        let current = installer.backend.recipe;
        installer.backend.fault = Some(fault);
        assert_eq!(installer.build(request(current, BUILD)), Err(Error::Media));
        assert_unselected(&mut installer, current);
        assert_eq!(installer.backend.boots, [Process::Installer]);
        assert_pending(
            &installer.backend,
            installer.backend.claim(Kind::Build),
            &[],
        );
    }
}

#[test]
fn installer_requires_timely_attributable_poweroff_and_clean_release() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for (fault, error) in [
        (Fault::InstallerTimeout, Error::InstallerTimeout),
        (Fault::LatePoweroff, Error::InstallerTimeout),
        (Fault::NoPoweroff, Error::InstallerPoweroff),
        (Fault::KvmLost, Error::UnsafeBoot),
        (
            Fault::Unreleased,
            Error::Stop(StopDisposition::ChargedQuarantine),
        ),
    ] {
        let mut installer = fixture(&recipe, guest);
        let current = installer.backend.recipe;
        installer.backend.fault = Some(fault);
        assert_eq!(
            installer.build(request(current, BUILD)),
            Err(error),
            "{fault:?}"
        );
        let claim = installer.backend.claim(Kind::Build);
        assert_eq!(installer.backend.boots, [Process::Installer]);
        assert_eq!(
            installer.backend.stops,
            [Process::CandidateImg, Process::Installer]
        );
        installer.backend.reopen();
        assert!(
            installer
                .backend
                .ledger()
                .row(claim)
                .unwrap()
                .sealed
                .is_empty()
        );
        let active: &[_] = if fault == Fault::Unreleased {
            &[Process::Installer]
        } else {
            &[]
        };
        assert_pending(&installer.backend, claim, active);
        assert_unselected(&mut installer, current);
    }
}

#[test]
fn verification_always_attempts_stop_and_requires_script_health() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for (fault, error, scripts) in [
        (Fault::ReusedBoot, Error::UnsafeBoot, 0),
        (Fault::FailSpawn, Error::UnsafeBoot, 0),
        (Fault::WrongHello, Error::Readiness, 0),
        (Fault::ReplayedInstallerHello, Error::Readiness, 0),
        (Fault::PingOnly, Error::Readiness, 0),
        (Fault::ReadyTimeout, Error::Readiness, 0),
        (Fault::HealthNonzero, Error::Health, 1),
        (Fault::HealthNoExit, Error::Health, 1),
        (Fault::HealthTimeout, Error::Health, 1),
        (
            Fault::DirtyStop,
            Error::Stop(StopDisposition::DirtyRelease),
            1,
        ),
    ] {
        let mut installer = fixture(&recipe, guest);
        let current = installer.backend.recipe;
        installer.backend.fault = Some(fault);
        assert_eq!(
            installer.build(request(current, BUILD)),
            Err(error),
            "{fault:?}"
        );
        assert_eq!(installer.backend.stops.last(), Some(&Process::Detached));
        assert_eq!(installer.backend.scripts, scripts);
        let claim = installer.backend.claim(Kind::Build);
        installer.backend.reopen();
        assert_unselected(&mut installer, current);
        assert_pending(&installer.backend, claim, &[]);
        assert!(
            installer
                .backend
                .path(claim.operation, Slot::GoldenDisk)
                .exists()
        );
        assert!(
            installer
                .backend
                .path(claim.operation, Slot::GoldenVars)
                .exists()
        );
    }
}

#[test]
fn attached_media_is_rejected_before_detached_spawn() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    installer.backend.fault = Some(Fault::AttachedMedia);
    assert_eq!(
        installer.build(request(current, BUILD)),
        Err(Error::UnsafeBoot)
    );
    assert_eq!(installer.backend.boots, [Process::Installer]);
    assert_eq!(installer.backend.stops.last(), Some(&Process::OverlayImg));
    assert_eq!(installer.backend.scripts, 0);
    assert!(installer.backend.fault.is_none());
    assert_pending(
        &installer.backend,
        installer.backend.claim(Kind::Build),
        &[],
    );
    assert_unselected(&mut installer, current);
}

#[test]
fn rotated_receipt_fences_old_catalog_and_keeps_existing_backing() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let (mut rotated, _) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let prior = installer.backend.recipe;
    let build = request(prior, BUILD);
    installer.build(build).unwrap();
    let golden = installer.selected(build).unwrap().unwrap();
    installer.create_clone(request(prior, CLONE)).unwrap();
    let mut receipt = rotated.qemu_receipt.unwrap();
    receipt.sha256[0] ^= 1;
    rotated.qemu_receipt = Some(receipt);
    installer.recipe = &rotated;
    installer.backend.recipe = Recipe::from_inputs(&rotated).unwrap();
    installer.backend.inputs[5].sha256 = receipt.sha256;
    installer.backend.reopen();
    let current = installer.backend.recipe;
    assert_eq!(installer.selected(build), Err(Error::Admission));
    assert_eq!(installer.selected(request(current, BUILD)), Ok(None));
    assert_eq!(
        installer.create_clone(request(current, [4; 16])),
        Err(Error::Admission)
    );
    assert_eq!(
        installer
            .backend
            .golden_pair(golden.generation, LIMITS.seed),
        Ok(golden.pair)
    );
    assert_eq!(installer.backend.ledger().rows[1].backing, Some(golden));
    let id = outcome_id(installer.build(request(current, [5; 16])).unwrap());
    assert_ne!(id, golden.generation);
    assert_eq!(
        installer
            .selected(request(current, BUILD))
            .unwrap()
            .unwrap()
            .generation,
        id
    );
}

#[test]
fn half_seal_is_invisible_and_commit_survives_a_lost_reply() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    let build = request(current, BUILD);
    installer.backend.fault = Some(Fault::SealVars);
    assert_eq!(installer.build(build), Err(Error::Interrupted));
    installer.backend.reopen();
    let claim = installer.backend.claim(Kind::Build);
    assert_eq!(
        installer.backend.ledger().row(claim).unwrap().sealed,
        [Slot::GoldenDisk]
    );
    assert_pending(&installer.backend, claim, &[]);
    assert_unselected(&mut installer, current);

    let mut installer = fixture(&recipe, guest);
    installer.backend.fault = Some(Fault::AfterCommit);
    assert_eq!(installer.build(build), Err(Error::Interrupted));
    let claim = installer.backend.claim(Kind::Build);
    installer.backend.reopen();
    assert_eq!(installer.build(build), Ok(Outcome::Replay(claim.operation)));
    assert!(installer.selected(build).unwrap().is_some());
    assert_eq!(installer.backend.ledger().rows.len(), 1);
    assert_eq!(installer.backend.receipt_count(), 1);
}

#[test]
fn recovery_preserves_foreign_entries_swapped_directories_and_unreleased_slots() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    for fault in [Fault::AfterVars, Fault::InHelper] {
        let mut installer = fixture(&recipe, guest);
        let current = installer.backend.recipe;
        let build = request(current, BUILD);
        installer.build(build).unwrap();
        let golden = installer.selected(build).unwrap();
        installer.backend.fault = Some(fault);
        assert_eq!(
            installer.create_clone(request(current, CLONE)),
            Err(Error::Interrupted)
        );
        let claim = installer.backend.claim(Kind::Clone);
        let vars = installer.backend.path(claim.operation, Slot::PrivateVars);
        let foreign = installer.backend.linked.path.join("unrelated-static");
        fs::write(&foreign, b"foreign sibling").unwrap();
        let old_vars = vars.with_extension("moved");
        fs::rename(&vars, &old_vars).unwrap();
        fs::write(&vars, b"foreign replacement").unwrap();
        for _ in 0..2 {
            installer.backend.reopen();
            assert_eq!(installer.recover(claim), Err(Error::Custody));
            assert_eq!(fs::read(&vars).unwrap(), b"foreign replacement");
            assert_eq!(fs::read(&foreign).unwrap(), b"foreign sibling");
            assert_eq!(fs::read(&old_vars).unwrap(), INSTALLED_VARS);
            assert_eq!(installer.selected(build), Ok(golden));
            assert_eq!(installer.backend.receipt_count(), 1);
        }
        let active: &[_] = if fault == Fault::InHelper {
            &[Process::OverlayImg]
        } else {
            &[]
        };
        assert_pending(&installer.backend, claim, active);
    }

    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    installer.backend.fault = Some(Fault::AfterVars);
    assert_eq!(
        installer.build(request(current, BUILD)),
        Err(Error::Interrupted)
    );
    let claim = installer.backend.claim(Kind::Build);
    let root = installer.backend.linked.path.clone();
    installer.backend.linked.custody = None;
    fs::rename(&root, root.with_extension("moved")).unwrap();
    fs::create_dir(&root).unwrap();
    let occupied = installer.backend.path(claim.operation, Slot::PrivateVars);
    fs::write(&occupied, b"new directory, foreign contents").unwrap();
    installer.backend.reopen();
    assert_eq!(installer.recover(claim), Err(Error::Custody));
    assert_eq!(
        fs::read(occupied).unwrap(),
        b"new directory, foreign contents"
    );
    assert_pending(&installer.backend, claim, &[]);
}

#[test]
fn recovery_resumes_a_proven_cleanup_and_settles_once() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    let build = request(current, BUILD);
    installer.build(build).unwrap();
    let golden = installer.selected(build).unwrap();
    installer.backend.fault = Some(Fault::AfterVars);
    assert_eq!(
        installer.create_clone(request(current, CLONE)),
        Err(Error::Interrupted)
    );
    let claim = installer.backend.claim(Kind::Clone);
    let foreign = installer.backend.linked.path.join("unrelated-backup");
    fs::write(&foreign, b"foreign bytes").unwrap();
    installer.backend.reopen();
    installer.backend.fault = Some(Fault::CleanupCrash);
    assert_eq!(installer.recover(claim), Err(Error::Interrupted));
    assert_pending(&installer.backend, claim, &[]);
    assert_eq!(installer.backend.disposals, 1);
    assert!(matches!(
        installer.backend.entry(claim, Slot::PrivateVars),
        Ok(Some(Journal::Removing(_)))
    ));
    installer.backend.reopen();
    installer.backend.fault = Some(Fault::ParentSync);
    assert_eq!(installer.recover(claim), Err(Error::Custody));
    assert_pending(&installer.backend, claim, &[]);
    for _ in 0..2 {
        installer.backend.reopen();
        assert_eq!(installer.recover(claim), Ok(()));
        assert_eq!(
            installer.backend.ledger().row(claim).unwrap().outstanding(),
            0
        );
        assert_eq!(installer.backend.disposals, 0);
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign bytes");
        assert_eq!(installer.selected(build), Ok(golden));
        assert_eq!(installer.backend.receipt_count(), 1);
    }
}

#[test]
fn claims_require_byte_and_inode_headroom_and_checked_growth() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let build = request(installer.backend.recipe, BUILD);
    let charge = LIMITS.claim(Kind::Build).unwrap();
    installer.backend.bytes_available = charge.peak - 1;
    assert_eq!(installer.build(build), Err(Error::Capacity));
    installer.backend.bytes_available = charge.peak;
    installer.backend.inodes_available = charge.inodes - 1;
    assert_eq!(installer.build(build), Err(Error::Capacity));
    installer.limits.disk_metadata = u64::MAX;
    assert_eq!(installer.build(build), Err(Error::Capacity));
    assert!(installer.backend.ledger().rows.is_empty());
    assert!(installer.backend.boots.is_empty());
    installer.limits = LIMITS;
    installer.backend.bytes_available = u64::MAX;
    installer.backend.inodes_available = charge.inodes;
    installer.build(build).unwrap();
    installer.backend.reopen();
    installer.backend.inodes_available = LIMITS.claim(Kind::Clone).unwrap().inodes + 1;
    assert_eq!(
        installer.create_clone(request(build.recipe, CLONE)),
        Err(Error::Capacity)
    );
    assert_eq!(installer.backend.ledger().rows.len(), 1);
}

#[test]
fn mid_helper_capacity_failure_preserves_charge_and_golden_bytes() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    let build = request(current, BUILD);
    installer.build(build).unwrap();
    let golden = installer.selected(build).unwrap();
    installer.backend.fault = Some(Fault::ImageCap);
    assert_eq!(
        installer.create_clone(request(current, CLONE)),
        Err(Error::Capacity)
    );
    let claim = installer.backend.claim(Kind::Clone);
    installer.backend.reopen();
    assert_pending(&installer.backend, claim, &[]);
    assert!(
        installer
            .backend
            .path(claim.operation, Slot::Overlay)
            .exists()
    );
    assert_eq!(installer.selected(build), Ok(golden));
    assert_eq!(installer.backend.receipt_count(), 1);
}

#[test]
fn recovery_rejects_reserved_hard_link_and_preserves_both_names() {
    let (recipe, guest) = super::super::ubuntu::test_recipe_fixture();
    let mut installer = fixture(&recipe, guest);
    let current = installer.backend.recipe;
    let build = request(current, BUILD);
    installer.build(build).unwrap();
    let golden = installer.selected(build).unwrap();
    installer.backend.fault = Some(Fault::AfterVars);
    assert_eq!(
        installer.create_clone(request(current, CLONE)),
        Err(Error::Interrupted)
    );
    let claim = installer.backend.claim(Kind::Clone);
    let path = installer.backend.path(claim.operation, Slot::PrivateVars);
    let alias = installer.backend.linked.path.join("unrelated-alias");
    fs::hard_link(&path, &alias).unwrap();
    installer.backend.reopen();
    assert_eq!(installer.recover(claim), Err(Error::Custody));
    assert_eq!(fs::read(path).unwrap(), INSTALLED_VARS);
    assert_eq!(fs::read(alias).unwrap(), INSTALLED_VARS);
    assert_pending(&installer.backend, claim, &[]);
    assert_eq!(installer.selected(build), Ok(golden));
    assert_eq!(installer.backend.receipt_count(), 1);
}
