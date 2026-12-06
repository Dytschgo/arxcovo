//! Linux Ubuntu TEST preparation and installer coordination. Installed
//! composition is deferred. Enrollment and custody belong to the backend.
//!
//! The backend must keep its reservation, input handles and writer exclusion
//! live across calls, including final commit. Journal methods return only
//! after durable commit. A failed effect leaves its intent with recovery.

#![cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#![allow(dead_code, reason = "installed Linux TEST composition is deferred")]

use super::{
    UbuntuAssets, UbuntuRecipe,
    lifecycle::{Failure, TemplateRuntime},
    ubuntu::{DETACHED_HEALTH, nocloud_meta},
    ubuntu_web::cidata_files,
};
use crate::vm::{
    ArtifactEvidence, BuildRequest, BuildSlots, Id, guest::GUEST_READY_BUDGET, paths::ArtifactPin,
    runtime::StopDisposition,
};
use arx_guest::protocol::ScriptStatus;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const INSTALL_TIMEOUT: Duration = Duration::from_hours(1);
const HEALTH_TIMEOUT_S: u32 = 30;
const RECOVERY_BUDGET: Duration = Duration::from_mins(1);
const INSTALL_ARGUMENTS: &str = "autoinstall ds=nocloud ---";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct Recipe {
    id: Id,
    digest: [u8; 32],
}

impl Recipe {
    pub(super) fn from_enrollment(id: Id, digest: [u8; 32]) -> Result<Self, Failure> {
        if id.as_slice() != &digest[..16] {
            return Err(Failure::Media);
        }
        Ok(Self { id, digest })
    }

    // Use the existing TEST v2 transcript with the emitted user-data and a
    // zero-ID instance name. The real BuildSlots ID is checked separately
    // so it cannot change the recipe's stable catalog identity.
    fn from_rendered(recipe: &UbuntuRecipe, build: Id, seed: &[u8]) -> Option<Self> {
        let [_, _, _, service, finalize, meta, user] = cidata_files(seed)?;
        if meta != nocloud_meta(build).as_bytes() {
            return None;
        }
        let mut hash = Sha256::new()
            .chain_update(b"arxcovo.recipe.ubuntu-test.v2\0")
            .chain_update(UbuntuRecipe::ID);
        for asset in [
            recipe.iso,
            recipe.kernel,
            recipe.initrd,
            recipe.guest,
            recipe.firmware_code,
            recipe.firmware_vars,
            recipe.qemu_receipt,
        ] {
            let asset = asset?;
            hash.update(asset.length.to_be_bytes());
            hash.update(asset.sha256);
        }
        let canonical_meta = nocloud_meta([0; 16]);
        for bytes in [
            service,
            finalize,
            UbuntuRecipe::TEST_ROUTE_COMMAND.as_bytes(),
            DETACHED_HEALTH.as_bytes(),
            canonical_meta.as_bytes(),
            user,
        ] {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(Sha256::digest(bytes));
        }
        let profile = recipe.nocloud_schema?;
        hash.update(profile.length.to_be_bytes());
        hash.update(profile.sha256);
        let digest: [u8; 32] = hash.finalize().into();
        let id = std::array::from_fn(|index| digest[index]);
        Some(Self { id, digest })
    }

    #[cfg(test)]
    fn from_inputs(inputs: &UbuntuRecipe) -> Result<Self, Error> {
        let digest = inputs.test_recipe_digest().map_err(|_| Error::Input)?;
        let id = std::array::from_fn(|index| digest[index]);
        Ok(Self { id, digest })
    }
}

// The guest bytes are verified by the renderer before this checks its output.
fn verify_rendered_recipe(
    configured: &UbuntuRecipe,
    expected: Recipe,
    render_id: Id,
    bytes: &[u8],
) -> Result<(), Failure> {
    if Recipe::from_rendered(configured, render_id, bytes) != Some(expected) {
        return Err(Failure::Media);
    }
    Ok(())
}

/// Owned TEST media for one exact reservation. Linux enrollment supplies its
/// protected recipe identity. Rendering verifies the held recipe assets
/// before any prepared bytes can reach a shared runtime.
pub(super) struct CheckedSeed {
    slots: Box<BuildSlots>,
    recipe: Recipe,
    bytes: Vec<u8>,
    pin: ArtifactPin,
}

impl CheckedSeed {
    pub(super) fn prepare(
        recipe: &UbuntuRecipe,
        assets: UbuntuAssets<'_>,
        slots: &BuildSlots,
        enrolled: Recipe,
        guest: &[u8],
    ) -> Result<Self, Failure> {
        let mut bytes = Vec::new();
        recipe
            .write_test_seed(assets, slots.id, guest, &mut bytes)
            .map_err(Failure::Seed)?;
        Self::bind(recipe, slots, enrolled, bytes)
    }

    fn bind(
        recipe: &UbuntuRecipe,
        slots: &BuildSlots,
        enrolled: Recipe,
        bytes: Vec<u8>,
    ) -> Result<Self, Failure> {
        verify_rendered_recipe(recipe, enrolled, slots.id, &bytes)?;
        let pin = pin(&bytes);
        Ok(Self {
            slots: Box::new(*slots),
            recipe: enrolled,
            bytes,
            pin,
        })
    }

    fn matches(&self, slots: &BuildSlots, recipe: Recipe, budget: u64) -> bool {
        self.slots.as_ref() == slots && self.recipe == recipe && self.pin.size <= budget
    }

    pub(super) fn stage_shared(
        &self,
        runtime: &mut dyn TemplateRuntime,
        slots: &BuildSlots,
        request: &BuildRequest<'_>,
    ) -> Result<ArtifactEvidence, Failure> {
        if !self.matches(slots, self.recipe, request.transient.staging)
            || request.digest != self.recipe.digest
            || request.recipe != hex::encode(self.recipe.id)
        {
            return Err(Failure::Media);
        }
        let evidence = runtime.stage(*slots, request, &self.bytes)?;
        if evidence.pin != self.pin {
            return Err(Failure::Media);
        }
        Ok(evidence)
    }
}

#[derive(Clone, Copy)]
struct Request<'a> {
    owner: &'a str,
    key: Id,
    recipe: Recipe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error {
    Admission,
    Input,
    Capacity,
    Interrupted,
    Media,
    ChangedGolden,
    UnsafeBoot,
    InstallerTimeout,
    InstallerPoweroff,
    Readiness,
    Health,
    Stop(StopDisposition),
    Custody,
    Store,
}

#[derive(Clone, Copy)]
struct Enrollment<'a> {
    owner: &'a str,
    profile: Profile,
    recipe: Recipe,
    scope: Id,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Profile {
    LinuxX86Test,
    Disabled,
    Other,
}

#[derive(Clone, Copy)]
struct Limits {
    virtual_disk: u64,
    disk_metadata: u64,
    vars: u64,
    seed: u64,
    transients: u64,
}

impl Limits {
    fn claim(self, kind: Kind) -> Result<Charge, Error> {
        let pair = self
            .virtual_disk
            .checked_add(self.disk_metadata)
            .and_then(|bytes| bytes.checked_add(self.vars))
            .filter(|_| {
                self.virtual_disk > 0 && self.virtual_disk.is_multiple_of(512) && self.vars > 0
            })
            .ok_or(Error::Capacity)?;
        let (pairs, seed, inodes) = match kind {
            Kind::Build => (2, self.seed, 8),
            Kind::Clone => (1, 0, 4),
        };
        let peak = pair
            .checked_mul(pairs)
            .and_then(|bytes| bytes.checked_add(seed))
            .and_then(|bytes| bytes.checked_add(self.transients))
            .ok_or(Error::Capacity)?;
        Ok(Charge { peak, pair, inodes })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Charge {
    peak: u64,
    pair: u64,
    inodes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Kind {
    Build,
    Clone,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Claim {
    operation: Id,
    kind: Kind,
    recipe: Recipe,
    scope: Id,
    owner: [u8; 32],
    charge: Charge,
}

#[derive(Debug, Eq, PartialEq)]
struct Work {
    claim: Claim,
    deadline: Instant,
    build_slots: Option<Box<BuildSlots>>,
}

#[derive(Debug, Eq, PartialEq)]
enum Admission {
    Replay(Id),
    Fresh(Work),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Replay(Id),
    Committed(Id),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Slot {
    Seed,
    GoldenDisk,
    GoldenVars,
    PrivateVars,
    Overlay,
}

impl Slot {
    const TRANSIENTS: [Self; 3] = [Self::Seed, Self::PrivateVars, Self::Overlay];
    const BUILD: [Self; 5] = [
        Self::Seed,
        Self::GoldenDisk,
        Self::GoldenVars,
        Self::PrivateVars,
        Self::Overlay,
    ];
    const CLONE: [Self; 2] = [Self::PrivateVars, Self::Overlay];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Object {
    volume: u64,
    file: Id,
    directory: Id,
    size: u64,
    digest: [u8; 32],
}

impl Object {
    fn pin(self) -> ArtifactPin {
        ArtifactPin {
            size: self.size,
            sha256: self.digest,
        }
    }

    fn same_file(self, other: Self) -> bool {
        (self.volume, self.file) == (other.volume, other.file)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Pair {
    disk: Object,
    vars: Object,
    virtual_bytes: u64,
}

impl Pair {
    fn validate(self, limits: Limits, charge: Charge) -> Result<Self, Error> {
        if self.disk.size == 0
            || self.vars.size != limits.vars
            || self.disk.same_file(self.vars)
            || self.disk.directory != self.vars.directory
            || self.virtual_bytes != limits.virtual_disk
            || self
                .disk
                .size
                .checked_add(self.vars.size)
                .is_none_or(|size| size > charge.pair)
        {
            return Err(Error::Media);
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Golden {
    generation: Id,
    scope: Id,
    recipe: Recipe,
    pair: Pair,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Disk {
    file: Object,
    virtual_bytes: u64,
    backing: Option<Object>,
    external_data: bool,
}

/// A stable, exclusive reserved directory, identified by the backend. The
/// three build directories are separate so paths cannot alias between roles.
#[derive(Clone, Copy)]
struct Directories {
    seed: Id,
    golden: Id,
    linked: Id,
}

impl Directories {
    fn slot(self, slot: Slot) -> Id {
        match slot {
            Slot::Seed => self.seed,
            Slot::GoldenDisk | Slot::GoldenVars => self.golden,
            Slot::PrivateVars | Slot::Overlay => self.linked,
        }
    }

    fn validate(self, kind: Kind) -> Result<Self, Error> {
        if self.linked == [0; 16]
            || (kind == Kind::Build
                && (self.seed == [0; 16]
                    || self.golden == [0; 16]
                    || self.seed == self.golden
                    || self.seed == self.linked
                    || self.golden == self.linked))
        {
            return Err(Error::Custody);
        }
        Ok(self)
    }
}

/// Evidence for independently opened, fully verified fixed inputs. The
/// distribution receipt also binds the executable closure, machine and QMP
/// tuple. The backend owns the held inputs and verifies the ISO extents.
struct Inputs {
    pins: [ArtifactPin; 6],
    iso_boot: [ArtifactPin; 2],
    qemu: ArtifactPin,
    qemu_img: ArtifactPin,
    receipt_qemu: ArtifactPin,
    receipt_qemu_img: ArtifactPin,
    guest: Vec<u8>,
    vars: Vec<u8>,
}

impl Inputs {
    fn verify(&self, recipe: &UbuntuRecipe, limits: Limits) -> Result<(), Error> {
        let enrolled = [
            recipe.iso,
            recipe.kernel,
            recipe.initrd,
            recipe.firmware_code,
            recipe.firmware_vars,
            recipe.qemu_receipt,
        ];
        if !enrolled.into_iter().zip(self.pins).all(|(pin, observed)| {
            pin.is_some_and(|pin| {
                pin.length > 0 && pin.length == observed.size && pin.sha256 == observed.sha256
            })
        }) || self.pins[0].sha256 != UbuntuRecipe::ISO_SHA256
            || self.iso_boot != [self.pins[1], self.pins[2]]
            || self.qemu.size == 0
            || self.qemu_img.size == 0
            || self.qemu != self.receipt_qemu
            || self.qemu_img != self.receipt_qemu_img
            || self.pins[4].size != limits.vars
            || self.pins[4] != pin(&self.vars)
        {
            return Err(Error::Input);
        }
        Ok(())
    }

    fn verify_reuse(
        &self,
        configured: &UbuntuRecipe,
        enrolled: Recipe,
        limits: Limits,
    ) -> Result<(), Error> {
        self.verify(configured, limits)?;
        let render_id = [0; 16];
        let bytes = configured
            .render_test_seed(render_id, &self.guest)
            .map_err(|_| Error::Input)?;
        verify_rendered_recipe(configured, enrolled, render_id, &bytes).map_err(|_| Error::Input)
    }
}

fn pin(bytes: &[u8]) -> ArtifactPin {
    ArtifactPin {
        size: bytes.len() as u64,
        sha256: Sha256::digest(bytes).into(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Observation {
    Absent,
    Present(Object),
    Foreign,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Journal {
    Intent,
    Observed(Object),
    Removing(Object),
    Removed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Process {
    CandidateImg,
    OverlayImg,
    Installer,
    Detached,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InstallerMedia {
    iso: ArtifactPin,
    kernel: ArtifactPin,
    initrd: ArtifactPin,
    seed: Object,
    arguments: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Plan {
    pair: Pair,
    backing: Option<Box<Golden>>,
    installer: Option<Box<InstallerMedia>>,
}

impl Plan {
    fn process(&self) -> Process {
        if self.backing.is_some() {
            Process::Detached
        } else {
            Process::Installer
        }
    }

    fn validate(&self, expected: &Self) -> Result<(), Error> {
        match (self.process(), self.installer.as_deref()) {
            (Process::Detached, None) => {}
            (Process::Installer, Some(media)) if media.arguments == INSTALL_ARGUMENTS => {}
            _ => return Err(Error::UnsafeBoot),
        }
        if self != expected {
            return Err(Error::UnsafeBoot);
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Started {
    id: Id,
    plan: Plan,
    accepted: Instant,
    private_peers: bool,
    kvm_enabled: bool,
    expected_qmp: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Poweroff {
    Guest(Instant),
    Missing,
    Expired,
}

struct Hello {
    boot: Id,
    echo: Id,
    v1: bool,
    scripts: bool,
}

#[derive(Clone, Copy)]
enum Commit {
    Build(Golden),
    Clone { golden: Golden, pair: Pair },
}

/// The offline seam executes fixed operations. It takes no caller-provided
/// paths or commands. Reads validate held identity, regular single-link roles,
/// bounded image metadata and complete bytes. Attestations are synthetic here.
trait Backend {
    fn enrollment(&self) -> Enrollment<'_>;
    fn now(&self) -> Instant;
    fn reserve(
        &mut self,
        key: Id,
        kind: Kind,
        recipe: Recipe,
        charge: Charge,
    ) -> Result<Admission, Error>;
    fn authorize(&self, work: &Work) -> Result<(), Error>;
    fn inputs(&mut self) -> Result<Inputs, Error>;
    fn prepare(
        &mut self,
        slots: &BuildSlots,
        recipe: &UbuntuRecipe,
        inputs: &Inputs,
    ) -> Result<CheckedSeed, Error>;
    /// Look up already-held reserved directories without creating entries.
    fn directories(&mut self, work: &Work) -> Result<Directories, Error>;
    fn journal(&mut self, claim: Claim, slot: Slot, entry: Journal) -> Result<(), Error>;
    fn intent(&mut self, claim: Claim, process: Process) -> Result<(), Error>;
    fn write(&mut self, work: &Work, slot: Slot, bytes: &[u8]) -> Result<Object, Error>;
    fn claim_disk(&mut self, work: &Work, slot: Slot) -> Result<Object, Error>;
    fn run_image(
        &mut self,
        work: &Work,
        slot: Slot,
        backing: Option<Golden>,
        virtual_bytes: u64,
    ) -> Result<Disk, Error>;
    fn sync_seal(&mut self, work: &Work, slot: Slot, created: Object) -> Result<Object, Error>;
    fn golden_pair(&mut self, generation: Id, limit: u64) -> Result<Pair, Error>;
    fn selected(&self, scope: Id, recipe: Recipe) -> Result<Option<Golden>, Error>;
    fn observe(&mut self, claim: Claim, slot: Slot) -> Result<Observation, Error>;
    /// Read disk evidence under reservation custody after its writer releases.
    fn reread_disk(&mut self, claim: Claim, slot: Slot, limit: u64) -> Result<Disk, Error>;
    fn copy_vars(&mut self, work: &Work, golden: Golden) -> Result<Object, Error>;
    /// Resolve the exact effective configuration without spawning. The
    /// adapter validates it before passing that same plan to start.
    fn launch_plan(&mut self, work: &Work, requested: &Plan) -> Result<Plan, Error>;
    fn start(&mut self, work: &Work, plan: &Plan, cutoff: Instant) -> Result<Started, Error>;
    fn poweroff(&mut self, boot: &Started, cutoff: Instant) -> Result<Poweroff, Error>;
    /// Obtain a fresh challenge scoped to this boot's verified private peer.
    fn challenge(&mut self, boot: &Started) -> Result<Id, Error>;
    fn hello(&mut self, boot: &Started, challenge: Id, cutoff: Instant) -> Result<Hello, Error>;
    fn script(
        &mut self,
        boot: &Started,
        script: &str,
        seconds: u32,
        cutoff: Instant,
    ) -> Result<(ScriptStatus, Option<u32>), Error>;
    fn stop(&mut self, claim: Claim, process: Process, cutoff: Instant) -> StopDisposition;
    /// Fence access, reacquire enrolled roots and prove process release before
    /// allowing disposal. Refuse committed or otherwise referenced files.
    fn recover_released(&mut self, claim: Claim, cutoff: Instant) -> Result<(), Error>;
    fn entry(&self, claim: Claim, slot: Slot) -> Result<Option<Journal>, Error>;
    /// Unlink only the exact object and sync its parent before success.
    fn remove(&mut self, claim: Claim, slot: Slot, exact: Object) -> Result<(), Error>;
    /// Prove prior unlink durable before recording a resumed removal.
    fn sync_parent(&mut self, claim: Claim, slot: Slot) -> Result<(), Error>;
    fn settle(&mut self, claim: Claim) -> Result<(), Error>;
    /// Recheck worker and scope under the writer exclusion held since the
    /// final observation. For a clone, compare the current catalog selection
    /// and record its backing reference in the same commit transaction.
    fn commit(&mut self, work: &Work, outcome: &Commit) -> Result<(), Error>;
}

struct LinuxUbuntuInstaller<'a, B> {
    backend: B,
    recipe: &'a UbuntuRecipe,
    limits: Limits,
}

impl<B: Backend> LinuxUbuntuInstaller<'_, B> {
    fn admit(&self, request: Request<'_>) -> Result<Id, Error> {
        let enrolled = self.backend.enrollment();
        if enrolled.profile != Profile::LinuxX86Test
            || enrolled.owner.is_empty()
            || enrolled.owner != request.owner
            || enrolled.recipe != request.recipe
            || request.recipe.id.as_slice() != &request.recipe.digest[..16]
        {
            return Err(Error::Admission);
        }
        Ok(enrolled.scope)
    }

    fn live(&self, work: &Work) -> Result<(), Error> {
        let enrolled = self.backend.enrollment();
        if self.backend.now() >= work.deadline
            || enrolled.profile != Profile::LinuxX86Test
            || enrolled.scope != work.claim.scope
            || enrolled.recipe != work.claim.recipe
            || pin(enrolled.owner.as_bytes()).sha256 != work.claim.owner
        {
            return Err(Error::Interrupted);
        }
        self.backend.authorize(work)
    }

    fn reserve(&mut self, request: Request<'_>, kind: Kind) -> Result<Admission, Error> {
        let scope = self.admit(request)?;
        let charge = self.limits.claim(kind)?;
        let admission = self
            .backend
            .reserve(request.key, kind, request.recipe, charge)?;
        if let Admission::Fresh(work) = &admission
            && (work.claim.kind != kind
                || work.claim.scope != scope
                || work.claim.recipe != request.recipe
                || work.claim.owner != pin(request.owner.as_bytes()).sha256
                || work.claim.charge != charge)
        {
            return Err(Error::Admission);
        }
        Ok(admission)
    }

    /// Historical replay is distinct from current catalog selection.
    fn build(&mut self, request: Request<'_>) -> Result<Outcome, Error> {
        let work = match self.reserve(request, Kind::Build)? {
            Admission::Fresh(work) => work,
            Admission::Replay(receipt) => return Ok(Outcome::Replay(receipt)),
        };
        self.live(&work)?;
        let inputs = self.backend.inputs()?;
        inputs.verify(self.recipe, self.limits)?;
        let slots = work.build_slots.as_deref().ok_or(Error::Admission)?;
        if slots.id != work.claim.operation {
            return Err(Error::Admission);
        }
        let seed = self.backend.prepare(slots, self.recipe, &inputs)?;
        if !seed.matches(slots, work.claim.recipe, self.limits.seed) {
            return Err(Error::Input);
        }
        let expected_seed = seed.pin;
        self.live(&work)?;
        let dirs = self.backend.directories(&work)?.validate(work.claim.kind)?;
        let candidate = self.stage(&work, dirs, &seed.bytes, expected_seed, &inputs.vars)?;
        let installer = self.install(&work, candidate, expected_seed, &inputs)?;
        let golden = self.seal(&work, candidate)?;
        let pair = self.link(&work, dirs, golden)?;
        self.verify_detached(&work, pair, golden, installer)?;

        self.refresh_transient(&work, Slot::PrivateVars, pair.vars)?;
        self.refresh_transient(&work, Slot::Overlay, pair.disk)?;
        for slot in Slot::TRANSIENTS {
            self.live(&work)?;
            self.discard(work.claim, slot)?;
        }
        self.unchanged(golden, work.claim.charge)?;
        self.live(&work)?;
        self.backend.commit(&work, &Commit::Build(golden))?;
        Ok(Outcome::Committed(work.claim.operation))
    }

    fn stage(
        &mut self,
        work: &Work,
        dirs: Directories,
        seed: &[u8],
        expected_seed: ArtifactPin,
        vars: &[u8],
    ) -> Result<Pair, Error> {
        let disk = self.image(work, dirs, Slot::GoldenDisk, None)?;
        self.before_create(work, Slot::GoldenVars)?;
        let private_vars = self.backend.write(work, Slot::GoldenVars, vars)?;
        let private_vars = self.record(work, dirs, Slot::GoldenVars, private_vars)?;
        self.before_create(work, Slot::Seed)?;
        let staged = self.backend.write(work, Slot::Seed, seed)?;
        self.record(work, dirs, Slot::Seed, staged)?;
        if self.backend.observe(work.claim, Slot::Seed)? != Observation::Present(staged)
            || staged.pin() != expected_seed
            || private_vars.pin() != pin(vars)
        {
            return Err(Error::Media);
        }
        Pair {
            disk: disk.file,
            vars: private_vars,
            virtual_bytes: disk.virtual_bytes,
        }
        .validate(self.limits, work.claim.charge)
    }

    fn before_create(&mut self, work: &Work, slot: Slot) -> Result<(), Error> {
        self.live(work)?;
        self.backend.journal(work.claim, slot, Journal::Intent)?;
        self.live(work)
    }

    fn record(
        &mut self,
        work: &Work,
        dirs: Directories,
        slot: Slot,
        object: Object,
    ) -> Result<Object, Error> {
        if object.directory != dirs.slot(slot) {
            return Err(Error::Custody);
        }
        self.backend
            .journal(work.claim, slot, Journal::Observed(object))?;
        Ok(object)
    }

    fn image(
        &mut self,
        work: &Work,
        dirs: Directories,
        slot: Slot,
        backing: Option<Golden>,
    ) -> Result<Disk, Error> {
        self.before_create(work, slot)?;
        let placeholder = self.backend.claim_disk(work, slot)?;
        self.record(work, dirs, slot, placeholder)?;
        let process = match backing {
            Some(_) => Process::OverlayImg,
            None => Process::CandidateImg,
        };
        self.live(work)?;
        self.backend.intent(work.claim, process)?;
        self.live(work)?;
        let result = self
            .backend
            .run_image(work, slot, backing, self.limits.virtual_disk);
        let release = self.stop(work, process);
        let before_release = result?;
        clean(release)?;
        self.live(work)?;
        let disk = self
            .backend
            .reread_disk(work.claim, slot, work.claim.charge.pair)?;
        if disk != before_release
            || !disk.file.same_file(placeholder)
            || disk.file.directory != placeholder.directory
            || disk.backing != backing.map(|golden| golden.pair.disk)
            || disk.external_data
        {
            return Err(Error::Media);
        }
        self.record(work, dirs, slot, disk.file)?;
        self.live(work)?;
        Ok(disk)
    }

    fn install(
        &mut self,
        work: &Work,
        pair: Pair,
        expected_seed: ArtifactPin,
        inputs: &Inputs,
    ) -> Result<Id, Error> {
        let Observation::Present(seed) = self.backend.observe(work.claim, Slot::Seed)? else {
            return Err(Error::Media);
        };
        if seed.pin() != expected_seed
            || self.backend.entry(work.claim, Slot::Seed)? != Some(Journal::Observed(seed))
            || self.backend.observe(work.claim, Slot::GoldenDisk)?
                != Observation::Present(pair.disk)
            || self.backend.observe(work.claim, Slot::GoldenVars)?
                != Observation::Present(pair.vars)
        {
            return Err(Error::Media);
        }
        let plan = Plan {
            pair,
            backing: None,
            installer: Some(Box::new(InstallerMedia {
                iso: inputs.pins[0],
                kernel: inputs.pins[1],
                initrd: inputs.pins[2],
                seed,
                arguments: INSTALL_ARGUMENTS,
            })),
        };
        let cutoff = self.deadline(work, INSTALL_TIMEOUT);
        self.with_boot(work, &plan, cutoff, |this, boot| {
            let poweroff = this.backend.poweroff(boot, cutoff)?;
            if this.backend.now() >= cutoff || poweroff == Poweroff::Expired {
                return Err(Error::InstallerTimeout);
            }
            match poweroff {
                Poweroff::Guest(at) if at >= boot.accepted && at <= this.backend.now() => {
                    Ok(boot.id)
                }
                _ => Err(Error::InstallerPoweroff),
            }
        })
    }

    fn deadline(&self, work: &Work, budget: Duration) -> Instant {
        work.deadline.min(self.backend.now() + budget)
    }

    fn with_boot<T>(
        &mut self,
        work: &Work,
        plan: &Plan,
        cutoff: Instant,
        check: impl FnOnce(&mut Self, &Started) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let process = plan.process();
        self.live(work)?;
        let effective = self.backend.launch_plan(work, plan)?;
        effective.validate(plan)?;
        self.live(work)?;
        self.backend.intent(work.claim, process)?;
        self.live(work)?;
        let result = (|| {
            let earliest = self.backend.now();
            if earliest >= cutoff {
                return Err(Error::Interrupted);
            }
            let boot = self.backend.start(work, &effective, cutoff)?;
            if boot.plan != effective
                || boot.id == [0; 16]
                || !boot.private_peers
                || !boot.expected_qmp
                || !boot.kvm_enabled
                || boot.accepted < earliest
                || boot.accepted > self.backend.now()
            {
                return Err(Error::UnsafeBoot);
            }
            if self.backend.now() >= cutoff {
                return if process == Process::Installer {
                    Err(Error::InstallerTimeout)
                } else {
                    Err(Error::Readiness)
                };
            }
            check(self, &boot)
        })();
        let disposition = self.stop(work, process);
        let value = result?;
        if process == Process::Installer && self.backend.now() >= cutoff {
            return Err(Error::InstallerTimeout);
        }
        clean(disposition)?;
        Ok(value)
    }

    fn stop(&mut self, work: &Work, process: Process) -> StopDisposition {
        let cutoff = self.backend.now() + RECOVERY_BUDGET;
        self.backend.stop(work.claim, process, cutoff)
    }

    fn seal(&mut self, work: &Work, candidate: Pair) -> Result<Golden, Error> {
        let claim = work.claim;
        let mut sealed = [candidate.disk, candidate.vars];
        for (slot, file) in [Slot::GoldenDisk, Slot::GoldenVars]
            .into_iter()
            .zip(&mut sealed)
        {
            self.live(work)?;
            let observed = self.backend.sync_seal(work, slot, *file)?;
            if !observed.same_file(*file) || observed.directory != file.directory {
                return Err(Error::ChangedGolden);
            }
            self.backend
                .journal(claim, slot, Journal::Observed(observed))?;
            *file = observed;
        }
        let pair = self
            .backend
            .golden_pair(claim.operation, claim.charge.pair)?
            .validate(self.limits, claim.charge)?;
        if [pair.disk, pair.vars] != sealed {
            return Err(Error::ChangedGolden);
        }
        Ok(Golden {
            generation: claim.operation,
            scope: claim.scope,
            recipe: claim.recipe,
            pair,
        })
    }

    fn unchanged(&mut self, golden: Golden, charge: Charge) -> Result<(), Error> {
        let observed = self.backend.golden_pair(golden.generation, charge.pair)?;
        if observed != golden.pair {
            return Err(Error::ChangedGolden);
        }
        observed.validate(self.limits, charge)?;
        Ok(())
    }

    fn selected(&mut self, request: Request<'_>) -> Result<Option<Golden>, Error> {
        let scope = self.admit(request)?;
        let Some(golden) = self.backend.selected(scope, request.recipe)? else {
            return Ok(None);
        };
        if golden.scope != scope || golden.recipe != request.recipe {
            return Err(Error::ChangedGolden);
        }
        self.backend
            .inputs()?
            .verify_reuse(self.recipe, request.recipe, self.limits)?;
        self.unchanged(golden, self.limits.claim(Kind::Build)?)?;
        Ok(Some(golden))
    }

    fn create_clone(&mut self, request: Request<'_>) -> Result<Outcome, Error> {
        let golden = self.selected(request)?.ok_or(Error::Admission)?;
        let work = match self.reserve(request, Kind::Clone)? {
            Admission::Fresh(work) => work,
            Admission::Replay(receipt) => return Ok(Outcome::Replay(receipt)),
        };
        self.live(&work)?;
        self.backend
            .inputs()?
            .verify_reuse(self.recipe, work.claim.recipe, self.limits)?;
        if self.backend.selected(work.claim.scope, work.claim.recipe)? != Some(golden) {
            return Err(Error::ChangedGolden);
        }
        let dirs = self.backend.directories(&work)?.validate(work.claim.kind)?;
        let pair = self.link(&work, dirs, golden)?;
        self.unchanged(golden, work.claim.charge)?;
        self.live(&work)?;
        self.backend
            .commit(&work, &Commit::Clone { golden, pair })?;
        Ok(Outcome::Committed(work.claim.operation))
    }

    fn link(&mut self, work: &Work, dirs: Directories, golden: Golden) -> Result<Pair, Error> {
        self.unchanged(golden, work.claim.charge)?;
        if dirs.linked == golden.pair.vars.directory {
            return Err(Error::Custody);
        }
        self.before_create(work, Slot::PrivateVars)?;
        let vars = self.backend.copy_vars(work, golden)?;
        self.record(work, dirs, Slot::PrivateVars, vars)?;
        if vars.pin() != golden.pair.vars.pin() {
            return Err(Error::Media);
        }
        let disk = self.image(work, dirs, Slot::Overlay, Some(golden))?;
        self.check_link(work, golden, disk, vars)
    }

    fn check_link(
        &mut self,
        work: &Work,
        golden: Golden,
        disk: Disk,
        vars: Object,
    ) -> Result<Pair, Error> {
        let pair = Pair {
            disk: disk.file,
            vars,
            virtual_bytes: disk.virtual_bytes,
        };
        pair.validate(self.limits, work.claim.charge)?;
        if disk.backing != Some(golden.pair.disk)
            || disk.external_data
            || disk.virtual_bytes != golden.pair.virtual_bytes
            || vars.pin() != golden.pair.vars.pin()
            || [pair.disk, pair.vars]
                .iter()
                .any(|file| file.same_file(golden.pair.disk) || file.same_file(golden.pair.vars))
            || self.backend.observe(work.claim, Slot::PrivateVars)? != Observation::Present(vars)
        {
            return Err(Error::Media);
        }
        self.unchanged(golden, work.claim.charge)?;
        Ok(pair)
    }

    fn verify_detached(
        &mut self,
        work: &Work,
        pair: Pair,
        golden: Golden,
        installer: Id,
    ) -> Result<(), Error> {
        let disk = self
            .backend
            .reread_disk(work.claim, Slot::Overlay, work.claim.charge.pair)?;
        if disk.file != pair.disk {
            return Err(Error::Media);
        }
        self.check_link(work, golden, disk, pair.vars)?;
        let plan = Plan {
            pair,
            backing: Some(Box::new(golden)),
            installer: None,
        };
        let cutoff = self.deadline(work, GUEST_READY_BUDGET);
        self.with_boot(work, &plan, cutoff, |this, boot| {
            if boot.id == installer {
                return Err(Error::UnsafeBoot);
            }
            let challenge = this.backend.challenge(boot)?;
            let ready_by = work.deadline.min(boot.accepted + GUEST_READY_BUDGET);
            let hello = this.backend.hello(boot, challenge, ready_by)?;
            if !hello.v1
                || !hello.scripts
                || hello.boot != boot.id
                || hello.echo != challenge
                || this.backend.now() >= ready_by
            {
                return Err(Error::Readiness);
            }
            this.live(work)?;
            let deadline = this.deadline(work, Duration::from_secs(u64::from(HEALTH_TIMEOUT_S)));
            let result = this
                .backend
                .script(boot, DETACHED_HEALTH, HEALTH_TIMEOUT_S, deadline)?;
            if result != (ScriptStatus::Exited, Some(0)) || this.backend.now() >= deadline {
                return Err(Error::Health);
            }
            Ok(())
        })
    }

    fn refresh_transient(&mut self, work: &Work, slot: Slot, created: Object) -> Result<(), Error> {
        self.live(work)?;
        let Observation::Present(found) = self.backend.observe(work.claim, slot)? else {
            return Err(Error::Custody);
        };
        if !created.same_file(found)
            || created.directory != found.directory
            || found.size > work.claim.charge.pair
        {
            return Err(Error::Custody);
        }
        self.backend
            .journal(work.claim, slot, Journal::Observed(found))
    }

    fn discard(&mut self, claim: Claim, slot: Slot) -> Result<(), Error> {
        let entry = self.backend.entry(claim, slot)?;
        let observation = self.backend.observe(claim, slot)?;
        match (entry, observation) {
            (None | Some(Journal::Removed), Observation::Absent) => return Ok(()),
            (Some(Journal::Removing(_)), Observation::Absent) => {
                self.backend.sync_parent(claim, slot)?;
            }
            (
                Some(Journal::Observed(exact) | Journal::Removing(exact)),
                Observation::Present(found),
            ) if exact == found => {
                self.backend
                    .journal(claim, slot, Journal::Removing(exact))?;
                self.backend.remove(claim, slot, exact)?;
            }
            _ => return Err(Error::Custody),
        }
        self.backend.journal(claim, slot, Journal::Removed)
    }

    fn recover(&mut self, claim: Claim) -> Result<(), Error> {
        let cutoff = self.backend.now() + RECOVERY_BUDGET;
        self.backend.recover_released(claim, cutoff)?;
        let slots = match claim.kind {
            Kind::Build => Slot::BUILD.as_slice(),
            Kind::Clone => Slot::CLONE.as_slice(),
        };
        for &slot in slots {
            self.discard(claim, slot)?;
        }
        self.backend.settle(claim)
    }
}

fn clean(disposition: StopDisposition) -> Result<(), Error> {
    if disposition == StopDisposition::CleanRelease {
        Ok(())
    } else {
        Err(Error::Stop(disposition))
    }
}

#[cfg(test)]
mod fixture_files {
    use super::{Error, Id};
    use crate::vm::{
        ArtifactSlot,
        paths::LocalPath,
        qemu_img::{CLUSTER, inspect_header},
        reaper::fixture::FixtureCustody,
    };
    use std::{
        fs, io,
        path::{Path, PathBuf},
    };

    const MARKER: ArtifactSlot = ArtifactSlot {
        generation: [0x53; 16],
        key: [0x53; 16],
        role: "area-marker",
    };

    pub(super) struct Area {
        pub(super) path: PathBuf,
        pub(super) custody: Option<FixtureCustody>,
        pub(super) identity: Id,
    }

    impl Area {
        pub(super) fn new(root: &Path, leaf: &str) -> Self {
            let path = root.join(leaf);
            fs::create_dir(&path).unwrap();
            let custody = FixtureCustody::open(&path).unwrap();
            let identity = custody.stage(MARKER, b"private fixture").unwrap().directory;
            Self {
                path,
                custody: Some(custody),
                identity,
            }
        }

        pub(super) fn reopen(root: &Path, leaf: &str, identity: Id) -> Self {
            let path = root.join(leaf);
            let custody = FixtureCustody::open(&path).ok();
            Self {
                path,
                custody,
                identity,
            }
        }

        pub(super) fn custody(&self) -> &FixtureCustody {
            self.custody.as_ref().unwrap()
        }

        pub(super) fn validate(&self) -> Result<(), Error> {
            let (proof, _) = self
                .custody
                .as_ref()
                .ok_or(Error::Custody)?
                .read(MARKER, 128)
                .map_err(|_| Error::Custody)?;
            if proof.directory != self.identity {
                return Err(Error::Custody);
            }
            Ok(())
        }
    }

    pub(super) fn inspect_fixture_header(
        header: &mut [u8],
        backing: Option<&Path>,
    ) -> Result<u64, Error> {
        let Some(path) = backing else {
            return inspect_header(header, None).map_err(|_| Error::Media);
        };
        let start = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let start = usize::try_from(start).map_err(|_| Error::Media)?;
        let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
        let end = start.checked_add(len).ok_or(Error::Media)?;
        let expected = path.as_os_str().as_encoded_bytes();
        if !(112..CLUSTER).contains(&start)
            || len > 1023
            || header.get(start..end) != Some(expected)
        {
            return Err(Error::Media);
        }
        // The shared header parser takes a drive-local type. Verify the actual
        // host name above and use a short drive-local spelling for the same
        // backing field while checking every other header field and extension.
        let checked_name = LocalPath::parse("D:\\g").unwrap();
        let name = checked_name.as_str().as_bytes();
        if len < name.len() {
            return Err(Error::Media);
        }
        header[16..20].copy_from_slice(&u32::try_from(name.len()).unwrap().to_be_bytes());
        header[start..start + name.len()].copy_from_slice(name);
        inspect_header(header, Some(&checked_name)).map_err(|_| Error::Media)
    }

    pub(super) fn qcow2_fixture(
        virtual_bytes: u64,
        backing: Option<&Path>,
        external_data: bool,
    ) -> Vec<u8> {
        let mut bytes = vec![0; CLUSTER + 1];
        bytes[..4].copy_from_slice(b"QFI\xfb");
        bytes[4..8].copy_from_slice(&3_u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&16_u32.to_be_bytes());
        bytes[24..32].copy_from_slice(&virtual_bytes.to_be_bytes());
        bytes[96..100].copy_from_slice(&4_u32.to_be_bytes());
        bytes[100..104].copy_from_slice(&104_u32.to_be_bytes());
        if let Some(path) = backing {
            let name = path.as_os_str().as_encoded_bytes();
            bytes[8..16].copy_from_slice(&128_u64.to_be_bytes());
            bytes[16..20].copy_from_slice(&u32::try_from(name.len()).unwrap().to_be_bytes());
            bytes[104..108].copy_from_slice(&0xe279_2aca_u32.to_be_bytes());
            bytes[108..112].copy_from_slice(&5_u32.to_be_bytes());
            bytes[112..117].copy_from_slice(b"qcow2");
            bytes[128..128 + name.len()].copy_from_slice(name);
        }
        if external_data {
            bytes[79] = 4;
        }
        bytes
    }

    pub(super) fn set_readonly(path: &Path) -> io::Result<()> {
        let file = fs::OpenOptions::new().write(true).open(path)?;
        let mut permissions = file.metadata()?.permissions();
        permissions.set_readonly(true);
        file.set_permissions(permissions)?;
        file.sync_all()
    }

    pub(super) fn make_fixture_writable(path: &Path) -> io::Result<()> {
        let mut permissions = path.metadata()?.permissions();
        if permissions.readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                permissions.set_mode(permissions.mode() | 0o200);
            }
            #[cfg(windows)]
            #[allow(
                clippy::permissions_set_readonly_false,
                reason = "Windows clears only the read-only attribute"
            )]
            permissions.set_readonly(false);
            fs::set_permissions(path, permissions)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod shared_stage_tests {
    use super::*;
    use crate::vm::{
        ArtifactSlot, DiskClaim, PairSlots, RequestId,
        paths::FileIdentity,
        template::lifecycle::{Boot, Golden, Linked, LinkedSlot, Pair, Readiness},
    };

    struct StageProbe {
        calls: usize,
        staged_pin: Option<ArtifactPin>,
        evidence: ArtifactEvidence,
    }

    impl TemplateRuntime for StageProbe {
        fn stage(
            &mut self,
            _: BuildSlots,
            _: &BuildRequest<'_>,
            seed: &[u8],
        ) -> Result<ArtifactEvidence, Failure> {
            self.calls += 1;
            self.staged_pin = Some(pin(seed));
            Ok(self.evidence)
        }

        fn install(
            &mut self,
            _: BuildSlots,
            _: Duration,
        ) -> Result<(Boot, StopDisposition), Failure> {
            unreachable!("stage-only probe")
        }

        fn capture_golden(&mut self, _: PairSlots, _: u64) -> Result<Pair, Failure> {
            unreachable!("stage-only probe")
        }

        fn link(&mut self, _: &Golden, _: LinkedSlot, _: u64) -> Result<Linked, Failure> {
            unreachable!("stage-only probe")
        }

        fn boot_detached(&mut self, _: &Linked) -> Result<Boot, Failure> {
            unreachable!("stage-only probe")
        }

        fn ready(&mut self, _: Boot) -> Result<Readiness, Failure> {
            unreachable!("stage-only probe")
        }

        fn health(
            &mut self,
            _: Boot,
            _: &str,
            _: u32,
        ) -> Result<(ScriptStatus, Option<u32>), Failure> {
            unreachable!("stage-only probe")
        }

        fn stop(&mut self, _: Boot) -> StopDisposition {
            unreachable!("stage-only probe")
        }

        fn discard_transients(&mut self, _: BuildSlots) -> Result<(), Failure> {
            unreachable!("stage-only probe")
        }
    }

    fn slots() -> BuildSlots {
        let artifact = |generation, role, key| ArtifactSlot {
            generation: [generation; 16],
            role,
            key: [key; 16],
        };
        BuildSlots {
            id: [1; 16],
            pair: PairSlots {
                disk: artifact(2, "disk", 3),
                vars: artifact(2, "vars", 4),
            },
            seed: artifact(2, "seed", 5),
            verification: PairSlots {
                disk: artifact(6, "verification_overlay", 7),
                vars: artifact(6, "vars", 8),
            },
        }
    }

    fn request(recipe: &str, digest: [u8; 32]) -> BuildRequest<'_> {
        BuildRequest {
            principal: "fixture",
            key: RequestId::parse("00000000000000000000000000000001").unwrap(),
            recipe,
            digest,
            retained: DiskClaim::default(),
            transient: DiskClaim {
                staging: 1024 * 1024,
                ..DiskClaim::default()
            },
        }
    }

    #[test]
    fn staging_rejects_cross_recipe_bytes_and_checks_the_shared_runtime_evidence() {
        let (original, _) = super::super::ubuntu::test_recipe_fixture();
        let enrolled = Recipe::from_inputs(&original).unwrap();
        let (mut alternate, _) = super::super::ubuntu::test_recipe_fixture();
        let guest = b"distinct pinned guest";
        let guest_pin = pin(guest);
        alternate.guest = Some(super::super::AssetPin {
            length: guest_pin.size,
            sha256: guest_pin.sha256,
        });
        let alternate_id = Recipe::from_inputs(&alternate).unwrap();
        let slots = slots();
        let bytes = alternate.render_test_seed(slots.id, guest).unwrap();
        assert!(matches!(
            CheckedSeed::prepare(
                &alternate,
                UbuntuAssets::default(),
                &slots,
                alternate_id,
                guest
            ),
            Err(Failure::Seed(_))
        ));
        assert!(matches!(
            CheckedSeed::bind(&alternate, &slots, enrolled, bytes.clone()),
            Err(Failure::Media)
        ));
        let checked = CheckedSeed::bind(&alternate, &slots, alternate_id, bytes).unwrap();
        let mut runtime = StageProbe {
            calls: 0,
            staged_pin: None,
            evidence: ArtifactEvidence {
                identity: FileIdentity {
                    volume: 1,
                    file: [9; 16],
                },
                directory: [10; 16],
                pin: checked.pin,
            },
        };
        let original_name = hex::encode(enrolled.id);
        let alternate_name = hex::encode(alternate_id.id);
        let valid = request(&alternate_name, alternate_id.digest);
        let mut wrong_digest = alternate_id.digest;
        wrong_digest[31] ^= 1;
        for denied in [
            request(&original_name, enrolled.digest),
            request(&alternate_name, wrong_digest),
        ] {
            assert!(matches!(
                checked.stage_shared(&mut runtime, &slots, &denied),
                Err(Failure::Media)
            ));
        }
        let mut wrong_slot = slots;
        wrong_slot.verification.vars.key[0] ^= 1;
        assert!(matches!(
            checked.stage_shared(&mut runtime, &wrong_slot, &valid),
            Err(Failure::Media)
        ));
        assert_eq!(runtime.calls, 0);

        assert_eq!(
            checked.stage_shared(&mut runtime, &slots, &valid).unwrap(),
            runtime.evidence
        );
        assert_eq!(runtime.calls, 1);
        assert_eq!(runtime.staged_pin, Some(checked.pin));
        runtime.evidence.pin.sha256[0] ^= 1;
        assert!(matches!(
            checked.stage_shared(&mut runtime, &slots, &valid),
            Err(Failure::Media)
        ));
        assert_eq!(runtime.calls, 2);
    }
}
