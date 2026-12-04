//! Read-only Docker qualification inputs for the disposable collector and
//! future foreground selection.
#![allow(
    dead_code,
    reason = "consumed by the Part B disposable collector and foreground adapter"
)]

pub(super) mod enrollment;
pub(super) mod reviewed_network;
pub(super) mod route_watch;
mod topology_pin;

pub use topology_pin::measure_topology;

use super::{
    ArtifactPin, ArtifactRole, CollectMode, CommandPlan, Deserialize, Distribution, Duration, File,
    ForegroundQualification, GIB, Held, Instant, LocalPath, MAX_ENROLLMENT_BYTES, NativeRefusal,
    PathPin, ReleaseEnrollment, Serialize, Shutdown, VmToken, VolumePin, boot, current_user,
    docker_trial, foreground, hold_release, inventory, launch, local, machine_guid, platform,
    ram_policy, read_bounded, require_held_private, sink, test, user_sid, windows_revision,
};
use crate::vm::{
    Id,
    paths::Artifact,
    public_egress::{
        EgressMode, MAX_POLICY_BYTES, PublicEgressPolicy, RouteObservation,
        public_only_qualification,
        qualification::{OpenTopology, ReceiptPins, SealProfile},
    },
    qualification_record::{
        DockerDependencies, DockerFresh, DockerRecipe, DockerSelection, Hash, HostDependency,
        VerifiedDockerEvidence, digest,
    },
    template::{
        UbuntuRecipe,
        ubuntu_compose::{Closure, MAX_MEDIUM, OfflineVerifier, UbuntuComposeRecipe},
        ubuntu_web::{ExpectedIso, IsoPoolManifest, IsoPoolVerifier, PROFILE_PIN, UbuntuWebRecipe},
    },
};
use std::sync::Arc;

const REFUSAL: NativeRefusal = NativeRefusal::QualificationMissing;
const MAX_METADATA: u64 = 64 * 1024 * 1024;
const MAX_REVIEW: u64 = 16 * 1024;
const MAX_ISO: u64 = 8 * GIB;
const MAX_GUEST: u64 = 64 * 1024 * 1024;
const MAX_FIRMWARE: u64 = 16 * 1024 * 1024;
const MAX_KEYRING: u64 = 1024 * 1024;

/// Read-only handles acquired before foreground store composition. The
/// pinned seal digest alone grants no qualification or runtime authority.
pub(crate) struct PreparedStaticDossier {
    root: Arc<foreground::ReadDossier>,
    enrollment: PathPin,
    _seal: File,
    selection: DockerSelection,
    seal_profile: Option<SealProfile>,
}

/// Safe diagnostics for preparing a dossier. Filesystem errors and owner
/// identities are discarded at the check that refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DossierHoldRefusal {
    OwnerIdentity,
    DossierPin,
    DossierIdentity,
    DossierAcl,
    EnrollmentPin,
    EnrollmentAcl,
    EnrollmentRead,
    EnrollmentClass,
    DossierReadAccess,
    SealOpen,
    SealMetadata,
    SealRead,
    SealDigest,
    DossierBinding,
    EnrollmentBinding,
    EnrollmentAclRecheck,
}

impl PreparedStaticDossier {
    pub(crate) fn hold(
        path: &LocalPath,
        expected: &crate::config::ExpectedVmStore,
        enrollment: &LocalPath,
        (selection, seal_profile): (DockerSelection, Option<SealProfile>),
    ) -> Result<Self, DossierHoldRefusal> {
        use DossierHoldRefusal as Refusal;
        let user = current_user().map_err(|_| Refusal::OwnerIdentity)?;
        let owner = user_sid(&user);
        let pin = PathPin::open(path, true, false).map_err(|_| Refusal::DossierPin)?;
        expected
            .verify_directory(&pin.leaf)
            .map_err(|_| Refusal::DossierIdentity)?;
        if !sink::held_private_protected(&pin.leaf, owner) {
            return Err(Refusal::DossierAcl);
        }
        let enrollment =
            PathPin::open(enrollment, false, false).map_err(|_| Refusal::EnrollmentPin)?;
        if !sink::held_private(&enrollment.leaf, owner) {
            return Err(Refusal::EnrollmentAcl);
        }
        docker_trial::require_enrollment(
            &read_bounded(&enrollment.leaf, MAX_ENROLLMENT_BYTES)
                .map_err(|_| Refusal::EnrollmentRead)?,
        )
        .map_err(|_| Refusal::EnrollmentClass)?;
        let root = Arc::new(
            foreground::ReadDossier::open(pin, owner).map_err(|_| Refusal::DossierReadAccess)?,
        );
        let seal = root.seal().map_err(|_| Refusal::SealOpen)?;
        let length = seal.metadata().map_err(|_| Refusal::SealMetadata)?.len();
        let bytes = crate::vm::qualification_record::read_bounded(&seal, length)
            .map_err(|_| Refusal::SealRead)?;
        if digest(&bytes) != selection.seal_sha256 {
            return Err(Refusal::SealDigest);
        }
        let held = Self {
            root,
            enrollment,
            _seal: seal,
            selection,
            seal_profile,
        };
        held.check_binding()?;
        Ok(held)
    }

    pub(crate) fn verify(&self) -> Result<(), NativeRefusal> {
        self.check_binding()
            .map_err(|_| NativeRefusal::PathCustodyUnverified)
    }

    fn check_binding(&self) -> Result<(), DossierHoldRefusal> {
        self.root
            .verify()
            .map_err(|_| DossierHoldRefusal::DossierBinding)?;
        inventory::binding(&self.enrollment).map_err(|_| DossierHoldRefusal::EnrollmentBinding)?;
        require_held_private(&self.enrollment.leaf)
            .map_err(|_| DossierHoldRefusal::EnrollmentAclRecheck)
    }

    pub(crate) fn select(
        &self,
        m4: &ForegroundQualification,
    ) -> Result<StaticDossier, NativeRefusal> {
        self.verify()?;
        m4.fresh()?;
        let enrollment_file = self
            .enrollment
            .reopen_without_writer()
            .map_err(|_| REFUSAL)?;
        let bytes = read_bounded(&enrollment_file, MAX_ENROLLMENT_BYTES).map_err(|_| REFUSAL)?;
        let enrollment = enrollment::Enrollment::parse(&bytes)?;
        if enrollment.seal_profile != self.seal_profile {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        let witness = enrollment
            .network_witness
            .as_ref()
            .ok_or(NativeRefusal::NetworkFenceUnverified)?
            .file();
        let reviewed = hold_file(witness.path, witness.pin, reviewed_network::MAX_BYTES)
            .map_err(|_| NativeRefusal::NetworkFenceUnverified)?;
        if !sink::held_private(&reviewed.leaf, m4.owner())
            || [self.root.path(), &m4.production_root().path]
                .into_iter()
                .any(|root| root.overlaps(witness.path))
        {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }

        // Seed rendering needs a nonzero build ID. Selection uses the
        // stable recipe ID only; builders render a new seed for their generation.
        let recipe = {
            let inputs = m4.recipes.lock().map_err(|_| REFUSAL)?;
            enrollment.recipe.hold(&m4.held, &inputs, [1; 16])?
        };
        let held = enrollment.hold_inputs(
            self.root.path(),
            CollectMode::Foreground(&m4.store),
            &m4.held,
            &recipe,
        )?;
        let enrolled = held.bound_targets(m4.seal_sha256())?;
        let public_targets = enrolled.addresses();
        let (dependencies, watch) = held.measure_live(&public_targets)?;
        let fresh = DockerFresh {
            now: boot::now(),
            boot_marker: boot::marker()?,
            dependencies: &dependencies,
        };
        let (evidence, rows) = self.read_measured(&fresh)?;
        recipe.require_selected(&evidence)?;
        let receipt = held_bytes(&reviewed, reviewed_network::MAX_BYTES)?;
        let pins = ReceiptPins {
            qualification: self.selection.seal_sha256,
            m4: m4.seal_sha256(),
            recipe: recipe.recipe.identity.recipe_sha256,
            policy: dependencies.policy,
            qemu: dependencies.executable,
        };
        reviewed_network::verify_selected(
            &receipt,
            pins,
            enrolled,
            &held.parsed_policy,
            held.network_profile()?.1.as_ref(),
            evidence.open_network(),
        )?;
        let selected = StaticDossier {
            root: self.root.clone(),
            _rows: rows,
            evidence,
            seal_sha256: self.selection.seal_sha256,
            watch,
            policy: held.parsed_policy,
            policy_file: held.policy,
            reviewed,
            public_targets,
            dependencies,
            token: m4.held.token.clone(),
            patched: held.patched,
            stock: held.stock,
            stock_inventory: held.stock_inventory,
            release: held.release,
            inputs: [
                held.profile,
                held.receiver_inventory,
                held.topology,
                held.origin_profile,
            ],
            fixture: held.fixture,
            recipe,
            registry: None,
        };
        m4.fresh()?;
        selected.require_current()?;
        Ok(selected)
    }

    pub(super) fn read_measured(
        &self,
        fresh: &DockerFresh<'_>,
    ) -> Result<(VerifiedDockerEvidence, Vec<File>), NativeRefusal> {
        self.verify()?;
        let (evidence, rows) = self
            .root
            .read_selected_docker(&self.selection, fresh)
            .map_err(|_| REFUSAL)?;
        if evidence.open_network().and_then(|row| row.seal_profile) != self.seal_profile {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        Ok((evidence, rows))
    }
}

pub(crate) struct StaticDossier {
    root: Arc<foreground::ReadDossier>,
    _rows: Vec<File>,
    pub(crate) evidence: VerifiedDockerEvidence,
    pub(crate) seal_sha256: Hash,
    pub(super) watch: route_watch::RouteWatch,
    policy: PublicEgressPolicy,
    policy_file: PathPin,
    reviewed: PathPin,
    public_targets: [std::net::Ipv4Addr; 2],
    dependencies: DockerDependencies,
    token: Arc<VmToken>,
    pub(super) patched: inventory::PatchedBundle,
    pub(super) stock: inventory::Bundle,
    pub(super) stock_inventory: Hash,
    release: [PathPin; 2],
    inputs: [PathPin; 4],
    fixture: [PathPin; 3],
    pub(super) recipe: ComposeInstallerInputs,
    /// arxd's held host registry, attached only to a lane whose policy
    /// enrolls a host port (ADR 0087 PR 4a).
    registry: Option<Arc<crate::vm::host_registry::HostRegistry>>,
}

impl StaticDossier {
    pub(crate) fn mode(&self) -> EgressMode {
        self.policy.mode()
    }

    pub(crate) fn network_catalog(&self) -> serde_json::Value {
        let mut catalog = serde_json::json!({
            "manifest": crate::vm::public_egress::EGRESS_MANIFEST,
            "mode": self.mode(),
            "production_eligible": self.admits(self.mode()).is_ok(),
            "host_registry_port": self.registry.as_ref().map(|registry| registry.port()),
            "qemu_sha256": hex::encode(self.dependencies.executable),
            "receipt_sha256": hex::encode(self.dependencies.receipt),
            "policy_sha256": hex::encode(self.dependencies.policy),
            "network_qualified": self.watch.require_current().is_ok(),
            "receiver_witness_sha256": self.evidence.open_network().map(|row| hex::encode(row.witness)),
        });
        if let Some(profile) = self
            .evidence
            .open_network()
            .and_then(|row| row.seal_profile)
        {
            catalog["seal_profile"] = serde_json::json!(profile);
        }
        catalog
    }

    pub(crate) fn require_current(&self) -> Result<(), NativeRefusal> {
        self.watch.require_current()?;
        let inputs = self.require_inputs_current();
        // A notification during slower custody checks wins over their result.
        self.watch.require_current()?;
        inputs?;
        self.watch.require_baseline(
            &self.policy,
            &self.public_targets,
            self.dependencies.topology,
        )
    }

    /// The held, qualified policy file for the VM's bound mode (ADR 0087).
    /// A host-port policy requires the held registry's ownership check.
    pub(super) fn policy_for(
        &self,
        mode: crate::vm::public_egress::EgressMode,
    ) -> Result<&PathPin, NativeRefusal> {
        self.admits(mode)?;
        Ok(&self.policy_file)
    }

    /// Whether a VM bound to `mode` may boot against this dossier.
    pub(crate) fn admits(
        &self,
        mode: crate::vm::public_egress::EgressMode,
    ) -> Result<(), NativeRefusal> {
        let registry = self
            .registry
            .as_deref()
            .map(|registry| registry as &dyn crate::vm::public_egress::HostPortCustody);
        Ok(crate::vm::public_egress::production_policy(
            mode,
            &self.policy,
            registry,
        )?)
    }

    /// The host port the held policy enrolls (ADR 0087). Release
    /// validation narrows a `10.0.2.2` image to exactly this port. A
    /// production boot of such a policy requires the held registry.
    pub(crate) fn host_port(&self) -> Option<u16> {
        self.policy.host_port()
    }

    /// Attach arxd's held host registry to a lane whose policy enrolls a
    /// host port. The registry's own check still compares the port.
    pub(crate) fn hold_registry(&mut self, registry: Arc<crate::vm::host_registry::HostRegistry>) {
        if self.policy.host_port().is_some() {
            self.registry = Some(registry);
        }
    }

    /// The lease a boot bound to `mode` holds from before its launch until
    /// after its checked stop, so the registry's port is never released
    /// while that guest may reach it (ADR 0087 PR 4a). A policy without a
    /// host port needs none. A host-port policy without a held registry, or
    /// whose registry fails its check, is refused.
    pub(crate) fn registry_lease(
        &self,
        mode: EgressMode,
    ) -> Result<Option<crate::vm::host_registry::RegistryLease>, NativeRefusal> {
        self.admits(mode)?;
        let Some(port) = self.policy.host_port() else {
            return Ok(None);
        };
        let registry = self
            .registry
            .as_ref()
            .ok_or(crate::vm::public_egress::EgressRefusal::HostPortUnheld)?;
        Ok(Some(registry.lease(port)?))
    }

    /// The loss signal of the registry a host-port boot on this lane relies
    /// on. A lane without a host port relies on none.
    pub(crate) fn registry_lost(&self) -> Option<Shutdown> {
        self.policy.host_port()?;
        self.registry.as_ref().map(|registry| registry.lost())
    }

    pub(super) fn public_dns(&self) -> std::net::Ipv4Addr {
        self.public_targets[1]
    }

    pub(crate) fn retirement(&self) -> Shutdown {
        self.watch.retirement()
    }

    fn require_inputs_current(&self) -> Result<(), NativeRefusal> {
        self.root.verify()?;
        self.recipe.recheck()?;
        inventory::binding(&self.patched.bundle.root)?;
        inventory::binding(&self.stock.root)?;
        for file in self.release.iter().chain(&self.inputs).chain(&self.fixture) {
            recheck_file(file)?;
        }
        for file in [&self.policy_file, &self.reviewed] {
            recheck_file(file).map_err(|_| NativeRefusal::NetworkFenceUnverified)?;
            require_held_private(&file.leaf).map_err(|_| NativeRefusal::NetworkFenceUnverified)?;
        }
        self.token
            .verify_current_profile()
            .map_err(|error| NativeRefusal::from(error.into_invalidation()))?;
        let expected = &self.dependencies.host;
        if expected.windows_build != platform()?
            || expected.windows_revision != windows_revision()?
            || expected.machine != machine_guid()?
        {
            return Err(REFUSAL);
        }
        let binding = self.evidence.seal().binding;
        let issued = binding.issued_on_boot(boot::marker()?).ok_or(REFUSAL)?;
        let now = boot::now();
        let key = self.dependencies.key(binding.scope).ok_or(REFUSAL)?;
        if !binding.live_at(now.utc, key)
            || !crate::vm::qualification_record::clocks_agree(issued, now)
        {
            return Err(REFUSAL);
        }
        Ok(())
    }
}

pub(super) struct ComposeInstallerInputs {
    pub(super) medium: PathPin,
    pub(super) installer: PathPin,
    pub(super) kernel: PathPin,
    pub(super) initrd: PathPin,
    qemu_receipt: PathPin,
    guest: PathPin,
    pub(super) firmware: [PathPin; 2],
    review: HeldReview,
    recipe: DockerRecipe,
    pub(super) bootstrap_packages: Hash,
    pub(super) seed: Vec<u8>,
    pub(super) detached_health: String,
    pub(super) web_seed: Vec<u8>,
    pub(super) web_health: Vec<String>,
}

/// The receipt pin is supplied independently by owner enrollment after the
/// offline review of signatures, indices, base versions and ISO inventory.
/// The fields bind that review to every input the adapter consumes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedInputReview {
    contract: u16,
    web_pool: Hash,
    compose_closure: Hash,
    ubuntu_keyring_sha256: Hash,
    ubuntu_keyring_size: u64,
}

#[derive(Clone, Copy)]
pub(super) struct EnrolledFile<'a> {
    pub(super) path: &'a LocalPath,
    pub(super) pin: ArtifactPin,
}

pub(super) struct SignedInputPaths<'a> {
    pub(super) receipt: EnrolledFile<'a>,
    pub(super) docker_keyring: &'a LocalPath,
    pub(super) ubuntu_keyring: &'a LocalPath,
    pub(super) docker_metadata: &'a LocalPath,
    pub(super) ubuntu_metadata: &'a LocalPath,
    pub(super) web_metadata: &'a LocalPath,
    pub(super) base_versions: &'a LocalPath,
}

struct HeldReview {
    expected_iso: ExpectedIso,
    receipt: SignedInputReview,
    receipt_file: PathPin,
    docker_keyring: PathPin,
    ubuntu_keyring: PathPin,
    docker_metadata: PathPin,
    ubuntu_metadata: PathPin,
    web_metadata: PathPin,
    base_versions: PathPin,
}

impl HeldReview {
    fn hold(
        paths: &SignedInputPaths<'_>,
        pool: &IsoPoolManifest<'_>,
        closure: &Closure<'_>,
        expected_iso: ExpectedIso,
    ) -> Result<Self, NativeRefusal> {
        let file = hold_file(paths.receipt.path, paths.receipt.pin, MAX_REVIEW)?;
        let bytes = held_bytes(&file, MAX_REVIEW)?;
        let receipt: SignedInputReview = serde_json::from_slice(&bytes).map_err(|_| REFUSAL)?;
        if receipt.contract != 1
            || receipt.web_pool
                != pool
                    .canonical_pin_for(expected_iso)
                    .map_err(|_| REFUSAL)?
                    .sha256
            || serde_json::to_vec(&receipt).map_err(|_| REFUSAL)? != bytes
        {
            return Err(REFUSAL);
        }
        let ubuntu_key = ArtifactPin {
            sha256: receipt.ubuntu_keyring_sha256,
            size: receipt.ubuntu_keyring_size,
        };
        Ok(Self {
            expected_iso,
            receipt,
            receipt_file: file,
            docker_keyring: hold_file(
                paths.docker_keyring,
                closure.docker_signing_key,
                MAX_KEYRING,
            )?,
            ubuntu_keyring: hold_file(paths.ubuntu_keyring, ubuntu_key, MAX_KEYRING)?,
            docker_metadata: hold_file(
                paths.docker_metadata,
                closure.signed_docker_metadata,
                MAX_METADATA,
            )?,
            ubuntu_metadata: hold_file(
                paths.ubuntu_metadata,
                closure.signed_ubuntu_metadata,
                MAX_METADATA,
            )?,
            web_metadata: hold_file(paths.web_metadata, pool.signed_metadata, MAX_METADATA)?,
            base_versions: hold_file(paths.base_versions, closure.base_versions, MAX_METADATA)?,
        })
    }

    fn files(&self) -> [&PathPin; 7] {
        [
            &self.receipt_file,
            &self.docker_keyring,
            &self.ubuntu_keyring,
            &self.docker_metadata,
            &self.ubuntu_metadata,
            &self.web_metadata,
            &self.base_versions,
        ]
    }
}

impl IsoPoolVerifier for HeldReview {
    fn verify(&self, _base: &UbuntuRecipe, pool: &IsoPoolManifest<'_>) -> bool {
        self.web_metadata.verified_content == Some(pool.signed_metadata)
            && pool
                .canonical_pin_for(self.expected_iso)
                .is_ok_and(|pin| pin.sha256 == self.receipt.web_pool)
    }
}

impl OfflineVerifier for HeldReview {
    fn verify(&self, web_digest: Hash, closure: &Closure<'_>) -> bool {
        self.docker_keyring.verified_content == Some(closure.docker_signing_key)
            && self.docker_metadata.verified_content == Some(closure.signed_docker_metadata)
            && self.ubuntu_metadata.verified_content == Some(closure.signed_ubuntu_metadata)
            && self.base_versions.verified_content == Some(closure.base_versions)
            && closure
                .receipt(web_digest)
                .is_ok_and(|pin| pin.sha256 == self.receipt.compose_closure)
    }
}

pub(super) struct ComposeAssetPaths<'a> {
    pub(super) medium: &'a LocalPath,
    pub(super) installer: &'a LocalPath,
    pub(super) kernel: &'a LocalPath,
    pub(super) initrd: &'a LocalPath,
    pub(super) qemu_receipt: &'a LocalPath,
    pub(super) guest: &'a LocalPath,
    pub(super) firmware_code: &'a LocalPath,
    pub(super) firmware_vars: &'a LocalPath,
}

impl ComposeInstallerInputs {
    /// Measure the recipe before opening a selected dossier. Retain all
    /// custody through use of the projected measurement.
    pub(super) fn hold(
        base: &UbuntuRecipe,
        pool: &IsoPoolManifest<'_>,
        closure: &Closure<'_>,
        signed: &SignedInputPaths<'_>,
        paths: &ComposeAssetPaths<'_>,
        generation: Id,
    ) -> Result<Self, NativeRefusal> {
        Self::hold_for(
            base,
            pool,
            closure,
            signed,
            paths,
            generation,
            ExpectedIso::Official,
        )
    }

    fn hold_for(
        base: &UbuntuRecipe,
        pool: &IsoPoolManifest<'_>,
        closure: &Closure<'_>,
        signed: &SignedInputPaths<'_>,
        paths: &ComposeAssetPaths<'_>,
        generation: Id,
        expected_iso: ExpectedIso,
    ) -> Result<Self, NativeRefusal> {
        if generation == [0; 16] {
            return Err(REFUSAL);
        }
        let review = HeldReview::hold(signed, pool, closure, expected_iso)?;
        let web = UbuntuWebRecipe::qualify_for(
            base,
            Some(PROFILE_PIN),
            pool,
            Some(pool.canonical_pin_for(expected_iso).map_err(|_| REFUSAL)?),
            &review,
            expected_iso,
        )
        .map_err(|_| REFUSAL)?;
        let web_digest = web.recipe_digest();
        let receipt = closure.receipt(web_digest).map_err(|_| REFUSAL)?;
        let recipe =
            UbuntuComposeRecipe::qualify(&web, closure, receipt, &review).map_err(|_| REFUSAL)?;
        let asset = |pin: Option<crate::vm::template::AssetPin>| {
            pin.map(|pin| ArtifactPin {
                size: pin.length,
                sha256: pin.sha256,
            })
            .ok_or(REFUSAL)
        };
        let installer = hold_file(paths.installer, asset(base.iso)?, MAX_ISO)?;
        let kernel = hold_file(paths.kernel, asset(base.kernel)?, 64 << 20)?;
        let initrd = hold_file(paths.initrd, asset(base.initrd)?, 512 << 20)?;
        let qemu_receipt = hold_file(paths.qemu_receipt, asset(base.qemu_receipt)?, 16 << 10)?;
        let guest = hold_file(paths.guest, asset(base.guest)?, MAX_GUEST)?;
        let firmware = [
            hold_file(
                paths.firmware_code,
                asset(base.firmware_code)?,
                MAX_FIRMWARE,
            )?,
            hold_file(
                paths.firmware_vars,
                asset(base.firmware_vars)?,
                MAX_FIRMWARE,
            )?,
        ];
        let medium = Self::hold_medium(paths.medium, closure.medium)?;
        let versions = arx_guest::docker_trial::PACKAGES.map(|name| {
            closure
                .packages
                .iter()
                .find(|package| package.name == name)
                .map(|package| package.version)
        });
        let [Some(containerd), Some(engine), Some(cli), Some(plugin)] = versions else {
            return Err(REFUSAL);
        };
        let bootstrap_packages =
            arx_guest::docker_trial::package_digest([containerd, engine, cli, plugin]);
        let guest_bytes = held_bytes(&guest, MAX_GUEST)?;
        let web_seed = web
            .render_seed(generation, &guest_bytes)
            .map_err(|_| REFUSAL)?;
        let seed = recipe
            .render_seed(generation, &guest_bytes)
            .map_err(|_| REFUSAL)?;
        Ok(Self {
            medium,
            installer,
            kernel,
            initrd,
            qemu_receipt,
            guest,
            firmware,
            review,
            recipe: DockerRecipe {
                identity: DockerRecipe::identity(recipe.digest()),
                web: web_digest,
                closure: receipt.sha256,
                medium: closure.medium.sha256,
            },
            bootstrap_packages,
            seed,
            detached_health: recipe.detached_health(),
            web_seed,
            web_health: web.detached_checks(),
        })
    }

    pub(super) fn require_selected(
        &self,
        selected: &VerifiedDockerEvidence,
    ) -> Result<(), NativeRefusal> {
        self.recheck()?;
        (self.recipe == selected.recipe())
            .then_some(())
            .ok_or(REFUSAL)
    }

    fn recheck(&self) -> Result<(), NativeRefusal> {
        for pin in [
            &self.medium,
            &self.installer,
            &self.kernel,
            &self.initrd,
            &self.qemu_receipt,
            &self.guest,
        ]
        .into_iter()
        .chain(&self.firmware)
        .chain(self.review.files())
        {
            recheck_file(pin)?;
        }
        Ok(())
    }

    pub(super) fn stock_inventory(
        &self,
        stock_distribution: &Distribution,
    ) -> Result<Hash, NativeRefusal> {
        self.recheck()?;
        let stock_receipt = ArtifactPin {
            size: stock_distribution.receipt_bytes,
            sha256: stock_distribution.receipt,
        };
        if self.qemu_receipt.verified_content != Some(stock_receipt) {
            return Err(REFUSAL);
        }
        stock_projection(stock_distribution)
    }

    fn hold_medium(path: &LocalPath, expected: ArtifactPin) -> Result<PathPin, NativeRefusal> {
        hold_file(path, expected, MAX_MEDIUM)
    }

    pub(super) fn dependency_artifact(&self) -> Result<Artifact, NativeRefusal> {
        self.recheck()?;
        launch::artifact(ArtifactRole::ComposeDependencyMedium, &self.medium)
    }
}

fn stock_projection(distribution: &Distribution) -> Result<Hash, NativeRefusal> {
    projection(
        "arx-docker-stock-inventory-v1",
        (distribution.manifest, distribution.receipt),
    )
}

/// Exact immutable inputs for the restricted boots. The inventoried objects
/// and the recipe's firmware pin stay held with the plan through release.
pub(super) struct StockBootInputs<'a> {
    bundle: &'a inventory::Bundle,
    pub(super) inventory: Hash,
    image: PathPin,
    data: PathPin,
    firmware: PathPin,
}

impl<'a> StockBootInputs<'a> {
    pub(super) fn hold(
        bundle: &'a inventory::Bundle,
        inventory: Hash,
        firmware_pin: ArtifactPin,
        deadline: Instant,
    ) -> Result<Self, NativeRefusal> {
        let image = launch::stock_asset(
            bundle,
            "qemu-system-x86_64.exe",
            crate::vm::public_egress::MAX_EXECUTABLE_BYTES,
            deadline,
        )?;
        let firmware =
            launch::stock_asset(bundle, "share/edk2-x86_64-code.fd", MAX_FIRMWARE, deadline)?;
        let data_path = bundle.root.path.join("share").map_err(|_| REFUSAL)?;
        let data = PathPin::open(&data_path, true, false)?;
        if data.identity != bundle.directory_identity("share")?
            || firmware.verified_content != Some(firmware_pin)
        {
            return Err(REFUSAL);
        }
        Ok(Self {
            bundle,
            inventory,
            image,
            data,
            firmware,
        })
    }

    pub(super) fn roles(&self) -> [(ArtifactRole, &PathPin); 3] {
        [
            (ArtifactRole::Qemu, &self.image),
            (ArtifactRole::Data, &self.data),
            (ArtifactRole::FirmwareCode, &self.firmware),
        ]
    }

    pub(super) fn require_plan(&self, plan: &CommandPlan<'_>) -> Result<(), NativeRefusal> {
        inventory::binding(&self.bundle.root)?;
        for (role, held) in self.roles() {
            inventory::binding(held)?;
            let observed = plan
                .inputs()
                .iter()
                .find_map(|(candidate, artifact)| (*candidate == role).then_some(artifact))
                .ok_or(REFUSAL)?;
            if observed.path_for(role).ok() != Some(&held.path)
                || observed.identity() != Some(held.identity)
                || observed.pin() != held.verified_content
            {
                return Err(REFUSAL);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn fixture(
        bundle: &'a inventory::Bundle,
        distribution: &Distribution,
        firmware_pin: ArtifactPin,
    ) -> Self {
        Self::hold(
            bundle,
            stock_projection(distribution).unwrap(),
            firmware_pin,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap()
    }

    pub(super) fn artifacts(&self) -> Result<[Artifact; 3], NativeRefusal> {
        let [image, data, firmware] = self.roles().map(|(role, pin)| launch::artifact(role, pin));
        Ok([image?, data?, firmware?])
    }
}

pub(super) fn hold_file(
    path: &LocalPath,
    expected: ArtifactPin,
    max: u64,
) -> Result<PathPin, NativeRefusal> {
    let mut pin = PathPin::open(path, false, false)?;
    pin.verify_content(expected, max)?;
    recheck_file(&pin)?;
    Ok(pin)
}

fn recheck_file(pin: &PathPin) -> Result<(), NativeRefusal> {
    inventory::binding(pin)?;
    let check = pin.reopen_without_writer().map_err(|_| REFUSAL)?;
    let expected = pin.verified_content.ok_or(REFUSAL)?;
    if check.metadata().map_err(|_| REFUSAL)?.len() != expected.size {
        return Err(REFUSAL);
    }
    Ok(())
}

pub(super) fn held_bytes(pin: &PathPin, max: u64) -> Result<Vec<u8>, NativeRefusal> {
    let reader = pin.reopen_without_writer().map_err(|_| REFUSAL)?;
    let bytes = read_bounded(&reader, max).map_err(|_| REFUSAL)?;
    let expected = pin.verified_content.ok_or(REFUSAL)?;
    if bytes.len() as u64 != expected.size || digest(&bytes) != expected.sha256 {
        return Err(REFUSAL);
    }
    Ok(bytes)
}

/// Authenticated, owner-local enrollment assembled by the native caller.
/// A fixture, topology or trust profile is an input even after the trial
/// releases its child. Their raw content stays under these holds.
pub(super) struct DockerInputEnrollment<'a> {
    pub(super) seal_profile: Option<SealProfile>,
    pub(super) release: &'a ReleaseEnrollment,
    pub(super) runtime_profile: EnrolledFile<'a>,
    pub(super) policy: &'a LocalPath,
    pub(super) stock_bundle: &'a LocalPath,
    pub(super) patched_bundle: &'a LocalPath,
    pub(super) fixture_image: EnrolledFile<'a>,
    pub(super) fixture_network_profile: EnrolledFile<'a>,
    pub(super) receiver_inventory: EnrolledFile<'a>,
    pub(super) probe_image: EnrolledFile<'a>,
    pub(super) topology: EnrolledFile<'a>,
    pub(super) origin_profile: EnrolledFile<'a>,
}

pub(super) struct HeldDockerInputs<'a> {
    seal_profile: Option<SealProfile>,
    release: [PathPin; 2],
    scope: &'a test::Scope,
    token: &'a VmToken,
    pub(super) recipe: &'a ComposeInstallerInputs,
    profile: PathPin,
    m4_seal: Hash,
    pub(super) policy: PathPin,
    pub(super) parsed_policy: PublicEgressPolicy,
    pub(super) patched: inventory::PatchedBundle,
    pub(super) stock: inventory::Bundle,
    stock_inventory: Hash,
    pub(super) fixture: [PathPin; 3],
    receiver_inventory: PathPin,
    topology: PathPin,
    origin_profile: PathPin,
}

impl<'a> HeldDockerInputs<'a> {
    pub(super) fn hold(
        enrollment: &DockerInputEnrollment<'_>,
        evidence: &LocalPath,
        mode: CollectMode<'_>,
        token: &'a VmToken,
        scope: &'a test::Scope,
        recipe: &'a ComposeInstallerInputs,
    ) -> Result<Self, NativeRefusal> {
        let image = std::env::current_exe().map_err(|_| REFUSAL)?;
        let image = local(image.to_str().ok_or(REFUSAL)?)?;
        let (_, release) =
            hold_release(enrollment.release, &image, evidence, mode.is_foreground())?;
        let private_input = |input: EnrolledFile<'_>, max| {
            let file = hold_file(input.path, input.pin, max)?;
            if !sink::held_private(&file.leaf, token.account.0)
                || [
                    evidence,
                    &scope.production.root.path,
                    &scope.recipe.root.path,
                ]
                .into_iter()
                .any(|root| root.overlaps(input.path))
            {
                return Err(REFUSAL);
            }
            Ok(file)
        };
        let profile = private_input(enrollment.runtime_profile, MAX_ENROLLMENT_BYTES)?;
        let config =
            crate::config::VmRuntimeProfile::parse(&held_bytes(&profile, MAX_ENROLLMENT_BYTES)?)
                .map_err(|_| REFUSAL)?;
        let selected = config
            .test_qualification()
            .filter(|_| config.enabled())
            .ok_or(REFUSAL)?;
        if selected.aggregate_backing_cap_bytes != scope.aggregate_backing_cap_bytes {
            return Err(NativeRefusal::DiskCeilingUnverified);
        }
        let m4_seal = selected.selection().seal_sha256;
        let policy = private_input(
            EnrolledFile {
                path: enrollment.policy,
                pin: config.public_egress_policy_pin().ok_or(REFUSAL)?,
            },
            MAX_POLICY_BYTES,
        )?;
        let parsed_policy = PublicEgressPolicy::parse(&held_bytes(&policy, MAX_POLICY_BYTES)?)?;
        let binary = config.public_egress_binary().ok_or(REFUSAL)?.qualify()?;
        match parsed_policy.mode() {
            EgressMode::PublicOnly => public_only_qualification(&parsed_policy, binary)?,
            EgressMode::Open => binary.supports(&parsed_policy)?,
        }
        if [enrollment.stock_bundle, enrollment.patched_bundle]
            .into_iter()
            .any(|bundle| {
                bundle.is_drive_root()
                    || [
                        evidence,
                        &scope.production.root.path,
                        &scope.recipe.root.path,
                    ]
                    .into_iter()
                    .any(|root| root.overlaps(bundle))
            })
            || enrollment.stock_bundle.overlaps(enrollment.patched_bundle)
        {
            return Err(REFUSAL);
        }
        let patched =
            inventory::PatchedBundle::hold(enrollment.patched_bundle, binary, token.account.0)?;
        let (stock_distribution, stock) = inventory::collect(enrollment.stock_bundle)?;
        stock.protected(token.account.0, Instant::now() + Duration::from_secs(2))?;
        let stock_inventory = recipe.stock_inventory(&stock_distribution)?;
        let origin_profile = private_input(enrollment.origin_profile, MAX_ENROLLMENT_BYTES)?;
        if measured(&origin_profile)? != super::docker_trial::origin_profile_pin() {
            return Err(NativeRefusal::GuestEndpointUnverified);
        }
        Ok(Self {
            seal_profile: enrollment.seal_profile,
            release,
            scope,
            token,
            recipe,
            profile,
            m4_seal,
            policy,
            parsed_policy,
            patched,
            stock,
            stock_inventory,
            fixture: [
                private_input(enrollment.fixture_image, MAX_ISO)?,
                private_input(enrollment.fixture_network_profile, MAX_ENROLLMENT_BYTES)?,
                private_input(enrollment.probe_image, MAX_MEDIUM)?,
            ],
            receiver_inventory: private_input(
                enrollment.receiver_inventory,
                super::docker_trial::witness::MAX_INVENTORY_BYTES,
            )?,
            topology: private_input(enrollment.topology, MAX_METADATA)?,
            origin_profile,
        })
    }

    /// Binds these inputs to the separately selected M4 seal before any live
    /// measurement, then returns the enrolled public targets.
    pub(super) fn m4_seal(&self) -> Hash {
        self.m4_seal
    }

    pub(super) fn bound_targets(
        &self,
        selected_m4: Hash,
    ) -> Result<reviewed_network::PublicTargets, NativeRefusal> {
        if self.m4_seal != selected_m4 {
            return Err(REFUSAL);
        }
        self.public_targets()
    }

    pub(super) fn stock_boot_inputs(&self) -> Result<StockBootInputs<'_>, NativeRefusal> {
        self.recipe.recheck()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        self.stock.protected(self.token.account.0, deadline)?;
        StockBootInputs::hold(
            &self.stock,
            self.stock_inventory,
            self.recipe.firmware[0].verified_content.ok_or(REFUSAL)?,
            deadline,
        )
    }

    pub(super) fn public_targets(&self) -> Result<reviewed_network::PublicTargets, NativeRefusal> {
        Ok(self.network_profile()?.0)
    }

    pub(super) fn fixture_plan(
        &self,
    ) -> Result<Option<(Hash, arx_guest::fixture_probe::Plan)>, NativeRefusal> {
        if self.seal_profile != Some(SealProfile::OpenMinimal) {
            return Ok(None);
        }
        let profile = &self.fixture[1];
        recheck_file(profile)?;
        let bytes = held_bytes(profile, MAX_ENROLLMENT_BYTES)?;
        Ok(Some((
            digest(&bytes),
            reviewed_network::fixture_plan(&bytes)?,
        )))
    }

    fn network_profile(
        &self,
    ) -> Result<(reviewed_network::PublicTargets, Option<OpenTopology>), NativeRefusal> {
        let profile = &self.fixture[1];
        recheck_file(profile)?;
        reviewed_network::profile(
            &held_bytes(profile, MAX_ENROLLMENT_BYTES)?,
            &self.parsed_policy,
        )
    }

    pub(super) fn receiver_enrollment(
        &self,
    ) -> Result<super::docker_trial::witness::ReceiverEnrollment, NativeRefusal> {
        use super::docker_trial::witness::{MAX_INVENTORY_BYTES, ReceiverEnrollment};

        let [image, network, probe] = &self.fixture;
        recheck_file(&self.receiver_inventory)?;
        let bytes = held_bytes(&self.receiver_inventory, MAX_INVENTORY_BYTES)?;
        let inputs = [measured(image)?, measured(network)?, measured(probe)?];
        let (public, open) = self.network_profile()?;
        match (self.seal_profile, open) {
            (Some(SealProfile::OpenMinimal), Some(open)) => {
                let topology = held_bytes(&self.topology, MAX_METADATA)?;
                let addresses =
                    route_watch::enrolled_host_addresses(&topology, &self.parsed_policy)?;
                ReceiverEnrollment::open_minimal_manifest(
                    &bytes,
                    inputs,
                    &self.parsed_policy,
                    &open,
                    public.sockets(),
                    &addresses,
                )
            }
            (None, Some(open)) => {
                ReceiverEnrollment::open_manifest(&bytes, inputs, &self.parsed_policy, &open)
            }
            (None, None) => ReceiverEnrollment::from_manifest(&bytes, inputs),
            (Some(_), None) => Err(NativeRefusal::NetworkFenceUnverified),
        }
    }

    pub(super) fn arm_route_watch(&self) -> Result<route_watch::RouteWatch, NativeRefusal> {
        route_watch::RouteWatch::arm(&self.parsed_policy, self.network_profile()?.1)
    }

    /// Arm notifications before the first observation. The returned watch
    /// belongs to the same observation and remains closed after drift.
    pub(super) fn measure_live(
        &self,
        public_targets: &[std::net::Ipv4Addr],
    ) -> Result<(DockerDependencies, route_watch::RouteWatch), NativeRefusal> {
        let watch = self.arm_route_watch()?;
        let (route, topology) = watch.observe(&self.parsed_policy, public_targets)?;
        let dependencies = self.measure(&route, topology)?;
        if watch.observe(&self.parsed_policy, public_targets)? != (route, topology) {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        watch.require_current()?;
        Ok((dependencies, watch))
    }

    /// Recheck independent inputs before selecting or writing evidence. The
    /// caller supplies the current route and full topology measurement.
    pub(super) fn measure(
        &self,
        route: &RouteObservation,
        live_topology: Hash,
    ) -> Result<DockerDependencies, NativeRefusal> {
        self.recipe.recheck()?;
        self.parsed_policy.verify_route(Some(route))?;
        let topology = measured(&self.topology)?;
        if live_topology != topology {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        self.scope.validate_live()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        self.stock.protected(self.token.account.0, deadline)?;
        self.patched
            .bundle
            .protected(self.token.account.0, deadline)?;
        let review = self.patched.review;
        let [daemon, qualifier] = &self.release;
        let [code, vars] = &self.recipe.firmware;
        Ok(DockerDependencies {
            aggregate_backing_cap_bytes: self.scope.aggregate_backing_cap_bytes,
            test_seal: self.m4_seal,
            supervisor_image: measured(daemon)?,
            qualifier_image: measured(qualifier)?,
            host: HostDependency {
                windows_build: platform()?,
                windows_revision: windows_revision()?,
                machine: machine_guid()?,
            },
            owner_logon: self.token.profile_key().map_err(|_| REFUSAL)?,
            production_store: projection("arx-docker-production-store-v1", self.scope.key)?,
            disposable_store: projection("arx-docker-disposable-store-v1", self.scope.key)?,
            profile: measured(&self.profile)?,
            installer: measured(&self.recipe.installer)?,
            guest: measured(&self.recipe.guest)?,
            firmware: projection(
                "arx-docker-recipe-firmware-v1",
                (measured(code)?, measured(vars)?),
            )?,
            stock_inventory: self.stock_inventory,
            network_fixture: self.receiver_enrollment()?.fixture(),
            signed_inputs: measured(&self.recipe.review.receipt_file)?,
            recipe: self.recipe.recipe,
            compose_protocol: arx_guest::compose::COMPOSE_PROTOCOL_VERSION,
            origin_profile: measured(&self.origin_profile)?,
            manifest: review.manifest.sha256,
            executable: review.qemu.sha256,
            receipt: review.receipt.sha256,
            loaded_artifacts: review.dependency_inventory(),
            policy: measured(&self.policy)?,
            topology,
        })
    }
}

fn measured(pin: &PathPin) -> Result<Hash, NativeRefusal> {
    recheck_file(pin)?;
    Ok(pin.verified_content.ok_or(REFUSAL)?.sha256)
}

fn projection(domain: &str, value: impl Serialize) -> Result<Hash, NativeRefusal> {
    serde_json::to_vec(&(domain, value))
        .map(|bytes| digest(&bytes))
        .map_err(|_| REFUSAL)
}

#[cfg(test)]
#[test]
fn static_compose_medium_holds_exact_bytes_and_refuses_substitution() {
    use std::fs::OpenOptions;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("compose.iso");
    let bytes = b"synthetic dependency medium";
    std::fs::write(&path, bytes).unwrap();
    let local = LocalPath::parse(path.to_str().unwrap()).unwrap();
    let expected = ArtifactPin {
        sha256: crate::vm::qualification_record::digest(bytes),
        size: bytes.len() as u64,
    };
    let pin = ComposeInstallerInputs::hold_medium(&local, expected).unwrap();
    assert!(OpenOptions::new().write(true).open(&path).is_err());
    drop(pin);
    let mut changed = *bytes;
    changed[0] ^= 1;
    std::fs::write(&path, changed).unwrap();
    assert!(ComposeInstallerInputs::hold_medium(&local, expected).is_err());
}

#[cfg(test)]
fn assert_signed_review_tamper_checks(
    paths: &SignedInputPaths<'_>,
    files: [&LocalPath; 7],
    pool: &IsoPoolManifest<'_>,
    closure: &Closure<'_>,
    packages: &[crate::vm::template::ubuntu_compose::PackagePin<'_>; 4],
    web: [u8; 32],
) {
    use std::fs;
    for file in files {
        let bytes = fs::read(file.as_str()).unwrap();
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        fs::write(file.as_str(), changed).unwrap();
        assert!(HeldReview::hold(paths, pool, closure, ExpectedIso::Official).is_err());
        fs::write(file.as_str(), bytes).unwrap();
    }
    let mut modified_versions = *packages;
    modified_versions[0].version = "1.2.3-1~noble";
    let wrong_version = Closure {
        packages: &modified_versions,
        ..*closure
    };
    let held = HeldReview::hold(paths, pool, &wrong_version, ExpectedIso::Official).unwrap();
    assert!(!OfflineVerifier::verify(&held, web, &wrong_version));
}

#[cfg(test)]
fn assert_held_review_locks_and_rejects_mismatches(
    held: &HeldReview,
    all_files: [&LocalPath; 7],
    closure: &Closure<'_>,
    packages: &[crate::vm::template::ubuntu_compose::PackagePin<'_>; 4],
    web: [u8; 32],
) {
    use std::fs::OpenOptions;
    let artifact = |bytes: &[u8]| ArtifactPin {
        size: bytes.len() as u64,
        sha256: digest(bytes),
    };
    assert!(OfflineVerifier::verify(held, web, closure));
    assert!(!OfflineVerifier::verify(held, [9; 32], closure));
    for file in all_files {
        assert!(OpenOptions::new().write(true).open(file.as_str()).is_err());
    }
    let wrong_medium = Closure {
        medium: artifact(b"an unreviewed medium inventory"),
        ..*closure
    };
    assert!(!OfflineVerifier::verify(held, web, &wrong_medium));
    let mut modified_packages = *packages;
    modified_packages[1].archive = artifact(b"different archive");
    let wrong_package = Closure {
        packages: &modified_packages,
        ..*closure
    };
    assert!(!OfflineVerifier::verify(held, web, &wrong_package));
}

#[cfg(test)]
#[test]
fn signed_input_review_binds_held_keyrings_indexes_base_and_package_inventory() {
    use crate::vm::template::{AssetPin, ubuntu_compose::PackagePin, ubuntu_web::PoolPackage};
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let path = |name: &str| local(temp.path().join(name).to_str().unwrap()).unwrap();
    let artifact = |bytes: &[u8]| ArtifactPin {
        size: bytes.len() as u64,
        sha256: digest(bytes),
    };
    let input = |name: &str, bytes: &[u8]| {
        let path = path(name);
        fs::write(path.as_str(), bytes).unwrap();
        (path, artifact(bytes))
    };
    let (docker_keyring, key) = input("docker-keyring", b"docker signing key");
    let (ubuntu_keyring, ubuntu_key) = input("ubuntu-keyring", b"ubuntu signing key");
    let (docker_metadata, docker_index) = input("docker-metadata", b"signed docker metadata");
    let (ubuntu_metadata, ubuntu_index) = input("ubuntu-metadata", b"signed ubuntu metadata");
    let (web_metadata, web_index) = input("web-metadata", b"signed web pool metadata");
    let (base_versions, versions) = input("base-versions", b"dpkg-query inventory");
    let pool = IsoPoolManifest {
        iso: AssetPin {
            length: 1,
            sha256: UbuntuRecipe::ISO_SHA256,
        },
        signed_metadata: web_index,
        packages: &[PoolPackage {
            name: "nginx",
            version: "1.0",
            relative_path: "pool/nginx.deb",
            artifact: artifact(b"nginx"),
        }],
    };
    let packages = [
        "containerd.io",
        "docker-ce",
        "docker-ce-cli",
        "docker-compose-plugin",
    ]
    .map(|name| PackagePin {
        name,
        version: "5:1.2.3-1~noble",
        archive: artifact(b"deb"),
    });
    let closure = Closure {
        docker_fingerprint: [11; 20],
        docker_signing_key: key,
        signed_docker_metadata: docker_index,
        signed_ubuntu_metadata: ubuntu_index,
        base_versions: versions,
        medium: artifact(b"a synthetic, reviewed dependency ISO"),
        packages: &packages,
    };
    let web = [8; 32];
    let reviewed = SignedInputReview {
        contract: 1,
        web_pool: pool.canonical_pin().unwrap().sha256,
        compose_closure: closure.receipt(web).unwrap().sha256,
        ubuntu_keyring_sha256: ubuntu_key.sha256,
        ubuntu_keyring_size: ubuntu_key.size,
    };
    let bytes = serde_json::to_vec(&reviewed).unwrap();
    let (receipt, pin) = input("review", &bytes);
    let paths = SignedInputPaths {
        receipt: EnrolledFile {
            path: &receipt,
            pin,
        },
        docker_keyring: &docker_keyring,
        ubuntu_keyring: &ubuntu_keyring,
        docker_metadata: &docker_metadata,
        ubuntu_metadata: &ubuntu_metadata,
        web_metadata: &web_metadata,
        base_versions: &base_versions,
    };
    let held = HeldReview::hold(&paths, &pool, &closure, ExpectedIso::Official).unwrap();
    let all_files = [
        &receipt,
        &docker_keyring,
        &ubuntu_keyring,
        &docker_metadata,
        &ubuntu_metadata,
        &web_metadata,
        &base_versions,
    ];
    assert_held_review_locks_and_rejects_mismatches(&held, all_files, &closure, &packages, web);
    drop(held);
    assert_signed_review_tamper_checks(&paths, all_files, &pool, &closure, &packages, web);
}

#[cfg(test)]
mod installer_tests;
