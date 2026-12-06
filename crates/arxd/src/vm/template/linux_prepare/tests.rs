use super::*;
use crate::vm::template::ubuntu::test_recipe_fixture;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

mod recovery;
use recovery::FixtureJournal;

const ID: Id = [0x42; 16];
pub(in crate::vm) const VIRTUAL: u64 = 16 * 1024 * 1024;
const FIRMWARE: &[u8] = b"pinned OVMF variables";
const GOLDEN: &str = "golden.qcow2";
const TEMPLATE: &str = "OVMF_VARS.fd";

pub(in crate::vm) struct Fixture {
    _temp: TempDir,
    assets: PathBuf,
    slots: PathBuf,
    journal: FixtureJournal,
    golden: ArtifactPin,
    vars: ArtifactPin,
}

impl Fixture {
    pub(in crate::vm) fn new() -> Self {
        let temp = crate::service::application::tests::private_temp();
        #[cfg(unix)]
        let root = temp.path().canonicalize().unwrap();
        #[cfg(windows)]
        let root = temp.path();
        let assets = root.join("assets");
        let slots = root.join("test-slots");
        fs::create_dir(&assets).unwrap();
        fs::create_dir(&slots).unwrap();
        let claims = root.join("claims");
        fs::create_dir(&claims).unwrap();
        let journal = FixtureJournal::new(claims);
        let golden = write_readonly(&assets.join(GOLDEN), &qcow(VIRTUAL, None));
        let vars = write_readonly(&assets.join(TEMPLATE), FIRMWARE);
        Self {
            _temp: temp,
            assets,
            slots,
            journal,
            golden,
            vars,
        }
    }

    fn slot(&self) -> TestSlot<'_> {
        self.slot_for(ID)
    }

    fn slot_for(&self, generation: Id) -> TestSlot<'_> {
        TestSlot::create(&self.slots, key(generation), &self.journal).unwrap()
    }

    fn asset<'a>(&'a self, relative: &'a str, pin: Option<ArtifactPin>) -> PinnedAsset<'a> {
        PinnedAsset {
            root: &self.assets,
            relative: Path::new(relative),
            pin,
        }
    }

    pub(in crate::vm) fn golden_asset(&self) -> PinnedAsset<'_> {
        self.asset(GOLDEN, Some(self.golden))
    }

    pub(in crate::vm) fn vars_asset(&self) -> PinnedAsset<'_> {
        self.asset(TEMPLATE, Some(self.vars))
    }
}

fn key(generation: Id) -> PreparationKey {
    use crate::vm::{OperationRef, Receipt, Status};
    PreparationKey::from_reservation(
        OperationRef {
            id: [0x22; 16],
            receipt: Receipt {
                activity_id: 14,
                status: Status::Pending,
            },
        },
        generation,
    )
}

pub(in crate::vm) fn limits() -> CloneLimits {
    CloneLimits {
        virtual_bytes: VIRTUAL,
        golden_bytes: CLUSTER as u64,
        clone_budget: 1024 * 1024,
    }
}

pub(in crate::vm) fn pin(bytes: &[u8]) -> ArtifactPin {
    ArtifactPin {
        size: bytes.len() as u64,
        sha256: Sha256::digest(bytes).into(),
    }
}

fn write_readonly(path: &Path, bytes: &[u8]) -> ArtifactPin {
    fs::write(path, bytes).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).unwrap();
    pin(bytes)
}

pub(in crate::vm) fn qcow(size: u64, backing: Option<&str>) -> Vec<u8> {
    let mut bytes = vec![0; CLUSTER];
    bytes[..4].copy_from_slice(b"QFI\xfb");
    bytes[4..8].copy_from_slice(&3_u32.to_be_bytes());
    bytes[20..24].copy_from_slice(&16_u32.to_be_bytes());
    bytes[24..32].copy_from_slice(&size.to_be_bytes());
    bytes[96..100].copy_from_slice(&4_u32.to_be_bytes());
    bytes[100..104].copy_from_slice(&112_u32.to_be_bytes());
    if let Some(backing) = backing {
        bytes[8..16].copy_from_slice(&136_u64.to_be_bytes());
        bytes[16..20].copy_from_slice(&u32::try_from(backing.len()).unwrap().to_be_bytes());
        bytes[112..116].copy_from_slice(&0xe279_2aca_u32.to_be_bytes());
        bytes[116..120].copy_from_slice(&5_u32.to_be_bytes());
        bytes[120..125].copy_from_slice(b"qcow2");
        bytes[136..][..backing.len()].copy_from_slice(backing.as_bytes());
    }
    bytes
}

pub(in crate::vm) fn write_overlay(plan: &QemuImgCreate) -> io::Result<()> {
    let argv = plan.args();
    assert_eq!(fs::metadata(&argv[9])?.len(), 0);
    fs::write(&argv[9], qcow(VIRTUAL, Some(&argv[8])))
}

pub(in crate::vm) fn stage_fixture_seed(slot: &TestSlot<'_>) -> PreparedArtifact {
    let (recipe, guest) = test_recipe_fixture();
    let seed = recipe.render_test_seed(slot.key.generation, guest).unwrap();
    slot.stage_seed_bytes(&seed, pin(&seed)).unwrap()
}

fn reject_run(_: &QemuImgCreate) -> io::Result<()> {
    panic!("invalid preparation must refuse before calling qemu-img");
}

#[test]
fn nocloud_cidata_has_a_stable_pin_and_is_written_only_after_verification() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let (recipe, guest) = test_recipe_fixture();
    assert!(matches!(
        slot.stage_seed(&recipe, UbuntuAssets::default(), guest, pin(b"unused")),
        Err(PrepareError::Seed(RecipeError::Unqualified))
    ));
    assert!(!slot.path.join(SEED).exists());

    // The offline fixture uses the real embedded recipe and ISO writer. The production
    // path above additionally requires the genuine Ubuntu ISO and host asset pins.
    let seed = recipe.render_test_seed(ID, guest).unwrap();
    assert_eq!(seed, recipe.render_test_seed(ID, guest).unwrap());
    assert_ne!(seed, recipe.render_test_seed([0x43; 16], guest).unwrap());
    assert_eq!(&seed[16 * 2048 + 1..16 * 2048 + 6], b"CD001");
    assert_eq!(&seed[16 * 2048 + 40..16 * 2048 + 46], b"CIDATA");
    let [.., meta, config] = super::super::ubuntu_web::cidata_files(&seed).unwrap();
    assert!(str::from_utf8(meta).unwrap().contains(&hex::encode(ID)));
    assert!(
        str::from_utf8(config)
            .unwrap()
            .contains("60-arxcovo-test.yaml")
    );

    let expected = pin(&seed);
    let mut wrong = expected;
    wrong.sha256[0] ^= 1;
    assert!(matches!(
        slot.stage_seed_bytes(&seed, wrong),
        Err(PrepareError::PinMismatch)
    ));
    assert!(!slot.path.join(SEED).exists());
    let staged = slot.stage_seed_bytes(&seed, expected).unwrap();
    assert_eq!(staged.pin, expected);
    assert_eq!(fs::read(&staged.path).unwrap(), seed);
    assert!(fs::metadata(&staged.path).unwrap().permissions().readonly());
    assert!(matches!(
        slot.stage_seed_bytes(&seed, expected),
        Err(PrepareError::Occupied)
    ));
}

#[test]
fn linked_overlay_uses_exact_argv_and_copies_writable_verified_vars() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let backing = fixture.assets.join(GOLDEN);
    let target = slot.path.join(DISK);
    let prepared = slot
        .prepare_clone(
            fixture.golden_asset(),
            fixture.vars_asset(),
            limits(),
            |plan| {
                assert_eq!(
                    plan.args(),
                    [
                        "create",
                        "-f",
                        "qcow2",
                        "-o",
                        "compat=1.1,cluster_size=65536,lazy_refcounts=off",
                        "-F",
                        "qcow2",
                        "-b",
                        backing.to_str().unwrap(),
                        target.to_str().unwrap(),
                        "16777216",
                    ]
                );
                assert_eq!(fs::metadata(&target)?.len(), 0);
                fs::write(&target, qcow(VIRTUAL, backing.to_str()))
            },
        )
        .unwrap();
    assert_eq!(prepared.virtual_bytes, VIRTUAL);
    assert_eq!(prepared.backing.path, backing);
    assert_eq!(prepared.backing.pin, fixture.golden);
    assert_eq!(prepared.disk.path, target);
    assert_eq!(prepared.disk.pin, pin(&qcow(VIRTUAL, backing.to_str())));
    assert_eq!(prepared.vars.pin, fixture.vars);
    assert_eq!(pin(&fs::read(&prepared.vars.path).unwrap()), fixture.vars);
    assert!(
        !fs::metadata(&prepared.vars.path)
            .unwrap()
            .permissions()
            .readonly()
    );
    fs::write(&prepared.vars.path, b"updated by this VM only").unwrap();
    assert_eq!(fs::read(fixture.assets.join(TEMPLATE)).unwrap(), FIRMWARE);
    assert_eq!(pin(&fs::read(backing).unwrap()), fixture.golden);
}

#[test]
fn golden_pin_path_format_and_virtual_bound_are_required_before_the_helper() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let vars = fixture.vars_asset();
    assert!(matches!(
        slot.prepare_clone(fixture.asset(GOLDEN, None), vars, limits(), reject_run),
        Err(PrepareError::MissingPin)
    ));
    let mut wrong = fixture.golden;
    wrong.sha256[0] ^= 1;
    assert!(matches!(
        slot.prepare_clone(
            fixture.asset(GOLDEN, Some(wrong)),
            vars,
            limits(),
            reject_run
        ),
        Err(PrepareError::PinMismatch)
    ));
    for path in [
        "../assets/golden.qcow2",
        "folder/../golden.qcow2",
        "folder/./golden.qcow2",
        "golden\n.qcow2",
        "file:golden.qcow2",
    ] {
        assert!(
            matches!(
                slot.prepare_clone(
                    fixture.asset(path, Some(fixture.golden)),
                    vars,
                    limits(),
                    reject_run
                ),
                Err(PrepareError::Path)
            ),
            "accepted {path:?}"
        );
    }
    let mut constrained = limits();
    constrained.virtual_bytes -= 1;
    assert!(matches!(
        slot.prepare_clone(fixture.golden_asset(), vars, constrained, reject_run),
        Err(PrepareError::Bounds)
    ));
    constrained = limits();
    constrained.golden_bytes -= 1;
    assert!(matches!(
        slot.prepare_clone(fixture.golden_asset(), vars, constrained, reject_run),
        Err(PrepareError::Bounds)
    ));

    fs::write(fixture.assets.join("writable.qcow2"), qcow(VIRTUAL, None)).unwrap();
    fs::create_dir(fixture.assets.join("directory.qcow2")).unwrap();
    for name in ["writable.qcow2", "directory.qcow2"] {
        assert!(matches!(
            slot.prepare_clone(
                fixture.asset(name, Some(fixture.golden)),
                vars,
                limits(),
                reject_run
            ),
            Err(PrepareError::Path)
        ));
    }
    for (name, mut image) in [
        ("backed.qcow2", qcow(VIRTUAL, Some("../foreign.qcow2"))),
        ("external.qcow2", qcow(VIRTUAL, None)),
    ] {
        if name == "external.qcow2" {
            image[72..80].copy_from_slice(&4_u64.to_be_bytes());
        }
        let pin = write_readonly(&fixture.assets.join(name), &image);
        assert!(matches!(
            slot.prepare_clone(fixture.asset(name, Some(pin)), vars, limits(), reject_run),
            Err(PrepareError::Image)
        ));
    }
    assert!(fs::read_dir(slot.path).unwrap().next().is_none());
}

#[test]
fn firmware_vars_mismatch_and_disk_budget_refuse_before_any_write() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let mut wrong = fixture.vars;
    wrong.sha256[31] ^= 1;
    assert!(matches!(
        slot.prepare_clone(
            fixture.golden_asset(),
            fixture.asset(TEMPLATE, Some(wrong)),
            limits(),
            reject_run
        ),
        Err(PrepareError::PinMismatch)
    ));
    let mut constrained = limits();
    constrained.clone_budget = CLUSTER as u64 + fixture.vars.size - 1;
    assert!(matches!(
        slot.prepare_clone(
            fixture.golden_asset(),
            fixture.vars_asset(),
            constrained,
            reject_run
        ),
        Err(PrepareError::Bounds)
    ));
    assert!(fs::read_dir(slot.path).unwrap().next().is_none());
}

#[test]
fn helper_output_must_match_the_exact_backing_and_virtual_size() {
    let fixture = Fixture::new();
    let backing = fixture.assets.join(GOLDEN);
    let actual_backing = backing.to_str().unwrap();
    let scenarios = [
        (VIRTUAL, Some("../foreign.qcow2")),
        (VIRTUAL, None),
        (VIRTUAL + 512, Some(actual_backing)),
    ];
    for (index, (size, name)) in scenarios.into_iter().enumerate() {
        let id = [u8::try_from(index).unwrap(); 16];
        let slot = fixture.slot_for(id);
        assert!(matches!(
            slot.prepare_clone(
                fixture.golden_asset(),
                fixture.vars_asset(),
                limits(),
                |_| { fs::write(slot.path.join(DISK), qcow(size, name)) }
            ),
            Err(PrepareError::Image)
        ));
    }
}

#[test]
fn output_lengths_are_checked_after_the_helper_exits() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let mut constrained = limits();
    constrained.clone_budget = CLUSTER as u64 + fixture.vars.size;
    assert!(matches!(
        slot.prepare_clone(
            fixture.golden_asset(),
            fixture.vars_asset(),
            constrained,
            |_| {
                let disk = File::options().write(true).open(slot.path.join(DISK))?;
                disk.set_len(CLUSTER as u64 + 1)
            }
        ),
        Err(PrepareError::Bounds)
    ));
}

#[test]
fn a_preexisting_overlay_is_preserved_without_creating_vars() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let disk = slot.path.join(DISK);
    fs::write(&disk, b"foreign overlay").unwrap();
    assert!(matches!(
        slot.prepare_clone(
            fixture.golden_asset(),
            fixture.vars_asset(),
            limits(),
            reject_run
        ),
        Err(PrepareError::Occupied)
    ));
    assert!(!slot.path.join(VARS).exists());
    assert_eq!(fs::read(disk).unwrap(), b"foreign overlay");
}

#[cfg(unix)]
#[test]
fn symlink_assets_are_refused() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let slot = fixture.slot();
    let golden = fixture.assets.join(GOLDEN);
    symlink(&golden, fixture.assets.join("link.qcow2")).unwrap();
    symlink(&fixture.assets, fixture.assets.join("linked-parent")).unwrap();
    for relative in ["link.qcow2", "linked-parent/golden.qcow2"] {
        assert!(matches!(
            slot.prepare_clone(
                fixture.asset(relative, Some(fixture.golden)),
                fixture.vars_asset(),
                limits(),
                reject_run
            ),
            Err(PrepareError::Path)
        ));
    }
    assert_eq!(pin(&fs::read(golden).unwrap()), fixture.golden);
}

#[test]
fn hard_linked_source_assets_are_refused_before_helper_or_output() {
    for name in [GOLDEN, TEMPLATE] {
        let fixture = Fixture::new();
        let slot = fixture.slot();
        let source = fixture.assets.join(name);
        let alias = fixture.assets.join("other-name");
        let original = fs::read(&source).unwrap();
        fs::hard_link(&source, &alias).unwrap();
        assert!(matches!(
            slot.prepare_clone(
                fixture.golden_asset(),
                fixture.vars_asset(),
                limits(),
                reject_run
            ),
            Err(PrepareError::Path)
        ));
        assert_eq!(fs::read(alias).unwrap(), original);
        assert_eq!(fs::read_dir(&slot.path).unwrap().count(), 0);
    }
}

#[test]
fn helper_cannot_replace_the_claimed_output_file() {
    let fixture = Fixture::new();
    let slot = fixture.slot();
    let replaced = slot.path.join(DISK);
    let bytes = qcow(VIRTUAL, fixture.assets.join(GOLDEN).to_str());
    assert!(matches!(
        slot.prepare_clone(
            fixture.golden_asset(),
            fixture.vars_asset(),
            limits(),
            |_| {
                fs::rename(&replaced, slot.path.join("retained.qcow2"))?;
                fs::write(&replaced, bytes)
            }
        ),
        Err(PrepareError::Path)
    ));
}

#[test]
fn helper_exit_rejects_golden_drift_and_corruption_of_copied_vars() {
    for corrupt_golden in [true, false] {
        let fixture = Fixture::new();
        let slot = fixture.slot();
        let backing = fixture.assets.join(GOLDEN);
        let path = slot.path.join(DISK);
        assert!(matches!(
            slot.prepare_clone(
                fixture.golden_asset(),
                fixture.vars_asset(),
                limits(),
                |_| {
                    fs::write(path, qcow(VIRTUAL, backing.to_str()))?;
                    if corrupt_golden {
                        let mut changed = qcow(VIRTUAL, None);
                        changed[CLUSTER - 1] ^= 1;
                        overwrite_readonly(&backing, &changed)?;
                    } else {
                        let mut changed = FIRMWARE.to_vec();
                        changed[0] ^= 1;
                        fs::write(slot.path.join(VARS), changed)?;
                    }
                    Ok(())
                },
            ),
            Err(PrepareError::PinMismatch)
        ));
        assert_eq!(fs::read(fixture.assets.join(TEMPLATE)).unwrap(), FIRMWARE);
    }
}

fn overwrite_readonly(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let readonly = fs::metadata(path)?.permissions();
    let mut writable = readonly.clone();
    #[cfg(windows)]
    #[allow(
        clippy::permissions_set_readonly_false,
        reason = "Windows clears only the read-only attribute"
    )]
    writable.set_readonly(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        writable.set_mode(writable.mode() | 0o200);
    }
    fs::set_permissions(path, writable)?;
    fs::write(path, bytes)?;
    fs::set_permissions(path, readonly)
}
