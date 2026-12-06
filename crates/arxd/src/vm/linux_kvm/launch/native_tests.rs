use super::*;
use crate::{
    service::application::tests::private_temp,
    vm::{
        paths::FileIdentity,
        runtime::FRESHNESS,
        template::linux_prepare::tests::{VIRTUAL, pin, qcow},
    },
};
use std::{path::PathBuf, time::Duration};

const IMAGE: &[u8] = b"fixture QEMU image";
const CODE: &[u8] = b"fixture read-only firmware";

pub(in crate::vm) struct RecipeFixture<'a> {
    root: &'a Path,
    owner: Owner,
    file_uid: u32,
    image: PathBuf,
    firmware: PathBuf,
    runtime_dir: PathBuf,
}

impl<'a> RecipeFixture<'a> {
    pub(in crate::vm) fn new(root: &'a Path) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let image = root.join("qemu-fixture");
        let firmware = root.join("firmware");
        let runtime_dir = root.join("run");
        fs::write(&image, IMAGE).unwrap();
        fs::write(&firmware, CODE).unwrap();
        fs::set_permissions(&image, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&firmware, fs::Permissions::from_mode(0o400)).unwrap();
        fs::create_dir(&runtime_dir).unwrap();
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let meta = root.metadata().unwrap();
        let owner = Owner {
            uid: meta.uid().max(1000),
            gid: meta.gid().max(1),
        };
        Self {
            root,
            owner,
            file_uid: meta.uid(),
            image,
            firmware,
            runtime_dir,
        }
    }

    pub(in crate::vm) fn prepare(&self, media: RecipeMedia<'_>) -> Result<PreparedTest> {
        let now = Instant::now();
        let kvm = KvmDeviceEvidence::fixture(self.owner, now);
        self.compose(media, Self::pins(), &kvm, || now)
    }

    fn pins() -> AssetPins {
        AssetPins {
            image: pin(IMAGE),
            code: pin(CODE),
        }
    }

    fn compose(
        &self,
        media: RecipeMedia<'_>,
        pins: AssetPins,
        kvm: &KvmDeviceEvidence,
        now: impl Fn() -> Instant,
    ) -> Result<PreparedTest> {
        let disk = media.slot.join("disk.qcow2");
        let vars = media.slot.join("vars.fd");
        let seed = media.slot.join("cidata.iso");
        let inputs = BootInputs {
            anchor: self.root,
            owner: self.owner,
            kvm,
            boot: TestBoot {
                image: self.image.to_str().unwrap(),
                code: self.firmware.to_str().unwrap(),
                vars: vars.to_str().unwrap(),
                disk: disk.to_str().unwrap(),
                golden: media.golden_path.to_str(),
                seed: seed.to_str().unwrap(),
                runtime_dir: self.runtime_dir.to_str().unwrap(),
                ram_mib: 512,
                vcpus: 1,
            },
            pins,
        };
        inputs.prepare_observing(
            VmPolicy::default(),
            media,
            &|path| self.inspect(path),
            &|uid| self.observed_uid(uid),
            now,
        )
    }

    fn inspect(&self, path: &str) -> Result<Option<DirectoryEntry>, LaunchError> {
        let Some(mut found) = super::inspect(path)? else {
            return Ok(None);
        };
        let path = Path::new(path);
        // The installation owns its ancestors. The disposable fixture may
        // sit under a shared temporary directory or run under root in CI.
        if path != self.root && self.root.starts_with(path) && found.directory {
            found.uid = 0;
            found.mode &= !0o022;
        } else {
            found.uid = self.observed_uid(found.uid);
        }
        Ok(Some(found))
    }

    fn observed_uid(&self, uid: u32) -> u32 {
        if uid == self.file_uid {
            self.owner.uid
        } else {
            uid
        }
    }
}

fn with_media(check: impl FnOnce(&mut RecipeFixture<'_>, RecipeMedia<'_>)) {
    use std::os::unix::fs::PermissionsExt;

    let temp = private_temp();
    let root = temp.path().canonicalize().unwrap();
    let mut fixture = RecipeFixture::new(&root);
    let slot = root.join("prepare-fixture");
    fs::create_dir(&slot).unwrap();
    let golden_path = root.join("golden.disk");
    let bytes = qcow(VIRTUAL, None);
    fs::write(&golden_path, &bytes).unwrap();
    fs::set_permissions(&golden_path, fs::Permissions::from_mode(0o400)).unwrap();
    let disk = slot.join("disk.qcow2");
    let vars = slot.join("vars.fd");
    let seed = slot.join("cidata.iso");
    fs::write(&disk, qcow(VIRTUAL, golden_path.to_str())).unwrap();
    fs::write(&vars, b"vars").unwrap();
    fs::write(&seed, b"seed").unwrap();
    let golden_meta = golden_path.metadata().unwrap();
    let files = BootFiles {
        root: File::open(&root).unwrap(),
        slot: File::open(&slot).unwrap(),
        disk: File::open(&disk).unwrap(),
        vars: File::open(&vars).unwrap(),
        seed: File::open(&seed).unwrap(),
    };
    check(
        &mut fixture,
        RecipeMedia {
            slot: &slot,
            files: &files,
            golden_path: &golden_path,
            golden: ArtifactEvidence {
                identity: FileIdentity {
                    volume: golden_meta.dev(),
                    file: u128::from(golden_meta.ino()).to_le_bytes(),
                },
                directory: u128::from(root.metadata().unwrap().ino()).to_le_bytes(),
                pin: pin(&bytes),
            },
            image_budget: VIRTUAL + 4,
        },
    );
}

#[test]
fn composes_recipe_with_pinned_assets_and_exact_opened_media() {
    with_media(|fixture, media| {
        let plan = fixture.prepare(media).unwrap();
        assert_eq!(plan.image, fixture.image.to_str().unwrap());
        assert!(plan.argv.windows(2).any(|pair| pair == ["-accel", "kvm"]));
        assert!(plan.argv.iter().any(|arg| arg == "-S"));
        assert!(plan.qmp_path().ends_with("/qmp.sock"));
        assert!(plan.guest_path().ends_with("/guest.sock"));

        assert_refusal(
            fixture.prepare(RecipeMedia {
                image_budget: media.image_budget - 1,
                ..media
            }),
            "retained image budget",
        );
        let mut wrong = media;
        wrong.golden.identity.file[0] ^= 1;
        assert_refusal(fixture.prepare(wrong), "golden descriptor changed");
        fs::write(
            media.slot.join("disk.qcow2"),
            qcow(VIRTUAL, Some("/foreign.disk")),
        )
        .unwrap();
        assert_refusal(fixture.prepare(media), "DiskHeader");
    });
}

#[test]
fn checks_kvm_owner_and_rechecks_freshness_after_file_validation() {
    with_media(|fixture, media| {
        let now = Instant::now();
        let stale = now + FRESHNESS + Duration::from_nanos(1);
        let kvm = KvmDeviceEvidence::fixture(fixture.owner, now);
        let mut other = fixture.owner;
        other.gid ^= 1;
        let mismatched = KvmDeviceEvidence::fixture(other, now);
        assert_refusal(
            fixture.compose(media, RecipeFixture::pins(), &mismatched, || now),
            "KVM owner changed",
        );
        assert_refusal(
            fixture.compose(media, RecipeFixture::pins(), &kvm, || stale),
            "KVM qualification refused",
        );
        let sampled = std::cell::Cell::new(false);
        assert_refusal(
            fixture.compose(media, RecipeFixture::pins(), &kvm, || {
                if sampled.replace(true) { stale } else { now }
            }),
            "KVM qualification refused",
        );
        assert!(sampled.get());
    });
}

#[test]
fn refuses_wrong_executable_and_firmware_pins() {
    with_media(|fixture, media| {
        // Exercise ownership translation even on hosts with an eligible UID.
        fixture.owner.uid = if fixture.file_uid == 1000 { 1001 } else { 1000 };
        let now = Instant::now();
        let kvm = KvmDeviceEvidence::fixture(fixture.owner, now);
        let mut pins = RecipeFixture::pins();
        pins.image.sha256[0] ^= 1;
        assert_refusal(
            fixture.compose(media, pins, &kvm, || now),
            "Linux TEST executable pin refused",
        );
        let mut pins = RecipeFixture::pins();
        pins.code.sha256[0] ^= 1;
        assert_refusal(
            fixture.compose(media, pins, &kvm, || now),
            "Linux TEST firmware pin refused",
        );
        fixture
            .compose(media, RecipeFixture::pins(), &kvm, || now)
            .unwrap();
    });
}

fn assert_refusal(result: Result<PreparedTest>, expected: &str) {
    match result {
        Ok(_) => panic!("expected {expected} refusal"),
        Err(error) => assert!(error.to_string().contains(expected), "{error}"),
    }
}

#[test]
fn requires_all_three_names_below_the_exact_preparation_slot() {
    let mut boot = super::super::tests::boot();
    let slot = Path::new("/srv/quota/prepare-01010101010101010101010101010101");
    let golden = Path::new(boot.golden.unwrap());
    boot.disk = "/srv/quota/prepare-01010101010101010101010101010101/disk.qcow2";
    boot.vars = "/srv/quota/prepare-01010101010101010101010101010101/vars.fd";
    boot.seed = "/srv/quota/prepare-01010101010101010101010101010101/cidata.iso";
    assert_eq!(check_media_paths(&boot, slot, golden), Ok(()));
    assert_eq!(
        check_media_paths(&boot, Path::new("/srv/quota"), golden),
        Err(LaunchError::Path)
    );
    boot.seed = boot.vars;
    assert_eq!(
        check_media_paths(&boot, slot, golden),
        Err(LaunchError::Path)
    );
}
