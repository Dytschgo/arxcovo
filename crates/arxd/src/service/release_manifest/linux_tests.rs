//! Real-filesystem release verifier tests. They run unprivileged: the staged
//! tree is owned by the test user, which is passed as the expected owner.
use super::*;
use crate::service::release_manifest::{COMPILED_B1_SHA256, COMPILED_LOOKUP_SHA256, LIBEXEC};
use std::{
    fs::{self as stdfs, Permissions},
    io::Write as _,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
};
use tempfile::TempDir;

const PARTS: [&str; 4] = ["usr", "local", "libexec", "arxcovo"];
const LIBEXEC_TEST: &str = "usr/local/libexec/arxcovo";

struct Stage {
    dir: TempDir,
    root: String,
    owner: ExpectedOwner,
}

fn sha(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}

fn content(binary: Binary) -> Vec<u8> {
    format!("\x7fELF staged {} image\n", binary.name()).into_bytes()
}

fn chmod(path: &Path, mode: u32) {
    stdfs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

impl Stage {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap().to_owned();
        let meta = stdfs::metadata(dir.path()).unwrap();
        let owner = ExpectedOwner {
            uid: meta.uid(),
            gid: meta.gid(),
        };
        assert_eq!(meta.mode() & 0o022, 0, "tempdir must not be group writable");
        let mut path = dir.path().to_path_buf();
        for part in PARTS {
            path.push(part);
            stdfs::create_dir(&path).unwrap();
            chmod(&path, 0o755);
        }
        let stage = Self { dir, root, owner };
        for binary in Binary::ALL {
            stage.write_binary(binary, &content(binary));
        }
        stage.write_manifest(Stage::manifest().render().as_bytes());
        stage
    }

    fn libexec(&self) -> PathBuf {
        self.dir.path().join(LIBEXEC_TEST)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.libexec().join(name)
    }

    fn write_binary(&self, binary: Binary, bytes: &[u8]) {
        let path = self.path(binary.name());
        stdfs::write(&path, bytes).unwrap();
        chmod(&path, 0o755);
    }

    fn write_manifest(&self, bytes: &[u8]) {
        let path = self.path(MANIFEST_NAME);
        stdfs::write(&path, bytes).unwrap();
        chmod(&path, 0o644);
    }

    fn manifest() -> Manifest {
        let [b1, lookup, arxd] = Binary::ALL.map(|binary| sha(&content(binary)));
        Manifest { b1, lookup, arxd }
    }

    fn pins() -> Pins {
        let manifest = Self::manifest();
        Pins {
            b1: Some(manifest.b1),
            lookup: Some(manifest.lookup),
        }
    }

    fn layout(&self) -> ReleaseLayout<'_> {
        ReleaseLayout::for_test(&self.root, LIBEXEC_TEST, self.owner)
    }

    fn verify(&self) -> Result<Verified, ReleaseError> {
        verify(Self::pins(), &self.layout(), None)
    }

    fn verify_with(&self, pins: Pins) -> Result<Verified, ReleaseError> {
        verify(pins, &self.layout(), None)
    }

    fn verify_running(&self, binary: Binary, image: &Path) -> Result<Verified, ReleaseError> {
        let image = image.to_str().unwrap();
        verify(
            Self::pins(),
            &self.layout(),
            Some(Running { binary, image }),
        )
    }

    fn directory(&self) -> File {
        File::open(self.libexec()).unwrap()
    }
}

const B1: Object = Object::Binary(Binary::B1);
const LOOKUP: Object = Object::Binary(Binary::Lookup);
const ARXD: Object = Object::Binary(Binary::Arxd);

#[test]
fn release_manifest_installed_layout_is_the_fixed_libexec() {
    assert_eq!(format!("/{LIBEXEC_RELATIVE}"), LIBEXEC);
    assert_eq!(LIBEXEC_TEST, LIBEXEC_RELATIVE);
    assert_eq!(ReleaseLayout::INSTALLED.root, "/");
    assert_eq!(ReleaseLayout::INSTALLED.libexec, LIBEXEC_RELATIVE);
    assert_eq!(
        ReleaseLayout::INSTALLED.owner,
        ExpectedOwner { uid: 0, gid: 0 }
    );
}

#[test]
fn release_manifest_valid_staged_release_passes() {
    let stage = Stage::new();
    let manifest_bytes = stdfs::read(stage.path(MANIFEST_NAME)).unwrap();
    assert_eq!(
        stage.verify(),
        Ok(Verified {
            manifest: Stage::manifest(),
            release: sha(&manifest_bytes),
        })
    );
}

#[test]
fn release_manifest_unpinned_build_refuses_before_any_filesystem_access() {
    let stage = Stage::new();
    let digest = Some([1_u8; 32]);
    for (b1, lookup) in [(None, None), (None, digest), (digest, None)] {
        assert_eq!(
            stage.verify_with(Pins { b1, lookup }),
            Err(ReleaseError::UnpinnedReleaseBuild)
        );
    }
    // A missing tree is never opened: the pin check comes first.
    let missing = ReleaseLayout::for_test("/nonexistent/arxcovo", LIBEXEC_TEST, stage.owner);
    assert_eq!(
        verify(
            Pins {
                b1: None,
                lookup: digest
            },
            &missing,
            None
        ),
        Err(ReleaseError::UnpinnedReleaseBuild)
    );
    assert_eq!(
        verify(Stage::pins(), &missing, None),
        Err(ReleaseError::Unreadable(Object::Ancestor))
    );
}

#[test]
fn release_manifest_production_entry_points_refuse_development_builds() {
    if COMPILED_B1_SHA256.is_none() || COMPILED_LOOKUP_SHA256.is_none() {
        for result in [verify_release(), verify_running_arxd(), verify_for_lookup()] {
            assert_eq!(result, Err(ReleaseError::UnpinnedReleaseBuild));
        }
    }
}

#[test]
fn release_manifest_compiled_digest_mismatch_refuses() {
    let stage = Stage::new();
    let other = Some(sha(b"another image"));
    let pins = Stage::pins();
    assert_eq!(
        stage.verify_with(Pins { b1: other, ..pins }),
        Err(ReleaseError::CompiledMismatch(Binary::B1))
    );
    assert_eq!(
        stage.verify_with(Pins {
            lookup: other,
            ..pins
        }),
        Err(ReleaseError::CompiledMismatch(Binary::Lookup))
    );
}

#[test]
fn release_manifest_binary_differing_from_its_manifest_line_refuses() {
    for binary in Binary::ALL {
        let stage = Stage::new();
        let replaced = b"\x7fELF a different build\n";
        stage.write_binary(binary, replaced);
        // The compiled pin follows the new bytes, so only the manifest differs.
        let mut pins = Stage::pins();
        match binary {
            Binary::B1 => pins.b1 = Some(sha(replaced)),
            Binary::Lookup => pins.lookup = Some(sha(replaced)),
            Binary::Arxd => {}
        }
        assert_eq!(
            stage.verify_with(pins),
            Err(ReleaseError::ManifestMismatch(binary)),
            "{binary:?}"
        );
    }
}

#[test]
fn release_manifest_manifest_that_disagrees_with_compiled_pins_refuses() {
    let stage = Stage::new();
    let forged = sha(b"forged b1");
    let mut manifest = Stage::manifest();
    manifest.b1 = forged;
    stage.write_manifest(manifest.render().as_bytes());
    // Matching the forged manifest is not enough: the compiled pin decides.
    assert_eq!(
        stage.verify_with(Pins {
            b1: Some(forged),
            ..Stage::pins()
        }),
        Err(ReleaseError::CompiledMismatch(Binary::B1))
    );
    assert_eq!(
        stage.verify(),
        Err(ReleaseError::ManifestMismatch(Binary::B1))
    );
}

#[test]
fn release_manifest_malformed_or_oversized_manifest_on_disk_refuses() {
    let stage = Stage::new();
    let valid = Stage::manifest().render();
    stage.write_manifest(valid.replace('\n', "\r\n").as_bytes());
    assert_eq!(stage.verify(), Err(ReleaseError::MalformedManifest));
    let two: String = valid.split_inclusive('\n').take(2).collect();
    stage.write_manifest(two.as_bytes());
    assert_eq!(stage.verify(), Err(ReleaseError::MalformedManifest));
    let mut oversized = valid.into_bytes();
    oversized.resize(MANIFEST_MAX + 1, b'\n');
    stage.write_manifest(&oversized);
    assert_eq!(
        stage.verify(),
        Err(ReleaseError::Untrusted(Object::Manifest))
    );
}

#[test]
fn release_manifest_symlinked_manifest_binary_or_directory_refuses() {
    let stage = Stage::new();
    let outside = stage.dir.path().join("outside");
    stdfs::copy(stage.path(MANIFEST_NAME), &outside).unwrap();
    chmod(&outside, 0o644);
    stdfs::remove_file(stage.path(MANIFEST_NAME)).unwrap();
    symlink(&outside, stage.path(MANIFEST_NAME)).unwrap();
    assert_eq!(
        stage.verify(),
        Err(ReleaseError::Untrusted(Object::Manifest))
    );

    let stage = Stage::new();
    let outside = stage.dir.path().join("arxd");
    stdfs::copy(stage.path("arxd"), &outside).unwrap();
    chmod(&outside, 0o755);
    stdfs::remove_file(stage.path("arxd")).unwrap();
    symlink(&outside, stage.path("arxd")).unwrap();
    assert_eq!(stage.verify(), Err(ReleaseError::Untrusted(ARXD)));

    let stage = Stage::new();
    let local = stage.dir.path().join("usr/local");
    stdfs::rename(local.join("libexec"), local.join("real")).unwrap();
    symlink("real", local.join("libexec")).unwrap();
    assert_eq!(
        stage.verify(),
        Err(ReleaseError::Untrusted(Object::Ancestor))
    );
}

#[test]
fn release_manifest_multiply_linked_file_refuses() {
    let stage = Stage::new();
    let link = stage.dir.path().join("arxd.link");
    stdfs::hard_link(stage.path("arxd"), &link).unwrap();
    assert_eq!(stage.verify(), Err(ReleaseError::Untrusted(ARXD)));
    stdfs::remove_file(&link).unwrap();
    assert!(stage.verify().is_ok());

    stdfs::hard_link(stage.path(MANIFEST_NAME), &link).unwrap();
    assert_eq!(
        stage.verify(),
        Err(ReleaseError::Untrusted(Object::Manifest))
    );
}

#[test]
fn release_manifest_wrong_manifest_mode_refuses() {
    for mode in [0o664, 0o646, 0o600, 0o640, 0o444, 0o755, 0o4644] {
        let stage = Stage::new();
        chmod(&stage.path(MANIFEST_NAME), mode);
        assert_eq!(
            stage.verify(),
            Err(ReleaseError::Untrusted(Object::Manifest)),
            "{mode:o}"
        );
    }
}

#[test]
fn release_manifest_writable_or_nonexecutable_binary_refuses() {
    for (binary, object) in [
        (Binary::B1, B1),
        (Binary::Lookup, LOOKUP),
        (Binary::Arxd, ARXD),
    ] {
        for mode in [0o775, 0o757, 0o777, 0o644, 0o4755, 0o2755] {
            let stage = Stage::new();
            chmod(&stage.path(binary.name()), mode);
            assert_eq!(
                stage.verify(),
                Err(ReleaseError::Untrusted(object)),
                "{binary:?} {mode:o}"
            );
        }
    }
    // Read-only and owner-only executable modes are accepted.
    for mode in [0o555, 0o500, 0o700] {
        let stage = Stage::new();
        chmod(&stage.path("arxd"), mode);
        assert!(stage.verify().is_ok(), "{mode:o}");
    }
}

#[test]
fn release_manifest_writable_directory_refuses() {
    for depth in 0..=PARTS.len() {
        for mode in [0o775, 0o757, 0o777, 0o1777] {
            let stage = Stage::new();
            let path = PARTS[..depth]
                .iter()
                .fold(stage.dir.path().to_path_buf(), |path, part| path.join(part));
            let before = stdfs::metadata(&path).unwrap().mode() & 0o7777;
            chmod(&path, mode);
            assert_eq!(
                stage.verify(),
                Err(ReleaseError::Untrusted(Object::Ancestor)),
                "depth {depth} {mode:o}"
            );
            chmod(&path, before);
        }
    }
}

#[test]
fn release_manifest_unexpected_owner_refuses() {
    let stage = Stage::new();
    for owner in [
        ExpectedOwner {
            uid: stage.owner.uid.wrapping_add(1),
            gid: stage.owner.gid,
        },
        ExpectedOwner {
            uid: stage.owner.uid,
            gid: stage.owner.gid.wrapping_add(1),
        },
    ] {
        let layout = ReleaseLayout::for_test(&stage.root, LIBEXEC_TEST, owner);
        assert_eq!(
            verify(Stage::pins(), &layout, None),
            Err(ReleaseError::Untrusted(Object::Ancestor))
        );
    }
    // The leaf owner is checked too, not only the ancestry.
    let directory = stage.directory();
    let other = ExpectedOwner {
        uid: stage.owner.uid.wrapping_add(1),
        gid: stage.owner.gid,
    };
    assert!(matches!(
        Held::open(&directory, "arxd", ARXD, other),
        Err(ReleaseError::Untrusted(ARXD))
    ));
    assert!(matches!(
        Held::open(&directory, MANIFEST_NAME, Object::Manifest, other),
        Err(ReleaseError::Untrusted(Object::Manifest))
    ));
}

#[test]
fn release_manifest_missing_or_nonregular_binary_refuses() {
    let stage = Stage::new();
    stdfs::remove_file(stage.path("arx-lookup")).unwrap();
    assert_eq!(stage.verify(), Err(ReleaseError::Unreadable(LOOKUP)));
    stdfs::create_dir(stage.path("arx-lookup")).unwrap();
    chmod(&stage.path("arx-lookup"), 0o755);
    assert_eq!(stage.verify(), Err(ReleaseError::Untrusted(LOOKUP)));

    let stage = Stage::new();
    stdfs::remove_file(stage.path(MANIFEST_NAME)).unwrap();
    assert_eq!(
        stage.verify(),
        Err(ReleaseError::Unreadable(Object::Manifest))
    );
}

#[test]
fn release_manifest_running_image_must_be_the_installed_binary() {
    let stage = Stage::new();
    assert!(
        stage
            .verify_running(Binary::Arxd, &stage.path("arxd"))
            .is_ok()
    );
    // `verify_for_lookup`: arx-lookup checks itself and arxd.
    assert!(
        stage
            .verify_running(Binary::Lookup, &stage.path("arx-lookup"))
            .is_ok()
    );
    // Same bytes, another inode.
    let copy = stage.dir.path().join("arxd-copy");
    stdfs::copy(stage.path("arxd"), &copy).unwrap();
    assert_eq!(
        stage.verify_running(Binary::Arxd, &copy),
        Err(ReleaseError::RunningImage(Binary::Arxd))
    );
    // Another installed binary is not the claimed one.
    assert_eq!(
        stage.verify_running(Binary::Arxd, &stage.path("arx-lookup")),
        Err(ReleaseError::RunningImage(Binary::Arxd))
    );
    // This test harness is not the staged image.
    assert_eq!(
        stage.verify_running(Binary::Arxd, Path::new(RUNNING_IMAGE)),
        Err(ReleaseError::RunningImage(Binary::Arxd))
    );
    // A tampered lookup still refuses on its own manifest line first.
    stage.write_binary(Binary::Arxd, b"tampered");
    assert_eq!(
        stage.verify_running(Binary::Lookup, &stage.path("arx-lookup")),
        Err(ReleaseError::ManifestMismatch(Binary::Arxd))
    );
}

#[test]
fn release_manifest_replaced_or_rewritten_file_is_caught_on_recheck() {
    let stage = Stage::new();
    let directory = stage.directory();
    let held = Held::open(&directory, "arxcovo-b1", B1, stage.owner).unwrap();
    assert_eq!(held.recheck(&directory), Ok(()));

    // Rename a same-content file over the held name.
    let fresh = stage.path("b1.new");
    stdfs::write(&fresh, content(Binary::B1)).unwrap();
    chmod(&fresh, 0o755);
    stdfs::rename(&fresh, stage.path("arxcovo-b1")).unwrap();
    assert_eq!(held.recheck(&directory), Err(ReleaseError::Replaced(B1)));

    // In-place write through another descriptor.
    let held = Held::open(&directory, "arxcovo-b1", B1, stage.owner).unwrap();
    stdfs::OpenOptions::new()
        .append(true)
        .open(stage.path("arxcovo-b1"))
        .unwrap()
        .write_all(b"x")
        .unwrap();
    assert_eq!(held.recheck(&directory), Err(ReleaseError::Replaced(B1)));
    assert_eq!(held.hash(), Err(ReleaseError::Replaced(B1)));

    // Mode change on the held inode.
    let held = Held::open(&directory, "arx-lookup", LOOKUP, stage.owner).unwrap();
    chmod(&stage.path("arx-lookup"), 0o555);
    assert_eq!(
        held.recheck(&directory),
        Err(ReleaseError::Replaced(LOOKUP))
    );
}

#[test]
fn release_manifest_replaced_directory_is_caught_on_recheck() {
    let stage = Stage::new();
    let chain = Chain::open(&stage.layout()).unwrap();
    assert_eq!(chain.links.len(), PARTS.len() + 1);
    assert_eq!(chain.recheck(), Ok(()));
    let libexec = stage.dir.path().join("usr/local/libexec");
    stdfs::rename(&libexec, stage.dir.path().join("moved")).unwrap();
    stdfs::create_dir(&libexec).unwrap();
    chmod(&libexec, 0o755);
    assert_eq!(
        chain.recheck(),
        Err(ReleaseError::Replaced(Object::Ancestor))
    );
}

#[test]
fn release_manifest_layout_refuses_non_normal_components() {
    let stage = Stage::new();
    for libexec in [
        "",
        "usr/../usr/local/libexec/arxcovo",
        "/usr/local",
        "./usr",
    ] {
        let layout = ReleaseLayout::for_test(&stage.root, libexec, stage.owner);
        assert_eq!(
            verify(Stage::pins(), &layout, None),
            Err(ReleaseError::Untrusted(Object::Ancestor)),
            "{libexec:?}"
        );
    }
    let relative = ReleaseLayout::for_test("relative", LIBEXEC_TEST, stage.owner);
    assert_eq!(
        verify(Stage::pins(), &relative, None),
        Err(ReleaseError::Untrusted(Object::Ancestor))
    );
}

#[test]
fn release_manifest_posix_acl_refuses() {
    let stage = Stage::new();
    let path = stage.path("arxd");
    // POSIX ACL xattr v2: user::rwx, user:<other>:r-x, group::r-x, mask::r-x, other::r-x.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (0x01_u16, 7_u16, u32::MAX),
        (0x02, 5, stage.owner.uid.wrapping_add(1)),
        (0x04, 5, u32::MAX),
        (0x10, 5, u32::MAX),
        (0x20, 5, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&perm.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    match fs::setxattr(&path, ACL_ACCESS, &acl, fs::XattrFlags::empty()) {
        Ok(()) => assert_eq!(stage.verify(), Err(ReleaseError::Untrusted(ARXD))),
        // A scratch filesystem without POSIX ACLs cannot carry the grant.
        Err(rustix::io::Errno::OPNOTSUPP) => {
            eprintln!("skipped: scratch filesystem has no POSIX ACL support");
        }
        Err(error) => panic!("setxattr: {error}"),
    }
}
