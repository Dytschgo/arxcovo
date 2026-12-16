//! Deployment-side verification only. The protected file is the root deployment
//! authority's attestation of a passing outside-guest trace with shipping producers.
//! Its digest binds the contents, not the author. No service path writes this file.
//!
//! v1 JSON uses exact-width lowercase hex. The record hash is SHA-256 of DOMAIN,
//! then raw arxd, B1, closure, environment, workload, network and hierarchy digests, then
//! the generation as u64 big endian. The domain fixes version and provenance.
#![forbid(unsafe_code)]

use super::{filesystem, launch};
use crate::service::{
    native::PrivateStage,
    owner_cli::linux_test::NonzeroHex,
    release_manifest::{Digest, Verified},
};
use anyhow::{Context, Result, ensure};
use arx_entry::pins;
use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
};

const NAME: &str = "shipping-credential-history.v1";
const DOMAIN: &[u8] = b"arxcovo shipping credential history v1\0";
const MAX: u64 = 16 * 1024;

#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Provenance {
    Shipping,
    CiFixture,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    provenance: Provenance,
    pins: Pins,
    digest: NonzeroHex<32>,
}

#[derive(serde::Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(Clone, serde::Serialize))]
#[serde(deny_unknown_fields)]
struct Pins {
    arxd: NonzeroHex<32>,
    arxcovo_b1: NonzeroHex<32>,
    launch_closure: NonzeroHex<32>,
    environment: NonzeroHex<32>,
    workload_policy: NonzeroHex<32>,
    network_policy: NonzeroHex<32>,
    hierarchy_policy: NonzeroHex<32>,
    policy_generation: u64,
}

impl Pins {
    fn digest(&self) -> Digest {
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        for field in [
            &self.arxd,
            &self.arxcovo_b1,
            &self.launch_closure,
            &self.environment,
            &self.workload_policy,
            &self.network_policy,
            &self.hierarchy_policy,
        ] {
            hash.update(field.as_bytes());
        }
        hash.update(self.policy_generation.to_be_bytes());
        hash.finalize().into()
    }
}

/// Entry grounds these two values against the unique Version-selected
/// Manager Environment. Hash Version NUL LANG=... NUL PATH=... NUL, in
/// manager order. Per-boot identifiers are not part of the audited profile.
fn profile(lang: &[u8], path: &[u8]) -> Option<Digest> {
    let rows = [
        (pins::UBUNTU_VERSION, pins::UBUNTU_LANG, pins::UBUNTU_PATH),
        (pins::ARCH_VERSION, pins::ARCH_LANG, pins::ARCH_PATH),
    ];
    let (version, locale, search) = rows.into_iter().find(|(_, l, p)| {
        l.strip_prefix(b"LANG=") == Some(lang) && p.strip_prefix(b"PATH=") == Some(path)
    })?;
    let mut hash = Sha256::new();
    for field in [version, locale, search] {
        hash.update(field);
        hash.update([0]);
    }
    Some(hash.finalize().into())
}

pub(super) fn environment() -> Option<Digest> {
    profile(
        std::env::var_os("LANG")?.as_encoded_bytes(),
        std::env::var_os("PATH")?.as_encoded_bytes(),
    )
}

pub(super) fn verify_installed(directory: &Path, stage: &PrivateStage) -> Result<()> {
    verify(
        directory,
        stage,
        launch::shipping_profile()?,
        filesystem::root_ancestry,
        read,
        filesystem::verify_ancestry,
    )
}

// Tests replace only the installed activation and root-owned filesystem observations.
fn verify(
    directory: &Path,
    stage: &PrivateStage,
    (release, environment): (Verified, Digest),
    ancestry: impl FnOnce(&Path) -> Result<Vec<File>>,
    read_record: impl FnOnce(&File) -> Result<Vec<u8>>,
    recheck: impl FnOnce(&Path, &[File]) -> Result<()>,
) -> Result<()> {
    let pins = stage.launch();
    let (workload, network, hierarchy) = stage.policy();
    ensure!(
        pins.matches_release(&release.manifest),
        "shipping release mismatch"
    );
    let field = |bytes| NonzeroHex::from_bytes(bytes).context("zero shipping digest");
    let expected = Pins {
        arxd: field(release.manifest.arxd)?,
        arxcovo_b1: field(release.manifest.b1)?,
        launch_closure: field(pins.launch_closure)?,
        environment: field(environment)?,
        workload_policy: field(workload)?,
        network_policy: field(network)?,
        hierarchy_policy: field(hierarchy)?,
        policy_generation: stage.host().1,
    };
    let ancestry = ancestry(directory)?;
    let parent = ancestry.last().context("stage directory")?;
    fs::flock(parent, fs::FlockOperation::NonBlockingLockShared)?;
    let bytes = read_record(parent)?;
    publication_gate(&bytes, &expected)?;
    recheck(directory, &ancestry)
}

fn publication_gate(bytes: &[u8], expected: &Pins) -> Result<()> {
    ensure!(
        (1..=MAX).contains(&(bytes.len() as u64)) && bytes.first() == Some(&b'{'),
        "shipping record shape"
    );
    let record: Record = serde_json::from_slice(bytes)?;
    ensure!(
        record.version == 1 && record.provenance == Provenance::Shipping,
        "shipping provenance"
    );
    ensure!(
        expected.policy_generation != 0
            && record.pins == *expected
            && *record.digest.as_bytes() == expected.digest(),
        "shipping pins"
    );
    Ok(())
}

fn trusted(uid: u32, gid: u32, mode: u32) -> bool {
    (uid, gid) == (0, 0) && matches!(mode & 0o7777, 0o400 | 0o440)
}

pub(super) fn read(parent: &File) -> Result<Vec<u8>> {
    read_checked(parent, trusted)
}

fn read_checked(parent: &File, protected: impl Fn(u32, u32, u32) -> bool) -> Result<Vec<u8>> {
    let stamp = |meta: &Metadata| -> Result<_> {
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && protected(meta.uid(), meta.gid(), meta.mode())
                && (1..=MAX).contains(&meta.len()),
            "shipping file metadata"
        );
        Ok((meta.len(), meta.ctime(), meta.ctime_nsec()))
    };
    let file = File::from(fs::openat2(
        parent,
        NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
    )?);
    let before = stamp(&file.metadata()?)?;
    let mut bytes = Vec::new();
    (&file).take(MAX + 1).read_to_end(&mut bytes)?;
    ensure!(
        before.0 == bytes.len() as u64 && stamp(&file.metadata()?)? == before,
        "shipping file changed"
    );
    filesystem::same_name(parent, NAME, &file)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::os::unix::fs::{PermissionsExt, symlink};

    // The stage v3 fixture, encoded independently of the verifier's field mapping.
    fn pins() -> Pins {
        let (arxd, b1) = ([0xe4; 32], [0xab; 32]);
        let closure = crate::service::launch::closure::launch_closure(&b1, &arxd);
        Pins {
            arxd: NonzeroHex::from_bytes(arxd).unwrap(),
            arxcovo_b1: NonzeroHex::from_bytes(b1).unwrap(),
            launch_closure: NonzeroHex::from_bytes(closure).unwrap(),
            environment: NonzeroHex::from_bytes(
                profile(b"en_US.UTF-8", b"/usr/local/sbin:/usr/local/bin:/usr/bin").unwrap(),
            )
            .unwrap(),
            workload_policy: NonzeroHex::from_bytes([0xc1; 32]).unwrap(),
            network_policy: NonzeroHex::from_bytes([0xc2; 32]).unwrap(),
            hierarchy_policy: NonzeroHex::from_bytes([0xc3; 32]).unwrap(),
            policy_generation: 7,
        }
    }

    fn record(pins: &Pins) -> Value {
        json!({"version": 1, "provenance":"shipping", "pins":pins, "digest":hex::encode(pins.digest())})
    }

    #[test]
    fn shipping_only_exact_version_provenance_domain_and_pins() {
        let expected = pins();
        let check =
            |value: &Value| publication_gate(&serde_json::to_vec(value).unwrap(), &expected);
        check(&record(&expected)).unwrap();
        // Recompute a valid digest for each distinct, wrong deployment.
        for index in 0..8 {
            let mut other = expected.clone();
            let wrong = NonzeroHex::from_bytes([0xed; 32]).unwrap();
            match index {
                0 => other.arxd = wrong,
                1 => other.arxcovo_b1 = wrong,
                2 => other.launch_closure = wrong,
                3 => other.environment = wrong,
                4 => other.workload_policy = wrong,
                5 => other.network_policy = wrong,
                6 => other.hierarchy_policy = wrong,
                _ => other.policy_generation += 1,
            }
            assert_ne!(other.digest(), expected.digest(), "unbound pin {index}");
            assert!(check(&record(&other)).is_err(), "pin {index}");
        }
        for (key, value) in [
            ("version", json!(2)),
            ("provenance", json!("ci_fixture")),
            ("fixture", json!(true)),
        ] {
            let mut wrong = record(&expected);
            wrong[key] = value;
            assert!(check(&wrong).is_err(), "{key}");
        }
        let mut extra = record(&expected);
        extra["pins"]["unknown"] = json!(1);
        assert!(check(&extra).is_err());
        for key in ["network_policy", "hierarchy_policy"] {
            for invalid in ["00".repeat(32), "AB".repeat(32), "ab".repeat(31)] {
                let mut wrong = record(&expected);
                wrong["pins"][key] = json!(invalid);
                assert!(serde_json::from_value::<Record>(wrong).is_err(), "{key}");
            }
        }
        assert!(publication_gate(b"{bad", &expected).is_err());
        let mut bytes = serde_json::to_vec(&record(&expected)).unwrap();
        bytes.resize(16_385, b' ');
        assert!(publication_gate(&bytes, &expected).is_err());
    }

    #[test]
    fn verify_binds_the_private_stage_and_refuses_swaps_and_the_ci_domain() {
        use crate::service::{native::LinuxTestConfigFixture, release_manifest::Manifest};

        let fixture = LinuxTestConfigFixture::new();
        let stage = fixture.private_stage();
        let directory = fixture.layout.config().parent().unwrap();
        let path = directory.join(NAME);
        let expected = pins();
        let release = Verified {
            manifest: Manifest {
                arxd: *expected.arxd.as_bytes(),
                b1: *expected.arxcovo_b1.as_bytes(),
                lookup: [0x10; 32],
            },
            release: [0x11; 32],
        };
        let check = || {
            verify(
                directory,
                &stage,
                (release, *expected.environment.as_bytes()),
                |dir| Ok(vec![File::open(dir)?]),
                |parent| {
                    let owner = parent.metadata()?;
                    read_checked(parent, |uid, gid, mode| {
                        (uid, gid) == (owner.uid(), owner.gid()) && mode & 0o7777 == 0o400
                    })
                },
                |dir, held| {
                    let named = dir.metadata()?;
                    let pinned = held[0].metadata()?;
                    ensure!((named.dev(), named.ino()) == (pinned.dev(), pinned.ino()));
                    Ok(())
                },
            )
        };
        let write = |value: &Value| {
            let temp = directory.join("next");
            std::fs::write(&temp, serde_json::to_vec(value).unwrap()).unwrap();
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o400)).unwrap();
            std::fs::rename(temp, &path).unwrap();
        };
        assert!(check().is_err());
        write(&record(&expected));
        check().unwrap();
        let writer = File::open(directory).unwrap();
        fs::flock(&writer, fs::FlockOperation::NonBlockingLockExclusive).unwrap();
        assert!(check().is_err());
        drop(writer);

        let mut swapped = expected.clone();
        std::mem::swap(&mut swapped.arxd, &mut swapped.arxcovo_b1);
        write(&record(&swapped));
        assert_eq!(check().unwrap_err().to_string(), "shipping pins");
        let mut swapped = expected.clone();
        std::mem::swap(&mut swapped.network_policy, &mut swapped.hierarchy_policy);
        write(&record(&swapped));
        assert_eq!(check().unwrap_err().to_string(), "shipping pins");

        // Independent v1 encoding. Keep provenance and all pins identical.
        let digest = |domain: &[u8]| {
            Sha256::new_with_prefix(domain)
                .chain_update(release.manifest.arxd)
                .chain_update(release.manifest.b1)
                .chain_update(stage.launch().launch_closure)
                .chain_update(expected.environment.as_bytes())
                .chain_update([0xc1; 32])
                .chain_update([0xc2; 32])
                .chain_update([0xc3; 32])
                .chain_update(7_u64.to_be_bytes())
                .finalize()
        };
        let mut ci = record(&expected);
        assert_eq!(ci["digest"], hex::encode(digest(DOMAIN)));
        let ci_domain = b"arxcovo CI fixture credential history v1\0";
        ci["digest"] = json!(hex::encode(digest(ci_domain)));
        write(&ci);
        assert_eq!(check().unwrap_err().to_string(), "shipping pins");
    }

    #[test]
    fn profile_is_the_exact_version_and_ordered_manager_environment() {
        let path = b"/usr/local/sbin:/usr/local/bin:/usr/bin";
        let digest: Digest = Sha256::digest(
            b"262.1-1-arch\0LANG=en_US.UTF-8\0PATH=/usr/local/sbin:/usr/local/bin:/usr/bin\0",
        )
        .into();
        assert_eq!(profile(b"en_US.UTF-8", path), Some(digest));
        assert_eq!(profile(b"C.UTF-8", path), None);
        let ubuntu = b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";
        assert_eq!(profile(b"en_US.UTF-8", ubuntu), None);
        assert_ne!(profile(b"C.UTF-8", ubuntu).unwrap(), digest);
    }

    #[test]
    fn missing_symlink_non_root_wrong_mode_and_hard_link_refuse() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = File::open(tmp.path()).unwrap();
        assert!(read(&dir).is_err());
        let path = tmp.path().join(NAME);
        let target = tmp.path().join("target");
        let bytes = serde_json::to_vec(&record(&pins())).unwrap();
        std::fs::write(&target, &bytes).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400)).unwrap();
        symlink(&target, &path).unwrap();
        assert!(read(&dir).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&target, &path).unwrap();
        assert!(read(&dir).is_err());
        std::fs::remove_file(&target).unwrap();
        let meta = path.metadata().unwrap();
        if meta.uid() == 0 && meta.gid() == 0 {
            assert_eq!(read(&dir).unwrap(), bytes);
        } else {
            assert!(read(&dir).is_err());
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read(&dir).is_err());
        assert!(trusted(0, 0, 0o400) && trusted(0, 0, 0o440));
        assert!(!trusted(1, 0, 0o400) && !trusted(0, 1, 0o400));
        for mode in [0o444, 0o600, 0o640, 0o660, 0o777, 0o4400] {
            assert!(!trusted(0, 0, mode));
        }
    }
}
