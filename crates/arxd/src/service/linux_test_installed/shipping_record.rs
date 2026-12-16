//! Deployment-side verification only. The protected file is the root deployment
//! authority's attestation of a passing outside-guest trace with shipping producers.
//! Its digest binds the contents, not the author. No service path writes this file.
//!
//! v1 JSON uses exact-width lowercase hex. The record hash is SHA-256 of DOMAIN,
//! then raw arxd, B1, closure, environment and workload digests in order, then
//! the generation as u64 big endian. The domain fixes version and provenance.
#![forbid(unsafe_code)]

use super::{filesystem, launch};
use crate::service::{
    launch::LaunchPins, owner_cli::linux_test::NonzeroHex, release_manifest::Digest,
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

pub(super) fn verify(
    directory: &Path,
    pins: LaunchPins,
    policy: Digest,
    generation: u64,
) -> Result<()> {
    let (release, environment) = launch::shipping_profile()?;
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
        workload_policy: field(policy)?,
        policy_generation: generation,
    };
    let ancestry = filesystem::root_ancestry(directory)?;
    let parent = ancestry.last().context("stage directory")?;
    fs::flock(parent, fs::FlockOperation::NonBlockingLockShared)?;
    let bytes = read(parent)?;
    publication_gate(&bytes, &expected)?;
    filesystem::verify_ancestry(directory, &ancestry)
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

fn stamp(meta: &Metadata) -> Result<(u64, i64, i64)> {
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && trusted(meta.uid(), meta.gid(), meta.mode())
            && (1..=MAX).contains(&meta.len()),
        "shipping file metadata"
    );
    Ok((meta.len(), meta.ctime(), meta.ctime_nsec()))
}

pub(super) fn read(parent: &File) -> Result<Vec<u8>> {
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

    fn pins() -> Pins {
        let launch = crate::service::linux_test_installed::witness::tests::launch_pins();
        Pins {
            arxd: NonzeroHex::from_bytes(launch.arxd).unwrap(),
            arxcovo_b1: NonzeroHex::from_bytes(launch.b1_attestor.sha256).unwrap(),
            launch_closure: NonzeroHex::from_bytes(launch.launch_closure).unwrap(),
            environment: NonzeroHex::from_bytes(
                profile(b"en_US.UTF-8", b"/usr/local/sbin:/usr/local/bin:/usr/bin").unwrap(),
            )
            .unwrap(),
            workload_policy: NonzeroHex::from_bytes([5; 32]).unwrap(),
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
        for index in 0..6 {
            let mut other = expected.clone();
            let wrong = NonzeroHex::from_bytes([0xed; 32]).unwrap();
            match index {
                0 => other.arxd = wrong,
                1 => other.arxcovo_b1 = wrong,
                2 => other.launch_closure = wrong,
                3 => other.environment = wrong,
                4 => other.workload_policy = wrong,
                _ => other.policy_generation += 1,
            }
            assert!(check(&record(&other)).is_err(), "pin {index}");
        }
        for (key, value) in [
            ("version", json!(2)),
            ("provenance", json!("ci_fixture")),
            ("fixture", json!(true)),
            (
                "digest",
                json!(hex::encode(Sha256::digest(
                    b"arxcovo CI fixture credential history v1"
                ))),
            ),
        ] {
            let mut wrong = record(&expected);
            wrong[key] = value;
            assert!(check(&wrong).is_err(), "{key}");
        }
        let mut extra = record(&expected);
        extra["pins"]["unknown"] = json!(1);
        assert!(check(&extra).is_err());
        assert!(publication_gate(b"{bad", &expected).is_err());
        let mut bytes = serde_json::to_vec(&record(&expected)).unwrap();
        bytes.resize(16_385, b' ');
        assert!(publication_gate(&bytes, &expected).is_err());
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
