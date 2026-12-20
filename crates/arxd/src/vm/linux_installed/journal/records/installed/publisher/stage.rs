//! Read the same five ordered leaves as the installed stage reader. No store or lookup.
#![forbid(unsafe_code)]
use super::*;
use crate::service::guest_config::Pins;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;

pub(super) const QEMU: &str = "/usr/lib/arxcovo/test-assets/qemu-system-x86_64";
pub(super) const KERNEL: &str = "/usr/lib/arxcovo/test-assets/probe.kernel";
pub(super) const INITRD: &str = "/usr/lib/arxcovo/test-assets/probe.initramfs";
pub(super) const RESOLVER: &[u8] = b"nameserver 127.0.0.55\n";

pub(super) struct Stage {
    pub(super) digest: [u8; 32],
    pub(super) subject: NetworkSubject,
    pub(super) uid: u32,
    pub(super) pins: Pins,
    pub(super) daemon: String,
    qemu: String,
    pub(super) workspace: (u32, u32),
    /// Sibling Btrfs subvolumes carry distinct anonymous devices; the
    /// filesystem id is what they share with the enrolled outer volume.
    pub(super) outer_fsid: [u8; 16],
}

fn fixed(path: &str) -> anyhow::Result<File> {
    // RestrictSUIDSGID denies openat2: walk the path one directory at a time.
    let file = File::from(crate::unix_ffi::storage::open_no_symlinks(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
    )?);
    let stat = fs::fstat(&file)?;
    ensure!(
        fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::RegularFile
            && stat.st_uid == 0
            && stat.st_gid == 0
            && stat.st_mode & 0o022 == 0
            && stat.st_nlink == 1
    );
    Ok(file)
}

fn check(path: &str, pin: &str) -> anyhow::Result<()> {
    let mut hash = Sha256::new();
    let file = fixed(path)?;
    if matches!(path, KERNEL | INITRD) {
        ensure!(fs::fstat(&file)?.st_mode & 0o222 == 0);
    }
    if path == "/usr/local/libexec/arxcovo/arxcovo-guest-publisher" {
        ensure!(fs::fstat(&file)?.st_mode & 0o7777 == 0o755);
    }
    let len = std::io::copy(&mut file.take((512 << 20) + 1), &mut hash)?;
    ensure!((1..=512 << 20).contains(&len) && hex::encode(hash.finalize()) == pin);
    Ok(())
}

fn value<'a>(json: &'a Value, path: &str) -> anyhow::Result<&'a str> {
    json.pointer(path)
        .and_then(Value::as_str)
        .context("stage field")
}

/// Exact nonzero lowercase hex of `N` bytes.
fn hash<const N: usize>(s: &str) -> anyhow::Result<[u8; N]> {
    let mut v = [0; N];
    hex::decode_to_slice(s, &mut v)?;
    ensure!(v != [0; N] && hex::encode(v) == s);
    Ok(v)
}

fn device(role: &Value) -> anyhow::Result<(u32, u32)> {
    Ok((
        u32::try_from(role["device_major"].as_u64().context("major")?)?,
        u32::try_from(role["device_minor"].as_u64().context("minor")?)?,
    ))
}

/// The enrolled outer Btrfs filesystem id from the stage storage profile.
fn outer_fsid(host: &Value) -> anyhow::Result<[u8; 16]> {
    hash(value(host, "/storage_profile/outer_fsid")?)
}

#[test]
fn outer_fsid_is_the_exact_nonzero_enrolled_filesystem_id() {
    let host = |fsid: Value| serde_json::json!({"storage_profile": {"outer_fsid": fsid}});
    let valid = "74".repeat(16);
    assert_eq!(outer_fsid(&host(valid.into())).unwrap(), [0x74; 16]);
    for refused in [
        Value::Null,
        serde_json::json!(7),
        "00".repeat(16).into(),
        "74".repeat(15).into(),
        "74".repeat(17).into(),
        "AB".repeat(16).into(),
        format!("{}zz", "74".repeat(15)).into(),
        "".into(),
    ] {
        assert!(outer_fsid(&host(refused)).is_err());
    }
    assert!(outer_fsid(&serde_json::json!({"storage_profile": {}})).is_err());
    // The outer role's device is no longer the outer anchor's identity.
    let device_only = serde_json::json!({"storage_profile": {
        "outer": {"device_major": 0, "device_minor": 51}}});
    assert!(outer_fsid(&device_only).is_err());
}

fn resolver_view(view: &[u8], pin: &str) -> bool {
    view == RESOLVER && hex::encode(Sha256::digest(view)) == pin
}

#[test]
fn only_the_exact_private_resolver_view_qualifies() {
    let pin = hex::encode(Sha256::digest(RESOLVER));
    assert!(resolver_view(RESOLVER, &pin));
    assert!(!resolver_view(RESOLVER, &"00".repeat(32)));
    for other in [
        b"nameserver 127.0.0.1\n".as_slice(),
        b"nameserver 127.0.0.55\nnameserver 127.0.0.1\n",
    ] {
        assert!(!resolver_view(other, &hex::encode(Sha256::digest(other))));
    }
}

impl Stage {
    pub(super) fn load() -> anyhow::Result<Self> {
        let mut digest = Sha256::new();
        let mut read = |name: &str| -> anyhow::Result<(Value, Value)> {
            let mut bytes = Vec::new();
            fixed(&format!("/etc/arxcovo/linux-test-{name}.json"))?
                .take(65537)
                .read_to_end(&mut bytes)?;
            ensure!(!bytes.is_empty() && bytes.len() <= 65536);
            digest.update(u64::try_from(bytes.len())?.to_le_bytes());
            let sha = Sha256::digest(&bytes);
            digest.update(sha);
            Ok((
                serde_json::from_slice(&bytes)?,
                serde_json::json!({
                    "length": bytes.len(), "sha256": hex::encode(sha)
                }),
            ))
        };
        let (candidate, candidate_pin) = read("candidate")?;
        let (_, distribution_pin) = read("distribution")?;
        let (host, host_pin) = read("host")?;
        let (release, release_pin) = read("release")?;
        let (prep, _) = read("preparation")?;
        ensure!(
            release["candidate"] == candidate_pin
                && prep["candidate_sha256"] == candidate_pin["sha256"]
                && host["distribution"] == distribution_pin
                && release["host"] == host_pin
                && prep["release"] == release_pin
                && prep["purpose"] == "prepare"
                && prep["transaction"] == release["transaction"]
                && prep["deployment"] == host["deployment"]
                && release["deployment"] == host["deployment"]
                && host["identities"]["owner_uid"] == candidate["owner_uid"]
                && prep["enrolled_peer"]["uid"] == candidate["owner_uid"]
        );
        let pins: Pins = serde_json::from_value(host["guest"]["publisher"].clone())?;
        let boot = crate::service::linux_test_installed::host_boot_id()?;
        let uid = u32::try_from(candidate["owner_uid"].as_u64().context("owner")?)?;
        ensure!(
            pins.valid()
                && uid != 0
                && candidate["enabled"] == true
                && candidate["test_root"] == "/srv/test"
                && host["storage_profile"]["roles"]["outer"] == "/srv/outer"
                && host["custody"]["state_dir"]["path"] == "/var/lib/arxcovo"
                && host["guest"]["asset_anchor"]["path"] == "/usr/lib/arxcovo/test-assets"
                && host["guest"]["leaves"]["qemu"] == "qemu-system-x86_64"
                && prep["boot"] == hex::encode(boot)
        );
        let subject = NetworkSubject {
            host_boot: boot,
            stack: hash(value(&host, "/policy/network")?)?,
            recipe: hash(value(&host, "/golden/recipe")?)?,
        };
        Ok(Self {
            digest: digest.finalize().into(),
            subject,
            uid,
            pins,
            workspace: device(&host["storage_profile"]["workspace"])?,
            outer_fsid: outer_fsid(&host)?,
            daemon: value(&release, "/expected_elf")?.to_owned(),
            qemu: value(&host, "/assets/qemu/sha256")?.to_owned(),
        })
    }
    pub(super) fn verify_unit(&self) -> anyhow::Result<()> {
        check(
            "/usr/local/libexec/arxcovo/arxcovo-guest-publisher",
            &self.pins.binary,
        )?;
        check(
            "/etc/systemd/system/arxcovo-guest-publisher.service",
            &self.pins.service,
        )?;
        check(
            "/etc/systemd/system/arxcovo-guest-publisher.socket",
            &self.pins.socket,
        )
    }
    pub(super) fn verify_probe(&self) -> anyhow::Result<()> {
        self.verify_unit()?;
        check(QEMU, &self.qemu)?;
        check(KERNEL, &self.pins.kernel)?;
        check(INITRD, &self.pins.initramfs)?;
        let mut view = Vec::new();
        File::open("/etc/resolv.conf")?
            .take(4097)
            .read_to_end(&mut view)?;
        ensure!(resolver_view(&view, &self.pins.resolver));
        ensure!(Self::load()?.digest == self.digest);
        Ok(())
    }
}
