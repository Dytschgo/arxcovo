use super::super::manager_production::{CANDIDATE, LOOKUP_SYSUSERS, SERVICE};
use super::*;
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

pub(in super::super) const PASSWD: &[u8] = b"root:x:0:0::/root:/bin/bash\n\
arx-lookup:x:982:982:Arxcovo account lookup:/:/usr/sbin/nologin\n\
owner:x:1000:1000::/home/owner:/bin/bash\n";
pub(in super::super) const GROUP: &[u8] = b"root:x:0:\narx-lookup:x:982:\nowner:x:1000:\n";
pub(in super::super) const NSS: &[u8] =
    b"passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n";
/// The installed lookup lock, as `systemd-sysusers` writes it.
pub(in super::super) const SHADOW_LOCKED: &[u8] =
    b"root:*:20000:0:99999:7:::\narx-lookup:!*:20000::::::\nowner:$6$salt$hash:20000:0:99999:7:::\n";
pub(in super::super) const IMAGE: &[u8] = b"\x7fELF arx-lookup test image";
pub(in super::super) const BOOT: Id = [0x5a; 16];

pub(in super::super) fn manifest(lookup: Digest) -> Vec<u8> {
    format!(
        "{}  arxcovo-b1\n{}  arx-lookup\n{}  arxd\n",
        hex::encode([1; 32]),
        hex::encode(lookup),
        hex::encode([3; 32])
    )
    .into_bytes()
}

pub(in super::super) fn image_digest() -> Digest {
    Sha256::digest(IMAGE).into()
}

pub(in super::super) fn meta(ino: u64) -> Meta {
    Meta {
        dev: 64,
        ino,
        mode: 0o100_644,
        uid: 0,
        gid: 0,
        nlink: 1,
        size: 1,
        modified: (1, 0),
        changed: (1, 0),
        mount: 7,
    }
}

#[derive(Default)]
pub(in super::super) struct State {
    pub(in super::super) files: BTreeMap<String, (Vec<u8>, Meta)>,
    pub(in super::super) boot: Option<Id>,
    pub(in super::super) image: Option<FileId>,
    pub(in super::super) present: Vec<String>,
    pub(in super::super) status: BTreeMap<u32, Vec<u8>>,
    pub(in super::super) shadow: Option<Vec<u8>>,
    pub(in super::super) reads: usize,
}

/// A shared, scriptable host. Clones observe the same state.
#[derive(Clone, Default)]
pub(in super::super) struct FakeDisk(pub(in super::super) Rc<RefCell<State>>);

impl FakeDisk {
    pub(in super::super) fn put(&self, path: &str, bytes: &[u8], ino: u64) {
        self.0
            .borrow_mut()
            .files
            .insert(path.to_owned(), (bytes.to_vec(), meta(ino)));
    }

    pub(in super::super) fn touch(&self, path: &str) {
        if let Some((_, meta)) = self.0.borrow_mut().files.get_mut(path) {
            meta.changed.1 += 1;
        }
    }

    pub(in super::super) fn remove(&self, path: &str) {
        self.0.borrow_mut().files.remove(path);
    }

    /// A complete, consistent release host.
    pub(in super::super) fn release() -> Self {
        let disk = Self::default();
        disk.put(MANIFEST, &manifest(image_digest()), 10);
        disk.put(LOOKUP_BINARY, IMAGE, 11);
        disk.put(CANDIDATE.fragment, CANDIDATE.unit, 12);
        for (ino, (path, bytes)) in (13..).zip(CANDIDATE.drop_ins) {
            disk.put(path, bytes, ino);
        }
        disk.put(SERVICE.fragment, SERVICE.unit, 20);
        disk.put(SYSUSERS, LOOKUP_SYSUSERS, 21);
        disk.put(NSSWITCH, NSS, 22);
        let mut state = disk.0.borrow_mut();
        state.boot = Some(BOOT);
        state.image = Some(meta(11).id());
        state.shadow = Some(SHADOW_LOCKED.to_vec());
        drop(state);
        disk
    }
}

impl Disk for FakeDisk {
    fn read(&mut self, path: &str, limit: usize) -> Observation<(Vec<u8>, Meta)> {
        let mut state = self.0.borrow_mut();
        state.reads += 1;
        let (bytes, meta) = state.files.get(path).cloned().ok_or(Missing)?;
        require(bytes.len() <= limit)?;
        Ok((bytes, meta))
    }
    fn digest(&mut self, path: &str, until: Ns) -> Observation<(Digest, Meta)> {
        require(now()? < until)?;
        let (bytes, meta) = self.read(path, usize::MAX)?;
        Ok((Sha256::digest(&bytes).into(), meta))
    }
    fn shadow(&mut self) -> Observation<Vec<u8>> {
        let mut state = self.0.borrow_mut();
        state.reads += 1;
        state.shadow.clone().ok_or(Missing)
    }
    fn meta(&mut self, path: &str) -> Observation<Meta> {
        self.0.borrow().files.get(path).map(|f| f.1).ok_or(Missing)
    }
    fn boot(&mut self) -> Observation<Id> {
        self.0.borrow().boot.ok_or(Missing)
    }
    fn absent(&mut self, path: &str) -> Observation<bool> {
        Ok(!self.0.borrow().present.iter().any(|p| p == path))
    }
    fn own_image(&mut self) -> Observation<FileId> {
        self.0.borrow().image.ok_or(Missing)
    }
    fn status(&mut self, pid: u32) -> Observation<Vec<u8>> {
        self.0.borrow().status.get(&pid).cloned().ok_or(Missing)
    }
}

pub(in super::super) fn expected(manifest: &[u8]) -> Expected<'_> {
    Expected {
        manifest,
        lookup_digest: image_digest(),
        candidate: CANDIDATE,
        service: SERVICE,
        sysusers: LOOKUP_SYSUSERS,
    }
}

fn enroll(disk: &FakeDisk, role: Role, manifest: &[u8]) -> Observation<Enrolled<FakeDisk>> {
    enroll_by(disk, role, &expected(manifest), u64::MAX)
}

fn enroll_by(
    disk: &FakeDisk,
    role: Role,
    expected: &Expected<'_>,
    until: Ns,
) -> Observation<Enrolled<FakeDisk>> {
    Enrolled::enroll(disk.clone(), role, expected, (PASSWD, GROUP), until)
}

#[test]
fn both_roles_compute_the_same_epoch_and_distinct_launch_pins() {
    let disk = FakeDisk::release();
    let bytes = manifest(image_digest());
    let candidate = enroll(&disk, Role::Candidate, &bytes).unwrap();
    let service = enroll(&disk, Role::Service, &bytes).unwrap();
    let (c, s) = (candidate.measured(), service.measured());
    assert!(c == s);
    assert!(c.epoch.boot == BOOT);
    let release: Digest = Sha256::digest(&bytes).into();
    assert!(c.epoch.release == release);
    assert_ne!(c.candidate_launch, c.service_launch);
    assert_eq!(c.policy, policy(NSS, PASSWD, GROUP));
    assert_eq!(candidate.nsswitch(), NSS);
    let [arxd, lookup] = candidate.units();
    assert_eq!(arxd.id, "arxd.service");
    assert_eq!(lookup.id, "arx-lookup.service");
    assert_eq!(arxd.definition, CANDIDATE.definition());
    assert_ne!(arxd.definition, lookup.definition);
    // The launch pins bind the release, image digests and definitions.
    assert_eq!(
        c.candidate_launch,
        hash(&[b"candidate", &release, &[3; 32], &arxd.definition])
    );
    assert_eq!(
        c.service_launch,
        hash(&[
            b"lookup",
            &release,
            &image_digest(),
            &lookup.definition,
            LOOKUP_SYSUSERS
        ])
    );
}

#[test]
fn a_changed_policy_or_account_byte_changes_only_the_policy_pin() {
    let disk = FakeDisk::release();
    let bytes = manifest(image_digest());
    let mut enrolled = enroll(&disk, Role::Candidate, &bytes).unwrap();
    let base = enrolled.measured();
    let changed = enrolled.measure(b"x", GROUP, u64::MAX).unwrap();
    assert_ne!(changed.policy, base.policy);
    assert!(changed.epoch == base.epoch);
    assert_eq!(changed.candidate_launch, base.candidate_launch);
    assert!(enrolled.measure(PASSWD, GROUP, u64::MAX).unwrap() == base);
}

#[test]
fn tampered_unit_manifest_sysusers_or_binary_digest_refuses() {
    let bytes = manifest(image_digest());
    let refused = |change: &dyn Fn(&FakeDisk), role| {
        let disk = FakeDisk::release();
        change(&disk);
        enroll(&disk, role, &bytes).is_err()
    };
    for role in [Role::Candidate, Role::Service] {
        assert!(!refused(&|_| {}, role));
        assert!(refused(
            &|d| d.put(CANDIDATE.fragment, b"[Service]\n", 12),
            role
        ));
        let (dropin, _) = CANDIDATE.drop_ins[0];
        assert!(refused(&|d| d.put(dropin, b"[Service]\n", 13), role));
        assert!(refused(&|d| d.remove(dropin), role));
        assert!(refused(&|d| d.put(SERVICE.fragment, b"[Unit]\n", 20), role));
        assert!(refused(&|d| d.put(SYSUSERS, b"u arx-lookup -\n", 21), role));
        assert!(refused(&|d| d.put(LOOKUP_BINARY, b"other image", 11), role));
        assert!(refused(&|d| d.put(MANIFEST, &manifest([9; 32]), 10), role));
        assert!(refused(&|d| d.remove(NSSWITCH), role));
        assert!(refused(&|d| d.0.borrow_mut().boot = None, role));
    }
    // Only the lookup checks its own running image against the binary.
    let other = |d: &FakeDisk| d.0.borrow_mut().image = Some(meta(99).id());
    assert!(refused(&other, Role::Service));
    assert!(!refused(&other, Role::Candidate));

    // The manifest bytes must be the verified ones, and its lookup line the
    // compiled digest.
    let disk = FakeDisk::release();
    assert!(enroll(&disk, Role::Candidate, &manifest([9; 32])).is_err());
    let mut wrong = expected(&bytes);
    wrong.lookup_digest = [9; 32];
    assert!(enroll_by(&disk, Role::Candidate, &wrong, u64::MAX).is_err());
    let swapped = manifest([9; 32]);
    disk.put(MANIFEST, &swapped, 10);
    let mut listed = expected(&swapped);
    listed.lookup_digest = image_digest();
    assert!(enroll_by(&disk, Role::Candidate, &listed, u64::MAX).is_err());
}

#[test]
fn a_dispatch_policy_outside_the_allowlist_refuses_enrollment() {
    let bytes = manifest(image_digest());
    for bad in [
        &b"passwd: files ldap\ngroup: files\n"[..],
        b"passwd: files [NOTFOUND=return] systemd\ngroup: files\n",
        b"",
    ] {
        for role in [Role::Candidate, Role::Service] {
            let disk = FakeDisk::release();
            disk.put(NSSWITCH, bad, 22);
            assert!(enroll(&disk, role, &bytes).is_err(), "{bad:?}");
        }
    }
}

#[test]
fn enrollment_refuses_once_its_deadline_passes() {
    let bytes = manifest(image_digest());
    for role in [Role::Candidate, Role::Service] {
        let disk = FakeDisk::release();
        assert!(enroll_by(&disk, role, &expected(&bytes), 0).is_err());
        // An expired cutoff refuses before any read.
        assert_eq!(disk.0.borrow().reads, 0);
        // A cutoff that is reached during the run refuses too.
        let soon = now().unwrap() + 1;
        assert!(enroll_by(&disk, role, &expected(&bytes), soon).is_err());
    }
}

#[test]
fn root_arxd_requires_the_installed_lookup_lock() {
    let bytes = manifest(image_digest());
    let unlocked = [
        &b"arx-lookup::20000::::::\n"[..],
        b"arx-lookup:$6$salt$hash:20000::::::\n",
        b"root:*:20000:0:99999:7:::\n",
        b"arx-lookup:!*:20000::::::\narx-lookup:!*:20000::::::\n",
    ];
    for shadow in unlocked {
        let disk = FakeDisk::release();
        disk.0.borrow_mut().shadow = Some(shadow.to_vec());
        assert!(
            enroll(&disk, Role::Candidate, &bytes).is_err(),
            "{shadow:?}"
        );
        // The unprivileged lookup never reads `/etc/shadow`.
        assert!(enroll(&disk, Role::Service, &bytes).is_ok());
    }
    let disk = FakeDisk::release();
    disk.0.borrow_mut().shadow = None;
    assert!(enroll(&disk, Role::Candidate, &bytes).is_err());
    assert!(enroll(&disk, Role::Service, &bytes).is_ok());
}

#[test]
fn protected_inputs_refuse_special_bits_and_unknown_mounts() {
    assert!(meta(1).protected());
    for (mode, ok) in [
        (0o100_644, true),
        (0o100_755, true),
        (0o100_600, true),
        (0o104_755, false),
        (0o102_755, false),
        (0o101_755, false),
        (0o100_664, false),
        (0o100_646, false),
    ] {
        let m = Meta { mode, ..meta(1) };
        assert_eq!(m.protected(), ok, "{mode:o}");
    }
    assert!(
        !Meta {
            mount: 0,
            ..meta(1)
        }
        .protected()
    );
    assert!(!Meta { gid: 42, ..meta(1) }.protected());
    assert!(
        !Meta {
            uid: 1000,
            ..meta(1)
        }
        .protected()
    );
    assert!(
        !Meta {
            nlink: 2,
            ..meta(1)
        }
        .protected()
    );
    // `/etc/shadow` may be group readable by a non-root group, never more.
    for (gid, mode, ok) in [
        (42, 0o100_640, true),
        (0, 0o100_600, true),
        (0, 0o100_000, true),
        (42, 0o100_644, false),
        (42, 0o100_660, false),
        (0, 0o104_600, false),
    ] {
        let m = Meta {
            gid,
            mode,
            ..meta(1)
        };
        assert_eq!(m.secret(), ok, "{gid} {mode:o}");
    }
    assert!(
        !Meta {
            uid: 1,
            mode: 0o100_600,
            ..meta(1)
        }
        .secret()
    );
    assert!(
        !Meta {
            mount: 0,
            mode: 0o100_600,
            ..meta(1)
        }
        .secret()
    );
}

#[test]
fn post_exchange_metadata_swap_is_detected() {
    let bytes = manifest(image_digest());
    let paths = [
        MANIFEST,
        LOOKUP_BINARY,
        CANDIDATE.fragment,
        CANDIDATE.drop_ins[0].0,
        SERVICE.fragment,
        SYSUSERS,
        NSSWITCH,
    ];
    for path in paths {
        let disk = FakeDisk::release();
        let mut enrolled = enroll(&disk, Role::Candidate, &bytes).unwrap();
        assert!(enrolled.recheck(u64::MAX).is_ok());
        assert!(enrolled.measure(PASSWD, GROUP, u64::MAX).is_ok());
        // Same bytes under a new ctime (a rename or relink) still refuse.
        disk.touch(path);
        assert!(enrolled.recheck(u64::MAX).is_err(), "{path}");
        assert!(enrolled.measure(PASSWD, GROUP, u64::MAX).is_err());
    }
    let disk = FakeDisk::release();
    let mut enrolled = enroll(&disk, Role::Service, &bytes).unwrap();
    disk.put(LOOKUP_BINARY, IMAGE, 77);
    assert!(enrolled.recheck(u64::MAX).is_err());
    // The lookup's own running image must stay the enrolled binary.
    let disk = FakeDisk::release();
    let mut enrolled = enroll(&disk, Role::Service, &bytes).unwrap();
    disk.0.borrow_mut().image = Some(meta(99).id());
    assert!(enrolled.recheck(u64::MAX).is_err());
    let mut candidate = enroll(&disk, Role::Candidate, &bytes).unwrap();
    assert!(candidate.recheck(u64::MAX).is_ok());
    // A bind mount over a name changes its mount ID.
    let disk = FakeDisk::release();
    let mut enrolled = enroll(&disk, Role::Candidate, &bytes).unwrap();
    disk.0.borrow_mut().files.get_mut(NSSWITCH).unwrap().1.mount = 8;
    assert!(enrolled.recheck(u64::MAX).is_err());

    let disk = FakeDisk::release();
    let mut enrolled = enroll(&disk, Role::Candidate, &bytes).unwrap();
    disk.0.borrow_mut().boot = Some([1; 16]);
    assert!(enrolled.recheck(u64::MAX).is_err());
    // An expired cutoff refuses before any read.
    let mut enrolled = enroll(&FakeDisk::release(), Role::Candidate, &bytes).unwrap();
    assert!(enrolled.recheck(0).is_err());
}

#[test]
fn release_manifest_is_strict() {
    let good = manifest(image_digest());
    assert_eq!(
        manifest_digests(&good).unwrap(),
        [[1; 32], image_digest(), [3; 32]]
    );
    let text = String::from_utf8(good.clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    for bad in [
        String::new(),
        text.trim_end().to_owned(),
        format!("{text}\n"),
        format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]),
        format!("{}\n{}\n", lines[0], lines[1]),
        text.replace("  arxd", " arxd"),
        text.replace("  arxd", "  /usr/local/libexec/arxcovo/arxd"),
        // Uppercase hex: the image digest has letters, unlike `[1; 32]`.
        text.replacen(
            &hex::encode(image_digest()),
            &hex::encode(image_digest()).to_uppercase(),
            1,
        ),
        text.replacen(&hex::encode([1; 32]), &hex::encode([0; 32]), 1),
        text.replace('\n', "\r\n"),
        format!("{text}{}", "#".repeat(512)),
    ] {
        // Every case must really change the manifest.
        assert_ne!(bad.as_bytes(), good.as_slice(), "no-op case");
        assert!(manifest_digests(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn boot_id_is_canonical_lowercase_uuid() {
    let id = boot_id(b"00112233-4455-6677-8899-aabbccddeeff\n").unwrap();
    assert_eq!(hex::encode(id), "00112233445566778899aabbccddeeff");
    for bad in [
        &b"00112233-4455-6677-8899-aabbccddeeff"[..],
        b"00112233-4455-6677-8899-AABBCCDDEEFF\n",
        b"0011223344556677-8899-aabbccddeeff00\n",
        b"00000000-0000-0000-0000-000000000000\n",
        b"00112233-4455-6677-8899-aabbccddeefg\n",
    ] {
        assert!(boot_id(bad).is_err());
    }
}

#[test]
fn definition_binds_id_unit_and_every_drop_in_in_order() {
    let base = definition("a.service", b"unit", &[("/d/1", b"one"), ("/d/2", b"two")]);
    assert_ne!(
        base,
        definition("b.service", b"unit", &[("/d/1", b"one"), ("/d/2", b"two")])
    );
    assert_ne!(
        base,
        definition("a.service", b"unix", &[("/d/1", b"one"), ("/d/2", b"two")])
    );
    assert_ne!(
        base,
        definition("a.service", b"unit", &[("/d/2", b"two"), ("/d/1", b"one")])
    );
    assert_ne!(base, definition("a.service", b"unit", &[("/d/1", b"one")]));
    assert_ne!(
        base,
        definition("a.service", b"unit", &[("/d/1", b"on"), ("/d/2", b"etwo")])
    );
}

#[test]
fn host_disk_never_follows_links_or_relative_names() {
    let mut disk = HostDisk;
    // `/proc/self` is a link, `..` and relative names never resolve.
    assert!(disk.read("/proc/self/status", 1 << 16).is_err());
    assert!(disk.read("/etc/../etc/passwd", 1 << 20).is_err());
    assert!(disk.read("etc/passwd", 1 << 20).is_err());
    assert!(disk.read("/etc//passwd", 1 << 20).is_err());
    assert!(disk.digest("/proc/self/exe", u64::MAX).is_err());
    // `/proc` is not an accepted local filesystem, even for a 0:0 file.
    assert!(disk.read("/proc/sys/kernel/random/boot_id", 64).is_err());
    assert!(disk.digest(LOOKUP_BINARY, 0).is_err());
    assert!(disk.absent("/run/arxcovo-test-absent/socket").unwrap());
    assert!(!disk.absent("/proc").unwrap());
    assert!(disk.boot().is_ok_and(|id| id != [0; 16]));
    let image = disk.own_image().unwrap();
    assert!(image.valid());
    let pid = rustix::process::getpid()
        .as_raw_nonzero()
        .get()
        .cast_unsigned();
    assert!(disk.status(pid).is_ok_and(|s| s.starts_with(b"Name:")));
    assert!(disk.status(1).is_err());
}

#[test]
fn now_is_monotonic() {
    let first = now().unwrap();
    assert!(now().unwrap() >= first);
}
