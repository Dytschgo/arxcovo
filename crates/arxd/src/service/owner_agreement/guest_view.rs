//! ADR 0101 proof 2 only. The host verifies the two sealed disk descriptors
//! and their whole-image digests. Inside the guest verify the corresponding
//! read-only virtio devices, mounts and immutable inputs under the outer watch.
//! Neither PID 1's live state nor provider activity is inferred from this view.
#![forbid(unsafe_code)]

use super::*;
use crate::unix_ffi::storage;
use live::Gate;
use native_transport::Monotonic;
use roles::Boot;
use rustix::{
    fs::{self, Mode, OFlags},
    io::Errno,
};
use sha2::{Digest as _, Sha256};
use std::{cell::Cell, fs::File, io::Read, os::fd::AsFd};

fn require(ok: bool) -> Observation<()> {
    ok.then_some(()).ok_or(Missing)
}

fn before(until: Ns) -> Observation<()> {
    require(Monotonic.now()? < until)
}

fn hash(parts: &[&[u8]]) -> Digest {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.len().to_le_bytes());
        digest.update(part);
    }
    digest.finalize().into()
}

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

fn kernel(path: &str, magic: libc::c_long, limit: u64) -> Observation<String> {
    // /proc/self and /sys/block/vd{a,b} are kernel-owned links. Require
    // the expected kernel filesystem on the opened leaf in each case.
    let file = File::from(fs::open(path, READ, Mode::empty())?);
    require(storage::filesystem_type(file.as_fd()).map_err(|_| Missing)? == magic)?;
    let mut text = String::new();
    file.take(limit + 1)
        .read_to_string(&mut text)
        .map_err(|_| Missing)?;
    require(text.len() as u64 <= limit && text.ends_with('\n'))?;
    Ok(text)
}

fn boot_id(text: &str) -> Observation<Id> {
    let bytes = text.as_bytes();
    require(bytes.len() == 37 && bytes[36] == b'\n')?;
    for (i, &b) in bytes[..36].iter().enumerate() {
        require(if matches!(i, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
        })?;
    }
    let mut id = [0; 16];
    hex::decode_to_slice(text[..36].replace('-', ""), &mut id).map_err(|_| Missing)?;
    require(id != [0; 16])?;
    Ok(id)
}

fn current_boot() -> Observation<Id> {
    boot_id(&kernel(
        "/proc/sys/kernel/random/boot_id",
        libc::PROC_SUPER_MAGIC,
        37,
    )?)
}

// Compare unique mount IDs locally. DynamicUser can clone a mount namespace,
// so only shared device/inode identities and contents enter cross-role pins.
#[derive(PartialEq, Eq)]
struct Mount {
    root: Object,
    id: u64,
    device: String,
}

fn stat(file: &File, mask: u32) -> Observation<fs::Statx> {
    let s = storage::statx(file.as_fd(), mask).map_err(|_| Missing)?;
    require(s.stx_mask & mask == mask && s.stx_mnt_id != 0)?;
    Ok(s)
}

fn inspect(file: &File, directory: bool) -> Observation<Object> {
    let s = stat(file, libc::STATX_BASIC_STATS | libc::STATX_MNT_ID_UNIQUE)?;
    let mode = u32::from(s.stx_mode);
    require(
        s.stx_uid == 0
            && s.stx_gid == 0
            && s.stx_ino != 0
            && fs::fgetxattr_query(file, c"system.posix_acl_access") == Err(Errno::NODATA)
            && if directory {
                mode == libc::S_IFDIR | 0o755
            } else {
                s.stx_nlink == 1
                    && (mode == libc::S_IFREG | 0o444 || mode == libc::S_IFREG | 0o555)
                    && fs::fgetxattr_query(file, c"security.capability") == Err(Errno::NODATA)
            },
    )?;
    Ok(Object {
        dev: fs::makedev(s.stx_dev_major, s.stx_dev_minor),
        ino: s.stx_ino,
        mount: s.stx_mnt_id,
    })
}

impl Mount {
    fn read(file: &File, disk: &str) -> Observation<Self> {
        let root = inspect(file, true)?;
        let legacy = stat(file, libc::STATX_MNT_ID)?;
        let device = format!("{}:{}", legacy.stx_dev_major, legacy.stx_dev_minor);
        require(
            root.ino == 2
                && root.dev != 0
                && storage::filesystem_type(file.as_fd()).map_err(|_| Missing)? == 0xef53
                && kernel(&format!("/sys/block/{disk}/dev"), libc::SYSFS_MAGIC, 32)?
                    == format!("{device}\n")
                && kernel(&format!("/sys/block/{disk}/ro"), libc::SYSFS_MAGIC, 2)? == "1\n",
        )?;
        Ok(Self {
            root,
            id: legacy.stx_mnt_id,
            device,
        })
    }
}

fn readonly(options: &str) -> bool {
    options.split(',').any(|s| s == "ro") && !options.split(',').any(|s| s == "rw")
}

fn mounts(text: &str, base: &Mount, db: &Mount) -> Observation<()> {
    require(base.root.dev != db.root.dev && base.id != db.id)?;
    let mut seen = [false; 2];
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or(Missing)?;
        let mut fields = left.split(' ');
        let mut next = || fields.next().ok_or(Missing);
        let id = next()?.parse::<u64>().map_err(|_| Missing)?;
        let _parent = next()?;
        let device = next()?;
        let root = next()?;
        let path = next()?;
        let options = next()?;
        let mut tail = right.split(' ');
        let kind = tail.next().ok_or(Missing)?;
        let source = tail.next().ok_or(Missing)?;
        let super_options = tail.next().ok_or(Missing)?;
        if device == base.device || device == db.device {
            require(readonly(options) && readonly(super_options))?;
        }
        let (index, expected, disk) = match path {
            "/" => (0, base, "/dev/vda"),
            "/etc/userdb" => (1, db, "/dev/vdb"),
            _ => {
                // No overmounts anywhere in the sealed configuration, code
                // or library trees. Private volatile mounts are unrelated.
                require(!matches!(
                    path.split('/').nth(1),
                    Some("etc" | "usr" | "bin" | "lib" | "lib64")
                ))?;
                continue;
            }
        };
        if index == 1 {
            require(
                ["nosuid", "nodev", "noexec"]
                    .iter()
                    .all(|flag| options.split(',').any(|opt| opt == *flag)),
            )?;
        }
        require(
            !seen[index]
                && id == expected.id
                && device == expected.device
                && root == "/"
                && kind == "ext4"
                && source == disk,
        )?;
        seen[index] = true;
    }
    require(seen == [true; 2])
}

fn child(parent: &File, name: &str, directory: bool) -> Observation<File> {
    require(!matches!(name, "" | "." | "..") && !name.contains('/'))?;
    let flags = if directory {
        READ | OFlags::DIRECTORY
    } else {
        READ
    };
    Ok(fs::openat(parent, name, flags, Mode::empty())?.into())
}

struct Tree {
    dir: File,
    mount: Mount,
}

// Match the per-executable ceiling in tools/ci/paired_nss/base_stage.py.
const ROLE_BYTES: u64 = 320 << 20;

fn digest_file(file: &mut File, limit: u64, executable: bool, until: Ns) -> Observation<Digest> {
    before(until)?;
    let info = fs::fstat(file.as_fd())?;
    let len = u64::try_from(info.st_size).map_err(|_| Missing)?;
    require((1..=limit).contains(&len) && (!executable || info.st_mode & 0o111 == 0o111))?;
    let mut digest = Sha256::new();
    let mut read = 0;
    let mut buf = [0; 64 * 1024];
    loop {
        before(until)?;
        let n = file.read(&mut buf).map_err(|_| Missing)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        require(read <= len)?;
        digest.update(&buf[..n]);
    }
    require(read == len)?;
    Ok(digest.finalize().into())
}

impl Tree {
    fn open(&self, path: &str, directory: bool) -> Observation<File> {
        let mut parts = path.split('/').peekable();
        let mut current = None;
        while let Some(name) = parts.next() {
            let dir = directory || parts.peek().is_some();
            let file = child(current.as_ref().unwrap_or(&self.dir), name, dir)?;
            require(inspect(&file, dir)?.mount == self.mount.root.mount)?;
            current = Some(file);
        }
        current.ok_or(Missing)
    }

    fn small(&self, path: &str, max: u64) -> Observation<Vec<u8>> {
        let file = self.open(path, false)?;
        let len = file.metadata().map_err(|_| Missing)?.len();
        require((1..=max).contains(&len))?;
        let mut bytes = Vec::new();
        file.take(len + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Missing)?;
        require(bytes.len() as u64 == len)?;
        Ok(bytes)
    }

    fn digest(&self, path: &str, limit: u64, executable: bool, until: Ns) -> Observation<Digest> {
        before(until)?;
        let mut file = self.open(path, false)?;
        digest_file(&mut file, limit, executable, until)
    }
}

fn trees() -> Observation<(Tree, Tree)> {
    let dir = File::from(fs::open("/", READ | OFlags::DIRECTORY, Mode::empty())?);
    let base = Tree {
        mount: Mount::read(&dir, "vda")?,
        dir,
    };
    let dir = child(&base.open("etc", true)?, "userdb", true)?;
    let db = Tree {
        mount: Mount::read(&dir, "vdb")?,
        dir,
    };
    mounts(
        &kernel("/proc/self/mountinfo", libc::PROC_SUPER_MAGIC, 256 << 10)?,
        &base.mount,
        &db.mount,
    )?;
    Ok((base, db))
}

// Exact account_images.py profile. No JSON normalization, alternate index,
// extra record or fall-through to the local passwd file. ADR 0101 option 1
// gives the lookup service its own static, locked non-login identity.
const SYSTEM: [(&str, u32); 8] = [
    ("daemon", 1),
    ("messagebus", 100),
    ("systemd-network", 101),
    ("systemd-resolve", 102),
    ("systemd-timesync", 103),
    ("arx-candidate", 980),
    ("arx-observer", 981),
    ("arx-lookup", 982),
];
const NSS: &[u8] = b"passwd: systemd\ngroup: files\ninitgroups: files\nshadow: files\ngshadow: files\nhosts: files\n";

fn fixed_accounts() -> Bytes {
    let mut passwd = String::from(
        "root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
    );
    let mut group = String::from(
        "root:x:0:\nnogroup:x:65534:\nadm:x:4:\ntty:x:5:\ndisk:x:6:\nutmp:x:43:\nsystemd-journal:x:999:\n",
    );
    for (name, id) in SYSTEM {
        passwd.push_str(&format!(
            "{name}:x:{id}:{id}::/nonexistent:/usr/sbin/nologin\n"
        ));
        group.push_str(&format!("{name}:x:{id}:\n"));
    }
    passwd.push_str("fixture:x:1061:1072::/nonexistent:/bin/sh\n");
    group.push_str("base:x:1072:\nalternate:x:1073:\nsudo:x:27:\nextra:x:1074:fixture\n");
    Bytes {
        passwd: passwd.into_bytes(),
        group: group.into_bytes(),
    }
}

fn record(name: &str, uid: u32, gid: u32, shell: &str) -> String {
    format!(
        "{{\"gid\":{gid},\"homeDirectory\":\"/nonexistent\",\"locked\":true,\"shell\":\"{shell}\",\"uid\":{uid},\"userName\":\"{name}\"}}\n"
    )
}

fn selection(forward: &[u8], reverse: &[u8]) -> Observation<Boot> {
    require(forward == reverse)?;
    for (gid, boot) in [(1072, Boot::Control), (1073, Boot::Changed)] {
        if forward == record("fixture", 1061, gid, "/bin/sh").as_bytes() {
            return Ok(boot);
        }
    }
    Err(Missing)
}

fn names(dir: &File, mut expected: BTreeSet<String>) -> Observation<()> {
    let max = expected.len() + 2;
    for (i, entry) in fs::Dir::read_from(dir)?.enumerate() {
        require(i < max)?;
        let entry = entry?;
        let name = entry.file_name().to_str().map_err(|_| Missing)?;
        require(matches!(name, "." | "..") || expected.remove(name))?;
    }
    require(expected.is_empty())
}

fn userdb(db: &Tree, until: Ns) -> Observation<(Boot, Digest)> {
    let mut expected = BTreeSet::from([String::from("lost+found")]);
    let mut digest = Sha256::new();
    let mut pair = |name: &str, uid: u32| {
        before(until)?;
        let mut read = |key: String| {
            let bytes = db.small(&key, 512)?;
            digest.update(hash(&[key.as_bytes(), &bytes]));
            require(expected.insert(key))?;
            Ok::<_, Missing>(bytes)
        };
        Ok::<_, Missing>((read(format!("{name}.user"))?, read(format!("{uid}.user"))?))
    };
    for (name, uid) in SYSTEM {
        let (a, b) = pair(name, uid)?;
        require(a == b && a == record(name, uid, uid, "/usr/sbin/nologin").as_bytes())?;
    }
    let (a, b) = pair("fixture", 1061)?;
    names(&db.dir, expected)?;
    Ok((selection(&a, &b)?, digest.finalize().into()))
}

// Verify actual loader, libc, NSS and manager dependencies once against the
// same fixed package manifest as base_stage.py. Rechecks pin their entire
// immutable mount and exclude submounts instead of streaming the files again.
const PACKAGES: &str = include_str!("../../../../../tools/ci/paired_nss/base_stage.lock");

fn packages(base: &Tree, until: Ns) -> Observation<Digest> {
    let lock: Digest = Sha256::digest(PACKAGES.as_bytes()).into();
    require(
        hex::encode(lock) == "4be302ebf7a783f4f92f2b51a99f78ff30daf9c3a8de83921079da776e3c8cea",
    )?;
    for line in PACKAGES.lines().filter(|line| line.starts_with("  ")) {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let path = fields.next().ok_or(Missing)?;
        let len = fields
            .next()
            .ok_or(Missing)?
            .parse::<u64>()
            .map_err(|_| Missing)?;
        let pin = fields.next().ok_or(Missing)?;
        require(hex::encode(base.digest(path, len, false, until)?) == pin)?;
    }
    Ok(lock)
}

const DROP_IN: &[u8] = b"[Unit]\nRequires=dbus.service systemd-userdbd.service\nAfter=dbus.service systemd-userdbd.service\n";

fn definition(name: &str, service: &[u8], drop_in: &[u8]) -> Observation<Unit> {
    require(!service.is_empty() && !service.contains(&0) && drop_in == DROP_IN)?;
    let id = format!("arx-{name}.service");
    Ok(Unit {
        object: format!("/org/freedesktop/systemd1/unit/arx_2d{name}_2eservice"),
        definition: hash(&[id.as_bytes(), service, drop_in]),
        id,
    })
}

fn unit(base: &Tree, name: &str) -> Observation<Unit> {
    let path = format!("etc/systemd/system/arx-{name}.service");
    let directory = base.open(&format!("{path}.d"), true)?;
    names(&directory, BTreeSet::from([String::from("10-paired.conf")]))?;
    definition(
        name,
        &base.small(&path, 65536)?,
        &base.small(&format!("{path}.d/10-paired.conf"), 512)?,
    )
}

pub struct Enrollment {
    boot: Boot,
    backing: Backing,
    base: Mount,
    db: Mount,
    held: Handles<FixedAccounts>,
    bytes: Bytes,
    launches: Launches,
    candidate: Unit,
    service: Unit,
}

impl Enrollment {
    pub(super) fn read(until: Ns, gate: &Cell<Gate>) -> Observation<Self> {
        gate.set(Gate::BootId);
        before(until)?;
        let id = current_boot()?;
        gate.set(Gate::Mounts);
        let (base, db) = trees()?;
        gate.set(Gate::Handles);
        let mut check = || before(until).map_err(|_| Error::Identity);
        let held = Handles::open(FixedAccounts, &mut check).map_err(|_| Missing)?;
        let objects = held.objects();
        require(
            objects[0] == base.mount.root
                && objects
                    .iter()
                    .all(|o| o.mount == base.mount.root.mount && o.dev == base.mount.root.dev),
        )?;
        gate.set(Gate::Accounts);
        let bytes = read_pair(&held, &mut check).map_err(|_| Missing)?;
        require(bytes == fixed_accounts())?;
        let nss = base.small("etc/nsswitch.conf", 1024)?;
        require(nss == NSS)?;
        gate.set(Gate::Userdb);
        let (boot, source) = userdb(&db, until)?;
        let policy = hash(&[b"paired-policy", &nss, &bytes.passwd, &bytes.group, &source]);

        gate.set(Gate::Packages);
        let closure = packages(&base, until)?;
        gate.set(Gate::Units);
        let candidate = unit(&base, "candidate")?;
        let service = unit(&base, "lookup")?;
        let observer = unit(&base, "observer")?;
        gate.set(Gate::CandidateHash);
        let musl = base.digest("usr/libexec/arxcovo/candidate", ROLE_BYTES, true, until)?;
        gate.set(Gate::GnuHash);
        let gnu = base.digest("usr/libexec/arxcovo/gnu", ROLE_BYTES, true, until)?;
        require(musl != gnu)?;
        let release = hash(&[
            b"paired-base",
            &closure,
            &musl,
            &gnu,
            &candidate.definition,
            &service.definition,
            &observer.definition,
            &bytes.passwd,
            &bytes.group,
            &nss,
        ]);
        let epoch = Epoch { boot: id, release };
        let launches = Launches {
            epoch,
            candidate: hash(&[b"candidate", &release, &musl, &candidate.definition]),
            service: hash(&[b"lookup", &release, &gnu, &service.definition]),
        };
        let image = hash(&[
            b"paired-image",
            &release,
            &policy,
            &base.mount.root.dev.to_le_bytes(),
            &db.mount.root.dev.to_le_bytes(),
        ]);
        let view = Self {
            boot,
            backing: Backing {
                epoch,
                policy,
                image,
                objects,
            },
            base: base.mount,
            db: db.mount,
            held,
            bytes,
            launches,
            candidate,
            service,
        };
        gate.set(Gate::Recheck);
        view.recheck(until)?;
        Ok(view)
    }

    pub fn boot(&self) -> Boot {
        self.boot
    }

    pub fn pins(&self, bus_id: Id, owner: String) -> Pins<'_> {
        let ids = leaf_ids(self.backing.objects);
        Pins {
            view: View {
                epoch: self.backing.epoch,
                files: Files {
                    held: ids,
                    named: ids,
                    passwd: &self.bytes.passwd,
                    group: &self.bytes.group,
                },
                policy: self.backing.policy,
                candidate_launch: self.launches.candidate,
                service_launch: self.launches.service,
            },
            candidate: self.candidate.clone(),
            service: self.service.clone(),
            bus_id,
            owner,
        }
    }

    pub fn backing(&self) -> Backing {
        self.backing
    }

    pub fn recheck(&self, until: Ns) -> Observation<()> {
        before(until)?;
        let (base, db) = trees()?;
        require(
            base.mount == self.base
                && db.mount == self.db
                && current_boot()? == self.backing.epoch.boot,
        )?;
        // The operation's Local separately rereads every byte of each pair.
        // Require the protected names still resolve to the enrolled walks.
        self.held
            .reopen(&mut || before(until).map_err(|_| Error::Identity))
            .map_err(|_| Missing)?;
        before(until)
    }
}

#[cfg(test)]
#[path = "guest_view_tests.rs"]
mod tests;
