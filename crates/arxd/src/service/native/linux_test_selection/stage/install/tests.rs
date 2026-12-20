//! Exercise the real writer, parser, and recovery verifier on a private tmpfs tree.
#![forbid(unsafe_code)]

use super::{
    super::tests::{ARXD, B1, fresh, read, set},
    *,
};
use crate::service::{
    config::tests::FakeResolver,
    linux_test_vm_enrollment::tests::{GID, UID},
    native::linux_test_selection::tests::{ConfigFixture, write},
    owner_cli::linux_test::{ClockReading, ReadbackRequest},
};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    fs::{self, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
    sync::mpsc,
    thread,
};

const KEY: &str = "linux-test-recovery.seed";

fn inputs() -> [Vec<u8>; 5] {
    set(None, |record, v| {
        let remove = |v: &mut Value, keys: &[&str]| {
            for key in keys {
                v.as_object_mut().unwrap().remove(*key).unwrap();
            }
        };
        match record {
            "host" => {
                remove(v, &["distribution"]);
                remove(
                    &mut v["assets"],
                    &["launch_closure", "p0_manager", "writer_manager"],
                );
                remove(&mut v["guest"], &["publisher"]);
            }
            "release" => remove(
                v,
                &[
                    "candidate",
                    "host",
                    "expected_elf",
                    "public_preimage",
                    "recovery_key",
                ],
            ),
            "preparation" => remove(
                v,
                &[
                    "release",
                    "candidate_sha256",
                    "public_preimage",
                    "invocation",
                    "boot",
                    "nonce",
                ],
            ),
            _ => unreachable!(),
        }
    })
}

pub(super) struct Fixture {
    pub(super) config: ConfigFixture,
    units: PathBuf,
    source: PathBuf,
}

pub(super) fn directory(file: &File) -> Dir<'_> {
    let m = file.metadata().unwrap();
    Dir {
        file,
        owner: (m.uid(), m.gid()),
    }
}

impl Fixture {
    pub(super) fn new() -> Self {
        let config = ConfigFixture::new();
        let units = config.dir.join("units");
        let source = config.dir.join("linux-test-input");
        for (dir, mode) in [(&units, 0o755), (&source, 0o700)] {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, Permissions::from_mode(mode)).unwrap();
        }
        for (name, bytes) in NAMES.into_iter().zip(inputs()) {
            write(&source.join(name.to_str().unwrap()), &bytes);
        }
        Self {
            config,
            units,
            source,
        }
    }

    pub(super) fn install(&self, manager: &Fake) -> Result<()> {
        self.install_with_wait(manager, RESTART_LOCK_TIMEOUT, thread::sleep)
    }

    fn install_with_wait(
        &self,
        manager: &Fake,
        timeout: Duration,
        sleep: impl Fn(Duration),
    ) -> Result<()> {
        let source = File::open(&self.source).unwrap();
        let config = File::open(&self.config.dir).unwrap();
        let units = File::open(&self.units).unwrap();
        let manifest = Manifest {
            b1: [B1; 32],
            arxd: [ARXD; 32],
            lookup: [1; 32],
        };
        Installer {
            config: directory(&config),
            source: directory(&source),
            units: directory(&units),
            layout: &self.config.layout,
            resolver: &FakeResolver::default(),
            boot: [0x1b; 16],
            manifest: &manifest,
        }
        .publish(manager, || Ok(()), timeout, sleep)
    }

    pub(super) fn path(&self, i: usize) -> PathBuf {
        self.config.dir.join(NAMES[i].to_str().unwrap())
    }
}

#[derive(Default)]
pub(super) struct Fake {
    running: bool,
    pid: bool,
    checked_stopped: Cell<bool>,
    on_restart: Option<Box<dyn Fn()>>,
    restarted: Cell<Option<Instant>>,
    observations: Cell<u32>,
    change_invocation: bool,
}

impl Manager for Fake {
    fn show(&self, name: &'static str) -> Result<Vec<u8>> {
        let live = self.restarted.get().is_some();
        if !live {
            self.checked_stopped.set(true);
        }
        let running = live || (self.running && name == "arxcovo-writer-manager.service");
        let (active, sub, pid) = if running {
            ("active", "running", 42)
        } else {
            ("inactive", "dead", 0)
        };
        let mut id = [0x1a; 16];
        if live {
            self.observations.set(self.observations.get() + 1);
            if self.change_invocation && self.observations.get() > 1 {
                id = [0x1c; 16];
            }
        }
        Ok(format!("Id={name}\nLoadState=loaded\nActiveState={active}\nSubState={sub}\nResult=success\nMainPID={pid}\nControlPID=0\nControlGroup=\nSlice=system.slice\nJob=\nInvocationID={}\n",hex::encode(id)).into_bytes())
    }

    fn empty(&self, name: &str) -> Result<()> {
        let procs = if self.pid && name == "arxcovo-p0-manager.service" {
            "42\n"
        } else {
            ""
        };
        systemd::vacant(procs, "populated 0\nfrozen 0\n")
    }

    fn restart(&self) -> Result<()> {
        if let Some(on_restart) = &self.on_restart {
            on_restart();
        }
        self.restarted.set(Some(Instant::now()));
        Ok(())
    }
}

#[test]
fn restart_waits_for_the_eager_inventory_reader_before_publishing() {
    let f = Fixture::new();
    let config = File::open(&f.config.dir).unwrap();
    let (start, restarting) = mpsc::channel();
    let (locked, ready) = mpsc::channel();
    let (retry, contended) = mpsc::channel();
    let reader = thread::spawn(move || {
        restarting.recv().unwrap();
        flock(config.as_fd(), libc::LOCK_SH | libc::LOCK_NB).unwrap();
        locked.send(()).unwrap();
        // Start the hold time only after the writer saw real contention.
        contended.recv().unwrap();
        thread::sleep(Duration::from_millis(45));
        drop(config);
    });
    let manager = Fake {
        on_restart: Some(Box::new(move || {
            start.send(()).unwrap();
            ready.recv().unwrap();
        })),
        ..Fake::default()
    };
    let result = f.install_with_wait(&manager, RESTART_LOCK_TIMEOUT, move |delay| {
        let _ = retry.send(());
        thread::sleep(delay);
    });
    drop(manager);
    reader.join().unwrap();
    result.unwrap();
    assert!((0..NAMES.len()).all(|i| f.path(i).is_file()));
    assert!(read(&f.config, &fresh).unwrap().is_some());
}

#[test]
fn restart_reader_past_the_deadline_leaves_all_stage_files_absent() {
    let f = Fixture::new();
    let config = File::open(&f.config.dir).unwrap();
    let manager = Fake {
        on_restart: Some(Box::new(move || {
            flock(config.as_fd(), libc::LOCK_SH | libc::LOCK_NB).unwrap();
        })),
        ..Fake::default()
    };
    let timeout = Duration::from_millis(35);
    assert_eq!(
        f.install_with_wait(&manager, timeout, thread::sleep),
        Err(Error::Layout)
    );
    assert!(manager.restarted.get().unwrap().elapsed() >= timeout);
    assert_eq!(manager.observations.get(), 0);
    assert!((0..NAMES.len()).all(|i| !f.path(i).try_exists().unwrap()));
}

#[test]
fn initial_config_contention_neither_waits_nor_contacts_the_manager() {
    let f = Fixture::new();
    flock(f.config.parent.as_fd(), libc::LOCK_SH | libc::LOCK_NB).unwrap();
    let manager = Fake::default();
    assert_eq!(
        f.install_with_wait(&manager, RESTART_LOCK_TIMEOUT, |_| panic!(
            "unexpected wait"
        )),
        Err(Error::Layout)
    );
    assert!(!manager.checked_stopped.get());
    assert!(manager.restarted.get().is_none());
}

#[test]
fn interrupted_relock_retries_but_permanent_errors_stop_immediately() {
    let mut attempts = [
        Err(ErrorKind::Interrupted.into()),
        Err(ErrorKind::PermissionDenied.into()),
    ]
    .into_iter();
    let waits = Cell::new(0);
    let result = lock_after_restart(
        || attempts.next().unwrap(),
        RESTART_LOCK_TIMEOUT,
        |delay| {
            assert_eq!(delay, Duration::from_millis(25));
            waits.set(waits.get() + 1);
        },
    );
    assert_eq!(result, Err(Error::Layout));
    assert_eq!(waits.get(), 1);
    assert_eq!(attempts.len(), 0);
}

#[test]
fn installed_files_scopes_and_recovery_readback_round_trip() {
    let f = Fixture::new();
    f.install(&Fake::default()).unwrap();
    let stage = PrivateStage(read(&f.config, &fresh).unwrap().unwrap());
    assert_eq!(stage.publisher_pins().binary, "01".repeat(32));
    let assets = &stage.0.host_pins.assets;
    assert_eq!(assets.p0_manager.values(), ([ARXD; 32], 0x80005));
    assert_eq!(assets.writer_manager.values(), ([ARXD; 32], 0x80004));
    for i in 0..5 {
        let m = fs::metadata(f.path(i)).unwrap();
        assert_eq!((m.mode() & 0o7777, m.nlink()), (0o600, 1));
        assert!(m.len() <= 16_384);
    }
    assert_eq!(fs::read_dir(&f.units).unwrap().count(), 11);
    for (id, gid) in [(0x77, GID + 100), (0x87, GID + 101)] {
        let scope = hex::encode([id; 16]);
        for role in ["quota-observer", "quota-observer-bound", "writer"] {
            let file = f
                .units
                .join(format!("arxcovo-linux-test-{role}-{scope}.service"));
            let text = fs::read_to_string(&file).unwrap();
            assert!(text.contains("Slice=arxcovo.slice"));
            // ADR 0100: setpriv, not systemd, sets exactly the scope's claim group.
            assert!(text.contains(&format!(
                "User={UID}\nGroup={GID}\nNoNewPrivileges=yes\nAmbientCapabilities=\n\
                 CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP\n"
            )));
            let entry = if role == "writer" {
                "linux-test-writer-helper"
            } else {
                "linux-test-observer-activation"
            };
            let launch = format!(
                "ExecStart=!/usr/bin/setpriv --reuid={UID} --regid={GID} --groups={gid} \
                 --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
                 -- /usr/local/libexec/arxcovo/arxd {entry}"
            );
            assert!(text.lines().any(|line| line == launch));
            assert!(!text.contains("SupplementaryGroups"));
            assert!(!text.contains('@'));
            let variable = if role == "writer" {
                "ARXCOVO_WRITER_SCOPE"
            } else {
                "ARXCOVO_OBSERVER_SCOPE"
            };
            let assignment = format!("Environment={variable}={scope}");
            assert!(text.lines().any(|line| line == assignment));
        }
    }
    let socket = fs::read_to_string(f.units.join("arxcovo-writer-provision.socket")).unwrap();
    assert!(socket.contains("Accept=yes"));
    assert!(!socket.contains("Service=arxcovo-writer-manager.service"));
    let provision = fs::read_to_string(f.units.join("arxcovo-writer-provision@.service")).unwrap();
    assert!(provision.contains("arxd linux-test-writer-provision"));
    let m = fs::metadata(f.config.dir.join(KEY)).unwrap();
    assert_eq!((m.mode() & 0o7777, m.nlink(), m.len()), (0o400, 1, 32));
    let seed = directory(&f.config.parent).key().unwrap().unwrap();
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed[..]).unwrap();
    let payload = json!({"purpose":"readback","version":1,"challenge":"23".repeat(32),
        "expires_utc_ms":1000,"expires_monotonic_ms":2000});
    let msg = ReadbackRequest::signing_bytes(&serde_json::to_vec(&payload).unwrap()).unwrap();
    let envelope = json!({"verb":"readback","payload":payload,"signature":hex::encode(pair.sign(&msg).as_ref())});
    let request = ReadbackRequest::parse(&serde_json::to_vec(&envelope).unwrap()).unwrap();
    let now = ClockReading {
        utc_ms: 900,
        monotonic_ms: 1900,
    };
    request.verify(&stage.release().2, now).unwrap();
    assert!(request.verify(&[1; 32], now).is_err());
    flock(f.config.parent.as_fd(), libc::LOCK_UN).unwrap();
    f.install(&Fake::default()).unwrap();
    let next = PrivateStage(read(&f.config, &fresh).unwrap().unwrap());
    assert_eq!(stage.release().2, next.release().2);
    assert_ne!(stage.digest(), next.digest());
}

#[test]
fn running_or_populated_refuses_before_any_write() {
    for running in [true, false] {
        let f = Fixture::new();
        let manager = Fake {
            running,
            pid: !running,
            ..Fake::default()
        };
        assert_eq!(f.install(&manager), Err(Error::Manager));
        assert!(manager.restarted.get().is_none());
        assert_eq!(fs::read_dir(&f.units).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&f.config.dir).unwrap().count(), 3);
        assert!(f.config.read().is_ok());
    }
    for events in [
        "",
        "populated 1\n",
        "populated 0\npopulated 1\n",
        "populated x",
    ] {
        assert!(systemd::vacant("", events).is_err());
    }
}

#[test]
fn restart_during_restage_withdraws_even_the_previous_preparation() {
    let f = Fixture::new();
    f.install(&Fake::default()).unwrap();
    assert!(f.path(4).exists());
    let manager = Fake {
        change_invocation: true,
        ..Fake::default()
    };
    assert_eq!(f.install(&manager), Err(Error::Manager));
    assert!((0..4).all(|i| f.path(i).exists()));
    assert!(!f.path(4).exists());
    assert!(read(&f.config, &fresh).is_err());
}

#[test]
fn recovery_custody_refuses_links_modes_lengths_and_masked_acls() {
    for kind in ["symlink", "mode", "link", "short", "acl", "zero"] {
        let f = Fixture::new();
        let key = f.config.dir.join(KEY);
        let other = f.config.dir.join("other");
        let bytes = match kind {
            "short" => vec![1; 31],
            "zero" => vec![0; 32],
            _ => vec![1; 32],
        };
        write(&key, &bytes);
        if kind != "mode" {
            fs::set_permissions(&key, Permissions::from_mode(0o400)).unwrap();
        }
        match kind {
            "symlink" => {
                fs::rename(&key, &other).unwrap();
                symlink(other, &key).unwrap();
            }
            "link" => fs::hard_link(&key, other).unwrap(),
            "acl" => {
                let mut acl = 2_u32.to_le_bytes().to_vec();
                for (tag, perm, id) in [
                    (1_u16, 4_u16, u32::MAX),
                    (2, 4, 4242),
                    (4, 0, u32::MAX),
                    (16, 0, u32::MAX),
                    (32, 0, u32::MAX),
                ] {
                    acl.extend(tag.to_le_bytes());
                    acl.extend(perm.to_le_bytes());
                    acl.extend(id.to_le_bytes());
                }
                rustix::fs::fsetxattr(
                    File::open(&key).unwrap(),
                    c"system.posix_acl_access",
                    &acl,
                    rustix::fs::XattrFlags::empty(),
                )
                .unwrap();
            }
            _ => {}
        }
        assert!(f.install(&Fake::default()).is_err(), "{kind}");
        assert!(!f.path(4).exists());
    }
}

#[test]
fn unsafe_targets_and_ambiguous_inputs_refuse_before_publication() {
    for kind in [
        "lock",
        "unit",
        "stage",
        "directory",
        "duplicate",
        "oversize",
    ] {
        let f = Fixture::new();
        let host = f.source.join(NAMES[2].to_str().unwrap());
        match kind {
            "lock" => lock(&f.config.parent).unwrap(),
            "unit" => symlink(f.config.layout.config(), f.units.join("arxcovo.slice")).unwrap(),
            "stage" => symlink(f.config.layout.config(), f.path(0)).unwrap(),
            "directory" => fs::set_permissions(&f.units, Permissions::from_mode(0o777)).unwrap(),
            "duplicate" => {
                let text = fs::read_to_string(&host).unwrap();
                write(&host, format!(r#"{{"version":4,{}"#, &text[1..]).as_bytes());
            }
            _ => write(&host, &vec![b' '; 16_385]),
        }
        assert!(f.install(&Fake::default()).is_err(), "{kind}");
        assert!(!f.config.dir.join(KEY).exists());
        assert!(!f.path(4).exists());
    }
}

#[test]
fn private_entry_claims_only_its_own_verb_and_rejects_arguments() {
    assert_eq!(install_entry(&["service".into()]), None);
    assert_eq!(
        install_entry(&["linux-test-stage-install".into(), "--path".into()]),
        Some(2)
    );
}

#[test]
fn refused_replacement_keeps_existing_preparation_and_unit_inodes() {
    let f = Fixture::new();
    f.install(&Fake::default()).unwrap();
    let unit = f.units.join("arxcovo-p0-manager.service");
    fs::write(&unit, b"prior unit").unwrap();
    let before = fs::metadata(f.path(4)).unwrap().ino();
    let manager = Fake {
        running: true,
        ..Fake::default()
    };
    assert_eq!(f.install(&manager), Err(Error::Manager));
    assert_eq!(fs::read(&unit).unwrap(), b"prior unit");
    assert_eq!(fs::metadata(f.path(4)).unwrap().ino(), before);
    assert!(read(&f.config, &fresh).unwrap().is_some());
}

#[test]
fn custody_loss_or_substitution_never_silently_rotates_a_release() {
    for missing in [true, false] {
        let f = Fixture::new();
        f.install(&Fake::default()).unwrap();
        let key = f.config.dir.join(KEY);
        fs::remove_file(&key).unwrap();
        if !missing {
            write(&key, &[3; 32]);
            fs::set_permissions(&key, Permissions::from_mode(0o400)).unwrap();
        }
        let previous = fs::read(f.path(3)).unwrap();
        assert_eq!(f.install(&Fake::default()), Err(Error::Config));
        assert_eq!(fs::read(f.path(3)).unwrap(), previous);
        assert_eq!(key.exists(), !missing);
    }
}
