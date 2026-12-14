//! Offline vector tests (ADR 0101, "Proof 3 vectors for this grounding").
//!
//! Every vector runs the real Layer A validator against `mock::Host`, a
//! scripted kernel with a fake PID 1 private bus, and checks both the outcome
//! and that entry closed every descriptor it opened.

pub(crate) mod dbus;
pub(crate) mod mock;

mod bus;
mod environment;
mod freshness;
mod grounding;
mod kernel;
mod profile;
mod roles;

use std::string::String;
use std::vec;
use std::vec::Vec;

use crate::host::{AF_UNIX, SOCK_STREAM, Stat};
use crate::refuse::Refuse;
use crate::{Token, pins};
use dbus::{StopPost, Val};
use mock::{Host, MANAGER_IFACE, MANAGER_OBJECT, StdFd, World};

pub(crate) const PID: i64 = 4242;
pub(crate) const INVOCATION: &str = "0123456789abcdeffedcba9876543210";
pub(crate) const UNIT_CGROUP: &str = "/system.slice/arxd.service";
pub(crate) const JOURNAL_DEV: u64 = 8;
pub(crate) const JOURNAL_INO_2: u64 = 12345;
pub(crate) const JOURNAL_INO_1: u64 = 12344;
pub(crate) const MAIN_PID: u32 = 4100;

pub(crate) fn invocation_bytes(hex: &str) -> Vec<u8> {
    (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub(crate) fn s(v: &str) -> Val {
    Val::S(v.into())
}

pub(crate) fn strings(v: &[&str]) -> Val {
    Val::As(v.iter().map(|s| String::from(*s)).collect())
}

pub(crate) fn watch_path() -> String {
    std::format!("/sys/fs/cgroup{UNIT_CGROUP}/memory.pressure")
}

pub(crate) fn journal(ino: u64) -> StdFd {
    StdFd {
        stat: Ok(Stat {
            dev: JOURNAL_DEV,
            ino,
            mode: 0o140_777,
            uid: 0,
            gid: 0,
        }),
        sock: Some((AF_UNIX, SOCK_STREAM)),
        peer: Some(pins::JOURNAL_STDOUT.to_vec()),
    }
}

pub(crate) fn stat(mode: u32) -> Stat {
    Stat {
        dev: 1,
        ino: 77,
        mode,
        uid: 0,
        gid: 0,
    }
}

/// The one `ExecStopPost` record of a current post-stop.
pub(crate) fn stop_post(start: u64) -> StopPost {
    StopPost {
        path: "/usr/local/libexec/arxcovo/arxd".into(),
        argv: vec![
            "/usr/local/libexec/arxcovo/arxd".into(),
            "service".into(),
            "stop-cleanup".into(),
            "--unit-abi=d2-2".into(),
        ],
        ignore: false,
        start_realtime: 1_700_000_000_000_000,
        start_monotonic: start,
        exit_realtime: 0,
        exit_monotonic: 0,
        pid: PID as u32,
        code: 0,
        status: 0,
    }
}

/// One row of the two-profile `systemd` table, as the tests spell it.
pub(crate) struct Row {
    pub version: &'static str,
    pub path: &'static str,
    pub lang: &'static str,
    /// The exact Manager `Environment`, in order.
    pub manager: [&'static str; 2],
}

/// Row 1, the Proof 3 guest.
pub(crate) const UBUNTU: Row = Row {
    version: "259.5-0ubuntu3",
    path: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
    lang: "C.UTF-8",
    manager: [
        "LANG=C.UTF-8",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
    ],
};

/// Row 2, Sentinel.
pub(crate) const ARCH: Row = Row {
    version: "262.1-1-arch",
    path: "/usr/local/sbin:/usr/local/bin:/usr/bin",
    lang: "en_US.UTF-8",
    manager: [
        "LANG=en_US.UTF-8",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/bin",
    ],
};

/// A process image: `argv`, `envp` and the world it starts in.
pub(crate) struct Fixture {
    pub argv: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
    pub w: World,
}

impl Fixture {
    /// A plain process with this `argv` and `envp`, no PID 1 grounding.
    pub fn plain(argv: &[&str], env: &[&str]) -> Fixture {
        Fixture {
            argv: argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
            env: env.iter().map(|e| e.as_bytes().to_vec()).collect(),
            w: World::new(PID),
        }
    }

    fn grounded(verb: &str, leaf: &str) -> Fixture {
        let mut w = World::new(PID);
        w.file(
            "/proc/self/cgroup",
            std::format!("0::{UNIT_CGROUP}/{leaf}\n").as_bytes(),
        );
        for kind in ["cpu", "io", "memory"] {
            w.file(
                &std::format!("/proc/pressure/{kind}"),
                b"some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            );
        }
        w.lstat("/run/systemd/notify", Ok(stat(0o140_777)));
        w.lstat("/run/arxcovo", Ok(stat(0o040_755)));
        w.lstat(&watch_path(), Ok(stat(0o100_644)));
        w.std[1] = journal(JOURNAL_INO_1);
        w.std[2] = journal(JOURNAL_INO_2);
        let b = &mut w.bus;
        b.set(MANAGER_OBJECT, MANAGER_IFACE, b"Version", s(UBUNTU.version));
        b.set(
            MANAGER_OBJECT,
            MANAGER_IFACE,
            b"Environment",
            strings(&UBUNTU.manager),
        );
        b.unit("InvocationID", Val::Ay(invocation_bytes(INVOCATION)));
        b.service("Environment", strings(&[]));
        b.service("EnvironmentFiles", Val::Asb(vec![]));
        b.service("PassEnvironment", strings(&[]));
        b.service("User", s(""));
        b.service("RuntimeDirectory", strings(&["arxcovo"]));
        b.service("NotifyAccess", s("main"));
        b.service("FileDescriptorStoreMax", Val::U(0));
        b.service("ControlGroup", s(UNIT_CGROUP));
        b.service("MemoryAccounting", Val::B(true));
        b.service("MemoryPressureWatch", s("auto"));
        b.service("MemoryPressureThresholdUSec", Val::T(200_000));
        let mut f = Fixture {
            argv: vec![
                pins::ARXD_PATH.to_vec(),
                b"service".to_vec(),
                verb.as_bytes().to_vec(),
                pins::UNIT_ABI_FLAG.to_vec(),
            ],
            env: Vec::new(),
            w,
        };
        f.set("INVOCATION_ID", INVOCATION);
        f.set("USER", "root");
        f.set("RUNTIME_DIRECTORY", "/run/arxcovo");
        f.set("SYSTEMD_EXEC_PID", "4242");
        f.set(
            "JOURNAL_STREAM",
            &std::format!("{JOURNAL_DEV}:{JOURNAL_INO_2}"),
        );
        f.set("MEMORY_PRESSURE_WATCH", &watch_path());
        f.set("MEMORY_PRESSURE_WRITE", "c29tZSAyMDAwMDAgMjAwMDAwMAA=");
        f.set("PATH", UBUNTU.path);
        f.set("LANG", UBUNTU.lang);
        f
    }

    /// Put this fixture on `row`: Manager `Version`, the service's `PATH`
    /// and `LANG`, and Manager `Environment`, all from that one row.
    pub fn on(mut self, row: &Row) -> Fixture {
        self.version(row.version);
        self.set("PATH", row.path);
        self.set("LANG", row.lang);
        self.manager_environment(&row.manager);
        self
    }

    /// Serve this Manager `Version` string.
    pub fn version(&mut self, version: &str) {
        self.w
            .bus
            .set(MANAGER_OBJECT, MANAGER_IFACE, b"Version", s(version));
    }

    /// Serve this Manager `Environment`.
    pub fn manager_environment(&mut self, env: &[&str]) {
        self.w
            .bus
            .set(MANAGER_OBJECT, MANAGER_IFACE, b"Environment", strings(env));
    }

    /// A valid Role 1 world: `ExecStart` of `arxd.service` in `start`.
    pub fn role1() -> Fixture {
        let mut f = Fixture::grounded("run", "supervisor");
        f.set("NOTIFY_SOCKET", "/run/systemd/notify");
        let b = &mut f.w.bus;
        b.service("MainPID", Val::U(PID as u32));
        b.service("ControlPID", Val::U(0));
        b.unit("SubState", s("start"));
        b.service("ExecMainPID", Val::U(PID as u32));
        b.service("ExecMainStartTimestampMonotonic", Val::T(900_000));
        b.service("ExecMainExitTimestampMonotonic", Val::T(0));
        f
    }

    /// A valid Role 2 world: `ExecStopPost` after a main process that exited
    /// with status 1, with `I = 1500 < L = 2000 < X = 5000 < U = 6000`.
    pub fn role2() -> Fixture {
        let mut f = Fixture::grounded("stop-cleanup", ".control");
        f.set("SERVICE_RESULT", "exit-code");
        f.set("EXIT_CODE", "exited");
        f.set("EXIT_STATUS", "1");
        let b = &mut f.w.bus;
        b.service("MainPID", Val::U(0));
        b.service("ControlPID", Val::U(PID as u32));
        b.unit("SubState", s("stop-post"));
        b.service("Result", s("exit-code"));
        b.service("RestartMode", s("normal"));
        b.unit("InactiveExitTimestampMonotonic", Val::T(1500));
        f.exec_main(MAIN_PID, 2000, 5000, 1, 1);
        f.w.bus
            .service("ExecStopPost", Val::StopPost(vec![stop_post(6000)]));
        f
    }

    /// Set the `ExecMain*` record.
    pub fn exec_main(&mut self, pid: u32, start: u64, exit: u64, code: i32, status: i32) {
        let b = &mut self.w.bus;
        b.service("ExecMainPID", Val::U(pid));
        b.service("ExecMainStartTimestampMonotonic", Val::T(start));
        b.service("ExecMainExitTimestampMonotonic", Val::T(exit));
        b.service("ExecMainCode", Val::I(code));
        b.service("ExecMainStatus", Val::I(status));
    }

    /// Replace `key`'s entry in place, or append it.
    pub fn set(&mut self, key: &str, value: &str) {
        let entry = std::format!("{key}={value}").into_bytes();
        let prefix = std::format!("{key}=").into_bytes();
        match self.env.iter_mut().find(|e| e.starts_with(&prefix)) {
            Some(slot) => *slot = entry,
            None => self.env.push(entry),
        }
    }

    pub fn remove(&mut self, key: &str) {
        let prefix = std::format!("{key}=").into_bytes();
        self.env.retain(|e| !e.starts_with(&prefix));
    }

    pub fn push(&mut self, entry: &str) {
        self.env.push(entry.as_bytes().to_vec());
    }

    /// Classify with `classify_arxd`. Asserts that every descriptor entry
    /// opened is closed again.
    pub fn run(self) -> (Result<Token, Refuse>, Host) {
        self.run_with(crate::roles::classify_arxd)
    }

    pub fn run_b1(self) -> (Result<Token, Refuse>, Host) {
        self.run_with(crate::roles::classify_b1)
    }

    fn run_with(
        self,
        classify: fn(&Host) -> Result<Token, Refuse>,
    ) -> (Result<Token, Refuse>, Host) {
        let h = Host::new(self.argv, self.env, self.w);
        let before = h.open_fds();
        let result = classify(&h);
        assert_eq!(
            h.open_fds(),
            before,
            "entry leaked or lost a descriptor ({result:?})"
        );
        (result, h)
    }

    pub fn outcome(self) -> Result<Token, Refuse> {
        self.run().0
    }
}

/// Run a fixture and require `token`.
pub(crate) fn accepts(f: Fixture, token: Token) -> Host {
    let (result, h) = f.run();
    assert_eq!(result, Ok(token));
    h
}

/// Run a fixture and require refusal for `why`.
pub(crate) fn refuses(f: Fixture, why: Refuse) -> Host {
    let (result, h) = f.run();
    assert_eq!(result, Err(why));
    h
}

#[test]
fn valid_role1_world_is_accepted() {
    let h = accepts(Fixture::role1(), Token::ServiceRun);
    assert_eq!(h.open_fds(), vec![0, 1, 2]);
}

#[test]
fn valid_role2_world_is_accepted() {
    let h = accepts(Fixture::role2(), Token::StopCleanup);
    assert_eq!(h.open_fds(), vec![0, 1, 2]);
}
