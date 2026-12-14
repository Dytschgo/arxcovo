use super::*;
use rustix::process::{Pid, Signal as ProcessSignal};
use sha2::{Digest, Sha256};
use std::{
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixListener,
            process::CommandExt,
        },
    },
    process::{Child, Command, Stdio},
    time::Instant,
};
use tokio::io::AsyncReadExt;

const CASE: &str =
    "service::owner_cli::cluster_control::tests::owner_private_pty_full_paste_and_refusals";
const CHILD: &str = "ARX_TEST_OWNER_PTY_CHILD";
const CLI_CASE: &str = "service::owner_cli::cluster_control::tests::owner_cli_production_pty_dispatch_and_daemon_credentials";
const CLI_SOCKET: &str = "ARX_TEST_OWNER_PTY_SOCKET";
const CLI_DAEMON: &str = "ARX_TEST_OWNER_PTY_DAEMON";

#[test]
fn owner_control_parser_is_explicit_and_closed() {
    let parse_args = |verb: &str, path: &str, uid: &str| {
        parse(
            &[
                "service",
                "cluster-control",
                verb,
                "--socket",
                path,
                "--daemon-uid",
                uid,
            ]
            .map(OsString::from),
        )
    };
    assert!(matches!(
        parse_args("mint", "/run/arx/control", "123"),
        Some((Action::Mint, _, 123))
    ));
    assert!(matches!(
        parse_args("join", "/run/arx/control", "123"),
        Some((Action::Join, _, 123))
    ));
    assert!(parse_args("remove", "/run/arx/control", "123").is_none());
    for bad in [
        "arx/control",
        "/run//arx/control",
        "/run/../control",
        "/run/control\n",
    ] {
        assert!(parse_args("mint", bad, "123").is_none());
    }
    for bad in ["0", "4294967295", "4294967296", "+123", "owner"] {
        assert!(parse_args("mint", "/run/arx/control", bad).is_none());
    }
}

fn valid_paste() -> Paste {
    // Independent ADR0040 wire construction with a large root field. This is a
    // synthetic parser fixture kept only in memory.
    let root = [0xa0; 3000];
    let mut inner = [3; 132];
    inner[32..64].fill(6);
    inner[64..96].copy_from_slice(&Sha256::digest(root));
    let check = Sha256::new()
        .chain_update(b"arxcovo/join/check/v2")
        .chain_update(&inner[..128])
        .finalize();
    inner[128..].copy_from_slice(&check[..4]);
    let mut body = vec![4, 192, 168, 1, 42, 0x23, 0x45];
    body.extend((u16::try_from(root.len()).expect("length fits in u16")).to_be_bytes());
    body.extend(root);
    body.extend(format!("arxj2-{}", hex::encode(inner)).bytes());
    let check = Sha256::new()
        .chain_update(b"arxcovo/join/transfer/v1")
        .chain_update(&body)
        .finalize();
    body.extend(&check[..4]);
    Paste::copy(format!("arxje1-{}", hex::encode(body)).as_bytes()).unwrap()
}

fn mode(file: &File) -> libc::termios {
    read_terminal_mode(file).unwrap()
}

fn noecho(file: &File) -> bool {
    mode(file).c_lflag & (libc::ECHO | libc::ICANON) == 0
}

fn child_case(case: &str) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        if case == "no-tty" {
            let result = control(Action::Mint, Path::new("/run/arx/control"), 20001).await;
            assert_eq!(result, Err(ControlError::Refused));
            return;
        }
        let mut signals = Signals::new().unwrap();
        let tty = Terminal::open().unwrap();
        if case == "display" {
            tty.display(&valid_paste()).await.unwrap();
            return;
        }
        let outcome = tty
            .acquire_paste(&mut signals, Duration::from_secs(4))
            .await;
        match case {
            "valid" => assert!(outcome.unwrap().bytes() == valid_paste().bytes()),
            "signal" | "overflow" | "extra" | "truncated" => {
                assert!(matches!(outcome, Err(ControlError::Refused)));
            }
            _ => panic!("unknown fixture"),
        }
    });
}

#[test]
fn owner_private_pty_full_paste_and_refusals() {
    if let Ok(case) = std::env::var(CHILD) {
        child_case(&case);
        return;
    }
    for case in [
        "valid",
        "overflow",
        "extra",
        "truncated",
        "signal",
        "display",
        "no-tty",
    ] {
        run_pty(case, None);
    }
}

fn run_pty(case: &str, target: Option<(&Path, u32)>) {
    let (mut master, slave) = open_pty(case);
    let original = mode(&slave);
    let mfd = master.as_raw_fd();
    let sfd = slave.as_raw_fd();
    nonblocking(&master);
    let attached = case != "no-tty";
    let mut command = Command::new(std::env::current_exe().unwrap());
    let selector = if let Some((path, daemon)) = target {
        command
            .env(CLI_SOCKET, path)
            .env(CLI_DAEMON, daemon.to_string());
        CLI_CASE
    } else {
        CASE
    };
    command
        .args(["--exact", selector, "--nocapture"])
        .env(CHILD, case)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the post-fork closure calls only descriptor and session syscalls.
    unsafe {
        command.pre_exec(move || {
            libc::close(mfd);
            if libc::setsid() < 0 || (attached && libc::ioctl(sfd, libc::TIOCSCTTY, 0) < 0) {
                return Err(io::Error::last_os_error());
            }
            libc::close(sfd);
            Ok(())
        });
    }
    if case == "backpressure" {
        saturate_output(&slave);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    let paste = valid_paste();
    assert!(paste.bytes().len() > 4096);
    send_pty_case(case, &master, &slave, &paste, &mut child, deadline);
    let observed = read_pty_output(case, &mut master, &mut child, deadline);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "private terminal fixture {case} failed with exit {:?}",
        output.status.code()
    );
    assert!(!output.stdout.windows(7).any(|b| b == b"arxje1-"));
    assert!(!output.stderr.windows(7).any(|b| b == b"arxje1-"));
    if case == "display" {
        assert!(observed.bytes().starts_with(paste.bytes()));
    } else {
        assert!(observed.bytes().is_empty(), "terminal leaked bytes");
    }
    if matches!(case, "partial-entry" | "partial-restore") {
        let diagnostic = if case == "partial-entry" {
            b"arxd: cluster-control-refused\n".as_slice()
        } else {
            b"arxd: cluster-control-terminal-restore-failed\n"
        };
        assert!(
            output
                .stderr
                .windows(diagnostic.len())
                .any(|bytes| bytes == diagnostic),
            "missing fixed diagnostic for {case}"
        );
    }
    if case == "late-suffix" {
        let suffix = &paste.bytes()[paste.bytes().len() - 64..];
        assert!(
            !output
                .stdout
                .windows(suffix.len())
                .any(|bytes| bytes == suffix)
        );
        assert!(
            !output
                .stderr
                .windows(suffix.len())
                .any(|bytes| bytes == suffix)
        );
        nonblocking(&slave);
        let mut next_reader = &slave;
        let mut private = InputChunk([0; 1024]);
        assert!(
            next_reader
                .read(&mut private.0)
                .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock),
            "paste suffix remained queued after restoration"
        );
    }
    verify_mode(&mode(&slave), &original).expect("original terminal mode restored");
}

fn open_pty(case: &str) -> (File, File) {
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty writes the descriptors to valid storage and the
    // optional outputs are omitted.
    let status = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(status, 0);
    // SAFETY: Successful openpty returned two distinct owned descriptors.
    let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
    if case == "valid-cr" {
        let mut inherited = mode(&slave);
        inherited.c_lflag |= libc::EXTPROC;
        write_terminal_mode(&slave, &inherited).unwrap();
        assert_ne!(mode(&slave).c_lflag & libc::EXTPROC, 0);
    }
    (master, slave)
}

fn send_pty_case(
    case: &str,
    master: &File,
    slave: &File,
    paste: &Paste,
    child: &mut Child,
    deadline: Instant,
) {
    if !matches!(
        case,
        "display" | "no-tty" | "wrong-daemon" | "partial-entry"
    ) {
        while !noecho(slave) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        if !noecho(slave) {
            expire(child);
        }
        match case {
            "valid" | "valid-cr" | "partial-restore" => {
                for bytes in paste.bytes().chunks(1024) {
                    send_input(master, bytes, deadline, child);
                    std::thread::sleep(Duration::from_millis(10));
                }
                let enter = if case == "valid-cr" { b"\r" } else { b"\n" };
                send_input(master, enter, deadline, child);
            }
            "overflow" => {
                for _ in 0..9 {
                    send_input(master, &[b'a'; 1024], deadline, child);
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            "extra" | "truncated" => {
                let bytes = paste.bytes();
                let end = bytes.len() - 8;
                for part in bytes[..end].chunks(1024) {
                    send_input(master, part, deadline, child);
                    std::thread::sleep(Duration::from_millis(10));
                }
                if case == "extra" {
                    let mut last = [0; 10];
                    last[..8].copy_from_slice(&bytes[end..]);
                    last[8..].copy_from_slice(b"\nx");
                    send_input(master, &last, deadline, child);
                } else {
                    send_input(master, b"\n", deadline, child);
                }
            }
            "backpressure" => send_input(master, b"invalid\n", deadline, child),
            "late-suffix" => {
                // A control byte refuses the frame. Send the remaining bytes
                // only after the production discard boundary has started.
                send_input(master, b"\x00", deadline, child);
                await_suffix_drain(child, deadline);
                assert!(noecho(slave), "suffix arrived outside the protected mode");
                let suffix = &paste.bytes()[paste.bytes().len() - 64..];
                send_input(master, suffix, deadline, child);
                send_input(master, b"\n", deadline, child);
            }
            "signal" => {
                process::kill_process(Pid::from_child(child), ProcessSignal::TERM).unwrap();
            }
            _ => unreachable!(),
        }
    }
}

fn read_pty_output(case: &str, master: &mut File, child: &mut Child, deadline: Instant) -> Paste {
    let mut observed = Paste::empty();
    if case == "backpressure" {
        // Keep the master unread until the child has completed restoration.
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                expire(child);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    } else {
        let mut chunk = InputChunk([0; 1024]);
        loop {
            match master.read(&mut chunk.0) {
                Ok(n) if n != 0 => assert!(observed.extend(&chunk.0[..n])),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                }
                _ => panic!("invalid private terminal observation"),
            }
            if Instant::now() >= deadline {
                expire(child);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    observed
}

pub(super) fn observe_suffix_drain() {
    if std::env::var(CHILD).as_deref() == Ok("late-suffix") {
        std::io::stderr().write_all(b"D").unwrap();
    }
}

pub(super) fn transition_readback(mut effective: libc::termios, restoring: bool) -> libc::termios {
    let case = std::env::var(CHILD);
    if (!restoring && case.as_deref() == Ok("partial-entry"))
        || (restoring && case.as_deref() == Ok("partial-restore"))
    {
        effective.c_lflag ^= libc::ECHO;
    }
    effective
}

fn await_suffix_drain(child: &mut std::process::Child, deadline: Instant) {
    let witness = child.stderr.as_mut().unwrap();
    nonblocking(witness);
    let mut marker = [0];
    loop {
        match witness.read(&mut marker) {
            Ok(1) if marker == *b"D" => return,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    expire(child);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => expire(child),
        }
    }
}

#[test]
fn owner_terminal_mode_keeps_libc_ioctl_compatibility() {
    // An ioctl policy can allow TCGETS/TCSETS and return EPERM for the *2 forms.
    // Keep libc calls on both the entry and restore paths.
    let controller = include_str!("../cluster_control.rs");
    assert!(controller.contains("libc::tcgetattr("));
    assert!(controller.contains("libc::tcsetattr(file.as_raw_fd(), libc::TCSANOW, mode)"));
    assert_eq!(controller.matches("read_terminal_mode(file)").count(), 2);
    assert!(controller.contains("write_terminal_mode(file, mode)"));
    assert!(!controller.contains("termios::tcgetattr("));
    assert!(!controller.contains("termios::tcsetattr("));
}

#[test]
fn owner_terminal_uses_libc_process_group_lookup() {
    // Rustix's getpgrp assumes success, which would hide a denied lookup.
    // Production must hand libc's signed result to the foreground decision.
    let controller = include_str!("../cluster_control.rs");
    let (_, foreground) = controller.split_once("fn foreground(&self)").unwrap();
    let (foreground, _) = foreground.split_once("\n    }").unwrap();
    let code = foreground
        .lines()
        .map(|line| line.split("//").next().unwrap().trim())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(code.contains("foreground_owned("));
    assert!(code.contains("|| unsafe { libc::getpgrp() },"));
    assert!(!code.contains("process::getpgrp("));
}

#[test]
fn owner_terminal_refuses_when_process_group_lookup_fails() {
    // A policy can let both PTY ioctls succeed but deny getpgrp with EPERM.
    // The same passing session and terminal-group lookups admit the matching
    // group and refuse libc's -1, so the getpgrp result decides the outcome.
    use std::cell::Cell;
    let session = Pid::from_raw(4242).unwrap();
    let group = Pid::from_raw(4243).unwrap();
    let decide = |current_group: libc::pid_t| {
        let calls = Cell::new(0);
        let result = foreground_owned(
            || Ok(session),
            || Ok(session),
            || Ok(group),
            || {
                calls.set(calls.get() + 1);
                current_group
            },
        );
        assert_eq!(calls.get(), 1, "the process-group lookup was not reached");
        result
    };

    decide(group.as_raw_pid()).expect("the matching foreground group is admitted");
    for failed in [-1, -group.as_raw_pid()] {
        assert_eq!(
            decide(failed).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    assert_eq!(
        decide(group.as_raw_pid() + 1).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    // Earlier lookup failures refuse without asking for the process group.
    let refused_early = |terminal_session: rustix::io::Result<Pid>,
                         own_session: rustix::io::Result<Pid>,
                         terminal_group: rustix::io::Result<Pid>| {
        foreground_owned(
            || terminal_session,
            || own_session,
            || terminal_group,
            || panic!("the process-group lookup ran after an earlier refusal"),
        )
        .unwrap_err()
        .kind()
    };
    let denied = rustix::io::Errno::PERM;
    for (terminal_session, own_session, terminal_group) in [
        (Err(denied), Ok(session), Ok(group)),
        (Ok(session), Err(denied), Ok(group)),
        (Ok(session), Ok(group), Ok(group)),
        (Ok(session), Ok(session), Err(denied)),
    ] {
        assert_eq!(
            refused_early(terminal_session, own_session, terminal_group),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[test]
fn owner_paste_mode_matches_linux_cfmakeraw_with_paste_overrides() {
    let (_master, slave) = open_pty("mode");
    let mut original = mode(&slave);
    original.c_iflag = !0;
    original.c_oflag = !0;
    original.c_lflag = !0;
    original.c_cflag = !libc::CSIZE | libc::CS7;
    original.c_cc[libc::VMIN] = 7;
    original.c_cc[libc::VTIME] = 9;

    let mut expected = original;
    expected.c_iflag = !(libc::IGNBRK
        | libc::BRKINT
        | libc::PARMRK
        | libc::ISTRIP
        | libc::INLCR
        | libc::IGNCR
        | libc::IXON);
    expected.c_oflag = !libc::OPOST;
    expected.c_lflag =
        !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN | libc::EXTPROC);
    expected.c_cflag = !(libc::CSIZE | libc::PARENB) | libc::CS8;
    expected.c_cc[libc::VMIN] = 1;
    expected.c_cc[libc::VTIME] = 0;
    verify_mode(&paste_input_mode(original), &expected).unwrap();

    // The raw conversion must enable CR-to-NL even if it was originally off.
    original.c_iflag &= !libc::ICRNL;
    verify_mode(&paste_input_mode(original), &expected).unwrap();
}

#[test]
fn owner_terminal_mode_verification_rejects_partial_kernel_update() {
    let (_master, slave) = open_pty("mode");
    let intended = paste_input_mode(mode(&slave));
    verify_mode(&intended, &intended).unwrap();

    let changes: [fn(&mut libc::termios); 13] = [
        |m| m.c_lflag ^= libc::ECHO,
        |m| m.c_lflag ^= libc::ECHONL,
        |m| m.c_lflag ^= libc::ICANON,
        |m| m.c_lflag ^= libc::ISIG,
        |m| m.c_lflag ^= libc::IEXTEN,
        |m| m.c_iflag ^= libc::ICRNL,
        |m| m.c_iflag ^= libc::ISTRIP,
        |m| m.c_oflag ^= libc::OPOST,
        |m| m.c_cflag ^= libc::PARENB,
        |m| m.c_line ^= 1,
        |m| m.c_cc[libc::VMIN] ^= 1,
        |m| m.c_cc[libc::VTIME] ^= 1,
        |m| m.c_cc[libc::VINTR] ^= 1,
    ];
    for change in changes {
        let mut effective = intended;
        change(&mut effective);
        // The same check rejects a denied raw transition or partial restore.
        assert_eq!(
            verify_mode(&effective, &intended).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            verify_mode(&intended, &effective).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

fn expire(child: &mut std::process::Child) -> ! {
    let _ = child.kill();
    let _ = child.wait();
    panic!("private terminal fixture deadline");
}

fn nonblocking(file: &impl AsFd) {
    assert!(crate::unix_ffi::set_status_flags(file.as_fd(), libc::O_NONBLOCK).is_ok());
}

fn send_input(
    mut master: &File,
    mut bytes: &[u8],
    deadline: Instant,
    child: &mut std::process::Child,
) {
    while !bytes.is_empty() {
        if Instant::now() >= deadline {
            expire(child);
        }
        match master.write(bytes) {
            Ok(size) if size != 0 => bytes = &bytes[size..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => expire(child),
        }
    }
}

fn saturate_output(mut slave: &File) {
    nonblocking(slave);
    for _ in 0..256 {
        match slave.write(&[b'#'; 512]) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
            Ok(size) if size != 0 => {}
            _ => panic!("unexpected PTY output state"),
        }
    }
    panic!("PTY output queue did not saturate");
}

fn hosted_ubuntu() -> bool {
    std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
        && std::env::var("RUNNER_OS").as_deref() == Ok("Linux")
        && std::env::var("CI").as_deref() == Ok("true")
        && std::env::var("GITHUB_REPOSITORY")
            .is_ok_and(|repo| repo.eq_ignore_ascii_case("Dytschgo/arxcovo"))
}

fn cli_child(case: &str) {
    let path = std::env::var_os(CLI_SOCKET).unwrap();
    let uid = std::env::var_os(CLI_DAEMON).unwrap();
    let verb = if matches!(case, "wrong-daemon" | "no-tty") {
        "mint"
    } else {
        "join"
    };
    let args = [
        "service".into(),
        "cluster-control".into(),
        verb.into(),
        "--socket".into(),
        path,
        "--daemon-uid".into(),
        uid,
    ];
    let actual = super::super::main(&args);
    assert_eq!(actual, if case == "valid-cr" { 0 } else { 6 });
}

async fn provision(program: &str, args: &[&str], paths: &[&Path]) {
    let mut command = tokio::process::Command::new("/usr/bin/sudo");
    command
        .args(["-n", "--", program])
        .args(args)
        .args(paths)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    assert!(
        timeout(Duration::from_secs(2), command.status())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

// This separate UID owns the checked endpoint. Only one actual Join frame
// may reach its synthetic dispatcher, and it verifies the exact fixture bytes.
const SYNTHETIC_DAEMON: &str = r"
import hashlib
import os
import select
import socket
import struct
import sys

def fixture():
    def check(label, data):
        return hashlib.sha256(label + data).digest()[:4]
    root = bytes([160]) * 3000
    inner = bytes([3]) * 32 + bytes([6]) * 32 + hashlib.sha256(root).digest() + bytes([3]) * 32
    inner += check(b'arxcovo/join/check/v2', inner)
    body = bytes.fromhex('04c0a8012a2345') + len(root).to_bytes(2, 'big') + root
    body += b'arxj2-' + inner.hex().encode('ascii')
    body += check(b'arxcovo/join/transfer/v1', body)
    return b'arxje1-' + body.hex().encode('ascii')

path, wrong, owner = sys.argv[1:]
try:
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)
        os.chmod(path, 0o660)
        server.listen(4)
        sys.stdout.buffer.write(b'R')
        sys.stdout.buffer.flush()
        calls = 0
        while True:
            ready, _, _ = select.select([server, sys.stdin], [], [], 20)
            assert ready
            if server in ready:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(2)
                    assert struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] == int(owner)
                    with conn.makefile('rb') as source:
                        header = source.read(7)
                        assert header[:5] == b'ARXO\x02'
                        payload = fixture()
                        assert int.from_bytes(header[5:], 'big') == len(payload)
                        assert source.read(len(payload)) == payload and source.read(1) == b''
                    calls += 1
                    conn.sendall(b'ARXO\x0c\x00\x00')
                    conn.shutdown(socket.SHUT_WR)
            if sys.stdin in ready:
                assert sys.stdin.buffer.read(1) == b''
                assert calls == 1
                break
finally:
    for entry in (path, wrong):
        try:
            os.unlink(entry)
        except FileNotFoundError:
            pass
";

#[test]
fn owner_cli_production_pty_dispatch_and_daemon_credentials() {
    if let Ok(case) = std::env::var(CHILD) {
        cli_child(&case);
        return;
    }
    if hosted_ubuntu() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(production_pty());
    }
}

async fn production_pty() {
    const DAEMON: u32 = 65534; // nobody
    let (owner, group) = (
        crate::unix_ffi::effective_uid(),
        crate::unix_ffi::effective_gid(),
    );
    assert!(owner != 0 && owner != DAEMON && group != 0);
    let base = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
    let dir = base.path().join("owner");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("control");
    let wrong = dir.join("wrong");
    let impostor = UnixListener::bind(&wrong).unwrap();
    impostor.set_nonblocking(true).unwrap();
    std::fs::set_permissions(&wrong, std::fs::Permissions::from_mode(0o660)).unwrap();

    // Match trusted filesystem metadata on both paths. The impostor's
    // listening descriptor keeps the runner UID recorded at listen time.
    provision(
        "/usr/bin/chown",
        &["--", &format!("{DAEMON}:{group}")],
        &[&dir, &wrong],
    )
    .await;
    provision("/usr/bin/chmod", &["--", "2710"], &[&dir]).await;
    let metadata = std::fs::symlink_metadata(&dir).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
        (DAEMON, group, 0o2710)
    );
    let metadata = std::fs::symlink_metadata(&wrong).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
        (DAEMON, group, 0o660)
    );

    let mut daemon = start_synthetic_daemon(&path, &wrong, owner, group).await;
    for case in [
        "valid-cr",
        "overflow",
        "extra",
        "truncated",
        "signal",
        "backpressure",
        "late-suffix",
        "partial-entry",
        "partial-restore",
        "no-tty",
    ] {
        run_pty(case, Some((&path, DAEMON)));
    }
    run_pty("wrong-daemon", Some((&wrong, DAEMON)));
    let (mut accepted, _) = impostor
        .accept()
        .expect("the metadata-qualified socket was reachable");
    accepted
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut received = [0; 1];
    assert_eq!(
        accepted.read(&mut received).unwrap(),
        0,
        "unexpected request to wrong daemon"
    );

    drop(daemon.stdin.take());
    assert!(
        timeout(Duration::from_secs(4), daemon.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    std::fs::remove_dir(&dir).unwrap();
}

async fn start_synthetic_daemon(
    path: &Path,
    wrong: &Path,
    owner: u32,
    group: u32,
) -> tokio::process::Child {
    let mut daemon = tokio::process::Command::new("/usr/bin/sudo")
        .args([
            "-n",
            "--",
            "/usr/bin/setpriv",
            "--reuid",
            "65534",
            "--regid",
            &group.to_string(),
            "--clear-groups",
            "--no-new-privs",
            "--",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-c",
            SYNTHETIC_DAEMON,
        ])
        .arg(path)
        .arg(wrong)
        .arg(owner.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut ready = [0];
    timeout(
        Duration::from_secs(4),
        daemon.stdout.as_mut().unwrap().read_exact(&mut ready),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ready, *b"R");
    daemon
}
