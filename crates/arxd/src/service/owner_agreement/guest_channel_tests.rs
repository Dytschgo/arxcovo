//! Exercise the same byte stream as the host runner. No guest qualification.
use super::*;
use roles::channel::exchange;
use std::io::{self, Read, Write};

// The native workspace must exist. Normalize only its single encoded JSON
// string in this fixture, before it enters the protocol. The real guest uses
// /work/arxcovo directly and never rewrites an issued binding.
fn fixture() -> Vec<u8> {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().to_str().unwrap();
    let (resolver, _, _) = paired(usize::MAX);
    let Outcome::Bound(bytes) = drive(&resolver, Trial::Control, workspace).unwrap() else {
        panic!()
    };
    let raw = String::from_utf8(bytes).unwrap();
    let field = serde_json::to_string(workspace).unwrap();
    assert_eq!(raw.matches(&field).count(), 1);
    raw.replace(&field, r#""/work/arxcovo""#).into_bytes()
}

struct Port {
    input: io::Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Port {
    fn new(tag: u8) -> Self {
        Self {
            input: io::Cursor::new([&[tag][..], &[7; 32]].concat()),
            output: Vec::new(),
        }
    }

    fn prior(&mut self, bytes: &[u8]) {
        self.input.get_mut().extend(Sha256::digest(bytes));
        self.input
            .get_mut()
            .extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
        self.input.get_mut().extend(bytes);
    }
}

impl Read for Port {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Port {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn wrong_boot_truncated_oversized_or_substituted_binding_stops_before_lookup() {
    let valid = fixture();
    for fault in 0..6 {
        let mut port = Port::new(b'B');
        port.prior(&valid);
        let frame = port.input.get_mut();
        let expected = match fault {
            0 => {
                frame[0] = b'A';
                Stop::Enrollment
            }
            1 => {
                frame.pop();
                Stop::Frame
            }
            2 => {
                frame[65..69].fill(0xff);
                Stop::Capacity
            }
            3 => {
                frame[33] ^= 1;
                Stop::Decision
            }
            4 => {
                frame[65..69].fill(0);
                Stop::Capacity
            }
            _ => {
                // A matching wire pin alone cannot authorize a different fixture.
                port = Port::new(b'B');
                port.prior(b"{}");
                Stop::Decision
            }
        };
        assert_eq!(
            exchange(&mut port, Boot::Changed, |_| panic!()),
            Err(expected)
        );
        assert!(port.output == b"ARXNSS1 READY\n");
    }
}

#[test]
fn no_success_record_on_early_failure_or_wrong_outcome_and_ack_is_required() {
    for result in [
        Err(Stop::Manager),
        Ok(Outcome::RefusedBoth),
        Ok(Outcome::Bound(vec![1])),
    ] {
        let mut port = Port::new(b'A');
        assert!(exchange(&mut port, Boot::Control, |_| result).is_err());
        assert!(port.output == b"ARXNSS1 READY\n");
    }
    let mut missing_ack = Port::new(b'A');
    assert_eq!(
        exchange(&mut missing_ack, Boot::Control, |_| Ok(Outcome::Bound(
            fixture()
        ))),
        Err(Stop::Frame)
    );
    let mut changed = Port::new(b'B');
    changed.prior(&fixture());
    assert_eq!(
        exchange(&mut changed, Boot::Changed, |_| Err(Stop::Manager)),
        Err(Stop::Manager)
    );
    assert!(changed.output == b"ARXNSS1 READY\n");
}

#[test]
fn channel_cannot_report_a_binding_without_enrolled_candidate_start() {
    let (pins, _, _, source, _) = inputs(Role::Candidate);
    let guest = GuestBoot {
        pins,
        backing: source.backing,
        manager: Unavailable,
        evidence: Unavailable,
        observe: |_: Scope| -> Observation<Observer> { unreachable!() },
    };
    let mut port = Port::new(b'A');
    assert!(
        guest
            .candidate_on(&mut port, Boot::Control, &mut Monitor::default())
            .is_err()
    );
    assert!(port.output == b"ARXNSS1 READY\n");
}

// The ordinary GNU CI job has Python. The static guest binary requires no
// interpreter. Use two private sockets so the real Python host must observe
// EOF on A before it can transfer the exact synthetic binding to B.
#[cfg(target_env = "gnu")]
#[test]
fn python_host_transfers_the_rust_binding_and_requires_both_comparison_stops() {
    use std::{
        os::{fd::OwnedFd, unix::net::UnixStream},
        process::{Command, Stdio},
        time::Duration,
    };
    let (mut a, first) = UnixStream::pair().unwrap();
    let (mut b, second) = UnixStream::pair().unwrap();
    for port in [&a, &b] {
        port.set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        port.set_write_timeout(Some(Duration::from_secs(15)))
            .unwrap();
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ci/paired_nss");
    let mut host = Command::new("python3")
        .current_dir(root)
        .args([
            "-I",
            "-B",
            "-c",
            r"
import os, socket, sys, time
sys.path.insert(0, os.getcwd())
import boots
end = time.monotonic_ns() + 10_000_000_000
with socket.socket(fileno=0) as a, socket.socket(fileno=1) as b:
    prior = boots._exchange(a, None, end)
    boots._exchange(b, prior, end)
",
        ])
        .stdin(Stdio::from(OwnedFd::from(first)))
        .stdout(Stdio::from(OwnedFd::from(second)))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let bytes = fixture();
    let first = exchange(&mut a, Boot::Control, |trial| {
        assert!(matches!(trial, Trial::Control));
        Ok(Outcome::Bound(bytes.clone()))
    });
    drop(a);
    let (resolver, client, service) = paired(1);
    let second = exchange(&mut b, Boot::Changed, |trial| {
        let Trial::Changed { prior, pin } = trial else {
            panic!()
        };
        assert!(prior == bytes);
        drive(&resolver, Trial::Changed { prior, pin }, "/work/arxcovo")
    });
    drop(b);
    let status = host.wait().unwrap();
    first.unwrap();
    second.unwrap();
    assert!(status.success());
    for trace in [client, service] {
        assert_eq!(trace.watches_dropped.get(), 2);
    }
}
