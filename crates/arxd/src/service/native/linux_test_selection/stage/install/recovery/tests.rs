//! R2-07A/R2-08A command paths on a private tmpfs tree, with injected identity, clocks and
//! systemd observations. The seed checks, signer, verifier and withdrawal are the real ones.
#![forbid(unsafe_code)]

use super::{
    super::tests::{Fake, Fixture, directory},
    *,
};
use crate::service::{
    linux_test_installed::release::tests::qualified::{self, Qualified},
    native::linux_test_selection::tests::{ConfigFixture, write},
    owner_cli::linux_test::{Bindings, NonzeroHex, Outcome, ReleaseRecord},
};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    collections::BTreeMap,
    fs::{self, Permissions},
    io::Cursor,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

const KEY: &str = "linux-test-recovery.seed";
/// A distinctive seed, so raw, hex and base64 leaks are all recognizable.
const SEED: &[u8; 32] = b"SEED-MUST-NEVER-LEAK-0123456789!";
const NOW: ClockReading = ClockReading {
    utc_ms: 1_800_000_000_000,
    monotonic_ms: 9_000_000,
};
const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const UNITS: [&str; 3] = [
    "arxd.service",
    "arxcovo-p0-manager.service",
    "arxcovo-writer-manager.service",
];

/// One scripted systemd view; `fault` names a unit and how it is not stopped.
#[derive(Clone, Copy, Default)]
struct Units {
    fault: Option<(&'static str, &'static str)>,
}

impl Manager for Units {
    fn show(&self, name: &'static str) -> Result<Vec<u8>> {
        let fault = self.fault.filter(|(unit, _)| *unit == name).map(|f| f.1);
        let (active, sub, result, pid, job) = match fault {
            Some("running") => ("active", "running", "success", "42", ""),
            Some("activating") => ("activating", "start", "success", "42", ""),
            Some("deactivating") => ("deactivating", "stop-sigterm", "success", "42", ""),
            Some("failed") => ("failed", "failed", "exit-code", "0", ""),
            Some("job") => ("inactive", "dead", "success", "0", "7"),
            _ => ("inactive", "dead", "success", "0", ""),
        };
        Ok(format!("Id={name}\nLoadState=loaded\nActiveState={active}\nSubState={sub}\nResult={result}\nMainPID={pid}\nControlPID=0\nControlGroup=\nSlice=system.slice\nJob={job}\nInvocationID=\n").into_bytes())
    }

    fn empty(&self, name: &str) -> Result<()> {
        if self.fault == Some((name, "populated")) {
            super::super::systemd::vacant("", "populated 1\n")
        } else {
            super::super::systemd::vacant("", "populated 0\nfrozen 0\n")
        }
    }

    fn restart(&self) -> Result<()> {
        unreachable!("withdrawal never restarts a unit")
    }
}

struct TestHost {
    dir: PathBuf,
    /// Expected seed owner; production pins `(0, 0)`.
    owner: (u32, u32),
    /// How many identity checks still succeed.
    root: Cell<u32>,
    opened: Cell<bool>,
    withdrew: Cell<bool>,
    now: ClockReading,
    units: Units,
}

impl TestHost {
    fn new(dir: &Path) -> Self {
        let m = fs::metadata(dir).unwrap();
        Self {
            dir: dir.to_path_buf(),
            owner: (m.uid(), m.gid()),
            root: Cell::new(u32::MAX),
            opened: Cell::new(false),
            withdrew: Cell::new(false),
            now: NOW,
            units: Units::default(),
        }
    }
}

impl Host for TestHost {
    fn owner(&self) -> Result<()> {
        let left = self.root.get();
        if left == 0 {
            return Err(Error::OwnerRequired);
        }
        self.root.set(left - 1);
        Ok(())
    }

    fn seed(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.opened.set(true);
        let file = File::open(&self.dir).unwrap();
        Dir {
            file: &file,
            owner: self.owner,
        }
        .key()?
        .ok_or(Error::Config)
    }

    fn now(&self) -> Result<ClockReading> {
        Ok(self.now)
    }

    fn boot(&self) -> Result<[u8; 16]> {
        Ok([0x1b; 16])
    }

    fn withdraw(&self) -> Result<Option<Vec<u8>>> {
        self.withdrew.set(true);
        let file = File::open(&self.dir).unwrap();
        withdraw(directory(&file), &self.units, || Ok(()))
    }
}

fn payload(purpose: Purpose) -> Value {
    let mut payload = json!({
        "purpose": match purpose {
            Purpose::Activate => "activate",
            Purpose::Revoke => "revoke",
        },
        "version": 1,
        "bindings": {
            "transaction_id": "01".repeat(16),
            "deployment_id": "02".repeat(16),
            "candidate_digest": "03".repeat(32),
            "policy_clearance_digest": "04".repeat(32),
            "running_elf_digest": "05".repeat(32),
            "host_boot_id": "06".repeat(16),
            "service_invocation_id": "07".repeat(16),
            "principal": "agent",
            "uid": 1000,
            "gid": 1001,
            "lh02_receipt_id": "08".repeat(16),
            "lh03_receipt_id": "09".repeat(16),
            "expires_utc_ms": NOW.utc_ms + 60_000,
            "expires_monotonic_ms": NOW.monotonic_ms + 60_000,
            "release_nonce": "0a".repeat(32),
        }
    });
    if purpose == Purpose::Revoke {
        payload["activation_digest"] = json!("0b".repeat(32));
    }
    payload
}

fn text(purpose: Purpose) -> String {
    serde_json::to_string(&payload(purpose)).unwrap()
}

/// Every signing verb.
const SIGNERS: [Signed; 3] = [
    Signed::Release(Purpose::Activate),
    Signed::Release(Purpose::Revoke),
    Signed::Readback,
];

/// A readback request payload whose expiries are `ttl` after `now` on both clocks.
fn readback_value(challenge: &str, now: ClockReading, ttl: u64) -> Value {
    json!({
        "purpose": "readback",
        "version": 1,
        "challenge": challenge,
        "expires_utc_ms": now.utc_ms + ttl,
        "expires_monotonic_ms": now.monotonic_ms + ttl,
    })
}

fn readback_text(challenge: &str, now: ClockReading, ttl: u64) -> String {
    serde_json::to_string(&readback_value(challenge, now, ttl)).unwrap()
}

/// A valid input for `signed` at [`NOW`].
fn input(signed: Signed) -> String {
    match signed {
        Signed::Release(purpose) => text(purpose),
        Signed::Readback => readback_text(&"5c".repeat(32), NOW, 30_000),
    }
}

fn word(signed: Signed) -> &'static str {
    Operation::Sign(signed).word()
}

/// A config directory holding exactly `bytes` as a root-style `0400` seed.
fn seeded(bytes: &[u8]) -> ConfigFixture {
    let config = ConfigFixture::new();
    let key = config.dir.join(KEY);
    write(&key, bytes);
    fs::set_permissions(&key, Permissions::from_mode(0o400)).unwrap();
    config
}

struct Run {
    code: i32,
    out: Vec<u8>,
    err: Vec<u8>,
}

fn run_sign(purpose: Purpose, host: &TestHost, input: &[u8]) -> Run {
    run_signed(Signed::Release(purpose), host, input)
}

fn run_signed(signed: Signed, host: &TestHost, input: &[u8]) -> Run {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = sign_command(signed, host, Cursor::new(input), &mut out, &mut err);
    Run { code, out, err }
}

fn run_withdraw(host: &TestHost) -> Run {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = withdraw_command(host, &mut out, &mut err);
    Run { code, out, err }
}

fn refused(run: &Run, verb: &str, token: &str) {
    assert_eq!(run.code, REFUSED, "{verb} {token}");
    assert!(run.out.is_empty(), "{verb} {token}");
    assert_eq!(
        String::from_utf8(run.err.clone()).unwrap(),
        format!("arxd: service {verb}: refused: {token}\n")
    );
}

fn base64(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        if pad {
            out.push_str(&"=".repeat(3 - chunk.len()));
        }
    }
    out
}

/// Every encoding of the seed an accidental print could produce.
fn encodings(seed: &[u8]) -> Vec<Vec<u8>> {
    let standard = *STANDARD;
    let mut url = standard;
    url[62] = b'-';
    url[63] = b'_';
    let mut all = vec![
        seed.to_vec(),
        hex::encode(seed).into_bytes(),
        hex::encode_upper(seed).into_bytes(),
        format!("{seed:?}").into_bytes(),
    ];
    for alphabet in [&standard, &url] {
        for pad in [true, false] {
            all.push(base64(seed, alphabet, pad).into_bytes());
        }
    }
    all
}

fn assert_no_seed(run: &Run, seed: &[u8]) {
    assert_eq!(base64(b"Ma", STANDARD, true), "TWE=");
    for stream in [&run.out, &run.err] {
        for encoded in encodings(seed) {
            assert!(
                !stream
                    .windows(encoded.len())
                    .any(|w| w == encoded.as_slice()),
                "seed encoding leaked"
            );
        }
    }
}

fn signature(run: &Run) -> String {
    assert_eq!(run.code, 0, "{}", String::from_utf8_lossy(&run.err));
    assert!(run.err.is_empty());
    let line = String::from_utf8(run.out.clone()).unwrap();
    let signature = line.strip_suffix('\n').unwrap().to_owned();
    assert_eq!(signature.len(), 128);
    assert!(
        signature
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    signature
}

fn wire(purpose: Purpose, payload: &str, signature: &str) -> Vec<u8> {
    let verb = match purpose {
        Purpose::Activate => "activate",
        Purpose::Revoke => "revoke",
    };
    format!(r#"{{"verb":"{verb}","payload":{payload},"signature":"{signature}"}}"#).into_bytes()
}

fn verifies(purpose: Purpose, payload: &str, signature: &str, key: &[u8; 32]) -> bool {
    SignedRecord::parse(&wire(purpose, payload, signature))
        .is_ok_and(|record| record.verify(purpose, key, NOW).is_ok())
}

fn public(seed: &[u8; 32]) -> [u8; 32] {
    Ed25519KeyPair::from_seed_unchecked(seed)
        .unwrap()
        .public_key()
        .as_ref()
        .try_into()
        .unwrap()
}

#[test]
fn seed_bytes_never_reach_stdout_stderr_or_refusals() {
    let config = seeded(SEED);
    let host = TestHost::new(&config.dir);
    for signed in SIGNERS {
        let ok = run_signed(signed, &host, input(signed).as_bytes());
        signature(&ok);
        assert_no_seed(&ok, SEED);
    }
    // Readback refusals after the seed was opened: expired, and a window over 60 s.
    for ttl in [0, 60_001] {
        let host = TestHost::new(&config.dir);
        let request = readback_text(&"5c".repeat(32), NOW, ttl);
        let run = run_signed(Signed::Readback, &host, request.as_bytes());
        assert!(host.opened.get());
        refused(&run, "sign-readback", "record");
        assert_no_seed(&run, SEED);
    }
    // Refusals after the seed was opened: expired record and a purpose mismatch.
    let expired = TestHost {
        now: ClockReading {
            utc_ms: NOW.utc_ms + 60_000,
            ..NOW
        },
        ..TestHost::new(&config.dir)
    };
    let run = run_sign(
        Purpose::Activate,
        &expired,
        text(Purpose::Activate).as_bytes(),
    );
    assert!(expired.opened.get());
    refused(&run, "sign-activation", "record");
    assert_no_seed(&run, SEED);
    for (signed, bytes) in [
        (Signed::Release(Purpose::Activate), text(Purpose::Revoke)),
        (Signed::Release(Purpose::Revoke), "not json".to_owned()),
        (Signed::Readback, text(Purpose::Activate)),
        (Signed::Release(Purpose::Activate), input(Signed::Readback)),
    ] {
        let run = run_signed(signed, &host, bytes.as_bytes());
        assert_no_seed(&run, SEED);
        assert_eq!(run.code, REFUSED);
    }
    // A wrong-mode seed with the same bytes refuses without printing them.
    let key = config.dir.join(KEY);
    fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
    for signed in SIGNERS {
        let run = run_signed(signed, &host, input(signed).as_bytes());
        refused(&run, word(signed), "seed");
        assert_no_seed(&run, SEED);
    }
    let run = run_withdraw(&TestHost {
        root: Cell::new(0),
        ..TestHost::new(&config.dir)
    });
    assert_no_seed(&run, SEED);
}

#[test]
fn non_root_refuses_before_input_seed_or_stage() {
    let f = Fixture::new();
    f.install(&Fake::default()).unwrap();
    let preparation = fs::read(f.path(4)).unwrap();
    for signed in SIGNERS {
        // Refused at entry, and again immediately before the seed open.
        for allowed in [0, 1] {
            let host = TestHost {
                root: Cell::new(allowed),
                ..TestHost::new(&f.config.dir)
            };
            let run = run_signed(signed, &host, input(signed).as_bytes());
            refused(&run, word(signed), "owner-required");
            assert!(!host.opened.get());
        }
    }
    let host = TestHost {
        root: Cell::new(0),
        ..TestHost::new(&f.config.dir)
    };
    refused(&run_withdraw(&host), "withdraw-stage", "owner-required");
    assert!(!host.withdrew.get());
    assert_eq!(fs::read(f.path(4)).unwrap(), preparation);
}

#[test]
fn seed_custody_refuses_links_modes_owners_and_lengths() {
    for kind in [
        "absent",
        "symlink",
        "0600",
        "0440",
        "0444",
        "0500",
        "uid",
        "gid",
        "short",
        "long",
        "link",
        "zero",
        "directory",
    ] {
        let bytes: &[u8] = match kind {
            "short" => &SEED[..31],
            "long" => b"SEED-MUST-NEVER-LEAK-0123456789!!",
            "zero" => &[0; 32],
            _ => SEED,
        };
        let config = seeded(bytes);
        let key = config.dir.join(KEY);
        let other = config.dir.join("other");
        let mut owner = TestHost::new(&config.dir).owner;
        match kind {
            "absent" => fs::remove_file(&key).unwrap(),
            "symlink" => {
                fs::rename(&key, &other).unwrap();
                symlink(&other, &key).unwrap();
            }
            "0600" | "0440" | "0444" | "0500" => fs::set_permissions(
                &key,
                Permissions::from_mode(u32::from_str_radix(kind, 8).unwrap()),
            )
            .unwrap(),
            "uid" => owner.0 += 1,
            "gid" => owner.1 += 1,
            "link" => fs::hard_link(&key, &other).unwrap(),
            "directory" => {
                fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
                fs::remove_file(&key).unwrap();
                fs::create_dir(&key).unwrap();
                fs::set_permissions(&key, Permissions::from_mode(0o400)).unwrap();
            }
            _ => {}
        }
        for signed in SIGNERS {
            let host = TestHost {
                owner,
                ..TestHost::new(&config.dir)
            };
            let run = run_signed(signed, &host, input(signed).as_bytes());
            assert!(host.opened.get(), "{kind}");
            refused(&run, word(signed), "seed");
            assert_no_seed(&run, SEED);
        }
        if kind == "directory" {
            fs::set_permissions(&key, Permissions::from_mode(0o700)).unwrap();
        }
    }
}

/// Delivers `data` and never reports EOF: any read past it fails the test.
struct Budget {
    data: Vec<u8>,
    at: usize,
}

impl Read for Budget {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        assert!(self.at < self.data.len(), "read past the input budget");
        let n = buf.len().min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// A valid payload of exactly `len` bytes: spaces after the opening brace.
fn padded(purpose: Purpose, len: usize) -> Vec<u8> {
    pad(&text(purpose), len)
}

/// `text` with spaces after its opening brace, `len` bytes in all.
fn pad(text: &str, len: usize) -> Vec<u8> {
    let text = text.as_bytes();
    let mut out = vec![b'{'];
    out.resize(len - text.len() + 1, b' ');
    out.extend_from_slice(&text[1..]);
    assert_eq!(out.len(), len);
    out
}

#[test]
fn input_reads_stop_at_the_limit_and_refuse_before_the_seed() {
    // No seed exists here; a refusal of `input` proves the seed was never reached.
    let config = ConfigFixture::new();
    for purpose in [Purpose::Activate, Purpose::Revoke] {
        let verb = Operation::Sign(Signed::Release(purpose)).word();
        let with_newline = [padded(purpose, LIMIT), b"\n".to_vec()].concat();
        for data in [with_newline, padded(purpose, LIMIT + 1)] {
            assert_eq!(data.len(), LIMIT + 1);
            let host = TestHost::new(&config.dir);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let reader = Budget { data, at: 0 };
            let code = sign_command(Signed::Release(purpose), &host, reader, &mut out, &mut err);
            refused(&Run { code, out, err }, verb, "input");
            assert!(!host.opened.get());
        }
        // Exactly the limit, with or without the newline, passes the reader.
        let exact = [padded(purpose, LIMIT - 1), b"\n".to_vec()].concat();
        for data in [exact, padded(purpose, LIMIT)] {
            assert_eq!(data.len(), LIMIT);
            assert!(read_payload(Cursor::new(data)).is_some());
        }
    }
    // The largest signable payload fills the control envelope exactly.
    let config = seeded(SEED);
    for purpose in [Purpose::Activate, Purpose::Revoke] {
        let largest = LIMIT - wire(purpose, "", &"0".repeat(128)).len();
        let payload = padded(purpose, largest);
        let input = [payload.clone(), b"\n".to_vec()].concat();
        let signature = signature(&run_sign(purpose, &TestHost::new(&config.dir), &input));
        let payload = String::from_utf8(payload).unwrap();
        assert_eq!(wire(purpose, &payload, &signature).len(), LIMIT);
        assert!(verifies(purpose, &payload, &signature, &public(SEED)));
        let host = TestHost::new(&config.dir);
        let run = run_sign(purpose, &host, &padded(purpose, largest + 1));
        refused(
            &run,
            Operation::Sign(Signed::Release(purpose)).word(),
            "input",
        );
        assert!(!host.opened.get());
    }
}

#[test]
fn malformed_or_oversized_inputs_refuse_before_the_seed_opens() {
    let config = seeded(SEED);
    let activate = text(Purpose::Activate);
    let mut oversized = activate.clone().into_bytes();
    oversized.pop();
    oversized.extend(format!(r#","pad":"{}"}}"#, "x".repeat(LIMIT)).bytes());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("newline", b"\n".to_vec()),
        ("object", b"{}".to_vec()),
        ("text", b"activate".to_vec()),
        ("array", format!("[{activate}]").into_bytes()),
        ("leading", format!(" {activate}").into_bytes()),
        ("trailing", format!("{activate} ").into_bytes()),
        ("crlf", format!("{activate}\r\n").into_bytes()),
        ("two-newlines", format!("{activate}\n\n").into_bytes()),
        ("two-objects", format!("{activate}{activate}").into_bytes()),
        (
            "utf8",
            [&b"{\"x\":\""[..], &[0xff][..], &b"\"}"[..]].concat(),
        ),
        ("oversized", oversized),
        ("purpose", text(Purpose::Revoke).into_bytes()),
        ("version", mutate(|v| v["version"] = json!(2))),
        ("unknown", mutate(|v| v["extra"] = json!(1))),
        ("binding", mutate(|v| v["bindings"]["extra"] = json!(1))),
        (
            "missing",
            mutate(|v| {
                v["bindings"]
                    .as_object_mut()
                    .unwrap()
                    .remove("lh03_receipt_id");
            }),
        ),
        (
            "uppercase",
            mutate(|v| v["bindings"]["transaction_id"] = json!("AB".repeat(16))),
        ),
        (
            "zero-id",
            mutate(|v| v["bindings"]["deployment_id"] = json!("00".repeat(16))),
        ),
        ("root-uid", mutate(|v| v["bindings"]["uid"] = json!(0))),
        (
            "digest",
            mutate(|v| v["activation_digest"] = json!("0b".repeat(32))),
        ),
        (
            "duplicate",
            activate.replacen("{", r#"{"version":1,"#, 1).into_bytes(),
        ),
    ];
    for (name, input) in cases {
        let host = TestHost::new(&config.dir);
        let run = run_sign(Purpose::Activate, &host, &input);
        refused(&run, "sign-activation", "input");
        assert!(!host.opened.get(), "{name}");
    }
    let host = TestHost::new(&config.dir);
    let mut revoke = payload(Purpose::Revoke);
    revoke.as_object_mut().unwrap().remove("activation_digest");
    let run = run_sign(
        Purpose::Revoke,
        &host,
        &serde_json::to_vec(&revoke).unwrap(),
    );
    refused(&run, "sign-revocation", "input");
    assert!(!host.opened.get());
    // Exactly one trailing newline is outside the payload and still signs.
    let run = run_sign(Purpose::Activate, &host, format!("{activate}\n").as_bytes());
    signature(&run);
    // Argument vectors: only the exact no-argument verbs are claimed.
    let argv = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
    for words in [
        &["service"][..],
        &["service", "status"],
        &["service", "sign"],
        &["service", "sign-activations"],
        &["sign-activation"],
        &["withdraw-stage"],
        &["services", "withdraw-stage"],
    ] {
        assert_eq!(recovery_entry(&argv(words)), None, "{words:?}");
    }
    for verb in ["sign-activation", "sign-revocation", "withdraw-stage"] {
        for extra in ["--seed", "/tmp/seed", ""] {
            assert_eq!(
                recovery_entry(&argv(&["service", verb, extra])),
                Some(USAGE)
            );
        }
    }
}

#[test]
fn signatures_verify_through_the_release_verifier_and_fail_when_tampered() {
    let f = Fixture::new();
    f.install(&Fake::default()).unwrap();
    // The installer generated the seed; the service verifies against the staged pin.
    let release: Value = serde_json::from_slice(&fs::read(f.path(3)).unwrap()).unwrap();
    let mut pinned = [0; 32];
    hex::decode_to_slice(release["recovery_key"].as_str().unwrap(), &mut pinned).unwrap();
    let host = TestHost::new(&f.config.dir);
    for purpose in [Purpose::Activate, Purpose::Revoke] {
        let other = match purpose {
            Purpose::Activate => Purpose::Revoke,
            Purpose::Revoke => Purpose::Activate,
        };
        let payload = text(purpose);
        let signature = signature(&run_sign(purpose, &host, payload.as_bytes()));
        assert!(verifies(purpose, &payload, &signature, &pinned));
        let tampered = payload.replace(r#""uid":1000"#, r#""uid":1002"#);
        assert_ne!(tampered, payload);
        assert!(!verifies(purpose, &tampered, &signature, &pinned));
        let spaced = payload.replacen(':', ": ", 1);
        assert!(!verifies(purpose, &spaced, &signature, &pinned));
        let mut flipped = signature.clone().into_bytes();
        flipped[17] = if flipped[17] == b'0' { b'1' } else { b'0' };
        let flipped = String::from_utf8(flipped).unwrap();
        assert!(!verifies(purpose, &payload, &flipped, &pinned));
        assert!(!verifies(purpose, &payload, &signature, &[7; 32]));
        assert!(!verifies(other, &payload, &signature, &pinned));
        let late = ClockReading {
            monotonic_ms: NOW.monotonic_ms + 60_000,
            ..NOW
        };
        let record = SignedRecord::parse(&wire(purpose, &payload, &signature)).unwrap();
        assert!(record.verify(purpose, &pinned, late).is_err());
        // A different seed never produces the pinned key's signature.
        let config = seeded(SEED);
        let stranger = signature_of(purpose, &config.dir, &payload);
        assert!(verifies(purpose, &payload, &stranger, &public(SEED)));
        assert!(!verifies(purpose, &payload, &stranger, &pinned));
    }
}

fn signature_of(purpose: Purpose, dir: &Path, payload: &str) -> String {
    signature(&run_sign(purpose, &TestHost::new(dir), payload.as_bytes()))
}

fn mutate(edit: impl Fn(&mut Value)) -> Vec<u8> {
    let mut value = payload(Purpose::Activate);
    edit(&mut value);
    serde_json::to_vec(&value).unwrap()
}

fn snapshot(dir: &Path) -> BTreeMap<String, (Vec<u8>, u64)> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let path = entry.path();
            let ino = fs::symlink_metadata(&path).unwrap().ino();
            let bytes = if path.is_file() {
                fs::read(&path).unwrap()
            } else {
                vec![]
            };
            (entry.file_name().into_string().unwrap(), (bytes, ino))
        })
        .collect()
}

#[test]
fn withdraw_refuses_any_running_or_populated_unit_without_deleting() {
    let f = Fixture::new();
    f.install(&Fake::default()).unwrap();
    let before = snapshot(&f.config.dir);
    for unit in UNITS {
        for fault in [
            "running",
            "activating",
            "deactivating",
            "failed",
            "job",
            "populated",
        ] {
            let host = TestHost {
                units: Units {
                    fault: Some((unit, fault)),
                },
                ..TestHost::new(&f.config.dir)
            };
            let run = run_withdraw(&host);
            refused(&run, "withdraw-stage", "manager");
            assert!(host.withdrew.get());
            assert_eq!(snapshot(&f.config.dir), before, "{unit} {fault}");
        }
    }
    // A concurrent installer's exclusive lock also refuses before any change.
    let held = File::open(&f.config.dir).unwrap();
    lock(&held).unwrap();
    refused(
        &run_withdraw(&TestHost::new(&f.config.dir)),
        "withdraw-stage",
        "stage",
    );
    drop(held);
    assert_eq!(snapshot(&f.config.dir), before);
}

#[test]
fn withdraw_refuses_an_unsafe_preparation_leaf() {
    for kind in ["symlink", "mode", "link", "oversized"] {
        let f = Fixture::new();
        f.install(&Fake::default()).unwrap();
        let prep = f.path(4);
        let aside = f.config.dir.join("aside");
        match kind {
            "symlink" => {
                fs::rename(&prep, &aside).unwrap();
                symlink(&aside, &prep).unwrap();
            }
            "mode" => fs::set_permissions(&prep, Permissions::from_mode(0o644)).unwrap(),
            "link" => fs::hard_link(&prep, &aside).unwrap(),
            _ => write(&prep, &vec![b' '; 16_385]),
        }
        let before = snapshot(&f.config.dir);
        refused(
            &run_withdraw(&TestHost::new(&f.config.dir)),
            "withdraw-stage",
            "stage",
        );
        assert_eq!(snapshot(&f.config.dir), before, "{kind}");
    }
}

#[test]
fn withdraw_removes_only_the_preparation_and_prints_a_bounded_receipt() {
    let f = Fixture::new();
    f.install(&Fake::default()).unwrap();
    let retained = f.config.dir.join("retained-custody.bin");
    write(&retained, b"retained");
    let mut before = snapshot(&f.config.dir);
    let prep = before.remove("linux-test-preparation.json").unwrap().0;
    let transaction = serde_json::from_slice::<Value>(&prep).unwrap()["transaction"].clone();
    let host = TestHost::new(&f.config.dir);
    let run = run_withdraw(&host);
    assert_eq!(run.code, 0, "{}", String::from_utf8_lossy(&run.err));
    assert!(run.err.is_empty());
    assert!(run.out.len() < 512 && run.out.ends_with(b"\n"));
    assert_eq!(run.out.iter().filter(|b| **b == b'\n').count(), 1);
    let receipt: Value = serde_json::from_slice(&run.out).unwrap();
    assert_eq!(
        receipt,
        json!({
            "operation": "withdraw-stage",
            "status": "withdrawn",
            "file": "linux-test-preparation.json",
            "length": prep.len(),
            "sha256": hex::encode(Sha256::digest(&prep)),
            "transaction_id": transaction,
            "host_boot_id": "1b".repeat(16),
            "utc_ms": NOW.utc_ms,
        })
    );
    assert!(transaction.is_string());
    assert!(!f.path(4).exists());
    assert_eq!(snapshot(&f.config.dir), before);
    let seed = fs::metadata(f.config.dir.join(KEY)).unwrap();
    assert_eq!((seed.mode() & 0o7777, seed.len()), (0o400, 32));
    assert_eq!(fs::read(&retained).unwrap(), b"retained");
    for i in 0..4 {
        assert!(f.path(i).exists());
    }
    let run = run_withdraw(&host);
    assert_eq!(run.code, 0);
    let receipt: Value = serde_json::from_slice(&run.out).unwrap();
    assert_eq!(receipt["status"], "absent");
    assert_eq!(receipt["length"], Value::Null);
    assert_eq!(receipt["sha256"], Value::Null);
    assert_eq!(receipt["transaction_id"], Value::Null);
    assert_eq!(snapshot(&f.config.dir), before);
}

fn readback_wire(payload: &str, signature: &str) -> Vec<u8> {
    format!(r#"{{"verb":"readback","payload":{payload},"signature":"{signature}"}}"#).into_bytes()
}

#[test]
fn sign_readback_signs_only_fresh_readback_requests_for_the_real_verifier() {
    let config = seeded(SEED);
    let host = TestHost::new(&config.dir);
    let challenge = "5c".repeat(32);
    let payload = readback_text(&challenge, NOW, WINDOW);
    let signature = signature(&run_signed(Signed::Readback, &host, payload.as_bytes()));
    let request = ReadbackRequest::parse(&readback_wire(&payload, &signature)).unwrap();
    assert!(request.verify(&public(SEED), NOW).is_ok());
    assert_eq!(hex::encode(request.challenge().as_bytes()), challenge);
    // The readback domain is its own: the signature verifies nowhere else.
    assert!(request.verify(&[7; 32], NOW).is_err());
    for purpose in [Purpose::Activate, Purpose::Revoke] {
        assert!(SignedRecord::parse(&wire(purpose, &payload, &signature)).is_err());
    }
    let mut flipped = signature.clone().into_bytes();
    flipped[9] = if flipped[9] == b'0' { b'1' } else { b'0' };
    let flipped = String::from_utf8(flipped).unwrap();
    let tampered = ReadbackRequest::parse(&readback_wire(&payload, &flipped)).unwrap();
    assert!(tampered.verify(&public(SEED), NOW).is_err());
    let other = payload.replace(&challenge, &"5d".repeat(32));
    let moved = ReadbackRequest::parse(&readback_wire(&other, &signature)).unwrap();
    assert!(moved.verify(&public(SEED), NOW).is_err());
    // Exactly one trailing newline is outside the payload and still signs; the longest
    // window the verifier accepts signs, one past it and either expired clock refuse.
    signature_of_readback(&host, format!("{payload}\n").as_bytes());
    signature_of_readback(&host, readback_text(&challenge, NOW, 60_000).as_bytes());
    let mono = ClockReading {
        utc_ms: NOW.utc_ms,
        monotonic_ms: NOW.monotonic_ms + 60_000,
    };
    let utc = ClockReading {
        utc_ms: NOW.utc_ms + 60_000,
        monotonic_ms: NOW.monotonic_ms,
    };
    for late in [mono, utc] {
        let host = TestHost {
            now: late,
            ..TestHost::new(&config.dir)
        };
        let run = run_signed(Signed::Readback, &host, payload.as_bytes());
        assert!(host.opened.get());
        refused(&run, "sign-readback", "record");
        assert_no_seed(&run, SEED);
    }
}

/// Readback window used by the tests: well inside the verifier's 60 s bound.
const WINDOW: u64 = 30_000;

fn signature_of_readback(host: &TestHost, input: &[u8]) -> String {
    signature(&run_signed(Signed::Readback, host, input))
}

fn mutate_readback(edit: impl Fn(&mut Value)) -> Vec<u8> {
    let mut value = readback_value(&"5c".repeat(32), NOW, WINDOW);
    edit(&mut value);
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn sign_readback_refuses_malformed_wrong_purpose_and_oversized_input_before_the_seed() {
    let config = seeded(SEED);
    let readback = input(Signed::Readback);
    let mut oversized = readback.clone().into_bytes();
    oversized.pop();
    oversized.extend(format!(r#","pad":"{}"}}"#, "x".repeat(LIMIT)).bytes());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("newline", b"\n".to_vec()),
        ("object", b"{}".to_vec()),
        ("text", b"readback".to_vec()),
        ("array", format!("[{readback}]").into_bytes()),
        ("leading", format!(" {readback}").into_bytes()),
        ("trailing", format!("{readback} ").into_bytes()),
        ("crlf", format!("{readback}\r\n").into_bytes()),
        ("two-newlines", format!("{readback}\n\n").into_bytes()),
        ("two-objects", format!("{readback}{readback}").into_bytes()),
        ("oversized", oversized),
        ("activate", text(Purpose::Activate).into_bytes()),
        ("revoke", text(Purpose::Revoke).into_bytes()),
        (
            "purpose",
            mutate_readback(|v| v["purpose"] = json!("activate")),
        ),
        ("version", mutate_readback(|v| v["version"] = json!(2))),
        ("unknown", mutate_readback(|v| v["extra"] = json!(1))),
        (
            "missing",
            mutate_readback(|v| {
                v.as_object_mut().unwrap().remove("challenge");
            }),
        ),
        (
            "zero-challenge",
            mutate_readback(|v| v["challenge"] = json!("00".repeat(32))),
        ),
        (
            "uppercase",
            mutate_readback(|v| v["challenge"] = json!("AB".repeat(32))),
        ),
        (
            "short",
            mutate_readback(|v| v["challenge"] = json!("5c".repeat(31))),
        ),
        (
            "zero-utc",
            mutate_readback(|v| v["expires_utc_ms"] = json!(0)),
        ),
        (
            "zero-monotonic",
            mutate_readback(|v| v["expires_monotonic_ms"] = json!(0)),
        ),
        (
            "negative",
            mutate_readback(|v| v["expires_utc_ms"] = json!(-1)),
        ),
        (
            "duplicate",
            readback.replacen("{", r#"{"version":1,"#, 1).into_bytes(),
        ),
    ];
    for (name, input) in cases {
        let host = TestHost::new(&config.dir);
        let run = run_signed(Signed::Readback, &host, &input);
        refused(&run, "sign-readback", "input");
        assert!(!host.opened.get(), "{name}");
        assert_no_seed(&run, SEED);
    }
    // A readback request is never a release record.
    for purpose in [Purpose::Activate, Purpose::Revoke] {
        let host = TestHost::new(&config.dir);
        let run = run_sign(purpose, &host, readback.as_bytes());
        refused(&run, word(Signed::Release(purpose)), "input");
        assert!(!host.opened.get());
    }
    // Argument vectors: only the exact no-argument verb is claimed.
    let argv = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
    for words in [
        &["service", "sign-readbacks"][..],
        &["service", "readback"],
        &["sign-readback"],
        &["services", "sign-readback"],
    ] {
        assert_eq!(recovery_entry(&argv(words)), None, "{words:?}");
    }
    for extra in ["--seed", "/tmp/seed", ""] {
        assert_eq!(
            recovery_entry(&argv(&["service", "sign-readback", extra])),
            Some(USAGE)
        );
    }
}

#[test]
fn sign_readback_input_reads_stop_at_the_limit_before_the_seed() {
    // No seed exists here; a refusal of `input` proves the seed was never reached.
    let empty = ConfigFixture::new();
    let readback = input(Signed::Readback);
    let with_newline = [pad(&readback, LIMIT), b"\n".to_vec()].concat();
    for data in [with_newline, pad(&readback, LIMIT + 1)] {
        assert_eq!(data.len(), LIMIT + 1);
        let host = TestHost::new(&empty.dir);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let reader = Budget { data, at: 0 };
        let code = sign_command(Signed::Readback, &host, reader, &mut out, &mut err);
        refused(&Run { code, out, err }, "sign-readback", "input");
        assert!(!host.opened.get());
    }
    // The largest signable readback payload fills the control envelope exactly.
    let config = seeded(SEED);
    let largest = LIMIT - readback_wire("", &"0".repeat(128)).len();
    let payload = pad(&readback, largest);
    let line = [payload.clone(), b"\n".to_vec()].concat();
    let signature = signature_of_readback(&TestHost::new(&config.dir), &line);
    let payload = String::from_utf8(payload).unwrap();
    let wire = readback_wire(&payload, &signature);
    assert_eq!(wire.len(), LIMIT);
    let request = ReadbackRequest::parse(&wire).unwrap();
    assert!(request.verify(&public(SEED), NOW).is_ok());
    let host = TestHost::new(&config.dir);
    let run = run_signed(Signed::Readback, &host, &pad(&readback, largest + 1));
    refused(&run, "sign-readback", "input");
    assert!(!host.opened.get());
}

fn hx<const N: usize>(byte: u8) -> NonzeroHex<N> {
    NonzeroHex::from_bytes([byte; N]).unwrap()
}

/// Signs one readback request with `sign-readback` and answers it through the release gate.
fn read_back(gate: &Qualified, host: &TestHost, challenge: &str) -> Value {
    let payload = readback_text(challenge, qualified::NOW, WINDOW);
    let signature = signature_of_readback(host, payload.as_bytes());
    let request = ReadbackRequest::parse(&readback_wire(&payload, &signature)).unwrap();
    let reply = gate.readback(&request).unwrap();
    // The owner CLI prints exactly this object after `read`; it must echo the challenge.
    let reply = serde_json::to_value(&reply).unwrap();
    assert_eq!(reply["challenge"], challenge);
    assert_eq!(
        reply["transaction_id"],
        hex::encode(gate.witnesses.transaction_id.as_bytes())
    );
    reply
}

fn field<const N: usize>(reply: &Value, name: &str) -> NonzeroHex<N> {
    reply[name].as_str().unwrap().parse().unwrap()
}

/// The R3-05A acceptance path: qualification commits the LH-02/LH-03 pair, `sign-readback`
/// retrieves their ids from the release gate, `sign-activation` signs a final activation over
/// exactly those ids and the gate accepts it, and `sign-revocation` signs the inverse over the
/// activation digest a second readback reports, which the gate accepts and completes.
#[test]
fn qualification_readback_activation_and_revocation_run_through_the_root_signers() {
    let config = seeded(SEED);
    let host = TestHost {
        now: qualified::NOW,
        ..TestHost::new(&config.dir)
    };
    let now = qualified::NOW;
    let q = qualified::qualified(public(SEED)).unwrap();
    let w = q.witnesses.clone();

    // Tampered readback requests refuse without consuming the challenge.
    let challenge = "5c".repeat(32);
    let payload = readback_text(&challenge, now, WINDOW);
    let sig = signature_of_readback(&host, payload.as_bytes());
    let mut flipped = sig.clone().into_bytes();
    flipped[3] = if flipped[3] == b'0' { b'1' } else { b'0' };
    let flipped = String::from_utf8(flipped).unwrap();
    let other = payload.replace(&challenge, &"5e".repeat(32));
    for wire in [
        readback_wire(&payload, &flipped),
        readback_wire(&other, &sig),
    ] {
        let request = ReadbackRequest::parse(&wire).unwrap();
        assert!(q.readback(&request).is_err());
    }

    // Readback: the qualified receipt ids, under the echoed challenge.
    let reply = read_back(&q, &host, &challenge);
    assert_eq!(reply["phase"], "qualified");
    assert_eq!(reply["activation_digest"], Value::Null);
    let receipts = (
        field::<16>(&reply, "lh02_receipt_id"),
        field::<16>(&reply, "lh03_receipt_id"),
    );
    assert_eq!(receipts, q.receipts);
    let replay = ReadbackRequest::parse(&readback_wire(&payload, &sig)).unwrap();
    assert!(q.readback(&replay).is_err(), "replayed challenge");

    // Activation over the read-back ids.
    let bindings = |lh02, lh03, nonce| Bindings {
        transaction_id: w.transaction_id,
        deployment_id: w.deployment_id,
        candidate_digest: w.candidate_digest,
        policy_clearance_digest: w.policy_clearance_digest,
        running_elf_digest: w.running_elf_digest,
        host_boot_id: w.host_boot_id,
        service_invocation_id: w.service_invocation_id,
        principal: w.principal.clone(),
        uid: w.uid,
        gid: w.gid,
        lh02_receipt_id: lh02,
        lh03_receipt_id: lh03,
        expires_utc_ms: now.utc_ms + 600_000,
        expires_monotonic_ms: now.monotonic_ms + 600_000,
        release_nonce: hx(nonce),
    };
    let activate = |bindings| {
        let payload = serde_json::to_string(&ReleaseRecord::Activate {
            version: 1,
            bindings,
        })
        .unwrap();
        let sig = signature(&run_sign(Purpose::Activate, &host, payload.as_bytes()));
        let record = SignedRecord::parse(&wire(Purpose::Activate, &payload, &sig)).unwrap();
        (q.activate(&record), payload)
    };
    // The ids are what bind it: a validly signed record over swapped ids refuses.
    let (swapped, _) = activate(bindings(receipts.1, receipts.0, 0x60));
    assert_eq!(swapped, Outcome::Refused);
    let (outcome, activation) = activate(bindings(receipts.0, receipts.1, 0x61));
    assert_eq!(outcome, Outcome::Active);
    let digest: [u8; 32] = Sha256::digest(activation.as_bytes()).into();

    // A second readback reports the published activation and its digest.
    let reply = read_back(&q, &host, &"5d".repeat(32));
    assert_eq!(reply["phase"], "published");
    let activation_digest = field::<32>(&reply, "activation_digest");
    assert_eq!(activation_digest.as_bytes(), &digest);
    assert_eq!(
        (
            field::<16>(&reply, "lh02_receipt_id"),
            field::<16>(&reply, "lh03_receipt_id")
        ),
        receipts
    );

    // Revocation over the read-back activation digest: accepted, inverse latched, completed.
    let revocation = serde_json::to_string(&ReleaseRecord::Revoke {
        version: 1,
        bindings: bindings(receipts.0, receipts.1, 0x62),
        activation_digest,
    })
    .unwrap();
    let sig = signature(&run_sign(Purpose::Revoke, &host, revocation.as_bytes()));
    let record = SignedRecord::parse(&wire(Purpose::Revoke, &revocation, &sig)).unwrap();
    let latched = q.revoke(&record);
    assert_eq!(
        (latched.outcome, latched.needs_inverse.map(|p| p.digest)),
        (Outcome::Unconfirmed, Some(digest))
    );
    assert!(q.complete_inverse(digest).unwrap());
    assert!(q.unpublished());
    let done = q.revoke(&record);
    assert_eq!((done.outcome, done.needs_inverse), (Outcome::Revoked, None));
    let reply = read_back(&q, &host, &"5f".repeat(32));
    assert_eq!(reply["phase"], "restored");
}
