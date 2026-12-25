//! Simple mode's file helper (ADR 0105) as the supervisor starts it: a process
//! of its own that reads and writes with its own rights.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use arx_guest::simple::{Get, MAX_TRANSFER_BYTES, Put, files};
use sha2::{Digest, Sha256};

const GUEST: &str = env!("CARGO_BIN_EXE_arx-guest");

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "arx-guest-files-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn root() -> bool {
    fs::metadata("/proc/self").unwrap().uid() == 0
}

fn request(path: &Path, size: u64, mode: u32) -> Put {
    Put {
        id: 1,
        path: path.to_str().unwrap().into(),
        size,
        mode,
        // The helper keeps this process's own rights.
        as_root: true,
    }
}

/// A file as the supervisor receives it: its bytes, then their digest.
fn whole(bytes: &[u8]) -> Vec<u8> {
    [bytes, &Sha256::digest(bytes)].concat()
}

fn put(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    files::put(
        Path::new(GUEST),
        &request(path, bytes.len() as u64, mode),
        &mut whole(bytes).as_slice(),
    )
}

fn get(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let request = Get {
        id: 1,
        path: path.to_str().unwrap().into(),
        max_bytes,
        as_root: true,
    };
    let mut bytes = Vec::new();
    files::get(Path::new(GUEST), &request, &mut bytes).map(|()| bytes)
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_file_arrives_whole_with_its_mode_and_comes_back() {
    let dir = Dir::new();
    let bytes: Vec<u8> = (0..300_000_u32).flat_map(u32::to_be_bytes).collect();
    put(&dir.at("big"), &bytes, 0o755).unwrap();
    assert_eq!(mode(&dir.at("big")), 0o755);
    assert!(get(&dir.at("big"), MAX_TRANSFER_BYTES).unwrap() == bytes);
    // An existing file is replaced, its mode included.
    put(&dir.at("big"), b"", 0o400).unwrap();
    assert_eq!(mode(&dir.at("big")), 0o400);
    assert_eq!(get(&dir.at("big"), 0).unwrap(), b"");
    assert_eq!(dir.names(), ["big"]);
}

#[test]
fn a_put_that_fails_changes_nothing() {
    let dir = Dir::new();
    fs::write(dir.at("old"), "old").unwrap();
    let mut wrong = whole(b"new");
    wrong[5] ^= 1;
    for (size, stream, reason) in [
        (3, wrong, "different SHA-256"),
        (3, b"new".to_vec(), "did not arrive whole"),
        (3, b"ne".to_vec(), "did not arrive whole"),
        (3, Vec::new(), "did not arrive whole"),
        (4, whole(b"new"), "did not arrive whole"),
    ] {
        let request = request(&dir.at("old"), size, 0o644);
        let error = files::put(Path::new(GUEST), &request, &mut stream.as_slice()).unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
    assert_eq!(fs::read(dir.at("old")).unwrap(), b"old");

    fs::create_dir(dir.at("dir")).unwrap();
    symlink(dir.at("old"), dir.at("link")).unwrap();
    for name in ["dir", "link"] {
        let error = put(&dir.at(name), b"new", 0o644).unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
    }
    assert!(put(&dir.at("missing/f"), b"new", 0o644).is_err());
    assert!(put(&dir.at("old/f"), b"new", 0o644).is_err());
    assert_eq!(fs::read(dir.at("old")).unwrap(), b"old");
    assert_eq!(dir.names(), ["dir", "link", "old"]);
}

#[test]
fn only_regular_files_within_the_limit_come_out() {
    let dir = Dir::new();
    let fifo = Command::new("mkfifo").arg(dir.at("fifo")).status().unwrap();
    assert!(fifo.success());
    let _socket = UnixListener::bind(dir.at("socket")).unwrap();
    symlink("/dev/zero", dir.at("link")).unwrap();
    for path in [
        dir.0.clone(),
        dir.at("fifo"),
        dir.at("socket"),
        dir.at("link"),
        "/dev/zero".into(),
        "/dev/null".into(),
    ] {
        let error = get(&path, MAX_TRANSFER_BYTES).unwrap_err();
        assert!(error.contains("not a regular file"), "{path:?}: {error}");
    }
    assert!(get(&dir.at("missing"), 1).unwrap_err().contains("No such"));

    fs::write(dir.at("four"), "four").unwrap();
    assert_eq!(get(&dir.at("four"), 4).unwrap(), b"four");
    let error = get(&dir.at("four"), 3).unwrap_err();
    assert!(error.contains("larger than the limit of 3"), "{error}");
    // Sparse, so this costs no disk.
    let large = fs::File::create(dir.at("large")).unwrap();
    large.set_len(MAX_TRANSFER_BYTES + 1).unwrap();
    assert!(get(&dir.at("large"), MAX_TRANSFER_BYTES).is_err());

    // A kernel file reports no size, but the limit still counts its bytes.
    let version = Path::new("/proc/version");
    assert_eq!(get(version, 4096).unwrap(), fs::read(version).unwrap());
    assert!(get(version, 4).unwrap_err().contains("larger"));
}

/// `as_root: false` gives the kernel's answer for `nobody`, or none at all.
#[test]
fn an_unprivileged_transfer_never_keeps_the_callers_rights() {
    let dir = Dir::new();
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o777)).unwrap();
    fs::write(dir.at("secret"), "secret").unwrap();
    fs::set_permissions(dir.at("secret"), fs::Permissions::from_mode(0o600)).unwrap();
    let mut incoming = request(&dir.at("new"), 3, 0o600);
    incoming.as_root = false;
    let outgoing = Get {
        id: 1,
        path: dir.at("secret").to_str().unwrap().into(),
        max_bytes: 100,
        as_root: false,
    };
    let mut leaked = Vec::new();
    let read = files::get(Path::new(GUEST), &outgoing, &mut leaked).unwrap_err();
    assert!(leaked.is_empty());
    let written = files::put(Path::new(GUEST), &incoming, &mut whole(b"new").as_slice());
    if root() && !read.contains("cannot start") {
        assert!(read.contains("Permission denied"), "{read}");
        written.unwrap();
        assert_eq!(fs::metadata(dir.at("new")).unwrap().uid(), 65534);
    } else {
        // This login may not become `nobody`, so nothing runs in its place.
        assert!(read.contains("cannot start the transfer"), "{read}");
        assert!(written.is_err() && !dir.at("new").exists());
    }
}

/// The host's stream may break at any point, on either side.
#[test]
fn a_broken_stream_is_an_error() {
    struct Broken;
    impl io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionAborted.into())
        }
    }
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionAborted.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let dir = Dir::new();
    assert!(files::put(Path::new(GUEST), &request(&dir.at("f"), 3, 0), &mut Broken).is_err());
    assert!(dir.names().is_empty());
    fs::write(dir.at("f"), vec![7; 1 << 20]).unwrap();
    let request = Get {
        id: 1,
        path: dir.at("f").to_str().unwrap().into(),
        max_bytes: MAX_TRANSFER_BYTES,
        as_root: true,
    };
    assert!(files::get(Path::new(GUEST), &request, &mut Broken).is_err());
}

#[test]
fn the_helper_takes_one_transfer_request_and_nothing_else() {
    let run = |args: &[&str]| Command::new(GUEST).args(args).output().unwrap();
    assert_eq!(run(&[files::HELPER]).status.code(), Some(2));
    assert_eq!(run(&[files::HELPER, "{}", "more"]).status.code(), Some(2));
    let script =
        r#"{"type":"SimpleRunScript","id":1,"script":"echo no","timeout_s":1,"as_root":true}"#;
    for request in ["", "{}", script] {
        let output = run(&[files::HELPER, request]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty() && output.stderr == b"not a transfer\n");
    }
}
