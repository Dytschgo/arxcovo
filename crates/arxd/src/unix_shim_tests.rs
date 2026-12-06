// Included only inside the Unix unit-test module. Hooks change only in a child.
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

fn has_cloexec(fd: BorrowedFd<'_>) -> bool {
    // SAFETY: `fd` remains live through `F_GETFD`, which only reads its descriptor flags.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(
        flags,
        -1,
        "F_GETFD failed ({})",
        std::io::Error::last_os_error()
    );
    flags & libc::FD_CLOEXEC != 0
}

#[test]
#[ignore = "reexecuted by s7_silent_hook_subprocess"]
fn s7_panic_fixture() {
    if std::env::var_os("ARX_SHIM_TEST_CHILD").is_none() {
        return;
    }
    std::process::exit(super::silent_entry(|| panic!("ARX-SHIM-PANIC-MARKER")));
}

#[test]
fn s7_silent_hook_subprocess() {
    // SAFETY: `geteuid` reads the calling process identity without pointer arguments.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for backtrace in [None, Some("1"), Some("full")] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "unix_shim::tests::s7_panic_fixture",
                "--ignored",
                "--nocapture",
            ])
            .env_clear()
            .env("ARX_SHIM_TEST_CHILD", "1");
        if let Some(value) = backtrace {
            command.env("RUST_BACKTRACE", value);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(125));
        assert!(output.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("ARX-SHIM-PANIC-MARKER"));
    }
}

#[test]
fn version_validation() {
    for bytes in [b"a/b".as_slice(), b"a\\b", b"a\0b", b"", b"\x7f", b"\xff"] {
        assert_eq!(super::version(bytes), None);
    }
    assert_eq!(
        super::version(b"  good 1.0 \r\nother"),
        Some("good 1.0".into())
    );
    assert_eq!(super::version(&[b'x'; 129]), None);
}

#[test]
fn probe_pipe_becomes_nonblocking_and_keeps_its_status_flags() {
    use std::io::{self, Read, Write};

    let (mut reader, mut writer) = io::pipe().unwrap();
    let flags = crate::unix_ffi::status_flags(reader.as_fd()).unwrap();
    let writer_flags = crate::unix_ffi::status_flags(writer.as_fd()).unwrap();
    assert_eq!(flags & libc::O_NONBLOCK, 0);
    assert!(has_cloexec(reader.as_fd()));
    assert!(has_cloexec(writer.as_fd()));

    super::set_probe_nonblocking(reader.as_fd()).unwrap();
    assert_eq!(
        crate::unix_ffi::status_flags(reader.as_fd()).unwrap(),
        flags | libc::O_NONBLOCK
    );
    assert_eq!(
        crate::unix_ffi::status_flags(writer.as_fd()).unwrap(),
        writer_flags
    );
    assert!(has_cloexec(reader.as_fd()));
    assert!(has_cloexec(writer.as_fd()));
    let mut byte = [0];
    assert_eq!(
        reader.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    writer.write_all(b"x").unwrap();
    reader.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"x");
}

#[cfg(target_os = "linux")]
#[test]
fn probe_nonblocking_rejects_an_o_path_descriptor() {
    use std::{fs::File, os::unix::fs::OpenOptionsExt};

    let path_only = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(".")
        .unwrap();
    let error = super::set_probe_nonblocking(path_only.as_fd()).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EBADF));
}

#[cfg(target_os = "macos")]
#[test]
fn cwd_walk_uses_the_held_directory_and_refuses_symlinks_and_files() {
    use std::{
        fs::{self, DirBuilder, File, Permissions},
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
    };

    let cwd = fs::metadata(".").unwrap();
    let root = super::open_cwd("").unwrap();
    assert!(has_cloexec(root.as_fd()));
    let opened = File::from(root).metadata().unwrap();
    assert_eq!((opened.dev(), opened.ino()), (cwd.dev(), cwd.ino()));

    let base = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(base.path().join("real/leaf"))
        .unwrap();
    symlink("real", base.path().join("link")).unwrap();
    File::create(base.path().join("file")).unwrap();

    let walk = |path| super::walk_cwd(File::open(base.path()).unwrap().into(), path);
    let expected = fs::metadata(base.path().join("real/leaf")).unwrap();
    let leaf = walk("real/leaf").unwrap();
    assert!(has_cloexec(leaf.as_fd()));
    let actual = File::from(leaf).metadata().unwrap();
    assert_eq!(
        (actual.dev(), actual.ino()),
        (expected.dev(), expected.ino())
    );
    assert!(walk("link/leaf").is_err());
    assert_eq!(
        walk("file").unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
}
