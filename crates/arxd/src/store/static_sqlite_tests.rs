//! Exercises the real bundled SQLite loader in the static musl libtest image.

use rusqlite::{Connection, OpenFlags, ffi};
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{ErrorKind, Read},
    path::Path,
    ptr,
};

fn watch_opens(path: &Path) -> File {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};

    let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
    inotify::add_watch(&fd, path, WatchFlags::OPEN).unwrap();
    File::from(fd)
}

fn check_vfs(db: &Connection, expected: &CStr) {
    let mut vfs: *mut ffi::sqlite3_vfs = ptr::null_mut();
    // SAFETY: the connection stays live, and VFS_POINTER writes one pointer into vfs.
    unsafe {
        let result = ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_VFS_POINTER,
            (&raw mut vfs).cast(),
        );
        assert_eq!(result, ffi::SQLITE_OK);
        assert!(!vfs.is_null());
        assert_eq!(vfs, ffi::sqlite3_vfs_find(expected.as_ptr()));
        assert_eq!(CStr::from_ptr((*vfs).zName), expected);
        if expected == c"memdb" {
            assert_eq!((*vfs).pAppData, ffi::sqlite3_vfs_find(ptr::null()).cast());
        }
        let default = ffi::sqlite3_vfs_find(ptr::null());
        assert!(!default.is_null());
        assert_eq!(CStr::from_ptr((*default).zName), c"unix");
    }
}

fn try_c_loader(db: &Connection, name: &CStr) {
    let mut message = ptr::null_mut();
    // SAFETY: the connection, filename, and output pointer remain live. SQLite owns
    // the returned string until it is copied and freed with sqlite3_free.
    let (rc, diagnostic) = unsafe {
        let rc =
            ffi::sqlite3_load_extension(db.handle(), name.as_ptr(), ptr::null(), &raw mut message);
        let diagnostic = if message.is_null() {
            Vec::new()
        } else {
            let bytes = CStr::from_ptr(message).to_bytes().to_vec();
            ffi::sqlite3_free(message.cast());
            bytes
        };
        (rc, diagnostic)
    };
    assert_eq!(rc, ffi::SQLITE_ERROR);
    // The C gate is on in this pinned SQLite. Checking the provider's message
    // prevents a disabled C gate from making the no-open check pass vacuously.
    assert_eq!(diagnostic.as_slice(), b"Dynamic loading not supported");
}

#[test]
fn c_extension_loader_refuses_without_opening_either_filename() {
    let dir = tempfile::tempdir().unwrap();
    let extension = dir.path().join("extension-probe");
    let suffix = extension.with_extension("so");
    let fixtures = [extension.as_path(), suffix.as_path()];
    for path in fixtures {
        fs::write(path, b"plain text fixture").unwrap();
    }
    let mut watches = fixtures.map(watch_opens);
    for (path, watch) in fixtures.into_iter().zip(&mut watches) {
        // Positive control for each name. Drain the event before calling SQLite.
        fs::read(path).unwrap();
        assert!(watch.read(&mut [0; 64]).unwrap() >= size_of::<libc::inotify_event>());
    }

    let name = CString::new(extension.as_os_str().as_encoded_bytes()).unwrap();
    let db = Connection::open(dir.path().join("load-test.sqlite")).unwrap();
    let memdb = Connection::open_with_flags_and_vfs(
        "file:/arx-static-extension-proof",
        OpenFlags::default(),
        "memdb",
    )
    .unwrap();
    for (connection, vfs) in [(&db, c"unix"), (&memdb, c"memdb")] {
        check_vfs(connection, vfs);
        connection
            .execute_batch("CREATE TABLE probe (value INTEGER); INSERT INTO probe VALUES (42);")
            .unwrap();
        let sql_error = connection
            .query_row(
                "SELECT load_extension(?1)",
                [extension.to_str().unwrap()],
                |row| row.get::<_, String>(0),
            )
            .unwrap_err();
        assert!(matches!(
            sql_error,
            rusqlite::Error::SqliteFailure(_, Some(message)) if message == "not authorized"
        ));
        try_c_loader(connection, &name);
        let result: i32 = connection
            .query_row("SELECT value FROM probe", [], |row| row.get(0))
            .unwrap();
        assert_eq!(result, 42);
    }
    drop((db, memdb));
    for watch in &mut watches {
        assert_eq!(
            watch.read(&mut [0; 64]).unwrap_err().kind(),
            ErrorKind::WouldBlock,
            "SQLite opened an extension fixture"
        );
    }
}
