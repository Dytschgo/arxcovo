#[cfg(all(windows, target_arch = "x86_64"))]
use super::connection::windows_file_identity;
use super::{
    ledger::MAX_RECEIPTS,
    recovery::{MAX_TOMBSTONES, TOMBSTONE_LIFETIME_MS},
    schema::{MIGRATE_V6, MIGRATE_V7, MIGRATE_V8, MIGRATE_V9, SCHEMA_V5},
    *,
};
use crate::{
    service::application::tests::private_temp,
    store::check_size,
    vm::{
        BUILD_ACTION, BuildRequest, OperationStatus, Receipt, RequestId, Subject,
        static_web::StaticState,
    },
};
use rusqlite::OpenFlags;
use std::{fs, path::Path, time::Duration};

const NOW: i64 = 100;

fn fixture_db(dir: &Path) -> Connection {
    let db = Connection::open(dir.join("activity.sqlite3")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            dir.join("activity.sqlite3"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    db
}

// Keep the existing store::vm::tests paths used by test filters.
include!("tests/connection.rs");
include!("tests/migrations.rs");
include!("tests/replay.rs");
include!("tests/cleanup.rs");
