use std::{
    fmt,
    panic::{PanicHookInfo, panic_any},
    path::Path,
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, Statement};

const READ_BUSY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
enum SqliteOperation {
    Open,
    Prepare,
    Step,
}

struct SqliteFailure {
    operation: SqliteOperation,
    code: Option<i32>,
}

impl SqliteFailure {
    fn new(operation: SqliteOperation, error: rusqlite::Error) -> Self {
        let code = match error {
            rusqlite::Error::SqliteFailure(sqlite, _)
            | rusqlite::Error::SqlInputError { error: sqlite, .. } => Some(sqlite.extended_code),
            _ => None,
        };
        Self { operation, code }
    }
}

impl fmt::Display for SqliteFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self.operation {
            SqliteOperation::Open => "open",
            SqliteOperation::Prepare => "prepare",
            SqliteOperation::Step => "step",
        };
        match self.code {
            Some(code) => write!(
                out,
                "value-unavailable sqlite={}({code})/{operation}",
                code & 0xff
            ),
            None => write!(out, "value-unavailable sqlite=unavailable/{operation}"),
        }
    }
}

#[track_caller]
fn require<T>(operation: SqliteOperation, result: rusqlite::Result<T>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic_any(SqliteFailure::new(operation, error)),
    }
}

#[track_caller]
pub(super) fn open_database(path: &Path, remaining: Duration) -> Connection {
    let db = require(
        SqliteOperation::Open,
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY),
    );
    // This is an observer of live stores. Give SQLite time to wait out a short
    // writer lock without taking up the full readiness window.
    require(
        SqliteOperation::Open,
        db.busy_timeout(READ_BUSY_TIMEOUT.min(remaining)),
    );
    db
}

#[track_caller]
pub(super) fn prepare<'db>(db: &'db Connection, sql: &str) -> Statement<'db> {
    require(SqliteOperation::Prepare, db.prepare(sql))
}

#[track_caller]
pub(super) fn step<T>(result: rusqlite::Result<T>) -> T {
    require(SqliteOperation::Step, result)
}

pub(super) fn report_assertion(phase: &str, source: &str, panic: &PanicHookInfo<'_>) {
    let Some(at) = panic.location().filter(|at| at.file() == source) else {
        println!("\nC13 first phase={phase} category=assertion");
        return;
    };
    let file = source.rsplit(['/', '\\']).next().unwrap_or(source);
    let line = at.line();
    let payload = panic.payload();
    if let Some(failure) = payload.downcast_ref::<SqliteFailure>() {
        println!("\nC13 first phase={phase} category=assertion at={file}:{line} message={failure}");
        return;
    }
    let text = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("");
    // Match only fixed text. Never emit the panic payload or assertion values.
    let summary = match text {
        "C13 process failed before requested readiness" => "process-exited",
        "C13 authenticated readiness elapsed" => "readiness-elapsed",
        "C13 real owner Mint refused" | "C13 survivor Mint refused" => "mint-refused",
        "C13 real join or self-admission refused" => "join-refused",
        "C13 terminal never protected input" => "terminal-unprotected",
        "C13 publication helper failed" => "publication-helper-failed",
        text if text.starts_with("C13 real publication: ") => "publication-refused",
        text if text.starts_with("C13 final possession: ") => "publication-possession-refused",
        text if text.starts_with("assertion `left == right` failed") => "assertion-equality",
        text if text.starts_with("called `Option::unwrap()`")
            || text.starts_with("called `Result::unwrap()`") =>
        {
            "value-unavailable"
        }
        _ => "assertion-failed",
    };
    println!("\nC13 first phase={phase} category=assertion at={file}:{line} message={summary}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::ffi;
    use std::{sync::mpsc, thread};

    #[test]
    fn sqlite_failure_formats_only_numeric_codes_and_operation() {
        for (operation, code, expected) in [
            (SqliteOperation::Open, ffi::SQLITE_CANTOPEN, "14(14)/open"),
            (
                SqliteOperation::Prepare,
                ffi::SQLITE_BUSY_RECOVERY,
                "5(261)/prepare",
            ),
            (
                SqliteOperation::Step,
                ffi::SQLITE_LOCKED_SHAREDCACHE,
                "6(262)/step",
            ),
        ] {
            let error = rusqlite::Error::SqliteFailure(
                ffi::Error::new(code),
                Some("fixture path and row data".into()),
            );
            assert_eq!(
                SqliteFailure::new(operation, error).to_string(),
                format!("value-unavailable sqlite={expected}"),
            );
        }
        assert_eq!(
            SqliteFailure::new(SqliteOperation::Step, rusqlite::Error::QueryReturnedNoRows)
                .to_string(),
            "value-unavailable sqlite=unavailable/step",
        );
        let db = Connection::open_in_memory().unwrap();
        let error = db.prepare("SELEC fixture_private_value").unwrap_err();
        assert_eq!(
            SqliteFailure::new(SqliteOperation::Prepare, error).to_string(),
            "value-unavailable sqlite=1(1)/prepare",
        );
    }

    #[test]
    fn live_read_only_prepare_waits_for_exclusive_writer() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cluster-log.sqlite3");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=TRUNCATE;
                 CREATE TABLE log (idx INTEGER PRIMARY KEY, body BLOB);
                 INSERT INTO log VALUES (1, X'CAFE');
                 BEGIN EXCLUSIVE;",
            )
            .unwrap();

        let sql = "SELECT idx, body FROM log ORDER BY idx LIMIT 65";
        let reader = open_database(&path, READ_BUSY_TIMEOUT);
        let immediate = open_database(&path, Duration::ZERO);
        let error = immediate.prepare(sql).unwrap_err();
        assert_eq!(
            error.sqlite_error().unwrap().code,
            ffi::ErrorCode::DatabaseBusy
        );

        let (release, released) = mpsc::sync_channel(0);
        let writer = thread::spawn(move || {
            released.recv().unwrap();
            thread::sleep(Duration::from_millis(400));
            writer.execute_batch("COMMIT;").unwrap();
        });
        release.send(()).unwrap();
        let mut statement = prepare(&reader, sql);
        let observed = step(statement.query_row([], |row| {
            Ok((row.get::<_, u64>(0)?, row.get::<_, Vec<u8>>(1)?))
        }));
        writer.join().unwrap();
        assert_eq!(observed, (1, vec![0xca, 0xfe]));
    }
}
