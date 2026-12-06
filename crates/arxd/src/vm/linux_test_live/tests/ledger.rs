use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, params};
use tempfile::TempDir;

use super::{BootIdentity, OfflineTestVm, Release};

#[derive(Clone)]
pub(super) struct Ledger(Arc<TempDir>);

#[derive(Clone, Copy)]
pub(super) enum Proof {
    Closed,
    NeverAcquired,
}

#[derive(Clone, Copy)]
pub(super) enum CleanupGap {
    StillLive,
    NoFence,
    UnsyncedAbsence,
    ClaimUnsettled,
}

impl Ledger {
    pub(super) fn new() -> Self {
        let ledger = Self(Arc::new(tempfile::tempdir().unwrap()));
        ledger
            .db()
            .execute_batch(
                "CREATE TABLE attempt (
                boot BLOB PRIMARY KEY,
                acquired INTEGER NOT NULL DEFAULT 0,
                proof TEXT,
                released INTEGER NOT NULL DEFAULT 0,
                charged INTEGER NOT NULL DEFAULT 1,
                offline INTEGER NOT NULL DEFAULT 0,
                cleanup_fence INTEGER NOT NULL DEFAULT 0,
                synced_absence INTEGER NOT NULL DEFAULT 0,
                can_settle INTEGER NOT NULL DEFAULT 0
            )",
            )
            .unwrap();
        ledger
    }

    fn db(&self) -> Connection {
        // Open a fresh connection for each operation so a replacement custody
        // worker starts with only the committed state.
        let db = Connection::open(self.0.path().join("custody.sqlite")).unwrap();
        db.execute_batch("PRAGMA synchronous=EXTRA").unwrap();
        db
    }

    fn key(boot: BootIdentity) -> Vec<u8> {
        serde_json::to_vec(&boot).unwrap()
    }

    pub(super) fn intent(&self, boot: BootIdentity) -> bool {
        self.db()
            .execute(
                "INSERT OR IGNORE INTO attempt (boot) VALUES (?1)",
                [Self::key(boot)],
            )
            .unwrap()
            == 1
    }

    pub(super) fn acquired(&self, boot: BootIdentity) {
        assert_eq!(
            self.db()
                .execute(
                    "UPDATE attempt SET acquired=1 WHERE boot=?1",
                    [Self::key(boot)]
                )
                .unwrap(),
            1
        );
    }

    pub(super) fn prove(&self, boot: BootIdentity, proof: Proof) {
        let proof = match proof {
            Proof::Closed => "closed",
            Proof::NeverAcquired => "never-acquired",
        };
        assert_eq!(
            self.db()
                .execute(
                    "UPDATE attempt SET proof=?2 WHERE boot=?1",
                    params![Self::key(boot), proof]
                )
                .unwrap(),
            1
        );
    }

    pub(super) fn release(&self, boot: BootIdentity, how: Release) -> bool {
        self.db()
            .execute(
                "UPDATE attempt SET released=1 WHERE boot=?1 AND (
                (acquired=1 AND proof='closed') OR (?2 AND acquired=0 AND proof='never-acquired')
            )",
                params![Self::key(boot), how == Release::Recover],
            )
            .unwrap()
            == 1
    }

    pub(super) fn charged(&self, boot: BootIdentity) -> bool {
        self.db()
            .query_row(
                "SELECT charged FROM attempt WHERE boot=?1",
                [Self::key(boot)],
                |row| row.get(0),
            )
            .unwrap()
    }

    pub(super) fn cleanup(&self, boot: BootIdentity, gap: Option<CleanupGap>) {
        let (offline, fence, absence, settle) = match gap {
            None => (true, true, true, true),
            Some(CleanupGap::StillLive) => (false, true, true, true),
            Some(CleanupGap::NoFence) => (true, false, true, true),
            Some(CleanupGap::UnsyncedAbsence) => (true, true, false, true),
            Some(CleanupGap::ClaimUnsettled) => (true, true, true, false),
        };
        assert_eq!(
            self.db().execute(
                "UPDATE attempt SET offline=?2, cleanup_fence=?3, synced_absence=?4, can_settle=?5 WHERE boot=?1",
                params![Self::key(boot), offline, fence, absence, settle],
            ).unwrap(),
            1
        );
    }

    pub(super) fn dispose(&self, offline: OfflineTestVm) -> bool {
        let Some(receipt) = offline.release() else {
            return false;
        };
        let boot = receipt.evidence.boot();
        if boot.vm != offline.vm() {
            return false;
        }
        let db = self.db();
        // A settled row replays its receipt. An unsettled row must prove all
        // offline conditions in the same commit that settles its claim.
        db.execute(
            "UPDATE attempt SET charged=0 WHERE boot=?1 AND released=1 AND
                offline=1 AND cleanup_fence=1 AND synced_absence=1 AND can_settle=1",
            [Self::key(boot)],
        )
        .unwrap();
        db.query_row(
            "SELECT charged FROM attempt WHERE boot=?1",
            [Self::key(boot)],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
            == Some(false)
    }
}
