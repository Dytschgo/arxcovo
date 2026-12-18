//! Durable qualifier asset anchors (ADR 0100 X06 addendum, contract 4). One row is committed
//! `issued` in an immediate transaction before any qualifier descriptor leaves the service, and
//! becomes `released` only when absence is proven. Every Rust `u64` is an 8-byte big-endian
//! `BLOB`, never a signed `SQLite` `INTEGER`, so `2^63` and above round-trip unchanged.

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) use rows::{QualifierAnchor, get, issue, outstanding, release};

pub(in crate::store::vm) const MIGRATE_V25: &str = "
    CREATE TABLE linux_test_qualifier_anchor_v1 (
        attempt BLOB PRIMARY KEY CHECK (length(attempt)=16 AND attempt<>zeroblob(16)),
        host BLOB NOT NULL CHECK (length(host)=16 AND host<>zeroblob(16)),
        boot BLOB NOT NULL CHECK (length(boot)=16 AND boot<>zeroblob(16)),
        invocation BLOB NOT NULL CHECK (length(invocation)=16 AND invocation<>zeroblob(16)),
        claim BLOB NOT NULL CHECK (length(claim)=16 AND claim<>zeroblob(16)),
        challenge BLOB NOT NULL UNIQUE CHECK (length(challenge)=16 AND challenge<>zeroblob(16)),
        worker_generation BLOB NOT NULL CHECK (length(worker_generation)=8
            AND worker_generation<>zeroblob(8)),
        qemu_device BLOB NOT NULL CHECK (length(qemu_device)=8),
        qemu_inode BLOB NOT NULL CHECK (length(qemu_inode)=8 AND qemu_inode<>zeroblob(8)),
        bios_device BLOB NOT NULL CHECK (length(bios_device)=8),
        bios_inode BLOB NOT NULL CHECK (length(bios_inode)=8 AND bios_inode<>zeroblob(8)),
        bootstrap_device BLOB NOT NULL CHECK (length(bootstrap_device)=8),
        bootstrap_inode BLOB NOT NULL CHECK (length(bootstrap_inode)=8
            AND bootstrap_inode<>zeroblob(8)),
        peer_registration BLOB NOT NULL CHECK (length(peer_registration)=16
            AND peer_registration<>zeroblob(16)),
        peer_generation BLOB NOT NULL CHECK (length(peer_generation)=8
            AND peer_generation<>zeroblob(8)
            AND peer_generation<>X'FFFFFFFFFFFFFFFF'),
        writer_journal BLOB NOT NULL CHECK (length(writer_journal)=32
            AND writer_journal<>zeroblob(32)),
        writer_binding BLOB NOT NULL CHECK (length(writer_binding)=32
            AND writer_binding<>zeroblob(32)),
        writer_epoch BLOB NOT NULL CHECK (length(writer_epoch)=8 AND writer_epoch<>zeroblob(8)),
        state TEXT NOT NULL CHECK (state IN ('issued','released')),
        released_boot BLOB CHECK (released_boot IS NULL
            OR (length(released_boot)=16 AND released_boot<>zeroblob(16))),
        CHECK ((state='released') = (released_boot IS NOT NULL))
    ) STRICT, WITHOUT ROWID;

    CREATE UNIQUE INDEX linux_test_qualifier_anchor_outstanding
        ON linux_test_qualifier_anchor_v1 ((1)) WHERE state='issued';
";

#[cfg(test)]
pub(crate) const DROP_V25: &str = "
    DROP INDEX linux_test_qualifier_anchor_outstanding;
    DROP TABLE linux_test_qualifier_anchor_v1;
";

/// The row API, used only by the installed Linux custody.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
mod rows {
    use anyhow::Result;
    use rusqlite::{Connection, OptionalExtension, params};

    /// One anchor row. The journal identity (`host`, `boot`, `invocation`, `attempt`, `claim`,
    /// `challenge`, `worker_generation`, `qemu`, `bios`) is compared on every reconcile and release;
    /// the issuance evidence (`bootstrap`, `peer_*`, `writer_*`) is recorded once and never
    /// compared against current values.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct QualifierAnchor {
        pub(crate) attempt: [u8; 16],
        pub(crate) host: [u8; 16],
        pub(crate) boot: [u8; 16],
        pub(crate) invocation: [u8; 16],
        pub(crate) claim: [u8; 16],
        pub(crate) challenge: [u8; 16],
        pub(crate) worker_generation: u64,
        /// `(st_dev, st_ino)` of the held QEMU leaf.
        pub(crate) qemu: (u64, u64),
        pub(crate) bios: (u64, u64),
        pub(crate) bootstrap: (u64, u64),
        pub(crate) peer_registration: [u8; 16],
        pub(crate) peer_generation: u64,
        pub(crate) writer_journal: [u8; 32],
        pub(crate) writer_binding: [u8; 32],
        pub(crate) writer_epoch: u64,
        /// `Some(boot)` once released.
        pub(crate) released_boot: Option<[u8; 16]>,
    }

    fn be(value: u64) -> [u8; 8] {
        value.to_be_bytes()
    }

    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<QualifierAnchor> {
        let n = |i: usize| -> rusqlite::Result<u64> { Ok(u64::from_be_bytes(row.get(i)?)) };
        Ok(QualifierAnchor {
            attempt: row.get(0)?,
            host: row.get(1)?,
            boot: row.get(2)?,
            invocation: row.get(3)?,
            claim: row.get(4)?,
            challenge: row.get(5)?,
            worker_generation: n(6)?,
            qemu: (n(7)?, n(8)?),
            bios: (n(9)?, n(10)?),
            bootstrap: (n(11)?, n(12)?),
            peer_registration: row.get(13)?,
            peer_generation: n(14)?,
            writer_journal: row.get(15)?,
            writer_binding: row.get(16)?,
            writer_epoch: n(17)?,
            released_boot: row.get(18)?,
        })
    }

    const COLUMNS: &str = "attempt, host, boot, invocation, claim, challenge, worker_generation,
    qemu_device, qemu_inode, bios_device, bios_inode, bootstrap_device, bootstrap_inode,
    peer_registration, peer_generation, writer_journal, writer_binding, writer_epoch,
    released_boot";

    /// Commits the `issued` row. The outstanding index refuses a second `issued` row, and the
    /// schema refuses every reserved value.
    pub(crate) fn issue(db: &Connection, anchor: &QualifierAnchor) -> Result<()> {
        db.execute(
            &format!(
                "INSERT INTO linux_test_qualifier_anchor_v1 ({COLUMNS}, state)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,NULL,'issued')"
            ),
            params![
                anchor.attempt,
                anchor.host,
                anchor.boot,
                anchor.invocation,
                anchor.claim,
                anchor.challenge,
                be(anchor.worker_generation),
                be(anchor.qemu.0),
                be(anchor.qemu.1),
                be(anchor.bios.0),
                be(anchor.bios.1),
                be(anchor.bootstrap.0),
                be(anchor.bootstrap.1),
                anchor.peer_registration,
                be(anchor.peer_generation),
                anchor.writer_journal,
                anchor.writer_binding,
                be(anchor.writer_epoch),
            ],
        )?;
        Ok(())
    }

    /// The attempt's row, issued or released.
    pub(crate) fn get(db: &Connection, attempt: [u8; 16]) -> Result<Option<QualifierAnchor>> {
        Ok(db
            .query_row(
                &format!("SELECT {COLUMNS} FROM linux_test_qualifier_anchor_v1 WHERE attempt=?1"),
                [attempt],
                read,
            )
            .optional()?)
    }

    /// The one `issued` row's attempt, if any.
    pub(crate) fn outstanding(db: &Connection) -> Result<Option<[u8; 16]>> {
        Ok(db
            .query_row(
                "SELECT attempt FROM linux_test_qualifier_anchor_v1 WHERE state='issued'",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Marks an `issued` row released on `boot`; `false` when there was no `issued` row.
    pub(crate) fn release(db: &Connection, attempt: [u8; 16], boot: [u8; 16]) -> Result<bool> {
        Ok(db.execute(
            "UPDATE linux_test_qualifier_anchor_v1 SET state='released', released_boot=?2
         WHERE attempt=?1 AND state='issued'",
            params![attempt, boot],
        )? == 1)
    }
}

#[cfg(test)]
#[path = "qualifier_anchor/tests.rs"]
mod tests;
