//! Versioned migration and recoverable journal for the private release DB
//! (`release.sqlite3`, DELETE journaling, FULL sync, protected sidecars).
//!
//! Version 2 adds: one-use preparation consumption by insert-unique, paired
//! `lh02`/`lh03` provenance rows bound to that preparation (original
//! observed/expiry UTC and `CLOCK_MONOTONIC` times, domain-separated 32-byte
//! `source_revision`, NULL `seccomp_digest` enforced for `lh03`), a
//! recoverable activation preimage/intent with distinct nonce uses, and
//! durable inverse phases. Historic `active` rows with insufficient
//! provenance are held: they never publish, and every historic nonce is
//! carried into the v2 one-use table so it stays spent. Version 3 adds the exact inactive
//! public preimage of each tracked activation ([`PublicPreimage`]: absence, or the disabled
//! file's bytes, SHA-256, mode, owner and parent/leaf identity) that the inverse must find
//! unchanged before `restored`.
//!
//! The live release gate migrates on open and spends each staged preparation in its own
//! transaction *before* any qualifier birth or storage probe ([`reserve_preparation`]); the
//! qualification commit then pairs the receipts under that already-spent preparation
//! ([`record_provenance`]). The stage reader asks [`preparation_spent`] so a spent preparation
//! never stages again, even across restart. Activation intent and inverse phases are journaled by
//! `inverse.rs` and read back default-closed by `reconcile.rs`.
#![forbid(unsafe_code)]

use super::release::LH02_SECCOMP_DIGEST;
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};

mod preimage;

pub(crate) use preimage::{
    DisabledFile, PublicPreimage, journal_public_preimage, load_public_preimage,
};

pub(crate) const SCHEMA_VERSION: i64 = 3;
#[cfg(test)]
const SOURCE_DOMAIN: &[u8] = b"arxcovo.linux-test.source-revision.v1\0";

const V2: &str = "
    CREATE TABLE IF NOT EXISTS release_preparation_v2 (
        nonce BLOB PRIMARY KEY CHECK(length(nonce)=32 AND nonce<>zeroblob(32)),
        transaction_id BLOB NOT NULL UNIQUE CHECK(length(transaction_id)=16 AND transaction_id<>zeroblob(16)),
        deployment_id BLOB NOT NULL CHECK(length(deployment_id)=16),
        release_digest BLOB NOT NULL CHECK(length(release_digest)=32),
        candidate_digest BLOB NOT NULL CHECK(length(candidate_digest)=32),
        invocation_id BLOB NOT NULL CHECK(length(invocation_id)=16),
        boot_id BLOB NOT NULL CHECK(length(boot_id)=16),
        deadline_utc_ms INTEGER NOT NULL CHECK(deadline_utc_ms>0),
        deadline_monotonic_ms INTEGER NOT NULL CHECK(deadline_monotonic_ms>0),
        consumed_utc_ms INTEGER NOT NULL CHECK(consumed_utc_ms>=0 AND consumed_utc_ms<deadline_utc_ms)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_receipt_v2 (
        key TEXT PRIMARY KEY CHECK(key IN ('lh02','lh03')),
        preparation_nonce BLOB NOT NULL REFERENCES release_preparation_v2(nonce),
        receipt_id BLOB NOT NULL UNIQUE CHECK(length(receipt_id)=16 AND receipt_id<>zeroblob(16)),
        source_revision BLOB NOT NULL CHECK(length(source_revision)=32),
        elf_digest BLOB NOT NULL CHECK(length(elf_digest)=32),
        invocation_id BLOB NOT NULL CHECK(length(invocation_id)=16),
        boot_id BLOB NOT NULL CHECK(length(boot_id)=16),
        enrollment_generation INTEGER NOT NULL CHECK(enrollment_generation>0),
        golden_generation BLOB NOT NULL CHECK(length(golden_generation)=16),
        asset_generation BLOB NOT NULL CHECK(length(asset_generation)=32),
        identities BLOB NOT NULL CHECK(length(identities)=32),
        seccomp_digest BLOB CHECK((key='lh03' AND seccomp_digest IS NULL)
            OR (key='lh02' AND seccomp_digest IS NOT NULL AND length(seccomp_digest)=32)),
        observed_utc_ms INTEGER NOT NULL CHECK(observed_utc_ms>=0),
        expires_utc_ms INTEGER NOT NULL CHECK(expires_utc_ms>observed_utc_ms),
        observed_monotonic_ms INTEGER NOT NULL CHECK(observed_monotonic_ms>=0),
        expires_monotonic_ms INTEGER NOT NULL CHECK(expires_monotonic_ms>observed_monotonic_ms)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_nonce_use_v2 (
        nonce BLOB PRIMARY KEY CHECK(length(nonce)=32 AND nonce<>zeroblob(32)),
        purpose TEXT NOT NULL CHECK(purpose IN ('prepare','activate','revoke','legacy')),
        transaction_id BLOB NOT NULL CHECK(length(transaction_id)=16),
        activation_digest BLOB CHECK(activation_digest IS NULL OR length(activation_digest)=32),
        used_utc_ms INTEGER NOT NULL CHECK(used_utc_ms>=0)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_activation_intent_v2 (
        activation_digest BLOB PRIMARY KEY CHECK(length(activation_digest)=32),
        transaction_id BLOB NOT NULL CHECK(length(transaction_id)=16),
        nonce BLOB NOT NULL UNIQUE REFERENCES release_nonce_use_v2(nonce),
        preimage_kind TEXT NOT NULL CHECK(preimage_kind IN ('absent','disabled')),
        preimage_digest BLOB NOT NULL CHECK(length(preimage_digest)=32),
        prior_binding_digest BLOB NOT NULL CHECK(length(prior_binding_digest)=32),
        invocation_id BLOB NOT NULL CHECK(length(invocation_id)=16),
        boot_id BLOB NOT NULL CHECK(length(boot_id)=16),
        incarnation INTEGER NOT NULL CHECK(incarnation>0),
        lh02_receipt BLOB NOT NULL REFERENCES release_receipt_v2(receipt_id),
        lh03_receipt BLOB NOT NULL REFERENCES release_receipt_v2(receipt_id),
        phase TEXT NOT NULL CHECK(phase IN ('intent','committed','published',
            'inverse_pending','inverse_drained','restored','unconfirmed'))
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_legacy_hold_v2 (
        activation_digest BLOB PRIMARY KEY CHECK(length(activation_digest)=32),
        reason TEXT NOT NULL CHECK(reason='insufficient_provenance')
    ) STRICT, WITHOUT ROWID;";

const V3: &str = "
    CREATE TABLE IF NOT EXISTS release_public_preimage_v3 (
        activation_digest BLOB PRIMARY KEY CHECK(length(activation_digest)=32),
        name TEXT NOT NULL CHECK(name='linux-test-vm.json'),
        parent BLOB NOT NULL CHECK(length(parent)=16 AND parent<>zeroblob(16)),
        kind TEXT NOT NULL CHECK(kind IN ('absent','disabled')),
        leaf BLOB, mode INTEGER, uid INTEGER, gid INTEGER, sha256 BLOB, bytes BLOB,
        CHECK((kind='absent' AND leaf IS NULL AND mode IS NULL AND uid IS NULL AND gid IS NULL
                AND sha256 IS NULL AND bytes IS NULL)
            OR (kind='disabled' AND length(leaf)=16 AND leaf<>zeroblob(16) AND mode>=0
                AND uid>=0 AND gid>=0 AND length(sha256)=32
                AND length(bytes) BETWEEN 1 AND 16384))
    ) STRICT, WITHOUT ROWID;";

/// Require DELETE journaling and FULL synchronization on this connection.
pub(crate) fn verify_settings(db: &Connection) -> Result<()> {
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    let sync: i64 = db.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    ensure!(
        mode.eq_ignore_ascii_case("delete") && sync == 2,
        "release DB requires DELETE journaling and FULL sync"
    );
    Ok(())
}

/// Migrate inside the caller's IMMEDIATE transaction. Unknown future
/// versions refuse; historic active rows become held, never active.
///
/// The legacy carry-forward runs on every open, not only at the version
/// step: a rollback to a pre-v2 binary keeps `user_version=2` but may still
/// write `release_nonces`/`release_activations`, so each later open copies
/// those rows again. `INSERT OR IGNORE` keeps it idempotent and never
/// relabels an existing v2 nonce use or hold.
pub(crate) fn migrate(tx: &Connection) -> Result<i64> {
    verify_settings(tx)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(
        (0..=SCHEMA_VERSION).contains(&version),
        "unsupported release DB version"
    );
    if version < 2 {
        tx.execute_batch(V2)?;
    }
    if version < 3 {
        tx.execute_batch(V3)?;
    }
    carry_legacy(tx)?;
    if version < SCHEMA_VERSION {
        tx.execute_batch(&format!("PRAGMA user_version={SCHEMA_VERSION}"))?;
    }
    Ok(SCHEMA_VERSION)
}

fn carry_legacy(tx: &Connection) -> Result<()> {
    let legacy = |name: &str| -> Result<bool> {
        Ok(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
            [name],
            |r| r.get(0),
        )?)
    };
    if legacy("release_activations")? {
        tx.execute(
            "INSERT OR IGNORE INTO release_legacy_hold_v2(activation_digest, reason)
             SELECT activation_digest, 'insufficient_provenance'
             FROM release_activations WHERE status='active'",
            [],
        )?;
    }
    // Every pre-migration nonce stays permanently spent under the v2 one-use table.
    if legacy("release_nonces")? {
        tx.execute(
            "INSERT OR IGNORE INTO release_nonce_use_v2(nonce,purpose,transaction_id,used_utc_ms)
             SELECT nonce,'legacy',transaction_id,used_at_utc_ms FROM release_nonces",
            [],
        )?;
    }
    Ok(())
}

#[cfg(test)]
/// Package-wide 32-byte `source_revision`: SHA-256 over a versioned domain
/// and the full lowercase ASCII Git commit ID (SHA-1 or SHA-256 form).
pub(crate) fn source_revision(commit: &str) -> Result<[u8; 32]> {
    ensure!(
        matches!(commit.len(), 40 | 64)
            && commit
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "source revision must be a full lowercase Git commit ID"
    );
    Ok(Sha256::new()
        .chain_update(SOURCE_DOMAIN)
        .chain_update(commit.as_bytes())
        .finalize()
        .into())
}

/// The fixed private preparation marker, as consumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Preparation {
    pub(crate) nonce: [u8; 32],
    pub(crate) transaction_id: [u8; 16],
    pub(crate) deployment_id: [u8; 16],
    pub(crate) release_digest: [u8; 32],
    pub(crate) candidate_digest: [u8; 32],
    pub(crate) invocation_id: [u8; 16],
    pub(crate) boot_id: [u8; 16],
    pub(crate) deadline_utc_ms: i64,
    pub(crate) deadline_monotonic_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Consumed {
    Fresh,
    /// Already spent: replay, restart and rollback never reuse it.
    Replayed,
}

pub(super) fn spend_nonce(
    tx: &Connection,
    nonce: [u8; 32],
    purpose: &str,
    transaction: [u8; 16],
    activation: Option<[u8; 32]>,
    now: i64,
) -> Result<Consumed> {
    let inserted = tx.execute(
        "INSERT INTO release_nonce_use_v2(nonce,purpose,transaction_id,activation_digest,used_utc_ms)
         VALUES(?1,?2,?3,?4,?5) ON CONFLICT(nonce) DO NOTHING",
        params![nonce, purpose, transaction, activation, now],
    )?;
    Ok(if inserted == 1 {
        Consumed::Fresh
    } else {
        Consumed::Replayed
    })
}

/// One-use consumption by insert-unique; a deadline at equality is expired.
pub(crate) fn consume_preparation(
    tx: &Connection,
    p: &Preparation,
    now_utc_ms: i64,
    now_monotonic_ms: i64,
) -> Result<Consumed> {
    ensure!(
        now_utc_ms < p.deadline_utc_ms && now_monotonic_ms < p.deadline_monotonic_ms,
        "preparation expired"
    );
    if spend_nonce(tx, p.nonce, "prepare", p.transaction_id, None, now_utc_ms)?
        == Consumed::Replayed
    {
        return Ok(Consumed::Replayed);
    }
    let inserted = tx.execute(
        "INSERT INTO release_preparation_v2 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
         ON CONFLICT DO NOTHING",
        params![
            p.nonce,
            p.transaction_id,
            p.deployment_id,
            p.release_digest,
            p.candidate_digest,
            p.invocation_id,
            p.boot_id,
            p.deadline_utc_ms,
            p.deadline_monotonic_ms,
            now_utc_ms
        ],
    )?;
    if inserted != 1 {
        bail!("preparation transaction already consumed");
    }
    Ok(Consumed::Fresh)
}

/// Reserves the staged one-use preparation in the caller's IMMEDIATE transaction, before any
/// qualifier birth or storage probe. A replayed, expired or second-transaction preparation, and
/// any unsettled activation intent (which would refuse the commit anyway), refuse here.
pub(crate) fn reserve_preparation(
    tx: &Connection,
    p: &Preparation,
    now_utc_ms: i64,
    now_monotonic_ms: i64,
) -> Result<()> {
    ensure!(!unsettled_intent(tx)?, "an activation intent is unsettled");
    let fresh = consume_preparation(tx, p, now_utc_ms, now_monotonic_ms)?;
    ensure!(fresh == Consumed::Fresh, "preparation already consumed");
    Ok(())
}

fn unsettled_intent(tx: &Connection) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM release_activation_intent_v2 WHERE phase<>'restored')",
        [],
        |r| r.get(0),
    )?)
}

/// Durable one-use check for the private stage reader: is `nonce` already spent in the
/// release DB under `dir`? Read-only, never creates the DB and takes no custody lock. A missing
/// DB is pristine (unspent); anything unreadable counts as spent, so a doubtful preparation
/// never stages.
pub(crate) fn preparation_spent(dir: &Path, nonce: &[u8; 32]) -> bool {
    let path = dir.join("release.sqlite3");
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Ok(meta) if meta.is_file() => {}
        _ => return true,
    }
    let spent = || -> Result<bool> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(&path, flags)?;
        db.busy_timeout(Duration::from_millis(250))?;
        let v2: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema
                           WHERE type='table' AND name='release_nonce_use_v2')",
            [],
            |r| r.get(0),
        )?;
        if !v2 {
            return Ok(false);
        }
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM release_nonce_use_v2 WHERE nonce=?1)",
            [nonce],
            |r| r.get(0),
        )?)
    };
    spent().unwrap_or(true)
}

/// One producer receipt with its original event times.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Receipt {
    pub(crate) id: [u8; 16],
    pub(crate) source_revision: [u8; 32],
    pub(crate) elf_digest: [u8; 32],
    pub(crate) invocation_id: [u8; 16],
    pub(crate) boot_id: [u8; 16],
    pub(crate) enrollment_generation: i64,
    pub(crate) golden_generation: [u8; 16],
    pub(crate) asset_generation: [u8; 32],
    pub(crate) identities: [u8; 32],
    pub(crate) seccomp_digest: Option<[u8; 32]>,
    pub(crate) observed: (i64, i64),
    pub(crate) expires: (i64, i64),
}

/// Insert both receipts for one consumed preparation; the caller commits
/// both-or-neither. `lh02` must carry the pinned qualifier policy digest.
pub(crate) fn record_receipt_pair(
    tx: &Connection,
    preparation_nonce: [u8; 32],
    lh02: &Receipt,
    lh03: &Receipt,
) -> Result<()> {
    ensure!(
        lh02.seccomp_digest == Some(LH02_SECCOMP_DIGEST) && lh02.id != lh03.id,
        "lh02 requires the pinned qualifier policy digest"
    );
    for (key, r) in [("lh02", lh02), ("lh03", lh03)] {
        tx.execute(
            "INSERT INTO release_receipt_v2 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![
                key,
                preparation_nonce,
                r.id,
                r.source_revision,
                r.elf_digest,
                r.invocation_id,
                r.boot_id,
                r.enrollment_generation,
                r.golden_generation,
                r.asset_generation,
                r.identities,
                r.seccomp_digest,
                r.observed.0,
                r.expires.0,
                r.observed.1,
                r.expires.1
            ],
        )?;
    }
    Ok(())
}

/// Exact inactive public preimage observed before activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Preimage {
    Absent,
    Disabled([u8; 32]),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ActivationIntent {
    pub(crate) activation_digest: [u8; 32],
    pub(crate) transaction_id: [u8; 16],
    pub(crate) nonce: [u8; 32],
    pub(crate) preimage: Preimage,
    pub(crate) prior_binding_digest: [u8; 32],
    pub(crate) invocation_id: [u8; 16],
    pub(crate) boot_id: [u8; 16],
    pub(crate) incarnation: i64,
    pub(crate) receipts: ([u8; 16], [u8; 16]),
}

/// Durable activation and inverse phases.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    Intent,
    Committed,
    Published,
    InversePending,
    InverseDrained,
    Restored,
    Unconfirmed,
}

impl Phase {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Committed => "committed",
            Self::Published => "published",
            Self::InversePending => "inverse_pending",
            Self::InverseDrained => "inverse_drained",
            Self::Restored => "restored",
            Self::Unconfirmed => "unconfirmed",
        }
    }
    fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "intent" => Self::Intent,
            "committed" => Self::Committed,
            "published" => Self::Published,
            "inverse_pending" => Self::InversePending,
            "inverse_drained" => Self::InverseDrained,
            "restored" => Self::Restored,
            "unconfirmed" => Self::Unconfirmed,
            _ => bail!("unknown release phase"),
        })
    }
    /// Forward-only transitions; any ambiguity goes to the inverse.
    fn allows(self, next: Self) -> bool {
        use Phase::{
            Committed, Intent, InverseDrained, InversePending, Published, Restored, Unconfirmed,
        };
        matches!(
            (self, next),
            (Intent, Committed | InversePending)
                | (Committed, Published | InversePending)
                | (Published | Unconfirmed, InversePending)
                | (InversePending, InverseDrained | Unconfirmed)
                | (InverseDrained, Restored | Unconfirmed)
        )
    }
}

/// Journal the preimage/intent and spend the activation nonce atomically.
/// Refuses a held historic digest, a second unsettled transaction and
/// receipts not paired under this transaction's preparation.
pub(crate) fn journal_activation(
    tx: &Connection,
    a: &ActivationIntent,
    now_utc_ms: i64,
) -> Result<Consumed> {
    let held: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM release_legacy_hold_v2 WHERE activation_digest=?1)",
        [a.activation_digest],
        |r| r.get(0),
    )?;
    ensure!(!held, "historic activation held for reconciliation");
    let paired: i64 = tx.query_row(
        "SELECT count(*) FROM release_receipt_v2 r JOIN release_preparation_v2 p
           ON p.nonce=r.preparation_nonce
         WHERE p.transaction_id=?1 AND ((r.key='lh02' AND r.receipt_id=?2)
            OR (r.key='lh03' AND r.receipt_id=?3))",
        params![a.transaction_id, a.receipts.0, a.receipts.1],
        |r| r.get(0),
    )?;
    ensure!(paired == 2, "receipts not paired under this preparation");
    let rival: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM release_activation_intent_v2
                       WHERE phase<>'restored' AND activation_digest<>?1)",
        [a.activation_digest],
        |r| r.get(0),
    )?;
    ensure!(!rival, "another release transaction is unsettled");
    let tx_id = a.transaction_id;
    if spend_nonce(
        tx,
        a.nonce,
        "activate",
        tx_id,
        Some(a.activation_digest),
        now_utc_ms,
    )? == Consumed::Replayed
    {
        return Ok(Consumed::Replayed);
    }
    let (kind, digest) = match a.preimage {
        Preimage::Absent => ("absent", [0; 32]),
        Preimage::Disabled(d) => ("disabled", d),
    };
    tx.execute(
        "INSERT INTO release_activation_intent_v2 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'intent')",
        params![
            a.activation_digest,
            a.transaction_id,
            a.nonce,
            kind,
            digest,
            a.prior_binding_digest,
            a.invocation_id,
            a.boot_id,
            a.incarnation,
            a.receipts.0,
            a.receipts.1
        ],
    )?;
    Ok(Consumed::Fresh)
}

/// Compare-and-set one durable phase transition.
pub(crate) fn advance_phase(
    tx: &Connection,
    digest: [u8; 32],
    from: Phase,
    to: Phase,
) -> Result<bool> {
    if !from.allows(to) {
        return Ok(false);
    }
    Ok(tx.execute(
        "UPDATE release_activation_intent_v2 SET phase=?3 WHERE activation_digest=?1 AND phase=?2",
        params![digest, from.name(), to.name()],
    )? == 1)
}

pub(crate) fn load_phase(db: &Connection, digest: [u8; 32]) -> Result<Option<Phase>> {
    db.query_row(
        "SELECT phase FROM release_activation_intent_v2 WHERE activation_digest=?1",
        [digest],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|p| Phase::parse(&p))
    .transpose()
}

/// The v2 provenance of one staged qualification: its consumed preparation and receipt pair.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Provenance {
    pub(crate) preparation: Preparation,
    pub(crate) lh02: Receipt,
    pub(crate) lh03: Receipt,
}

/// In the qualification commit's transaction: the preparation must already be reserved (spent
/// before the producers ran, [`reserve_preparation`]) for exactly this transaction and carry no
/// receipts yet, and both receipts must be observed at or after that reservation. It then
/// retires the settled previous pair and pairs both receipts under the preparation. An unsettled
/// activation intent refuses re-qualification.
pub(crate) fn record_provenance(tx: &Connection, p: &Provenance) -> Result<()> {
    ensure!(!unsettled_intent(tx)?, "an activation intent is unsettled");
    let prep = &p.preparation;
    let reserved: Option<i64> = tx
        .query_row(
            "SELECT consumed_utc_ms FROM release_preparation_v2 p
             WHERE nonce=?1 AND transaction_id=?2
               AND NOT EXISTS(SELECT 1 FROM release_receipt_v2 r WHERE r.preparation_nonce=p.nonce)",
            params![prep.nonce, prep.transaction_id],
            |r| r.get(0),
        )
        .optional()?;
    let reserved = reserved.ok_or_else(|| anyhow::anyhow!("preparation not reserved"))?;
    ensure!(
        p.lh02.observed.0 >= reserved && p.lh03.observed.0 >= reserved,
        "receipt observed before its preparation was reserved"
    );
    // Settled intents keep their spent nonces in `release_nonce_use_v2`; only their receipt
    // references (and their journaled preimages) go, so the single current pair can be replaced.
    tx.execute(
        "DELETE FROM release_activation_intent_v2 WHERE phase='restored'",
        [],
    )?;
    tx.execute(
        "DELETE FROM release_public_preimage_v3 WHERE activation_digest NOT IN
         (SELECT activation_digest FROM release_activation_intent_v2)",
        [],
    )?;
    tx.execute("DELETE FROM release_receipt_v2", [])?;
    record_receipt_pair(tx, prep.nonce, &p.lh02, &p.lh03)
}

/// Test convenience: reserve, then record, as the live gate does across two transactions.
#[cfg(test)]
pub(crate) fn reserve_and_record(
    tx: &Connection,
    p: &Provenance,
    now_utc_ms: i64,
    now_monotonic_ms: i64,
) -> Result<()> {
    reserve_preparation(tx, &p.preparation, now_utc_ms, now_monotonic_ms)?;
    record_provenance(tx, p)
}

#[cfg(test)]
#[path = "tests/release.rs"]
mod tests;
