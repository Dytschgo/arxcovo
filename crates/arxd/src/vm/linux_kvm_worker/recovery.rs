//! Durable attempt ledger and replay under a fenced issuer.

use std::{
    fs::{File, OpenOptions, symlink_metadata},
    io::ErrorKind,
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{
    AttemptId, Cause, ChannelError, Disposition, Error, ExecIdentity, JournalAuthority, Kill,
    LeafBinding, LeafKey, LeafOccupancy, Plan, ProcessKey, ProcessState, Ready, Reap, Receipt,
    Scope, Supervisor, SupervisorQualifierHost, Token, WaitCode,
};

const SCHEMA_VERSION: i64 = 1;
const SCHEMA: &str = r"
    CREATE TABLE issuer (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        generation INTEGER NOT NULL CHECK (generation >= 0),
        barrier INTEGER NOT NULL CHECK (barrier >= 0)
    ) STRICT;
    INSERT INTO issuer VALUES (1, 0, 0);
    CREATE TABLE attempt (
        id BLOB PRIMARY KEY CHECK (length(id) = 16),
        leaf TEXT NOT NULL UNIQUE
            CHECK (leaf = 'lh02-' || lower(hex(id))),
        claim BLOB NOT NULL CHECK (length(claim) = 16),
        charge INTEGER NOT NULL CHECK (charge > 0),
        issuer INTEGER NOT NULL CHECK (issuer > 0),
        revision INTEGER NOT NULL CHECK (revision > 0),
        phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 10),
        verdict INTEGER NOT NULL CHECK (verdict BETWEEN 0 AND 5),
        charged INTEGER NOT NULL CHECK (charged IN (0, 1)),
        cleanup INTEGER NOT NULL CHECK (cleanup IN (0, 1)),
        evidence TEXT NOT NULL CHECK (length(CAST(evidence AS BLOB)) <= 8192),
        CHECK ((phase = 10) = (verdict <> 0)),
        CHECK (charged = (verdict IN (0, 5))),
        CHECK (cleanup = 0 OR verdict BETWEEN 1 AND 4)
    ) STRICT;
    CREATE UNIQUE INDEX active_claim ON attempt (claim) WHERE charged = 1;
    CREATE INDEX open_attempt ON attempt (id) WHERE phase <> 10;
    CREATE INDEX cleanup_attempt ON attempt (id) WHERE cleanup = 1;
    PRAGMA user_version = 1;
";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(i64)]
pub(super) enum Phase {
    Reserved = 0,
    LeafBound = 1,
    SpawnIntent = 2,
    ChildBound = 3,
    Ready = 4,
    GoIntent = 5,
    Observing = 6,
    Stopping = 7,
    Reaped = 8,
    Empty = 9,
    Terminal = 10,
}

impl Phase {
    pub(super) fn cleaning(self) -> bool {
        matches!(self, Self::Stopping | Self::Reaped | Self::Empty)
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Gate {
    Closed,
    Intent,
    Sent,
    NeverIssued,
    Uncertain,
}

impl Gate {
    pub(super) fn closed(self) -> bool {
        matches!(self, Self::Closed | Self::NeverIssued)
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Stop {
    pub cause: Cause,
    pub expected_kill: bool,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Proof {
    Live,
    NoClone,
    SameBootDisappearance,
    PriorReap,
    NewBoot(Token),
    Unresolved,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
struct Terminal {
    disposition: Disposition,
    cause: Cause,
    proof: Proof,
    last_phase: Phase,
    revision: i64,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) plan: Plan,
    pub(super) scope: Scope,
    pub(super) phase: Phase,
    pub(super) leaf: Option<LeafKey>,
    pub(super) child: Option<ProcessKey>,
    pub(super) no_child: bool,
    pub(super) ready: Option<Ready>,
    pub(super) gate: Gate,
    pub(super) exec_before: Option<ExecIdentity>,
    pub(super) exec_after: Option<ExecIdentity>,
    pub(super) qmp: Option<Result<(), ChannelError>>,
    pub(super) stop: Option<Stop>,
    pub(super) reap: Option<Reap>,
    pub(super) empty: bool,
    issuer: i64,
    revision: i64,
    terminal: Option<Terminal>,
    cleanup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_release_intent: Option<Token>,
    /// Issuer generation that entered same-boot leaf classification. If a
    /// different issuer later takes over on the same boot before terminal
    /// commit, interrupted classification cannot clear the charge and must
    /// quarantine. Authenticated prior-boot recovery still reconciles via
    /// `Proof::NewBoot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_issuer: Option<i64>,
}

impl Record {
    fn reserved(plan: Plan, scope: Scope, issuer: i64) -> Self {
        Self {
            plan,
            scope,
            phase: Phase::Reserved,
            leaf: None,
            child: None,
            no_child: true,
            ready: None,
            gate: Gate::Closed,
            exec_before: None,
            exec_after: None,
            qmp: None,
            stop: None,
            reap: None,
            empty: false,
            issuer,
            revision: 1,
            terminal: None,
            cleanup: false,
            boot_release_intent: None,
            recovery_issuer: None,
        }
    }

    pub(super) fn mark_same_boot_recovery(&mut self) {
        if self.recovery_issuer.is_none() && self.boot_release_intent.is_none() {
            self.recovery_issuer = Some(self.issuer);
        }
    }

    pub(super) fn binds_child(&self, child: ProcessKey) -> bool {
        child.attempt == self.plan.attempt
            && child.boot == self.scope.boot
            && child.pid_namespace == self.scope.pid_namespace
            && child.pid > 1
            && child.start_ticks > 0
            && self.leaf.is_some_and(|leaf| leaf.directory == child.leaf)
    }

    pub(super) fn binds_ready(&self, ready: Ready) -> bool {
        Some(ready.process) == self.child
            && ready.binding == self.plan.binding()
            && ready.owner == self.scope.owner
            && ready.api_version == 12
            && ready.policy_sha256 == self.plan.policy_sha256
    }

    pub(super) fn binds_exec(&self, exec: ExecIdentity) -> bool {
        Some(exec.process) == self.child
            && exec.uids == [self.scope.owner.uid; 3]
            && exec.gids == [self.scope.owner.gid; 3]
            && exec.image == self.plan.qemu
    }

    pub(super) fn proves_qualification(&self) -> bool {
        self.gate == Gate::Sent
            && self.ready.is_some_and(|proof| self.binds_ready(proof))
            && self.exec_before.is_some_and(|proof| self.binds_exec(proof))
            && self.exec_after.is_some_and(|proof| self.binds_exec(proof))
            && self.qmp == Some(Ok(()))
            && self
                .stop
                .is_some_and(|stop| stop.cause == Cause::Witness && stop.expected_kill)
            && self.reap.is_some_and(|reap| {
                Some(reap.process) == self.child
                    && reap.code == WaitCode::Killed
                    && reap.status == 9
            })
            && self.empty
    }

    pub(super) fn require_next_revision(&self) -> Result<(), Error> {
        self.revision.checked_add(1).map(|_| ()).ok_or(Error::Stale)
    }

    pub(super) fn bump(&mut self) -> Result<(), Error> {
        self.revision = self.revision.checked_add(1).ok_or(Error::Stale)?;
        if let Some(terminal) = &mut self.terminal
            && terminal.revision == 0
        {
            terminal.revision = self.revision;
        }
        Ok(())
    }

    pub(super) fn finish(&mut self, disposition: Disposition, cause: Cause, proof: Proof) {
        self.terminal = Some(Terminal {
            disposition,
            cause,
            proof,
            last_phase: self.phase,
            revision: 0,
        });
        self.phase = Phase::Terminal;
        // Hold release must be reconciled even without a leaf to remove.
        self.cleanup = disposition != Disposition::Quarantined;
    }

    pub(super) fn refuse_late_success(&mut self, cause: Cause) {
        if let Some(terminal) = &mut self.terminal
            && terminal.disposition == Disposition::Qualified
        {
            terminal.disposition = Disposition::Failed;
            terminal.cause = cause;
        }
    }

    pub(super) fn receipt(&self) -> Option<Receipt> {
        let terminal = self.terminal?;
        Some(Receipt {
            attempt: self.plan.attempt,
            revision: terminal.revision,
            disposition: terminal.disposition,
            cause: terminal.cause,
        })
    }

    fn verdict(&self) -> i64 {
        match self.terminal.map(|terminal| terminal.disposition) {
            None => 0,
            Some(Disposition::Qualified) => 1,
            Some(Disposition::Failed) => 2,
            Some(Disposition::Undispatched) => 3,
            Some(Disposition::RecoveredRelease) => 4,
            Some(Disposition::Quarantined) => 5,
        }
    }

    fn charged(&self) -> bool {
        matches!(self.verdict(), 0 | 5)
    }

    fn valid(&self) -> bool {
        self.scope.valid()
            && self.plan.valid()
            && self
                .boot_release_intent
                .is_none_or(|boot| boot != [0; 16] && boot != self.scope.boot)
            && self
                .recovery_issuer
                .is_none_or(|issuer| issuer > 0 && issuer <= self.issuer)
            && self.issuer > 0
            && self.revision > 0
            && self
                .leaf
                .is_none_or(|leaf| self.scope.binds(leaf, self.plan.limits))
            && self
                .child
                .is_none_or(|child| !self.no_child && self.binds_child(child))
            && self.ready.is_none_or(|ready| self.binds_ready(ready))
            && self.exec_before.is_none_or(|proof| self.binds_exec(proof))
            && self.exec_after.is_none_or(|proof| self.binds_exec(proof))
            && self
                .reap
                .is_none_or(|reap| reap.valid() && Some(reap.process) == self.child)
            && self.valid_phase()
            && (self.phase == Phase::Terminal) == self.terminal.is_some()
            && self
                .terminal
                .is_none_or(|terminal| self.valid_terminal(terminal))
    }

    fn valid_phase(&self) -> bool {
        let phase = self
            .terminal
            .map_or(self.phase, |terminal| terminal.last_phase);
        match phase {
            Phase::Reserved => self.leaf.is_none() && self.no_child && self.gate == Gate::Closed,
            Phase::LeafBound => self.leaf.is_some() && self.no_child && self.gate == Gate::Closed,
            Phase::SpawnIntent => {
                self.leaf.is_some()
                    && self.child.is_none()
                    && !self.no_child
                    && self.gate == Gate::Closed
            }
            Phase::ChildBound => {
                self.child.is_some() && self.ready.is_none() && self.gate == Gate::Closed
            }
            Phase::Ready => self.ready.is_some() && self.gate == Gate::Closed,
            Phase::GoIntent => {
                self.ready.is_some() && matches!(self.gate, Gate::Intent | Gate::Sent)
            }
            Phase::Observing => self.exec_before.is_some() && self.gate == Gate::Sent,
            Phase::Stopping => self.stop.is_some() && (self.no_child || self.child.is_some()),
            Phase::Reaped => self.stop.is_some() && (self.no_child || self.reap.is_some()),
            Phase::Empty => self.stop.is_some() && self.live_release(),
            Phase::Terminal => false,
        }
    }

    fn valid_terminal(&self, terminal: Terminal) -> bool {
        if !(1..=self.revision).contains(&terminal.revision)
            || terminal.last_phase == Phase::Terminal
        {
            return false;
        }
        if terminal.revision == self.revision
            && self
                .recovery_issuer
                .is_some_and(|issuer| issuer != self.issuer)
            && terminal.disposition != Disposition::Quarantined
            && !matches!(
                (terminal.disposition, terminal.proof),
                (Disposition::RecoveredRelease, Proof::NewBoot(boot))
                    if self.boot_release_intent == Some(boot)
            )
        {
            return false;
        }
        match (terminal.disposition, terminal.proof) {
            (Disposition::Quarantined, Proof::Unresolved) => true,
            (Disposition::Qualified, Proof::Live) => self.proves_qualification(),
            (Disposition::Failed, Proof::Live) => !self.gate.closed() && self.live_release(),
            (Disposition::Undispatched, Proof::Live) => self.gate.closed() && self.live_release(),
            (Disposition::Undispatched, Proof::NoClone) => self.gate.closed() && self.empty,
            (
                Disposition::Undispatched | Disposition::RecoveredRelease,
                Proof::SameBootDisappearance | Proof::PriorReap,
            ) => {
                self.empty
                    && self.child.is_some()
                    && (terminal.disposition == Disposition::Undispatched) == self.gate.closed()
                    && (terminal.proof != Proof::PriorReap || self.reap.is_some())
            }
            (Disposition::RecoveredRelease, Proof::NewBoot(boot)) => {
                boot != [0; 16]
                    && boot != self.scope.boot
                    && if self.recovery_issuer.is_some() {
                        self.boot_release_intent == Some(boot)
                    } else {
                        self.boot_release_intent.is_none_or(|intent| intent == boot)
                    }
            }
            _ => false,
        }
    }

    fn valid_transition(&self, prior: &Self, generation: i64) -> bool {
        if prior.plan != self.plan
            || prior.scope != self.scope
            || prior.revision.checked_add(1) != Some(self.revision)
            || self.issuer != generation
            || prior.leaf.is_some_and(|leaf| self.leaf != Some(leaf))
            || (prior.leaf.is_none()
                && self.scope.owner_provenance.is_some()
                && self
                    .leaf
                    .is_some_and(|leaf| !self.scope.binds_new_leaf(leaf, self.plan.limits)))
            || prior
                .recovery_issuer
                .is_some_and(|issuer| self.recovery_issuer != Some(issuer))
            || (prior.boot_release_intent.is_some() && self.boot_release_intent.is_none())
            || prior
                .terminal
                .is_some_and(|terminal| self.terminal != Some(terminal))
            || !self.valid()
        {
            return false;
        }
        if let Some(terminal) = self.terminal
            && prior.terminal.is_none()
        {
            if terminal.revision != self.revision {
                return false;
            }
            if let Proof::NewBoot(boot) = terminal.proof {
                return prior.boot_release_intent == Some(boot)
                    && self.boot_release_intent == Some(boot);
            }
        }
        true
    }

    fn live_release(&self) -> bool {
        self.empty && (self.no_child || self.reap.is_some())
    }

    fn decode(row: &Row<'_>) -> Result<Self, Error> {
        let text = row.get_ref(9)?.as_str().map_err(|_| Error::Storage)?;
        if text.len() > 8192 {
            return Err(Error::Storage);
        }
        let record: Self = serde_json::from_str(text).map_err(|_| Error::Storage)?;
        let id: Vec<u8> = row.get(0)?;
        let claim: Vec<u8> = row.get(2)?;
        if !record.valid()
            || id != record.plan.attempt.0
            || claim != record.plan.claim
            || row.get::<_, String>(1)? != record.plan.attempt.leaf()
            || row.get::<_, u64>(3)? != record.plan.charge
            || row.get::<_, i64>(4)? != record.issuer
            || row.get::<_, i64>(5)? != record.revision
            || row.get::<_, i64>(6)? != record.phase as i64
            || row.get::<_, i64>(7)? != record.verdict()
            || row.get::<_, bool>(8)? != record.charged()
            || row.get::<_, bool>(10)? != record.cleanup
        {
            return Err(Error::Storage);
        }
        Ok(record)
    }
}

pub(super) struct Journal {
    db: Connection,
    directory: PathBuf,
    generation: i64,
    uncertain: bool,
    _issuer_lock: File,
    #[cfg(all(
        test,
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pause: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    pub(super) fault: Option<(Phase, CommitFault)>,
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum CommitFault {
    Before,
    After,
    AfterUnreadable,
}

pub(super) struct JournalStore<J> {
    inner: Journal,
    authority: J,
}

impl<J: JournalAuthority> JournalStore<J> {
    pub(super) fn open(authority: J, directory: &Path) -> Result<Self, Error> {
        let inner = {
            let _permit = authority.journal_permit(directory)?;
            Journal::open(directory)?
        };
        Ok(Self { inner, authority })
    }

    pub(super) fn read_access<T>(
        &self,
        operation: impl FnOnce(&Journal) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let _permit = self.authority.journal_permit(&self.inner.directory)?;
        operation(&self.inner)
    }

    pub(super) fn write_access<T>(
        &mut self,
        operation: impl FnOnce(&mut Journal) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let _permit = self.authority.journal_permit(&self.inner.directory)?;
        operation(&mut self.inner)
    }

    #[cfg(test)]
    pub(super) fn fault(&mut self, phase: Phase, fault: CommitFault) {
        self.inner.fault = Some((phase, fault));
    }
}

impl Journal {
    fn open(directory: &Path) -> Result<Self, Error> {
        if !directory.is_absolute() {
            return Err(Error::Invalid);
        }
        let meta = symlink_metadata(directory).map_err(|_| Error::Storage)?;
        if !meta.is_dir() || is_link(&meta) {
            return Err(Error::Invalid);
        }
        let lock_path = directory.join("issuer.lock");
        check_file(&lock_path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|_| Error::Storage)?;
        lock.try_lock().map_err(|_| Error::Busy)?;

        for name in [
            "attempts.sqlite3",
            "attempts.sqlite3-journal",
            "attempts.sqlite3-wal",
            "attempts.sqlite3-shm",
        ] {
            check_file(&directory.join(name))?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE;
        let mut db = Connection::open_with_flags(directory.join("attempts.sqlite3"), flags)?;
        db.busy_timeout(Duration::ZERO)?;
        let mode: String = db.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
        db.execute_batch("PRAGMA synchronous = EXTRA; PRAGMA trusted_schema = OFF;")?;
        let sync: i64 = db.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("delete") || sync != 3 {
            return Err(Error::Storage);
        }

        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 => {
                let objects: i64 =
                    transaction
                        .query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0))?;
                if objects != 0 {
                    return Err(Error::Storage);
                }
                transaction.execute_batch(SCHEMA)?;
            }
            SCHEMA_VERSION => {}
            _ => return Err(Error::Storage),
        }
        let generation = transaction.query_row(
            "UPDATE issuer SET generation = generation + 1
             WHERE singleton = 1 AND generation < 9223372036854775807
             RETURNING generation",
            [],
            |row| row.get(0),
        )?;
        transaction.commit()?;
        Ok(Self {
            db,
            directory: directory.to_path_buf(),
            generation,
            uncertain: false,
            _issuer_lock: lock,
            #[cfg(all(
                test,
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64",
                any(target_env = "gnu", target_env = "musl")
            ))]
            pause: None,
            #[cfg(test)]
            fault: None,
        })
    }

    pub(super) fn open_attempt(&self) -> Result<Option<AttemptId>, Error> {
        self.next_id(
            "SELECT id FROM attempt WHERE phase <> 10 ORDER BY id LIMIT 1",
            [],
        )
    }

    fn next_housekeeping(&self, after: Option<AttemptId>) -> Result<Option<AttemptId>, Error> {
        let after = after.as_ref().map(|id| id.0.as_slice());
        self.next_id(
            "SELECT id FROM attempt WHERE cleanup = 1 AND (?1 IS NULL OR id > ?1) ORDER BY id LIMIT 1",
            [after],
        )
    }

    fn next_id(&self, sql: &str, args: impl rusqlite::Params) -> Result<Option<AttemptId>, Error> {
        Ok(self
            .db
            .query_row(sql, args, |row| row.get(0).map(AttemptId))
            .optional()?)
    }

    pub(super) fn get(&self, id: AttemptId) -> Result<Option<Record>, Error> {
        if self.uncertain || !self.db.is_autocommit() {
            return Err(Error::Storage);
        }
        let mut query = self.db.prepare(
            "SELECT id, leaf, claim, charge, issuer, revision, phase, verdict, charged, evidence, cleanup
             FROM attempt WHERE id = ?1",
        )?;
        let mut rows = query.query([id.0])?;
        let record = rows.next()?.map(Record::decode).transpose()?;
        if record
            .as_ref()
            .is_some_and(|record| record.issuer > self.generation)
        {
            return Err(Error::Storage);
        }
        Ok(record)
    }

    pub(super) fn reserve(
        &mut self,
        plan: Plan,
        scope: Scope,
        capacity: i64,
    ) -> Result<Record, Error> {
        if !plan.valid() || !scope.valid_for_new_attempt() {
            return Err(Error::Invalid);
        }
        let record = Record::reserved(plan, scope, self.generation);
        let plan = &record.plan;
        let evidence = serde_json::to_string(&record).map_err(|_| Error::Storage)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (open, charged): (bool, i64) = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM attempt WHERE phase <> 10),
                    COALESCE((SELECT SUM(charge) FROM attempt WHERE charged = 1), 0)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if open {
            return Err(Error::Busy);
        }
        let collision: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM attempt
               WHERE id = ?1 OR leaf = ?2 OR (claim = ?3 AND charged = 1))",
            params![plan.attempt.0, plan.attempt.leaf(), plan.claim],
            |row| row.get(0),
        )?;
        if collision {
            return Err(Error::Conflict);
        }
        let charge = i64::try_from(plan.charge).map_err(|_| Error::Invalid)?;
        if charge > capacity.saturating_sub(charged) {
            return Err(Error::Capacity);
        }
        tx.execute(
            "INSERT INTO attempt VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, 0, 1, 0, ?6)",
            params![
                plan.attempt.0,
                plan.attempt.leaf(),
                plan.claim,
                charge,
                self.generation,
                evidence
            ],
        )?;
        if tx.commit().is_err() {
            self.uncertain = true;
            self.confirm(&record)?;
        }
        Ok(record)
    }

    /// Validate the persisted predecessor record inside an immediate `SQLite`
    /// transaction and CAS against it. An ambiguous commit is accepted only
    /// after reading the same complete durable record.
    pub(super) fn write(&mut self, prior: &Record, next: &Record) -> Result<(), Error> {
        if !next.valid_transition(prior, self.generation) {
            return Err(Error::Stale);
        }
        let evidence = serde_json::to_string(next).map_err(|_| Error::Storage)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let persisted = {
            let mut query = tx.prepare(
                "SELECT id, leaf, claim, charge, issuer, revision, phase, verdict, charged, evidence, cleanup
                 FROM attempt WHERE id = ?1",
            )?;
            let mut rows = query.query([prior.plan.attempt.0])?;
            rows.next()?.map(Record::decode).transpose()?
        };
        let Some(persisted) = persisted else {
            tx.rollback()?;
            return Err(Error::Stale);
        };
        if persisted.issuer > self.generation {
            tx.rollback()?;
            return Err(Error::Storage);
        }
        if persisted == *next {
            tx.rollback()?;
            return self.confirm(next);
        }
        if persisted != *prior || !next.valid_transition(&persisted, self.generation) {
            tx.rollback()?;
            return Err(Error::Stale);
        }
        #[cfg(test)]
        let fault = self
            .fault
            .take_if(|(phase, _)| *phase == next.phase)
            .map(|(_, fault)| fault);
        let updated = tx.execute(
            "UPDATE attempt SET issuer = ?1, revision = ?2, phase = ?3, verdict = ?4,
                 charged = ?5, evidence = ?6, cleanup = ?7
             WHERE id = ?8 AND issuer = ?9 AND phase = ?10 AND revision = ?11",
            params![
                next.issuer,
                next.revision,
                next.phase as i64,
                next.verdict(),
                next.charged(),
                evidence,
                next.cleanup,
                persisted.plan.attempt.0,
                persisted.issuer,
                persisted.phase as i64,
                persisted.revision
            ],
        )?;
        if updated == 0 {
            tx.rollback()?;
            return Err(Error::Stale);
        }
        #[cfg(test)]
        if fault == Some(CommitFault::Before) {
            tx.rollback()?;
            return Err(Error::Storage);
        }
        #[cfg(all(
            test,
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        ))]
        if let Some(pause) = self.pause.take() {
            pause();
        }
        let commit = tx.commit();
        #[cfg(test)]
        match fault {
            Some(CommitFault::AfterUnreadable) if commit.is_ok() => {
                self.uncertain = true;
                return Err(Error::Storage);
            }
            Some(CommitFault::After) if commit.is_ok() => {
                self.uncertain = true;
                return self.confirm(next);
            }
            _ => {}
        }
        if commit.is_err() {
            self.uncertain = true;
            self.confirm(next)?;
        }
        Ok(())
    }

    /// Resolve an uncertain commit under the issuer lock. A successful EXTRA
    /// commit syncs the `SQLite` database and rollback-journal directory before
    /// a read can be used as release authority.
    pub(super) fn ensure_durable(&mut self) -> Result<(), Error> {
        if self.uncertain {
            let tx = self
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            if tx.execute(
                "UPDATE issuer SET barrier = barrier + 1
                 WHERE singleton = 1 AND generation = ?1 AND barrier < 9223372036854775807",
                [self.generation],
            )? != 1
            {
                return Err(Error::Stale);
            }
            tx.commit()?;
            self.uncertain = false;
        }
        Ok(())
    }

    fn confirm(&mut self, next: &Record) -> Result<(), Error> {
        self.ensure_durable()?;
        if self.get(next.plan.attempt)?.as_ref() != Some(next) {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn take_over(&mut self, record: &mut Record) -> Result<(), Error> {
        if record.issuer != self.generation {
            let mut next = record.clone();
            next.issuer = self.generation;
            next.bump()?;
            self.write(record, &next)?;
            *record = next;
        }
        Ok(())
    }
}

fn check_file(path: &Path) -> Result<(), Error> {
    match symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !is_link(&meta) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Invalid),
    }
}

fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

impl<H: SupervisorQualifierHost, J: JournalAuthority> Supervisor<H, J> {
    pub(in crate::vm) fn receipt(&self, id: AttemptId) -> Result<Option<Receipt>, Error> {
        self.journal
            .read_access(|journal| Ok(journal.get(id)?.and_then(|record| record.receipt())))
    }

    pub(in crate::vm) fn open_attempt(&self) -> Result<Option<AttemptId>, Error> {
        self.journal.read_access(Journal::open_attempt)
    }

    /// ADR 0100 X06 contract 4: the journal `scope` and `plan` of `id`, only when its record is
    /// terminal (phase 10). Read-only, under the journal permit.
    pub(in crate::vm) fn terminal_binding(
        &self,
        id: AttemptId,
    ) -> Result<Option<(Scope, Plan)>, Error> {
        self.journal.read_access(|journal| {
            Ok(journal
                .get(id)?
                .filter(|record| record.phase == Phase::Terminal)
                .map(|record| (record.scope, record.plan)))
        })
    }

    #[cfg(all(
        test,
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(in crate::vm) fn seed_cut(
        &mut self,
        plan: Plan,
        scope: Scope,
        quarantine: Option<bool>,
    ) -> Result<(), Error> {
        self.journal.write_access(|journal| {
            let record = journal.reserve(plan, scope, self.capacity)?;
            if let Some(quarantine) = quarantine {
                let mut next = record.clone();
                if quarantine {
                    next.finish(
                        Disposition::Quarantined,
                        Cause::RecoveryIdentity,
                        Proof::Unresolved,
                    );
                } else {
                    next.empty = true;
                    next.finish(Disposition::Undispatched, Cause::Recovered, Proof::NoClone);
                }
                next.bump()?;
                journal.write(&record, &next)?;
            }
            Ok(())
        })
    }

    #[cfg(all(
        test,
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(in crate::vm) fn pause_update(&mut self, pause: impl FnOnce() + Send + 'static) {
        self.journal.inner.pause = Some(Box::new(pause));
    }

    /// The caller can enumerate bounded post-commit retries by attempt ID.
    pub(in crate::vm) fn next_housekeeping(
        &self,
        after: Option<AttemptId>,
    ) -> Result<Option<AttemptId>, Error> {
        self.journal
            .read_access(|journal| journal.next_housekeeping(after))
    }

    pub(in crate::vm) fn replay(&mut self, id: AttemptId) -> Result<Option<Receipt>, Error> {
        if self.live.is_some() {
            return Err(Error::Busy);
        }
        let mut record = self.journal.write_access(|journal| {
            journal.ensure_durable()?;
            journal.get(id)?.ok_or(Error::Invalid)
        })?;
        if let Some(receipt) = record.receipt() {
            self.recovery_foreign.remove(&id.0);
            if self.recovery_killed == Some(id) {
                self.recovery_killed = None;
            }
            if receipt.disposition == Disposition::Quarantined {
                self.host.retire_quarantined(id);
            } else {
                self.housekeep(&record, &mut None);
            }
            return Ok(Some(receipt));
        }
        self.journal
            .write_access(|journal| journal.take_over(&mut record))?;
        record.require_next_revision()?;
        let scope = match self.host.attest_scope() {
            Ok(scope) if scope.valid() && scope.host == record.scope.host => Some(scope),
            // An outstanding prior-boot release intent must stay pending and
            // charged while current-scope attestation is transiently absent;
            // refuse every effect until current custody returns.
            Err(_) if record.boot_release_intent.is_some() => return Ok(None),
            Ok(_) | Err(_) => None,
        };
        if let Some(scope) = &scope
            && scope.boot != record.scope.boot
        {
            return self.recover_new_boot(record, scope);
        }
        if record
            .recovery_issuer
            .is_some_and(|issuer| issuer != record.issuer)
        {
            let mut next = record.clone();
            next.finish(
                Disposition::Quarantined,
                Cause::RecoveryIdentity,
                Proof::Unresolved,
            );
            next.bump()?;
            self.journal
                .write_access(|journal| journal.write(&record, &next))?;
            self.recovery_foreign.remove(&id.0);
            if self.recovery_killed == Some(id) {
                self.recovery_killed = None;
            }
            self.host.retire_quarantined(id);
            return Ok(next.receipt());
        }
        if record.recovery_issuer != Some(record.issuer) && record.boot_release_intent.is_none() {
            let mut marked = record.clone();
            marked.mark_same_boot_recovery();
            marked.bump()?;
            self.journal
                .write_access(|journal| journal.write(&record, &marked))?;
            record = marked;
            record.require_next_revision()?;
        }
        let mut next = record.clone();
        let Some((disposition, cause, proof)) = self.recover(&mut next, scope.as_ref()) else {
            return Ok(None);
        };
        next.finish(disposition, cause, proof);
        next.bump()?;
        self.journal
            .write_access(|journal| journal.write(&record, &next))?;
        self.recovery_foreign.remove(&id.0);
        if self.recovery_killed == Some(id) {
            self.recovery_killed = None;
        }
        if disposition == Disposition::Quarantined {
            self.host.retire_quarantined(id);
        } else {
            self.housekeep(&next, &mut None);
        }
        Ok(next.receipt())
    }

    fn recover_new_boot(
        &mut self,
        mut record: Record,
        current: &Scope,
    ) -> Result<Option<Receipt>, Error> {
        if !self
            .host
            .reconcile_holds(&record.scope, current, &record.plan)
        {
            return Ok(None);
        }
        if record.boot_release_intent != Some(current.boot) {
            let mut intent = record.clone();
            intent.boot_release_intent = Some(current.boot);
            intent.bump()?;
            self.journal
                .write_access(|journal| journal.write(&record, &intent))?;
            record = intent;
        }
        record.require_next_revision()?;
        if !self
            .host
            .release_holds(&record.scope, current, &record.plan, &mut None)
        {
            return Ok(None);
        }
        let mut next = record.clone();
        next.finish(
            Disposition::RecoveredRelease,
            record.stop.map_or(Cause::Recovered, |stop| stop.cause),
            Proof::NewBoot(current.boot),
        );
        // Persistent absence was confirmed under current custody. A
        // prior-boot cgroup has no pathname authority on this boot.
        next.cleanup = false;
        next.bump()?;
        self.journal
            .write_access(|journal| journal.write(&record, &next))?;
        self.recovery_foreign.remove(&record.plan.attempt.0);
        if self.recovery_killed == Some(record.plan.attempt) {
            self.recovery_killed = None;
        }
        Ok(next.receipt())
    }

    fn recover(
        &mut self,
        record: &mut Record,
        current: Option<&Scope>,
    ) -> Option<(Disposition, Cause, Proof)> {
        let quarantine = |cause| Some((Disposition::Quarantined, cause, Proof::Unresolved));
        let id = record.plan.attempt;
        if self.recovery_foreign.contains(&id.0) {
            return quarantine(Cause::RecoveryIdentity);
        }
        let Some(scope) =
            current.filter(|&scope| scope == &record.scope && record.boot_release_intent.is_none())
        else {
            return quarantine(Cause::RecoveryIdentity);
        };
        if !self
            .host
            .reconcile_holds(&record.scope, scope, &record.plan)
        {
            return quarantine(Cause::RecoveryCustody);
        }
        let stop_cause = record.stop.map_or(Cause::Recovered, |stop| stop.cause);

        let leaf = match self.host.bind_leaf(scope, &id.leaf(), record.leaf) {
            LeafBinding::Exact(leaf) if record.leaf.is_some() => Some(leaf),
            LeafBinding::Missing if record.leaf.is_none() && record.no_child => None,
            LeafBinding::Exact(_)
            | LeafBinding::Missing
            | LeafBinding::Collision
            | LeafBinding::Unknown => {
                return quarantine(Cause::RecoveryIdentity);
            }
        };
        if leaf
            .as_ref()
            .is_some_and(|leaf| self.host.foreign_membership(leaf))
        {
            self.recovery_foreign.insert(id.0);
            return quarantine(Cause::RecoveryIdentity);
        }
        let proof = if let Some(child) = record.child {
            let Some(leaf) = leaf.as_ref() else {
                return quarantine(Cause::RecoveryIdentity);
            };
            match self.host.classify_process(scope, child) {
                ProcessState::Absent if record.reap.is_some() => Proof::PriorReap,
                ProcessState::Absent => Proof::SameBootDisappearance,
                ProcessState::Live if record.reap.is_none() => {
                    if self.recovery_killed != Some(id) {
                        match self.host.kill_leaf(leaf, child) {
                            Ok(Kill::ForeignMembership) => {
                                self.recovery_foreign.insert(id.0);
                                return quarantine(Cause::RecoveryIdentity);
                            }
                            Ok(Kill::Expected | Kill::UncertainCause) => {
                                self.recovery_killed = Some(id);
                            }
                            Err(_) => {}
                        }
                    }
                    if self.host.foreign_membership(leaf) {
                        self.recovery_foreign.insert(id.0);
                        return quarantine(Cause::RecoveryIdentity);
                    }
                    return None;
                }
                ProcessState::Zombie if record.reap.is_none() => return None,
                _ => return quarantine(Cause::RecoveryIdentity),
            }
        } else if record.no_child
            || (record.phase == Phase::SpawnIntent && self.host.prove_no_spawn(id))
        {
            Proof::NoClone
        } else {
            return quarantine(Cause::SpawnUnknown);
        };
        if let Some(leaf) = leaf.as_ref() {
            let occupancy = if proof == Proof::NoClone {
                LeafOccupancy::NoAuthorizedMember
            } else {
                LeafOccupancy::ReapedChild
            };
            let populated = self.host.populated(leaf, occupancy);
            if self.host.foreign_membership(leaf)
                || (occupancy == LeafOccupancy::NoAuthorizedMember && populated == Some(true))
            {
                self.recovery_foreign.insert(id.0);
                return quarantine(Cause::RecoveryIdentity);
            }
            if populated != Some(false) {
                return None;
            }
        }
        record.empty = true;
        let disposition = if record.gate.closed() {
            Disposition::Undispatched
        } else {
            Disposition::RecoveredRelease
        };
        Some((disposition, stop_cause, proof))
    }

    /// Return whether hold release is confirmed. Leaf removal can remain
    /// pending after that point without retaining the live actor.
    pub(super) fn housekeep(&mut self, record: &Record, assets: &mut Option<H::Assets>) -> bool {
        if !record.cleanup {
            return assets.is_none();
        }
        let Ok(scope) = self.host.attest_scope() else {
            return false;
        };
        if !scope.valid()
            || scope.host != record.scope.host
            || !self
                .host
                .release_holds(&record.scope, &scope, &record.plan, assets)
            || assets.is_some()
        {
            return false;
        }

        let recovered_on_new_boot = record
            .terminal
            .is_some_and(|terminal| matches!(terminal.proof, Proof::NewBoot(_)));
        if !recovered_on_new_boot
            && scope.boot == record.scope.boot
            && let Some(key) = record.leaf
            && (scope != record.scope
                || !self
                    .host
                    .remove_if_same_empty(&scope, &record.plan.attempt.leaf(), key))
        {
            return true;
        }
        // Clearing this bit acknowledges both effects. A replay after a lost
        // acknowledgement verifies the anchors again before touching the leaf.
        // The terminal receipt's revision and charge transition are immutable.
        let mut next = record.clone();
        next.cleanup = false;
        let _ = self.journal.write_access(|journal| {
            next.issuer = journal.generation;
            next.bump()?;
            journal.write(record, &next)
        });
        true
    }
}
