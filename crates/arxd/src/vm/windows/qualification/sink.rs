//! Held evidence output. The directory is privately owned and claimed
//! exclusively before any record is written. Diagnostics and complete
//! evidence use distinct publication paths.
//!
//! The writer is the provenance boundary for every opaque value. It draws
//! the scope and run from its own random generator, derives the release,
//! the scope-keyed dependency digest and the record chain by hashing, and
//! complete publication dispatches to the stock TEST or patched Docker reader.
//! A caller supplies only stages, times, results and summary fields.
//!
//! Every file is committed through a hidden temporary entry that is
//! written, flushed and renamed relative to the held directory, so an
//! interrupted write never leaves an entry under a final name.
//!
//! An evidence directory serves one run. Before a claim exists, a directory
//! holding only the sink's own temporary entries is debris of an interrupted
//! commit, and the claim removes those entries through the held handle.
//! Once a claim exists the directory belongs to that run whatever its
//! outcome, and a retry uses a fresh empty directory.

mod claim;

use super::*;
use crate::vm::qualification_record::{self as records, Fresh, Instant2, SealBundle, Selection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile,
};

/// The fixed diagnostic outputs. A completion marker does not exist here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticFile {
    Inputs,
    HostBaseline,
    Distribution,
    CustodyJobCapacity,
    ActivityReserves,
    WhpxQmpEndpoint,
    NetworkRestrictedTest,
    RecipeUbuntu,
    RecipeWindows,
    NetworkRestrictedOrigin,
    RecipeStaticWeb,
    NetworkPublicIpv4,
    RecipeDocker,
    Cleanup,
    /// The run summary. It is written last and closes the sink.
    Incomplete,
}

impl DiagnosticFile {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Inputs => "inputs.json",
            Self::HostBaseline => "host-baseline.json",
            Self::Distribution => "distribution.json",
            Self::CustodyJobCapacity => "custody-job-capacity.json",
            Self::ActivityReserves => "activity-reserves.json",
            Self::WhpxQmpEndpoint => "whpx-qmp-endpoint.json",
            Self::NetworkRestrictedTest => "network-restricted-test.json",
            Self::RecipeUbuntu => "recipe-ubuntu.json",
            Self::RecipeWindows => "recipe-windows.json",
            Self::NetworkRestrictedOrigin => "network-restricted-origin.json",
            Self::RecipeStaticWeb => "recipe-static-web.json",
            Self::NetworkPublicIpv4 => "network-public-ipv4.json",
            Self::RecipeDocker => "recipe-docker.json",
            Self::Cleanup => "cleanup.json",
            Self::Incomplete => "incomplete.json",
        }
    }
}

const CLAIM: &str = "claim.json";
const COMPLETE: &str = "qualification.json";
const CLAIM_BYTES: &[u8] = br#"{"claim":"arx-vm-qualify"}"#;
const MAX_OUTPUT: usize = 16 * 1024;
/// Seven days, the maximum qualification validity.
const VALIDITY_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SinkError {
    Closed,
    Invalid,
    Private,
    Io,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum WrittenRows {
    None,
    All,
}

#[derive(Debug)]
pub(super) enum SealFailure {
    Output(SinkError),
    Withheld { error: SinkError, rows: WrittenRows },
    StoredRows(Vec<records::FileKind>),
}

impl From<SinkError> for SealFailure {
    fn from(error: SinkError) -> Self {
        Self::Output(error)
    }
}

impl From<SealFailure> for SinkError {
    fn from(failure: SealFailure) -> Self {
        match failure {
            SealFailure::Output(error) | SealFailure::Withheld { error, .. } => error,
            SealFailure::StoredRows(_) => Self::Invalid,
        }
    }
}

/// The independently collected live projection. Custody stays with the
/// caller and the capture time precedes its first check.
pub(super) struct PublishSample<'a> {
    pub(super) dependencies: &'a records::Dependencies,
    pub(super) live_captured_ms: u64,
    pub(super) settled: bool,
}

impl<'a> PublishSample<'a> {
    fn check(
        &self,
        now: Instant2,
        issued: Instant2,
        binding: records::Binding,
        finished_utc: u64,
    ) -> Result<Fresh<'a>, SinkError> {
        if !self.settled
            || self.live_captured_ms < issued.mono_ms
            || now.mono_ms > records::MAX_TRIAL_MS
            || now
                .mono_ms
                .checked_sub(self.live_captured_ms)
                .is_none_or(|age| age > records::LIVE_FRESHNESS_MS)
            || !records::clocks_agree(issued, now)
            || !binding.live_at(now.utc, self.dependencies.key(binding.scope))
            || now.utc < finished_utc
        {
            return Err(SinkError::Invalid);
        }
        Ok(Fresh {
            now: binding.boot.on_boot(now).ok_or(SinkError::Invalid)?,
            boot_marker: binding.boot.marker,
            dependencies: self.dependencies,
        })
    }
}

/// Absolute host uptime, captured before remeasurement by the Docker collector.
/// The collector owns the held inputs and the disposable release ledger.
pub(super) struct DockerPublishSample<'a> {
    pub(super) dependencies: &'a records::DockerDependencies,
    pub(super) captured_uptime_ms: u64,
}

enum Publication<'a> {
    Test(Fresh<'a>),
    Docker(records::DockerFresh<'a>),
}

impl Publication<'_> {
    fn read<R: Read>(
        self,
        seal: &[u8],
        scope: records::Hash,
        open: impl FnMut(records::FileKind) -> Result<R, records::RunError>,
    ) -> Result<(), SinkError> {
        let seal_sha256 = records::digest(seal);
        let length = seal.len() as u64;
        match self {
            Self::Test(fresh) => records::read_native(
                seal,
                length,
                open,
                &Selection { seal_sha256, scope },
                &fresh,
            )
            .map(|_| ()),
            Self::Docker(fresh) => records::read_native_docker(
                seal,
                length,
                open,
                &records::DockerSelection { seal_sha256, scope },
                &fresh,
            )
            .map(|_| ()),
        }
        .map_err(|_| SinkError::Invalid)
    }
}

/// One record as a caller publishes it. The writer adds the contract,
/// origin, binding and chain digest; there is no field for any of them.
pub struct Entry<'a, St, R> {
    pub stage: &'a St,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub result: &'a R,
}

/// The two steps between creating a temporary entry and renaming it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Write,
    Flush,
}

#[cfg(test)]
thread_local! {
    /// Test-only: fail one commit step of one file name on this thread.
    static FAULT: Cell<Option<(&'static str, Step)>> = const { Cell::new(None) };
    /// Test-only: end the whole process at one commit step, as a kill would.
    static EXIT: Cell<Option<(&'static str, Step)>> = const { Cell::new(None) };
    /// Test-only: runs once between the debris listing and its removal.
    static AFTER_LISTING: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// Test-only: runs after the row commits, before reopening the first row.
    static BEFORE_ROW_READBACK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn fault(name: &str, step: Step) -> io::Result<()> {
    #[cfg(test)]
    if EXIT
        .with(Cell::get)
        .is_some_and(|(at, when)| at == name && when == step)
    {
        std::process::exit(3);
    }
    #[cfg(test)]
    if FAULT
        .with(Cell::get)
        .is_some_and(|(at, when)| at == name && when == step)
    {
        return Err(io::Error::other("injected commit fault"));
    }
    #[cfg(not(test))]
    let _ = (name, step);
    Ok(())
}

pub(super) struct EvidenceDir {
    pin: PathPin,
    canaries: Vec<Vec<u8>>,
    scope: [u8; 32],
    run: [u8; 16],
    boot: records::BootAnchor,
    ram_policy: ram_policy::RamPolicy,
    aggregate_backing_cap_bytes: AggregateBackingCap,
    closed: Cell<bool>,
}

fn json<T: Serialize + ?Sized>(value: &T) -> Result<String, SinkError> {
    serde_json::to_string(value).map_err(|_| SinkError::Invalid)
}

impl EvidenceDir {
    pub(super) fn path(&self) -> &LocalPath {
        &self.pin.path
    }

    pub(super) fn scope(&self) -> [u8; 32] {
        self.scope
    }

    pub(super) fn run(&self) -> [u8; 16] {
        self.run
    }

    pub(super) fn boot_anchor(&self) -> records::BootAnchor {
        self.boot
    }

    /// Publish the run once: every record file in manifest order, then the
    /// summary last. The writer composes each record around the caller's
    /// stage, times and result, and chains it to the previous record in the
    /// caller's order. It returns the record files it could not commit,
    /// which the summary lists; a summary it cannot commit is an error.
    pub(super) fn set_aggregate_backing_cap(&mut self, cap: AggregateBackingCap) {
        self.aggregate_backing_cap_bytes = cap;
    }

    pub(super) fn publish<C, D, St, R, B>(
        &self,
        class: &C,
        dependencies: &D,
        issued_utc: u64,
        entries: &[Entry<'_, St, R>],
        summary: &B,
    ) -> Result<Vec<DiagnosticFile>, SinkError>
    where
        C: Serialize,
        D: Serialize,
        St: Serialize,
        R: Serialize,
        B: Serialize,
    {
        if self.closed.replace(true) {
            return Err(SinkError::Closed);
        }
        let binding = self.binding(class, dependencies, issued_utc)?;
        self.write_diagnostics(
            self.aggregate_backing_cap_bytes.contract(),
            &binding,
            entries,
            summary,
            false,
        )
    }

    pub(super) fn publish_docker_diagnostics<St: Serialize, R: Serialize, B: Serialize>(
        &self,
        dependencies: &records::DockerDependencies,
        issued: Instant2,
        entries: &[Entry<'_, St, R>],
        summary: &B,
        seal_failure: Option<SealFailure>,
    ) -> Result<Vec<DiagnosticFile>, SinkError> {
        if seal_failure.is_none() && self.closed.replace(true) {
            return Err(SinkError::Closed);
        }
        let binding = self.docker_binding(dependencies, issued)?;
        let contract = binding.aggregate_backing_cap_bytes.contract();
        let binding = json(&binding)?;
        match seal_failure {
            Some(SealFailure::Withheld {
                rows: WrittenRows::All,
                ..
            }) => {
                self.write_summary(contract, &binding, summary, &[] as &[&str], true)?;
                Ok(Vec::new())
            }
            Some(SealFailure::StoredRows(files)) => {
                self.write_summary(contract, &binding, summary, &files, false)?;
                Err(SinkError::Invalid)
            }
            Some(SealFailure::Output(error)) => Err(error),
            Some(SealFailure::Withheld {
                rows: WrittenRows::None,
                ..
            }) => self.write_diagnostics(contract, &binding, entries, summary, true),
            None => self.write_diagnostics(contract, &binding, entries, summary, false),
        }
    }

    pub(super) fn docker_binding(
        &self,
        dependencies: &records::DockerDependencies,
        issued: Instant2,
    ) -> Result<records::Binding, SinkError> {
        Ok(records::Binding {
            class: records::Class::Docker,
            scope: self.scope,
            release: records::release_for(dependencies.aggregate_backing_cap_bytes),
            aggregate_backing_cap_bytes: dependencies.aggregate_backing_cap_bytes,
            run: self.run,
            dependencies: dependencies.key(self.scope).ok_or(SinkError::Invalid)?,
            boot: self.boot,
            issued_mono_ms: issued.mono_ms,
            issued_utc: issued.utc,
            expires_utc: issued.utc.saturating_add(VALIDITY_SECS),
        })
    }

    fn write_diagnostics<St: Serialize, R: Serialize, B: Serialize>(
        &self,
        contract: u16,
        binding: &str,
        entries: &[Entry<'_, St, R>],
        summary: &B,
        publication_refused: bool,
    ) -> Result<Vec<DiagnosticFile>, SinkError> {
        let mut grouped: Vec<Vec<Vec<u8>>> = vec![Vec::new(); super::schema::RECORD_KINDS.len()];
        let mut prior = [0u8; 32];
        let mut composed = true;
        for entry in entries {
            match record(contract, binding, entry, prior) {
                Some((index, bytes)) => {
                    prior = Sha256::digest(&bytes).into();
                    grouped[index].push(bytes);
                }
                None => composed = false,
            }
        }
        let mut unwritten = Vec::new();
        for (records, file) in grouped.iter().zip(super::schema::RECORD_KINDS) {
            if records.is_empty() {
                continue;
            }
            let joined = records.join(&b',');
            let bytes = [&b"["[..], joined.as_slice(), &b"]"[..]].concat();
            // An entry that cannot be composed breaks the chain, so no
            // record file is published.
            if !composed || self.commit_checked(file, &bytes).is_err() {
                unwritten.push(file);
            }
        }
        let names: Vec<_> = unwritten.iter().map(|file| file.name()).collect();
        self.write_summary(contract, binding, summary, &names, publication_refused)?;
        if composed {
            Ok(unwritten)
        } else {
            Err(SinkError::Invalid)
        }
    }

    fn write_summary<B: Serialize>(
        &self,
        contract: u16,
        binding: &str,
        summary: &B,
        unwritten: &[impl Serialize],
        publication_refused: bool,
    ) -> Result<(), SinkError> {
        let body = json(summary)?;
        let fields = body
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .filter(|fields| !fields.is_empty())
            .ok_or(SinkError::Invalid)?;
        let refusal = if publication_refused {
            r#","publication_refused":true"#
        } else {
            ""
        };
        let bytes = format!(
            r#"{{"contract":{contract},"origin":"native","binding":{binding},{fields},"unwritten":{}{refusal}}}"#,
            json(&unwritten)?
        );
        self.commit_checked(DiagnosticFile::Incomplete, bytes.as_bytes())
    }

    /// Native-only publication. The closed trial must supply its complete
    /// chain and a fresh local observation. Once claimed, a partially written
    /// run is consumed and lacks a selection marker.
    pub(super) fn publish_complete<'a>(
        &self,
        bundle: &SealBundle,
        issued: Instant2,
        cancel: &crate::service::Shutdown,
        clock: impl Fn() -> Instant2,
        mut refresh: impl FnMut() -> Result<PublishSample<'a>, SinkError>,
    ) -> Result<(), SinkError> {
        let mut last = None;
        self.publish_seal(bundle, issued, cancel, |seal, sample| {
            if sample {
                last = Some(refresh()?);
            }
            last.as_ref()
                .ok_or(SinkError::Invalid)?
                .check(clock(), issued, seal.binding, seal.finished_utc)
                .map(Publication::Test)
        })
        .map_err(SinkError::from)
    }

    pub(super) fn publish_docker_with_clock<'a>(
        &self,
        bundle: &SealBundle,
        issued: Instant2,
        decision: super::docker_trial::TrialFinish,
        cancel: &crate::service::Shutdown,
        mut refresh: impl FnMut() -> Result<DockerPublishSample<'a>, SinkError>,
        clock: impl Fn() -> Result<(Instant2, records::Hash), SinkError>,
    ) -> Result<(), SealFailure> {
        if !decision.permits_seal() {
            return Err(SinkError::Invalid.into());
        }
        let mut last = None;
        self.publish_seal(bundle, issued, cancel, |seal, sample| {
            if seal.finished_utc != decision.finished().utc {
                return Err(SinkError::Invalid);
            }
            if sample {
                last = Some(refresh()?);
            }
            let live = last.as_ref().ok_or(SinkError::Invalid)?;
            let (now, marker) = clock()?;
            let start = seal
                .binding
                .issued_on_boot(marker)
                .ok_or(SinkError::Invalid)?;
            if live.captured_uptime_ms < start.mono_ms
                || now
                    .mono_ms
                    .checked_sub(live.captured_uptime_ms)
                    .is_none_or(|age| age > records::LIVE_FRESHNESS_MS)
                || !records::clocks_agree(start, now)
                || now.utc < seal.finished_utc
                || !seal.binding.live_at(
                    now.utc,
                    live.dependencies
                        .key(self.scope)
                        .ok_or(SinkError::Invalid)?,
                )
            {
                return Err(SinkError::Invalid);
            }
            Ok(Publication::Docker(records::DockerFresh {
                now,
                boot_marker: marker,
                dependencies: live.dependencies,
            }))
        })
    }

    fn publish_seal<'a>(
        &self,
        bundle: &SealBundle,
        issued: Instant2,
        cancel: &crate::service::Shutdown,
        mut check: impl FnMut(&records::Seal, bool) -> Result<Publication<'a>, SinkError>,
    ) -> Result<(), SealFailure> {
        if self.closed.replace(true) {
            return Err(SinkError::Closed.into());
        }
        let SealBundle {
            seal: seal_bytes,
            files,
        } = bundle;
        let seal: records::Seal = records::decode(seal_bytes).map_err(|_| SinkError::Invalid)?;
        if seal.binding.run != self.run
            || seal.binding.scope != self.scope
            || seal.binding.boot != self.boot
            || seal.binding.issued_mono_ms != issued.mono_ms
            || seal.binding.issued_utc != issued.utc
            || seal.manifest.len() != files.len()
            || seal
                .manifest
                .iter()
                .zip(files)
                .any(|(entry, (kind, _))| entry.file != *kind)
        {
            return Err(SinkError::Invalid.into());
        }
        let memory = |kind| {
            files
                .iter()
                .find(|(file, _)| *file == kind)
                .map(|(_, bytes)| bytes.as_slice())
                .ok_or(records::RunError::Output)
        };
        let mut check = |refresh| {
            let fresh = check(&seal, refresh)?;
            let now = match &fresh {
                Publication::Test(sample) => sample.now.utc,
                Publication::Docker(sample) => sample.now.utc,
            };
            self.ram_policy
                .validate_current(now)
                .map_err(|_| SinkError::Invalid)?;
            if cancel.is_cancelled() {
                return Err(SinkError::Invalid);
            }
            Ok(fresh)
        };
        let refused = |error, rows| SealFailure::Withheld { error, rows };
        check(true)
            .and_then(|fresh| fresh.read(seal_bytes, self.scope, memory))
            .map_err(|error| refused(error, WrittenRows::None))?;
        if self.leaks(seal_bytes) || files.iter().any(|(_, bytes)| self.leaks(bytes)) {
            return Err(SinkError::Private.into());
        }
        for (kind, bytes) in files {
            self.commit(&kind.name(), bytes)
                .map_err(|_| SinkError::Io)?;
        }
        // Reopen by the held directory, and hold each exact row without
        // write/delete sharing across verification and the final rename.
        let held = self.hold_stored_rows(files)?;
        check(true)
            .and_then(|fresh| fresh.read(seal_bytes, self.scope, memory))
            .map_err(|error| refused(error, WrittenRows::All))?;
        let mut withheld = false;
        self.commit_checked_at_rename(COMPLETE, seal_bytes, || {
            let checked = check(true)
                .and_then(|fresh| fresh.read(seal_bytes, self.scope, memory))
                .and_then(|()| check(false));
            withheld = checked.is_err();
            checked
                .map(|_| ())
                .map_err(|_| io::Error::other("qualification freshness unavailable"))
        })
        .map_err(|_| {
            if withheld {
                refused(SinkError::Io, WrittenRows::All)
            } else {
                SinkError::Io.into()
            }
        })?;
        drop(held);
        Ok(())
    }

    fn hold_stored_rows(
        &self,
        files: &[(records::FileKind, Vec<u8>)],
    ) -> Result<Vec<File>, SealFailure> {
        #[cfg(test)]
        if let Some(inject) = BEFORE_ROW_READBACK.with_borrow_mut(Option::take) {
            inject();
        }

        let mut held = Vec::with_capacity(files.len());
        let mut failed = Vec::new();
        for (kind, expected) in files {
            let opened = open_relative(&self.pin.leaf, &kind.name(), Node::File, false, false);
            let checked = opened.and_then(|file| {
                file_identity(&file, false)?;
                // The in-memory rows already passed the seal reader. A byte
                // comparison identifies the exact stored file that failed.
                match records::read_bounded(&file, expected.len() as u64) {
                    Ok(stored) if stored == *expected => Ok(file),
                    _ => Err(io::Error::other("stored evidence row differs")),
                }
            });
            match checked {
                Ok(file) => held.push(file),
                Err(_) => failed.push(*kind),
            }
        }
        if failed.is_empty() {
            Ok(held)
        } else {
            Err(SealFailure::StoredRows(failed))
        }
    }

    /// The binding every published file carries. The scope and run are the
    /// writer's own; the dependency digest is keyed by the random scope, so
    /// the private identities in the projection cannot be recovered.
    fn binding<C: Serialize, D: Serialize>(
        &self,
        class: &C,
        dependencies: &D,
        issued_utc: u64,
    ) -> Result<String, SinkError> {
        let keyed: [u8; 32] = Sha256::digest(json(&(&self.scope, dependencies))?).into();
        let cap = self.aggregate_backing_cap_bytes;
        let cap_field = if cap.is_default() {
            String::new()
        } else {
            format!(r#","aggregate_backing_cap_bytes":{}"#, u64::from(cap))
        };
        Ok(format!(
            r#"{{"class":{},"scope":{},"release":{},"run":{},"dependencies":{},"boot":{},"issued_mono_ms":0,"issued_utc":{issued_utc},"expires_utc":{}{cap_field}}}"#,
            json(class)?,
            json(&self.scope)?,
            json(&records::release_for(cap))?,
            json(&self.run)?,
            json(&keyed)?,
            json(&self.boot)?,
            issued_utc.saturating_add(VALIDITY_SECS),
        ))
    }

    /// Bounded, one canonical value of the file's closed schema, free of raw
    /// private values, then committed under its final name.
    fn commit_checked(&self, file: DiagnosticFile, bytes: &[u8]) -> Result<(), SinkError> {
        if !(1..=MAX_OUTPUT).contains(&bytes.len()) || !super::schema::check(file, bytes) {
            return Err(SinkError::Invalid);
        }
        if self.leaks(bytes) {
            return Err(SinkError::Private);
        }
        self.commit(file.name(), bytes).map_err(|_| SinkError::Io)
    }

    fn leaks(&self, bytes: &[u8]) -> bool {
        let lower = bytes.to_ascii_lowercase();
        let contains = |needle: &[u8]| lower.windows(needle.len()).any(|w| w == needle);
        contains(b"s-1-")
            || contains(b":\\\\")
            || contains(b":/")
            || self.canaries.iter().any(|canary| contains(canary))
    }

    /// Write a hidden temporary entry, flush it and rename it to `name`
    /// relative to the held directory. On any failure the temporary entry is
    /// deleted with its handle and no final name appears.
    fn commit(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.commit_checked_at_rename(name, bytes, || Ok(()))
    }

    fn commit_checked_at_rename(
        &self,
        name: &str,
        bytes: &[u8],
        final_check: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        commit_new(
            &self.pin.leaf,
            &temporary_name(name),
            name,
            bytes,
            final_check,
        )
    }
}

/// One record around the caller's stage, times and result, and the index of
/// the record file that holds its stage.
fn record<St: Serialize, R: Serialize>(
    contract: u16,
    binding: &str,
    entry: &Entry<'_, St, R>,
    prior: [u8; 32],
) -> Option<(usize, Vec<u8>)> {
    let stage = serde_json::to_string(entry.stage).ok()?;
    let index = super::schema::record_file(&stage)?;
    let record = format!(
        r#"{{"contract":{contract},"collector":{RECORD_COLLECTOR},"origin":"native","binding":{binding},"stage":{stage},"started_ms":{},"finished_ms":{},"prior":{},"result":{}}}"#,
        entry.started_ms,
        entry.finished_ms,
        serde_json::to_string(&prior).ok()?,
        serde_json::to_string(entry.result).ok()?,
    );
    Some((index, record.into_bytes()))
}

/// Publish a fresh file relative to a held directory and discard our staging
/// entry if the write or exclusive rename fails.
pub(super) fn commit_new(
    dir: &File,
    temporary_name: &str,
    name: &str,
    bytes: &[u8],
    final_check: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let temporary = create_hidden(dir, temporary_name)?;
    let committed = finish_commit(&temporary, dir, name, bytes, final_check);
    if committed.is_err() {
        let _ = discard(&temporary);
    }
    committed
}

fn finish_commit(
    file: &File,
    dir: &File,
    name: &str,
    bytes: &[u8],
    final_check: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    use std::io::Write;
    let mut writer = file;
    if writer.write(bytes)? != bytes.len() {
        return Err(io::Error::other("short evidence write"));
    }
    fault(name, Step::Write)?;
    // The final entry is an ordinary file; only the temporary was hidden.
    let basic = FILE_BASIC_INFO {
        FileAttributes: FILE_ATTRIBUTE_NORMAL,
        ..Default::default()
    };
    // Zero timestamps leave the times unchanged.
    succeeded(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            std::ptr::from_ref(&basic).cast(),
            u32::try_from(size_of_val(&basic)).expect("size fits in u32"),
        )
    })?;
    file.sync_all()?;
    fault(name, Step::Flush)?;
    final_check()?;
    rename_within(file, dir, name)
}

/// The sink's own temporary entry for a final name.
fn temporary_name(name: &str) -> String {
    format!(".{name}.partial")
}

/// Exactly one of the sink's fixed temporary names: the claim's or a
/// diagnostic file's.
fn is_temporary(name: &str) -> bool {
    std::iter::once(CLAIM)
        .chain(super::schema::RECORD_KINDS.iter().map(|file| file.name()))
        .chain([DiagnosticFile::Incomplete.name()])
        .any(|final_name| name == temporary_name(final_name))
}

/// Before a claim exists, a directory whose every entry is a regular file
/// with one of the sink's fixed temporary names holds only the debris of an
/// interrupted commit. Each entry is opened exclusively relative to the
/// held handle and deleted through that handle. Anything else is left
/// untouched, and the emptiness check then refuses the claim.
fn clear_debris(dir: &File) -> io::Result<()> {
    let entries = listing(dir)?;
    let debris = entries.iter().all(|(name, attributes)| {
        is_temporary(name)
            && attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
    });
    if !debris {
        return Ok(());
    }
    #[cfg(test)]
    AFTER_LISTING.with(|hook| {
        if let Some(mut run) = hook.borrow_mut().take() {
            run();
        }
    });
    for (name, _) in &entries {
        // An entry another process still holds open refuses the exclusive
        // open, so a live commit is never disturbed.
        let entry = open_child(dir, name, DELETE | SYNCHRONIZE, 0, FILE_OPEN)?;
        // A run creates its temporary entries only after its claim.json is
        // committed, and final names are never removed. So while this
        // exclusive handle is held, the absence of claim.json under the held
        // directory proves the entry is pre-claim debris that no run owns,
        // however stale the listing above is. Holding the entry also stalls
        // a concurrent claimant's own cleanup and emptiness check. If a claim
        // exists, the handle closes without deletion and the claim refuses.
        if claim_exists(dir)? {
            return Err(io::Error::other("a claim exists beside the debris"));
        }
        discard(&entry)?;
    }
    Ok(())
}

/// Whether claim.json exists under the held directory, looked up relative to
/// its handle. The probe shares everything, so it never conflicts with
/// another open; any outcome other than found or not found is an error.
fn claim_exists(dir: &File) -> io::Result<bool> {
    let probe = nt_open(
        dir,
        CLAIM,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    );
    match probe {
        Ok(_) => Ok(true),
        Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.cast_signed()) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Exclusively create a hidden entry under the held directory, with the
/// delete access its rename or disposal needs.
pub(super) fn create_hidden(dir: &File, name: &str) -> io::Result<File> {
    open_child(
        dir,
        name,
        FILE_GENERIC_WRITE | DELETE,
        FILE_ATTRIBUTE_HIDDEN,
        FILE_CREATE,
    )
}

/// ADR 0087 PR 4a store writes: one new hidden staging entry under the held
/// directory, with no sharing and the delete access its rename or disposal
/// needs.
pub(crate) fn create_staging(dir: &File, name: &str) -> io::Result<File> {
    create_hidden(dir, name)
}

/// Dispose of a staging entry through the handle that created it.
pub(crate) fn discard_staging(file: &File) -> io::Result<()> {
    discard(file)
}

/// Dispose of an abandoned staging entry of the held directory, opened
/// without following a reparse point and with no sharing.
pub(crate) fn discard_abandoned(dir: &File, name: &str) -> io::Result<()> {
    let file = open_child(dir, name, FILE_GENERIC_READ | DELETE, 0, FILE_OPEN)?;
    discard(&file)
}

/// Open or create one regular, non-reparse entry under the held directory
/// with no sharing: a second opener is refused until this handle closes,
/// including when its process ends.
pub(crate) fn open_exclusive(dir: &File, name: &str) -> io::Result<File> {
    open_child(
        dir,
        name,
        FILE_GENERIC_WRITE,
        FILE_ATTRIBUTE_HIDDEN,
        windows_sys::Wdk::Storage::FileSystem::FILE_OPEN_IF,
    )
}

/// Create the private charge journal with an exclusive writer. Read-only
/// observers can check the flushed intent while the writer holds the leaf.
pub(super) fn create_trial_journal(dir: &File, name: &str) -> io::Result<File> {
    nt_open(
        dir,
        name,
        FILE_GENERIC_WRITE,
        FILE_ATTRIBUTE_HIDDEN,
        FILE_SHARE_READ,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )
}

/// Open or create one regular, non-reparse entry relative to the held
/// directory, with no sharing.
fn open_child(
    dir: &File,
    name: &str,
    access: u32,
    attributes_on_create: u32,
    disposition: u32,
) -> io::Result<File> {
    nt_open(
        dir,
        name,
        access,
        attributes_on_create,
        0,
        disposition,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    )
}

/// One relative open under the held directory that never follows a reparse
/// point in the name.
fn nt_open(
    dir: &File,
    name: &str,
    access: u32,
    attributes_on_create: u32,
    share: u32,
    disposition: u32,
    options: u32,
) -> io::Result<File> {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(units.len() * 2).map_err(io::Error::other)?;
    let object = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("size fits in u32"),
        RootDirectory: dir.as_raw_handle(),
        ObjectName: &raw const object,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    // Zero is a valid initial state for this output-only status block.
    let mut status_block: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // The name buffer, attributes and parent handle outlive this call.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status_block,
            null(),
            attributes_on_create,
            share,
            disposition,
            options,
            null(),
            0,
        )
    };
    if status < 0 {
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    // NtCreateFile succeeded and transferred a fresh handle.
    Ok(File::from(unsafe { owned(handle) }?))
}

/// Rename the open entry to `name` under the held directory. An existing
/// final name is never replaced.
pub(crate) fn rename_within(file: &File, dir: &File, name: &str) -> io::Result<()> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let length = units.len() * 2;
    let size = size_of::<FILE_RENAME_INFORMATION>() + length;
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // Zero is a valid initial state for this output-only status block.
    let mut status_block: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // The zeroed, aligned buffer holds the header and the trailing name.
    let status = unsafe {
        (*info).Anonymous.ReplaceIfExists = false;
        (*info).RootDirectory = dir.as_raw_handle();
        (*info).FileNameLength = length as u32;
        std::ptr::copy_nonoverlapping(
            units.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            units.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut status_block,
            info.cast(),
            size as u32,
            FileRenameInformation,
        )
    };
    if status < 0 {
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    Ok(())
}

/// Mark the open entry for deletion; it disappears when its handle closes.
pub(super) fn discard(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // A fixed-size input structure for the matching information class.
    succeeded(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&disposition).cast(),
            u32::try_from(size_of_val(&disposition)).expect("size fits in u32"),
        )
    })
}

pub(super) fn discard_owned(dir: &File, name: &str, expected: FileIdentity) -> io::Result<()> {
    let file = open_child(dir, name, FILE_GENERIC_READ | DELETE, 0, FILE_OPEN)?;
    if file_identity(&file, false)?.0 != expected {
        return Err(io::Error::other("owned entry changed"));
    }
    discard(&file)
}

/// The held directory has no entries, enumerated through its own handle.
pub(super) fn empty(dir: &File) -> Result<bool, NativeRefusal> {
    listing(dir)
        .map(|entries| entries.is_empty())
        .map_err(|_| NativeRefusal::PathCustodyUnverified)
}

/// Owner and DACL of the held object itself: owned by the expected user,
/// with allow entries only for that user, SYSTEM and Administrators.
pub(super) fn held_private(file: &File, owner: PSID) -> bool {
    held_acl(file, owner, false)
}

pub(super) fn held_private_protected(file: &File, owner: PSID) -> bool {
    held_acl(file, owner, true)
}

fn held_acl(file: &File, owner: PSID, protected: bool) -> bool {
    use windows_sys::Win32::Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        GetSecurityDescriptorControl, SE_DACL_PROTECTED,
    };
    let mut actual_owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    // The descriptor owns the returned owner and DACL views.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut actual_owner,
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 {
        return false;
    }
    // Windows-owned SID and ACL storage stays live until LocalFree below.
    let private = unsafe {
        let mut control = 0;
        let mut revision = 0;
        private_descriptor(actual_owner, dacl, owner)
            && (!protected
                || (GetSecurityDescriptorControl(descriptor, &raw mut control, &raw mut revision)
                    != 0
                    && control & SE_DACL_PROTECTED != 0))
    };
    unsafe { LocalFree(descriptor) };
    private
}

/// The owner/DACL decision. All pointers must be null or valid for the call.
unsafe fn private_descriptor(actual_owner: PSID, dacl: *const ACL, owner: PSID) -> bool {
    // The caller keeps the SIDs and the ACL alive for this call.
    unsafe {
        !actual_owner.is_null()
            && EqualSid(actual_owner, owner) != 0
            && !dacl.is_null()
            && (0..u32::from((*dacl).AceCount)).all(|index| {
                let mut ace = null_mut();
                if GetAce(dacl, index, &raw mut ace) == 0 {
                    return false;
                }
                let header = &*ace.cast::<ACE_HEADER>();
                match header.AceType {
                    // A deny entry grants nothing.
                    1 => true,
                    0 => {
                        let allow = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                        let sid = std::ptr::addr_of!(allow.SidStart).cast_mut().cast();
                        EqualSid(sid, owner) != 0
                            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                    }
                    _ => false,
                }
            })
    }
}

#[cfg(test)]
pub(super) mod tests;
