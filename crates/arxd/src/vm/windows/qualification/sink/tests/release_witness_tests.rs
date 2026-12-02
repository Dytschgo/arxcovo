use super::*;
use std::{io::Write, rc::Rc};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum SettlementFault {
    TrialCutoff,
    ReleaseCutoff,
    Cancelled,
    ClocksDisagree,
    ProvisionalSyncError,
    AfterProvisionalSync,
    TornWitnessAppend,
    InvalidWitnessSync,
    WitnessSyncError,
    WitnessSyncCrossesReleaseCutoff,
    FinalTrialCutoff { expired: bool },
    FinalUtcCutoff,
    Publication(PublicationClock),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum PublicationClock {
    Before,
    At,
    After,
    CrossesAtRename,
    StaleBeforeRows,
    StaleAtRename,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum StoredRowFault {
    Missing,
    Unreadable,
    Invalid,
}

impl SettlementFault {
    pub(super) fn releases(self) -> bool {
        matches!(
            self,
            Self::WitnessSyncCrossesReleaseCutoff
                | Self::FinalTrialCutoff { .. }
                | Self::FinalUtcCutoff
                | Self::Publication(_)
        )
    }

    pub(super) fn completes(self) -> bool {
        matches!(
            self,
            Self::WitnessSyncCrossesReleaseCutoff
                | Self::FinalTrialCutoff { expired: false }
                | Self::Publication(
                    PublicationClock::Before
                        | PublicationClock::At
                        | PublicationClock::After
                        | PublicationClock::CrossesAtRename
                )
        )
    }
}

#[derive(Clone, Default)]
pub(super) struct SettlementClock {
    mono: Rc<Cell<u64>>,
    utc_offset: Rc<Cell<u64>>,
    pub(super) cutoff: Rc<Cell<u64>>,
    ceiling: Rc<Cell<Option<u64>>>,
    next: Cell<Option<Instant2>>,
    sampled_before_rows: Cell<bool>,
    sampled_at_rename: Cell<bool>,
    injected_at_rename: Cell<bool>,
}

impl SettlementClock {
    pub(super) fn set(&self, mono_ms: u64) {
        self.mono.set(mono_ms);
    }

    pub(super) fn sample(&self) -> Instant2 {
        let mono_ms = self.mono.get();
        self.set((mono_ms + 20).min(self.ceiling.get().unwrap_or(u64::MAX)));
        self.next.take().unwrap_or(Instant2 {
            mono_ms,
            utc: ISSUE.utc + mono_ms / 1000 + self.utc_offset.get(),
        })
    }

    pub(super) fn rounded_drain_start(&self, fault: Fault) {
        if fault == Fault::RoundedDrain {
            let mono_ms = records::MAX_TRIAL_MS - 700;
            self.set(mono_ms);
            self.next.set(Some(Instant2 {
                mono_ms,
                utc: ISSUE.utc + 25_198,
            }));
        }
    }

    pub(super) fn publication_sample(&self, fault: Fault, output: &LocalPath) -> Instant2 {
        let Fault::Settlement(SettlementFault::Publication(clock)) = fault else {
            return self.sample();
        };
        let files = names(output);
        let exists = |name: &str| files.iter().any(|file| file == name);
        let at_rename = exists(&temporary_name(COMPLETE));
        let after_rename_capture = at_rename && self.sampled_at_rename.replace(true);
        let before_rows = !exists("inputs.json");
        let after_initial_capture = before_rows && self.sampled_before_rows.replace(true);
        let cutoff = records::MAX_TRIAL_MS;
        let mono = match clock {
            PublicationClock::At => cutoff,
            PublicationClock::After => cutoff + 20,
            PublicationClock::StaleBeforeRows if after_initial_capture => cutoff + 6000,
            PublicationClock::CrossesAtRename | PublicationClock::StaleAtRename
                if after_rename_capture && !self.injected_at_rename.replace(true) =>
            {
                assert!(exists("cleanup.json"));
                assert!(!exists(COMPLETE));
                cutoff
                    + if clock == PublicationClock::CrossesAtRename {
                        20
                    } else {
                        6000
                    }
            }
            PublicationClock::CrossesAtRename if self.injected_at_rename.get() => cutoff + 20,
            _ => cutoff - 20,
        };
        self.set(mono);
        self.sample()
    }

    pub(super) fn assert_publication_stage(&self, fault: Fault) {
        if matches!(
            fault,
            Fault::Settlement(SettlementFault::Publication(
                PublicationClock::CrossesAtRename | PublicationClock::StaleAtRename
            ))
        ) {
            assert!(self.injected_at_rename.get());
        }
    }

    pub(super) fn approach_trial_cutoff(&self, fault: Fault, trace: &Trace) {
        if fault == Fault::Settlement(SettlementFault::TrialCutoff)
            && trace.drained.last() == Some(&trial::Phase::Endpoint)
        {
            // Keep the release budget open when the trial cutoff is hit.
            self.set(records::MAX_TRIAL_MS - 2_000);
        }
    }

    pub(super) fn inject(
        &self,
        custody: &mut trial::Custody,
        fault: SettlementFault,
        cancel: Shutdown,
    ) {
        let time = self.clone();
        custody.settlement_io = Some(Box::new(move |file, bytes| {
            match (bytes[0], fault) {
                (b'P', _) => {
                    file.write_all(bytes)?;
                    // Inject at the sync call, once the provisional bytes
                    // have already been appended. The test syncs the real file.
                    match fault {
                        SettlementFault::TrialCutoff | SettlementFault::ReleaseCutoff => {
                            time.set(time.cutoff.get());
                        }
                        SettlementFault::Cancelled => cancel.cancel(),
                        SettlementFault::ClocksDisagree => time.utc_offset.set(4),
                        SettlementFault::ProvisionalSyncError => {
                            return Err(io::Error::other("provisional sync"));
                        }
                        _ => {}
                    }
                    file.sync_all()?;
                    if fault == SettlementFault::AfterProvisionalSync {
                        return Err(io::Error::other("interrupted after provisional sync"));
                    }
                }
                (b'W', SettlementFault::TornWitnessAppend) => {
                    file.write_all(&bytes[..bytes.len() - 1])?;
                    return Err(io::Error::other("interrupted witness append"));
                }
                (b'W', SettlementFault::InvalidWitnessSync) => {
                    let mut invalid = bytes.to_vec();
                    *invalid.last_mut().unwrap() ^= 1;
                    file.write_all(&invalid)?;
                    file.sync_all()?;
                    return Err(io::Error::other("invalid witness after sync"));
                }
                (b'W', SettlementFault::WitnessSyncError) => {
                    file.write_all(bytes)?;
                    file.sync_all()?;
                    return Err(io::Error::other(
                        "sync returned an error despite complete bytes",
                    ));
                }
                (b'W', SettlementFault::WitnessSyncCrossesReleaseCutoff) => {
                    file.write_all(bytes)?;
                    time.set(time.cutoff.get());
                    file.sync_all()?;
                }
                (b'W', SettlementFault::FinalTrialCutoff { expired }) => {
                    file.write_all(bytes)?;
                    file.sync_all()?;
                    // The next read advances to equality when it starts
                    // just inside the cutoff. Hold equality for the sink's
                    // independent publication checks.
                    time.ceiling.set(Some(records::MAX_TRIAL_MS));
                    time.set(records::MAX_TRIAL_MS - if expired { 0 } else { 20 });
                }
                (b'W', SettlementFault::FinalUtcCutoff) => {
                    file.write_all(bytes)?;
                    file.sync_all()?;
                    time.set(records::MAX_TRIAL_MS - 20);
                    time.utc_offset.set(1);
                }
                (b'W', SettlementFault::Publication(_)) => {
                    file.write_all(bytes)?;
                    file.sync_all()?;
                    time.set(records::MAX_TRIAL_MS - 40);
                }
                _ => panic!("unexpected settlement record for {fault:?}"),
            }
            Ok(())
        }));
    }
}

impl Fault {
    pub(super) fn lateness(self) -> Option<&'static str> {
        match self {
            Self::Late
            | Self::LateDispose
            | Self::LateDisposeTrial
            | Self::Settlement(
                SettlementFault::TrialCutoff
                | SettlementFault::ReleaseCutoff
                | SettlementFault::FinalTrialCutoff { expired: true }
                | SettlementFault::FinalUtcCutoff,
            ) => Some("expired"),
            Self::Settlement(SettlementFault::Cancelled) => Some("cancelled"),
            Self::Settlement(SettlementFault::ClocksDisagree) => Some("clock_inconsistent"),
            _ => None,
        }
    }

    pub(super) fn publication_refused(self) -> bool {
        matches!(
            self,
            Self::Settlement(SettlementFault::Publication(
                PublicationClock::StaleBeforeRows | PublicationClock::StaleAtRename
            ))
        )
    }
}

pub(super) fn assert_journal(path: &LocalPath, fault: Fault, retained: bool) {
    let bytes = std::fs::read(path.as_str()).unwrap();
    assert!(bytes.starts_with(b"ARXDOCKER2"));
    if matches!(fault, Fault::Settlement(_)) {
        assert_eq!(bytes[trial::journal::HEADER_LEN + 4], b'P');
    }
    let replay = trial::journal::replay(&bytes);
    let complete_despite_error = fault == Fault::Settlement(SettlementFault::WitnessSyncError);
    assert_eq!(
        replay.released(),
        !retained || complete_despite_error,
        "{fault:?}"
    );
    if fault == Fault::DescheduledLateFixtureWrite {
        assert_eq!(replay, trial::journal::Settlement::Retained(None));
    }
}

pub(super) fn assert_cleanup(path: &LocalPath, retained: bool, late: bool) {
    let file = value(path, "cleanup.json");
    let StageResult::Passed(Observation::Cleanup {
        released,
        charge_retained,
        late: row_late,
        ..
    }) = serde_json::from_value(file[0]["result"].clone()).unwrap()
    else {
        panic!("missing cleanup observation");
    };
    assert_eq!(released, !retained);
    assert_eq!(charge_retained, retained);
    assert_eq!(row_late, late);
}

pub(super) fn inject_stored_row_fault(
    fault: Fault,
    output: &LocalPath,
) -> Option<Rc<RefCell<Option<std::fs::File>>>> {
    let Fault::StoredRow(fault) = fault else {
        return None;
    };
    let output = output.clone();
    let held = Rc::new(RefCell::new(None));
    let handle = held.clone();
    BEFORE_ROW_READBACK.with_borrow_mut(|inject| {
        *inject = Some(Box::new(move || {
            let path = output.join("network-public-ipv4.json").unwrap();
            assert!(std::fs::exists(path.as_str()).unwrap());
            assert!(std::fs::exists(output.join("cleanup.json").unwrap().as_str()).unwrap());
            match fault {
                StoredRowFault::Missing => std::fs::remove_file(path.as_str()).unwrap(),
                StoredRowFault::Unreadable => {
                    *handle.borrow_mut() = Some(
                        OpenOptions::new()
                            .write(true)
                            .share_mode(0)
                            .open(path.as_str())
                            .unwrap(),
                    );
                }
                StoredRowFault::Invalid => {
                    let mut bytes = std::fs::read(path.as_str()).unwrap();
                    bytes[0] ^= 1;
                    std::fs::write(path.as_str(), bytes).unwrap();
                }
            }
        }));
    });
    Some(held)
}

pub(super) fn assert_stored_row_failure(
    path: &LocalPath,
    result: &Result<trial::Outcome, records::RunError>,
) {
    assert!(BEFORE_ROW_READBACK.with_borrow(Option::is_none));
    assert_eq!(result, &Err(records::RunError::Output));
    assert_cleanup(path, false, false);
    let summary = value(path, "incomplete.json");
    assert_eq!(
        summary["unwritten"],
        serde_json::json!(["network-public-ipv4.json"])
    );
    assert_eq!(summary["charge_retained"], false);
    assert!(summary["late"].is_null());
    assert!(summary.get("publication_refused").is_none());
}

pub(super) fn assert_complete_chain(path: &LocalPath, late: bool) {
    let rows: Vec<Record> = records::FileKind::ALL
        .iter()
        .filter_map(|kind| {
            let name = kind.name();
            std::fs::exists(path.join(&name).unwrap().as_str())
                .unwrap()
                .then(|| decode::<Vec<Record>>(&read(path, &name)).unwrap())
        })
        .flatten()
        .collect();
    let stages = records::stages(records::Class::Docker);
    assert_eq!(rows.len(), stages.len());
    let mut prior = [0; 32];
    for &stage in stages {
        let row = rows.iter().find(|row| row.stage == stage).unwrap();
        assert_eq!(row.prior, prior);
        assert_eq!(
            row.result.passes(stage, records::Origin::Native),
            stage != Stage::Cleanup || !late
        );
        prior = digest(&records::canonical(row).unwrap());
    }
}

#[test]
fn docker_collector_retains_charge_when_settlement_sync_hits_cutoff() {
    collect(Fault::Settlement(SettlementFault::TrialCutoff));
    collect_matrix(
        Fault::Settlement(SettlementFault::ReleaseCutoff),
        true,
        true,
    );
}

#[test]
fn docker_collector_rechecks_cancellation_and_clock_agreement_after_sync() {
    for fault in [SettlementFault::Cancelled, SettlementFault::ClocksDisagree] {
        collect_profile(
            Fault::Settlement(fault),
            true,
            true,
            Some(SealProfile::OpenMinimal),
        );
    }
}

#[test]
fn docker_collector_keeps_the_timely_decision_when_witness_sync_hits_release_cutoff() {
    collect(Fault::Settlement(
        SettlementFault::WitnessSyncCrossesReleaseCutoff,
    ));
}

#[test]
fn docker_collector_uses_one_final_trial_sample_for_cleanup_and_publication() {
    for expired in [false, true] {
        collect(Fault::Settlement(SettlementFault::FinalTrialCutoff {
            expired,
        }));
    }
    collect(Fault::Settlement(SettlementFault::FinalUtcCutoff));
}

#[test]
fn docker_collector_respects_the_finish_decision_during_publication() {
    for clock in [
        PublicationClock::Before,
        PublicationClock::At,
        PublicationClock::After,
        PublicationClock::CrossesAtRename,
        PublicationClock::StaleBeforeRows,
        PublicationClock::StaleAtRename,
    ] {
        collect(Fault::Settlement(SettlementFault::Publication(clock)));
    }
}

#[test]
fn docker_collector_reports_missing_unreadable_and_invalid_stored_rows() {
    for fault in [
        StoredRowFault::Missing,
        StoredRowFault::Unreadable,
        StoredRowFault::Invalid,
    ] {
        collect(Fault::StoredRow(fault));
    }
}

#[test]
fn docker_collector_releases_after_a_timely_drain_with_rounded_utc() {
    collect(Fault::RoundedDrain);
}

#[test]
fn docker_collector_retains_charge_when_settlement_io_is_interrupted() {
    for fault in [
        SettlementFault::ProvisionalSyncError,
        SettlementFault::AfterProvisionalSync,
        SettlementFault::TornWitnessAppend,
        SettlementFault::InvalidWitnessSync,
        SettlementFault::WitnessSyncError,
    ] {
        collect(Fault::Settlement(fault));
    }
}

#[test]
fn docker_collector_requires_clean_release() {
    collect(Fault::Dirty);
}

#[test]
fn docker_collector_retains_charge_when_drain_reply_is_late() {
    collect(Fault::LateDrain);
    collect(Fault::Late);
}

#[test]
fn docker_collector_retains_charge_when_dispose_reply_is_late() {
    collect(Fault::LateDispose);
    collect(Fault::LateDisposeTrial);
}

#[test]
fn docker_collector_retains_staged_crashes_and_refuses_bad_proofs() {
    for fault in [
        Fault::Stage,
        Fault::UnknownCreate,
        Fault::WorkspaceLeftover,
        Fault::WrongPackages,
        Fault::ForeignGuest,
        Fault::WrongCompose,
        Fault::WrongOrigin,
        Fault::WrongOriginCertificate,
        Fault::WrongFixture,
        Fault::ReplayedBoot,
    ] {
        collect(fault);
    }
}
