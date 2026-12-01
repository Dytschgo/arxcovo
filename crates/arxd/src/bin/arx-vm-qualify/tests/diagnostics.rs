//! Incomplete diagnostics, publication failures, and path privacy.

use super::*;

#[test]
fn fixture_trials_have_no_route_to_the_diagnostic_sink() {
    let mut trial = fixture(Class::Test);
    let mut script = Script::failing(Stage::QemuPrelaunchPause, StageResult::Unimplemented);
    trial.drive(&mut script, &Script2::fixed(T0));
    let mut sink = Recording { writes: Vec::new() };
    assert_eq!(
        publish_incomplete(&trial, &mut sink),
        Err(RunError::Untrusted)
    );
    assert!(sink.writes.is_empty());
}

/// Baseline-only collectors over the uninhabited native store, mirroring the
/// native glue: the store is unimplemented and no effect can dispatch.
struct BaselineOnly(Script);

impl<S: Source<Store = NoNativeStore>> Collectors<S> for BaselineOnly {
    fn baseline(&mut self, stage: Stage) -> Collected {
        self.0.collect(stage)
    }
    fn store(&mut self) -> (Collected, Option<NoNativeStore>) {
        self.0.calls.push(Stage::DisposableStore);
        (Collected::at(100, StageResult::Unimplemented), None)
    }
    fn plan(&mut self, _stage: Stage) -> EffectPlan {
        EffectPlan::CONFINED
    }
    fn live(&mut self) -> Option<u64> {
        Some(0)
    }
    fn effect(&mut self, _stage: Stage, _plan: EffectPlan, store: &NoNativeStore) -> Collected {
        match *store {}
    }
    fn cleanup(&mut self, dispatched: u16) -> Teardown {
        self.0.cleanups.push(dispatched);
        Teardown::Released
    }
}

#[test]
fn a_failed_publication_reports_a_typed_path_free_retry_rule() {
    let line = crate::failure_line(&RunError::Output);
    assert!(line.starts_with("Output:"), "{line}");
    assert!(line.contains("fresh empty directory"), "{line}");
    assert_path_free(line.as_bytes());
    assert_eq!(crate::failure_line(&RunError::Incomplete), "Incomplete");
}

#[test]
fn a_blocked_native_run_publishes_only_incomplete_diagnostics_with_the_summary_last() {
    let mut unmeasured = deps();
    unmeasured.owner_profile = Measured::Unmeasured;
    let mut trial = Trial::begin(TrialAuthority::<NativeProbe>::probe(
        Class::Test,
        SCOPE,
        RUN,
        unmeasured,
        T0,
    ));
    let mut collectors = BaselineOnly(Script::default());
    trial.drive(&mut collectors, &Script2::fixed(T0));
    assert_eq!(trial.blocked_at(), Some(Stage::DisposableStore));
    assert_eq!(collectors.0.cleanups, [0]);
    let mut sink = Recording { writes: Vec::new() };
    publish_incomplete(&trial, &mut sink).unwrap();
    let outputs: Vec<Output> = sink.writes.iter().map(|(output, _)| *output).collect();
    assert_eq!(
        outputs,
        [
            Output::Records(FileKind::Inputs),
            Output::Records(FileKind::HostBaseline),
            Output::Records(FileKind::Distribution),
            Output::Records(FileKind::CustodyJobCapacity),
            Output::Records(FileKind::ActivityReserves),
            Output::Records(FileKind::WhpxQmpEndpoint),
            Output::Records(FileKind::Cleanup),
            Output::Incomplete,
        ]
    );
    for (_, bytes) in &sink.writes {
        assert!(bytes.len() <= RECORD_LIMIT);
        assert_path_free(bytes);
    }
    let summary: Incomplete = decode(&sink.writes.last().unwrap().1).unwrap();
    assert_eq!(summary.blocked_at, Some(Stage::DisposableStore));
    assert_eq!(summary.dispatched_effects, 0);
    assert!(!summary.charge_retained);
    assert_eq!(summary.unmeasured, ["owner_profile"]);
    let test = stages(Class::Test);
    assert_eq!(summary.unattempted, test[7..test.len() - 1]);
    assert!(matches!(
        trial.finish(&Script2::fixed(DONE)),
        Err(RunError::Incomplete)
    ));
}
