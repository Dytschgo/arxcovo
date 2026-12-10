use super::*;

#[tokio::test(start_paused = true)]
async fn inherited_job_refusal_is_projected_before_claim_or_create() {
    let mut host = Fake {
        qualifier_in_job: true,
        ..Fake::default()
    };
    let result = Box::pin(host.run()).await;
    let expected = ReserveFailure {
        step: ReserveStep::Admission,
        failure: ReserveCheck::QualifierInJob,
    };
    assert!(matches!(
        native::paused_verdict(result.paused),
        PausedVerdict::ReserveRefused(detail) if detail == expected
    ));
    assert_eq!(host.steps(), [Step::ProveContract]);
    assert!(!host.child_live.get());
    assert!(!host.release.charge_retained);
    assert_eq!(result.release, StopDisposition::DirtyRelease);
}

#[tokio::test(start_paused = true)]
async fn ram_at_the_envelope_admits_and_one_byte_less_refuses_before_resume() {
    for (call, step) in [
        (0, ReserveStep::Admission),
        (2, ReserveStep::PostCreate),
        (3, ReserveStep::PreResume),
    ] {
        let mut exact = Fake {
            live_override: Some((call, |sample| sample.available_ram_bytes = REQUIRED_RAM)),
            ..Fake::default()
        };
        assert_eq!(Box::pin(exact.run()).await.paused, Ok(()));
        assert!(exact.steps().contains(&Step::Resume));

        let mut short = Fake {
            live_override: Some((call, |sample| sample.available_ram_bytes = REQUIRED_RAM - 1)),
            ..Fake::default()
        };
        let result = Box::pin(short.run()).await;
        assert_eq!(result.paused, Err(ram_refusal(step, REQUIRED_RAM - 1)));
        assert_eq!(result.release, StopDisposition::DirtyRelease);
        let steps = short.steps();
        assert!(!steps.contains(&Step::Resume));
        assert!(short.written.borrow().is_empty());
        if call == 0 {
            assert_eq!(steps, [Step::ProveContract]);
        } else {
            assert!(steps.contains(&Step::Create));
            assert!(steps.ends_with(&[Step::Stop, Step::Reopen, Step::Settle]));
        }
        assert!(!short.child_live.get());
        assert!(!short.release.charge_retained);
    }

    let mut uncertain = Fake {
        live_override: Some((2, |sample| sample.available_ram_bytes = REQUIRED_RAM - 1)),
        release: FakeRelease {
            stop: Stop::ChildAlive,
            ..FakeRelease::default()
        },
        ..Fake::default()
    };
    let result = Box::pin(uncertain.run()).await;
    assert_eq!(
        result.paused,
        Err(ram_refusal(ReserveStep::PostCreate, REQUIRED_RAM - 1))
    );
    assert_eq!(result.release, StopDisposition::ChargedQuarantine);
    assert!(
        uncertain
            .steps()
            .ends_with(&[Step::Create, Step::Stop, Step::Settle])
    );
    assert!(uncertain.child_live.get());
    assert!(uncertain.release.charge_retained);
}

#[test]
fn reserve_check_reports_effective_cpu_count_and_rate_boundaries() {
    let mut sample = live();
    let step = ReserveStep::Admission;
    let envelope = JobEnvelope::DISKLESS;
    sample.active_cpus = 16;
    sample.effective_cpus = 11;
    assert_eq!(
        sample.check(envelope, sample.captured, step),
        Err(Failure::reserve(
            step,
            ReserveCheck::CpuRate {
                active_count: 16,
                effective_count: 11,
                requested_basis_points: 3750,
                allowed_basis_points: 3125,
            }
        ))
    );
    sample.effective_cpus = 12;
    assert_eq!(sample.check(envelope, sample.captured, step), Ok(()));
    for measured_count in [0, 1, 17] {
        sample.effective_cpus = measured_count;
        assert_eq!(
            sample.check(envelope, sample.captured, step),
            Err(Failure::reserve(
                step,
                ReserveCheck::EffectiveCpus {
                    measured_count,
                    minimum_count: 2,
                    active_count: 16,
                }
            ))
        );
    }
}

#[test]
fn reserve_check_reports_future_samples_and_overflow() {
    let sample = live();
    let step = ReserveStep::Admission;
    assert_eq!(
        sample.check(PEAK, sample.captured - Duration::from_millis(12), step),
        Err(Failure::reserve(
            step,
            ReserveCheck::SampleFuture { ahead_ms: 12 }
        ))
    );
    let too_large = JobEnvelope {
        outside_ram_bytes: u64::MAX,
        ..PEAK
    };
    assert_eq!(
        sample.check(too_large, sample.captured, step),
        Err(Failure::reserve(
            step,
            ReserveCheck::EnvelopeOverflow {
                owner_bytes: RAM_RESERVE,
                job_bytes: JOB_MEMORY_BYTES as u64,
                outside_bytes: u64::MAX,
            }
        ))
    );
}

#[test]
fn cpu_scope_distinguishes_unavailable_and_measured_zero() {
    use native::check_cpu_scope;

    assert_eq!(
        check_cpu_scope(|| None, || 1, || Some(0xffff)),
        Err(ReserveCheck::JobMembershipUnavailable)
    );
    assert_eq!(
        check_cpu_scope(|| Some(false), || 0, || Some(0xffff)),
        Err(ReserveCheck::ProcessorGroupsUnavailable)
    );
    assert_eq!(
        check_cpu_scope(|| Some(false), || 2, || Some(0xffff)),
        Err(ReserveCheck::ProcessorGroups {
            measured_count: 2,
            required_count: 1
        })
    );
    assert_eq!(
        check_cpu_scope(|| Some(false), || 1, || None),
        Err(ReserveCheck::AffinityUnavailable)
    );
    assert_eq!(check_cpu_scope(|| Some(false), || 1, || Some(0)), Ok(0));
}

#[test]
fn accounting_checks_both_free_bounds_cap_and_outstanding_charges() {
    let mut sample = live();
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes),
        Ok(())
    );
    sample.outstanding_inner_bytes = 70 * GIB;
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes),
        Err(DISK)
    );
    sample.outstanding_inner_bytes = 0;
    sample.outstanding_outer_bytes = 10 * GIB;
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes),
        Err(DISK)
    );
    sample.outstanding_outer_bytes = 0;
    sample.limits.outer_caller_free_bytes = OUTER_FLOOR + PEAK.outer_bytes;
    sample.limits.outer_total_free_bytes = OUTER_FLOOR + PEAK.outer_bytes;
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes),
        Ok(())
    );
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes + 1),
        Err(DISK)
    );
    sample.limits.outer_total_free_bytes = OUTER_FLOOR;
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes),
        Err(DISK)
    );
    sample.limits.outer_caller_free_bytes = 60 * GIB;
    sample.limits.outer_total_free_bytes = 60 * GIB;
    sample.limits.disk_budget_bytes = 98 * GIB;
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes),
        Err(DISK)
    );
    sample.limits.inner_total_bytes = DISK_CEILING + GIB;
    sample.limits.disk_budget_bytes = DISK_CEILING + GIB;
    assert_eq!(
        sample.check_disk(PEAK.inner_bytes, PEAK.outer_bytes),
        Err(DISK)
    );
}
