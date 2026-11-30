use super::{GIB, JobEnvelope, Live, RAM_RESERVE, ReserveStep, live, ram_policy};

#[test]
fn pinned_floor_is_used_for_the_full_test_network_envelope() {
    let mut sample = live();
    sample.available_ram_bytes = 18 * GIB;
    let check = |sample: Live| {
        sample.check(
            JobEnvelope::NETWORK_LIVE,
            sample.captured,
            ReserveStep::Admission,
        )
    };
    assert!(check(sample).is_err());
    sample.ram_policy = ram_policy::TestRamPolicy::OwnerWaiver;
    assert_eq!(check(sample), Ok(()));
    sample.available_ram_bytes = RAM_RESERVE;
    assert_eq!(check(sample), Ok(()));
    sample.available_ram_bytes = RAM_RESERVE - 1;
    assert!(check(sample).is_err());
}
