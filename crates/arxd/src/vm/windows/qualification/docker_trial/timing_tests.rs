use super::*;

const ISSUED: Instant2 = Instant2 {
    utc: 1_800_000_000,
    mono_ms: 0,
};

fn sample(mono_ms: u64) -> Instant2 {
    Instant2 {
        mono_ms,
        utc: ISSUED.utc + mono_ms / 1000,
    }
}

#[test]
fn drain_closes_each_deadline_at_equality_on_either_clock() {
    let cancel = Shutdown::default();
    for (start, cutoff) in [
        (MAX_TRIAL_MS - 1000, MAX_TRIAL_MS),
        (1000, 1000 + RELEASE_BUDGET_MS),
    ] {
        let drain = sample(start);
        let release_cutoff = start + RELEASE_BUDGET_MS;
        let open = sample(cutoff - 1);
        let closed = sample(cutoff);
        let timely =
            |now| release_in_time(&cancel, ISSUED, drain, MAX_TRIAL_MS, release_cutoff, now);
        assert!(timely(open));
        assert!(!timely(Instant2 {
            mono_ms: cutoff,
            ..open
        }));
        assert!(!timely(Instant2 {
            utc: closed.utc,
            ..open
        }));
    }
}
