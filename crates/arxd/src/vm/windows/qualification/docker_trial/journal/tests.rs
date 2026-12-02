use super::*;
use crate::vm::paths::FileIdentity;

const ISSUED: Instant2 = Instant2 {
    utc: 1_800_000_000,
    mono_ms: 0,
};

fn instant(mono_ms: u64) -> Instant2 {
    Instant2 {
        utc: ISSUED.utc + mono_ms / 1000,
        mono_ms,
    }
}

fn proof(run: u8) -> WorkspaceRelease {
    WorkspaceRelease {
        scope: Scope {
            run: [run; 16],
            evidence: [2; 32],
            workspace: FileIdentity {
                volume: 3,
                file: [4; 16],
            },
        },
        owned_leaves_absent: true,
        helpers_joined: true,
    }
}

#[test]
fn journal_replays_v1_release_without_a_witness() {
    let mut legacy = V1.to_vec();
    legacy.extend_from_slice(&[1; 16]);
    legacy.extend_from_slice(&[2; 32]);
    legacy.extend_from_slice(&PEAK_BYTES.to_le_bytes());
    legacy.extend_from_slice(&PHASES);
    assert_eq!(replay(&legacy), Settlement::UNCERTAIN);
    legacy.extend_from_slice(b"released");
    assert_eq!(replay(&legacy), Settlement::Released);
    legacy[..V2.len()].copy_from_slice(V2);
    assert_eq!(replay(&legacy), Settlement::UNCERTAIN);
}

#[test]
fn journal_replays_only_a_complete_timely_witness_bound_to_the_proof() {
    let window = ReleaseWindow::new(ISSUED, instant(1000));
    let (mut bytes, provisional_start) = provisional(&proof(1), 4).unwrap();
    let witness_start = append_witness(&mut bytes, window, instant(2000));
    for end in provisional_start..bytes.len() {
        assert_eq!(replay(&bytes[..end]), Settlement::UNCERTAIN, "cut at {end}");
    }
    assert_eq!(replay(&bytes), Settlement::Released);

    let (mut other_run, _) = provisional(&proof(9), 4).unwrap();
    other_run.extend_from_slice(&bytes[witness_start..]);
    assert_eq!(replay(&other_run), Settlement::UNCERTAIN);

    for index in [V2.len(), HEADER_LEN, provisional_start + 1, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[index] ^= 1;
        assert_eq!(replay(&damaged), Settlement::UNCERTAIN, "byte {index}");
    }
    bytes.push(0);
    assert_eq!(replay(&bytes), Settlement::UNCERTAIN);
}

#[test]
fn journal_refuses_each_cutoff_on_each_clock_at_equality() {
    let release_window = ReleaseWindow::new(ISSUED, instant(1000));
    let trial_window = ReleaseWindow::new(ISSUED, instant(MAX_TRIAL_MS - 1000));
    for (window, cutoff) in [
        (release_window, release_window.release_cutoff),
        (trial_window, trial_window.trial_cutoff),
    ] {
        assert_eq!(window.refusal(instant(cutoff - 1), false), None);
        let utc_at_cutoff = Instant2 {
            mono_ms: cutoff - 1,
            ..instant(cutoff)
        };
        let mono_at_cutoff = Instant2 {
            mono_ms: cutoff,
            ..instant(cutoff - 1)
        };
        for now in [utc_at_cutoff, mono_at_cutoff] {
            assert_eq!(window.refusal(now, false), Some(Diagnostic::Expired));
            let (mut bytes, _) = provisional(&proof(1), 4).unwrap();
            append_witness(&mut bytes, window, now);
            assert_eq!(replay(&bytes), Settlement::UNCERTAIN);
        }
    }
}

#[test]
fn journal_rejects_a_witness_that_moves_the_cutoff() {
    let mut window = ReleaseWindow::new(ISSUED, instant(1000));
    window.release_cutoff += 1000;
    let (mut bytes, _) = provisional(&proof(1), 4).unwrap();
    append_witness(&mut bytes, window, instant(2000));
    assert_eq!(replay(&bytes), Settlement::UNCERTAIN);
}
