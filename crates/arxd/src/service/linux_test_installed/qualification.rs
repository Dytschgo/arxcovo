//! Staged qualification evidence (F-3f; spec §2 "qualification", alignment §4.9–§4.10).
//!
//! An explicit qualify runs two producers in order: `lh02`, the paused-KVM qualifier through
//! the actor session (`qualify_installed`, with the journal permit and asset plan of the storage
//! custody), and `lh03`, the F-3e storage probe through the installed storage custody. Each
//! receipt keeps the paired-clock reading taken once its own producer event returned
//! ([`at_event`]; never the pre-job start or the commit time), a fresh random nonzero id, and
//! expires at the staged preparation's deadline. Before the pair is returned for the atomic
//! commit the witnesses are re-observed: any identity that moved, or lost custody, refuses. The
//! runtime spent the one-use preparation before either producer ran; the commit records the pair
//! under it ([`super::release_store::record_provenance`]); the sealed golden is bound through the
//! catalog's storage transaction and read-back path, never seeded.
#![forbid(unsafe_code)]

use super::{
    clock::PairedClock,
    release::{LH02_SECCOMP_DIGEST, LiveWitnesses, ReceiptKey, ReceiptRecord},
    release_store::{Preparation, Provenance, Receipt},
};
use crate::service::owner_cli::linux_test::{ClockReading, NonzeroHex};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::future::Future;

/// Runs one producer `event` to completion, then samples `clock`: a receipt is timed at its own
/// producer event, after it returned, never at the pre-job start. A failed event has no time.
pub(crate) async fn at_event<T>(
    clock: &PairedClock,
    event: impl Future<Output = Result<T>>,
) -> Result<(T, ClockReading)> {
    let value = event.await?;
    Ok((value, clock.sample()?.release()))
}

/// A fresh random nonzero receipt id.
pub(crate) fn receipt_id() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| anyhow::anyhow!("receipt id entropy"))?;
    id[0] |= 1;
    Ok(id)
}

/// The receipt of producer `key` observed at `at` under witnesses `w`, valid until `expires`
/// (`(utc ms, CLOCK_MONOTONIC ms)`, both strictly after the observation).
pub(crate) fn record(
    key: ReceiptKey,
    w: &LiveWitnesses,
    at: ClockReading,
    expires: (u64, u64),
    id: [u8; 16],
) -> Result<ReceiptRecord> {
    ensure!(
        expires.0 > at.utc_ms && expires.1 > at.monotonic_ms,
        "receipt would be born expired"
    );
    let receipt_id: NonzeroHex<16> = hex::encode(id)
        .parse()
        .map_err(|_| anyhow::anyhow!("receipt id"))?;
    Ok(ReceiptRecord {
        key,
        receipt_id,
        service_invocation_id: w.service_invocation_id,
        host_boot_id: w.host_boot_id,
        running_elf_digest: w.running_elf_digest,
        source_revision: w.source_revision,
        enrollment_generation: w.enrollment_generation,
        golden_generation: w.golden_generation,
        asset_generation: w.asset_generation,
        cgroup_identity: w.cgroup_identity,
        storage_mount_identity: w.storage_mount_identity,
        writer_identity: w.writer_identity,
        endpoint_identity: w.endpoint_identity,
        seccomp_digest: (key == ReceiptKey::Lh02).then_some(LH02_SECCOMP_DIGEST),
        observed_utc_ms: at.utc_ms,
        expires_utc_ms: expires.0,
        observed_monotonic_ms: at.monotonic_ms,
        expires_monotonic_ms: expires.1,
    })
}

/// Domain-separated digest of the live identities a receipt was observed under.
fn identities(r: &ReceiptRecord) -> [u8; 32] {
    Sha256::new_with_prefix(b"arxcovo/linux-test/receipt-identities/v1\0")
        .chain_update(r.cgroup_identity)
        .chain_update(r.storage_mount_identity)
        .chain_update(r.writer_identity)
        .chain_update(r.endpoint_identity)
        .finalize()
        .into()
}

fn v2(r: &ReceiptRecord) -> Result<Receipt> {
    Ok(Receipt {
        id: *r.receipt_id.as_bytes(),
        source_revision: r.source_revision,
        elf_digest: *r.running_elf_digest.as_bytes(),
        invocation_id: *r.service_invocation_id.as_bytes(),
        boot_id: *r.host_boot_id.as_bytes(),
        enrollment_generation: i64::try_from(r.enrollment_generation)?,
        golden_generation: r.golden_generation,
        asset_generation: r.asset_generation,
        identities: identities(r),
        seccomp_digest: r.seccomp_digest,
        observed: (
            i64::try_from(r.observed_utc_ms)?,
            i64::try_from(r.observed_monotonic_ms)?,
        ),
        expires: (
            i64::try_from(r.expires_utc_ms)?,
            i64::try_from(r.expires_monotonic_ms)?,
        ),
    })
}

/// The durable provenance of the pair under its staged preparation. The preparation must be
/// this invocation's and boot's, for the witnessed transaction and candidate.
pub(crate) fn provenance(
    preparation: Preparation,
    lh02: &ReceiptRecord,
    lh03: &ReceiptRecord,
    w: &LiveWitnesses,
) -> Result<Provenance> {
    ensure!(
        lh02.key == ReceiptKey::Lh02
            && lh03.key == ReceiptKey::Lh03
            && lh02.receipt_id != lh03.receipt_id,
        "receipt pair"
    );
    ensure!(
        preparation.transaction_id == *w.transaction_id.as_bytes()
            && preparation.deployment_id == *w.deployment_id.as_bytes()
            && preparation.candidate_digest == *w.candidate_digest.as_bytes()
            && preparation.invocation_id == *w.service_invocation_id.as_bytes()
            && preparation.boot_id == *w.host_boot_id.as_bytes(),
        "preparation is not this invocation's staged transaction"
    );
    Ok(Provenance {
        preparation,
        lh02: v2(lh02)?,
        lh03: v2(lh03)?,
    })
}

/// Re-observation before the atomic pair commit: every identity the receipts carry is
/// unchanged and custody is still intact.
pub(crate) fn unchanged(before: &LiveWitnesses, after: &LiveWitnesses) -> bool {
    after.custody_intact
        && LiveWitnesses {
            custody_intact: before.custody_intact,
            ..after.clone()
        } == *before
}

#[cfg(test)]
mod tests {
    use super::{
        super::clock::{ClockDomain, ClockSource, RawSample},
        *,
    };

    fn witnesses() -> LiveWitnesses {
        let h16 = |b: u8| hex::encode([b; 16]).parse().unwrap();
        let h32 = |b: u8| hex::encode([b; 32]).parse().unwrap();
        LiveWitnesses {
            transaction_id: h16(1),
            deployment_id: h16(2),
            candidate_digest: h32(4),
            policy_clearance_digest: h32(5),
            running_elf_digest: h32(6),
            source_revision: [7; 32],
            host_boot_id: h16(8),
            service_invocation_id: h16(9),
            principal: "owner".to_owned(),
            uid: 1_000,
            gid: 1_000,
            enrollment_generation: 3,
            golden_generation: [10; 16],
            asset_generation: [11; 32],
            cgroup_identity: [12; 32],
            storage_mount_identity: [13; 32],
            writer_identity: [14; 32],
            endpoint_identity: [15; 32],
            public_preimage_digest: [16; 32],
            recovery_public_key: [17; 32],
            custody_intact: true,
        }
    }

    fn preparation() -> Preparation {
        Preparation {
            nonce: [20; 32],
            transaction_id: [1; 16],
            deployment_id: [2; 16],
            release_digest: [3; 32],
            candidate_digest: [4; 32],
            invocation_id: [9; 16],
            boot_id: [8; 16],
            deadline_utc_ms: 90_000,
            deadline_monotonic_ms: 9_000,
        }
    }

    const AT2: ClockReading = ClockReading {
        utc_ms: 50_000,
        monotonic_ms: 5_000,
    };
    const AT3: ClockReading = ClockReading {
        utc_ms: 50_400,
        monotonic_ms: 5_400,
    };

    #[test]
    fn receipts_keep_their_own_event_times_and_bind_the_preparation() {
        let w = witnesses();
        let (a, b) = (receipt_id().unwrap(), receipt_id().unwrap());
        assert!(a != [0; 16] && b != [0; 16] && a != b);
        let lh02 = record(ReceiptKey::Lh02, &w, AT2, (90_000, 9_000), a).unwrap();
        let lh03 = record(ReceiptKey::Lh03, &w, AT3, (90_000, 9_000), b).unwrap();
        assert_eq!(lh02.seccomp_digest, Some(LH02_SECCOMP_DIGEST));
        assert_eq!(lh03.seccomp_digest, None);
        let p = provenance(preparation(), &lh02, &lh03, &w).unwrap();
        assert_eq!(p.lh02.observed, (50_000, 5_000));
        assert_eq!(p.lh03.observed, (50_400, 5_400));
        assert_eq!(p.lh03.expires, (90_000, 9_000));
        assert_eq!(p.lh02.identities, p.lh03.identities);
        // Recorded durably under the preparation, in one transaction.
        let (_dir, db) = super::super::inverse::tests::db();
        super::super::release_store::reserve_and_record(&db, &p, 49_500, 4_500).unwrap();
        // Born-expired, swapped or foreign preparations refuse.
        assert!(record(ReceiptKey::Lh03, &w, AT3, (50_400, 9_000), b).is_err());
        assert!(provenance(preparation(), &lh03, &lh02, &w).is_err());
        let mut foreign = preparation();
        foreign.boot_id = [99; 16];
        assert!(provenance(foreign, &lh02, &lh03, &w).is_err());
    }

    #[test]
    fn re_observation_refuses_any_moved_identity_or_lost_custody() {
        let before = witnesses();
        assert!(unchanged(&before, &witnesses()));
        let mut moved = witnesses();
        moved.writer_identity = [0x5a; 32];
        assert!(!unchanged(&before, &moved));
        let mut lost = witnesses();
        lost.custody_intact = false;
        assert!(!unchanged(&before, &lost));
    }
    struct Scripted(std::sync::Arc<std::sync::Mutex<RawSample>>);
    impl ClockSource for Scripted {
        fn domain(&self) -> std::io::Result<ClockDomain> {
            Ok(ClockDomain {
                boot: [1; 16],
                time_namespace: [2; 16],
            })
        }
        fn read(&self) -> std::io::Result<RawSample> {
            Ok(*self.0.lock().unwrap())
        }
    }

    /// P4: each receipt is timed after its own producer event, never at the pre-job start.
    #[tokio::test]
    async fn receipts_are_timed_at_their_producer_events_not_the_job_start() {
        use std::{sync::Arc, time::Duration};
        let script = Arc::new(std::sync::Mutex::new(RawSample {
            utc_ms: 1_800_000_000_000,
            monotonic_ms: 50_000,
            instant: std::time::Instant::now(),
            bracket: Duration::from_micros(10),
        }));
        let advance = |ms: u64| {
            let mut s = script.lock().unwrap();
            s.utc_ms += ms;
            s.monotonic_ms += ms;
            s.instant += Duration::from_millis(ms);
        };
        let clock = PairedClock::open(Box::new(Scripted(script.clone()))).unwrap();
        let start = clock.sample().unwrap().release();
        let ((), lh02_at) = at_event(&clock, async {
            advance(4_000);
            Ok(())
        })
        .await
        .unwrap();
        let ((), lh03_at) = at_event(&clock, async {
            advance(700);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            (lh02_at.utc_ms, lh02_at.monotonic_ms),
            (start.utc_ms + 4_000, start.monotonic_ms + 4_000)
        );
        assert_eq!(lh03_at.monotonic_ms, lh02_at.monotonic_ms + 700);
        let w = witnesses();
        let lh02 = record(ReceiptKey::Lh02, &w, lh02_at, (u64::MAX, u64::MAX), [1; 16]).unwrap();
        assert!(
            lh02.observed_utc_ms > start.utc_ms && lh02.observed_monotonic_ms > start.monotonic_ms
        );
        let failed = at_event::<()>(&clock, async { Err(anyhow::anyhow!("producer refused")) });
        assert!(
            failed.await.is_err(),
            "a failed event yields no receipt time"
        );
    }
}
