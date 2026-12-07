#![forbid(unsafe_code)]

use super::{
    InverseConfirmation, LH02_SECCOMP_DIGEST, LiveWitnesses, QualificationCommit, ReceiptKey,
    ReceiptRecord, ReleaseDenial, ReleaseGate, RevokeResult, WitnessSample,
};
use crate::{
    service::{
        application::tests::private_temp,
        linux_test_installed::InstalledLinuxSelection,
        linux_test_vm_enrollment::tests::{GID, PRINCIPAL, UID, active_for_peer},
        owner_cli::linux_test::{
            Bindings, ClockReading, NonzeroHex, Outcome, Purpose, ReleaseRecord, SignedRecord,
        },
    },
    store::vm::installed_linux::{EnrollmentInput, StorageScopeCustody, StorageWriterCustody},
    vm::{
        ArtifactEvidence, Capacity, Clock, ClockReading as VmClockReading, DiskClaim,
        HostObservation, InstalledCreateAdmission, InstalledCreateRequest, PairSlots, Refusal,
        RequestId, Resources, VmController, VmPolicy,
    },
};
use anyhow::Result;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicI64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const NOW_UTC: u64 = 1_760_000_000_000;
const NOW_MONO: u64 = 10_000;
const EXP_UTC: u64 = NOW_UTC + 600_000;
const EXP_MONO: u64 = NOW_MONO + 600_000;

fn hx<const N: usize>(b: u8) -> NonzeroHex<N> {
    hex::encode([b; N]).parse().expect("hex")
}
fn clk() -> ClockReading {
    ClockReading {
        utc_ms: NOW_UTC,
        monotonic_ms: NOW_MONO,
    }
}
fn smp(w: &LiveWitnesses) -> WitnessSample {
    WitnessSample {
        witnesses: w.clone(),
        now: clk(),
        scope_ok: true,
        local_custody_ok: true,
    }
}
fn kp(seed: u8) -> (Ed25519KeyPair, [u8; 32]) {
    let k = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("kp");
    let pk: [u8; 32] = k.public_key().as_ref().try_into().expect("pk");
    (k, pk)
}

fn wit(pubkey: [u8; 32], pre: [u8; 32], inv: u8) -> LiveWitnesses {
    LiveWitnesses {
        transaction_id: hx(0x11),
        deployment_id: hx(0x12),
        candidate_digest: hx(0x13),
        policy_clearance_digest: hx(0x14),
        running_elf_digest: hx(0x15),
        source_revision: [0x16; 32],
        host_boot_id: hx(0x17),
        service_invocation_id: hx(inv),
        principal: PRINCIPAL.to_owned(),
        uid: UID,
        gid: GID,
        enrollment_generation: 1,
        golden_generation: [0x20; 16],
        asset_generation: [0x21; 32],
        cgroup_identity: [0x22; 32],
        storage_mount_identity: [0x23; 32],
        writer_identity: [0x24; 32],
        endpoint_identity: [0x25; 32],
        public_preimage_digest: pre,
        recovery_public_key: pubkey,
        custody_intact: true,
    }
}

fn recs(w: &LiveWitnesses, tag: u8) -> (ReceiptRecord, ReceiptRecord) {
    let mk = |key: ReceiptKey, rid: u8, sec: Option<[u8; 32]>| ReceiptRecord {
        key,
        receipt_id: hx(rid),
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
        seccomp_digest: sec,
        observed_utc_ms: NOW_UTC - 1_000,
        expires_utc_ms: EXP_UTC,
        observed_monotonic_ms: NOW_MONO - 1_000,
        expires_monotonic_ms: EXP_MONO,
    };
    (
        mk(ReceiptKey::Lh02, tag, Some(LH02_SECCOMP_DIGEST)),
        mk(ReceiptKey::Lh03, tag.wrapping_add(1), None),
    )
}

fn binds(w: &LiveWitnesses, r: (&ReceiptRecord, &ReceiptRecord), n: u8) -> Bindings {
    Bindings {
        transaction_id: w.transaction_id,
        deployment_id: w.deployment_id,
        candidate_digest: w.candidate_digest,
        policy_clearance_digest: w.policy_clearance_digest,
        running_elf_digest: w.running_elf_digest,
        host_boot_id: w.host_boot_id,
        service_invocation_id: w.service_invocation_id,
        principal: w.principal.clone(),
        uid: w.uid,
        gid: w.gid,
        lh02_receipt_id: r.0.receipt_id,
        lh03_receipt_id: r.1.receipt_id,
        expires_utc_ms: EXP_UTC,
        expires_monotonic_ms: EXP_MONO,
        release_nonce: hx(n),
    }
}

fn sign_rec(
    kp: &Ed25519KeyPair,
    w: &LiveWitnesses,
    r: (&ReceiptRecord, &ReceiptRecord),
    nonce: u8,
    rev_dig: Option<[u8; 32]>,
) -> SignedRecord {
    let bindings = binds(w, r, nonce);
    let (purpose, verb, rec) = match rev_dig {
        None => (
            Purpose::Activate,
            "activate",
            ReleaseRecord::Activate {
                version: 1,
                bindings,
            },
        ),
        Some(dig) => (
            Purpose::Revoke,
            "revoke",
            ReleaseRecord::Revoke {
                version: 1,
                bindings,
                activation_digest: hex::encode(dig).parse().expect("hex"),
            },
        ),
    };
    let payload = serde_json::to_string(&rec).expect("json");
    let sig = kp.sign(&purpose.signing_bytes(payload.as_bytes()).expect("sign"));
    let wire = format!(
        r#"{{"verb":"{verb}","payload":{payload},"signature":"{}"}}"#,
        hex::encode(sig.as_ref())
    );
    SignedRecord::parse(wire.as_bytes()).expect("signed")
}

fn raw_db(dir: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(dir.join("release.sqlite3"), flags)?;
    db.busy_timeout(Duration::from_millis(50))?;
    Ok(db)
}

fn cfm(digest: [u8; 32], pre: [u8; 32], drain: bool, utc: u64) -> InverseConfirmation {
    InverseConfirmation {
        digest,
        observed_preimage_digest: pre,
        drain_confirmed: drain,
        restoration_confirmed: true,
        now_utc_ms: utc,
    }
}

fn qcom(expected: u64, r2: &ReceiptRecord, r3: &ReceiptRecord) -> QualificationCommit {
    let candidate = Some(Arc::new(active_for_peer(UID, GID)));
    QualificationCommit {
        expected_incarnation: expected,
        candidate,
        lh02: r2.clone(),
        lh03: r3.clone(),
    }
}
fn act(
    gate: &ReleaseGate,
    sel: &InstalledLinuxSelection,
    rec: &SignedRecord,
    inc: u64,
    wit: &LiveWitnesses,
) -> Outcome {
    gate.activate(sel, rec, inc, |_| (wit.clone(), clk(), true), |_| Ok(()))
}
fn rev(
    g: &ReleaseGate,
    s: &InstalledLinuxSelection,
    r: &SignedRecord,
    w: &LiveWitnesses,
) -> RevokeResult {
    g.revoke(s, r, |_| (w.clone(), clk(), true))
}
fn cnt(db: &Connection, sql: &str) -> Result<i64> {
    Ok(db.query_row(sql, [], |r| r.get(0))?)
}

fn ins_pending(db: &Connection, dig: [u8; 32], inv: &NonzeroHex<16>, pre: [u8; 32]) -> Result<()> {
    let q = "INSERT INTO release_pending_inverse(singleton,activation_digest,invocation_id,preimage_digest,reason,recorded_utc_ms) VALUES(1,?1,?2,?3,'revoke',1)";
    let inv_b = inv.as_bytes().as_slice();
    db.execute(q, params![dig.as_slice(), inv_b, pre.as_slice()])?;
    Ok(())
}

fn qok(
    gate: &ReleaseGate,
    sel: &InstalledLinuxSelection,
    expected: u64,
    rec_pair: (&ReceiptRecord, &ReceiptRecord),
    w: &LiveWitnesses,
) -> Result<u64> {
    gate.commit_qualification(sel, qcom(expected, rec_pair.0, rec_pair.1), |_| smp(w))
}

#[test]
fn inverse_write_failure_reopens_pending_until_drain_and_readback() -> Result<()> {
    let dir = private_temp();
    let (k, pubkey) = kp(0x5A);
    let pre = [0xAA; 32];
    let w = wit(pubkey, pre, 0x31);
    let (r2, r3) = recs(&w, 0x41);
    let sel = InstalledLinuxSelection::default();
    sel.bind_client(&UID.to_string())?;

    let gate = ReleaseGate::open(dir.path())?;
    let inc_a = qok(&gate, &sel, 0, (&r2, &r3), &w)?;
    let act_a = sign_rec(&k, &w, (&r2, &r3), 0x61, None);
    let dig_a: [u8; 32] = Sha256::digest(act_a.payload()).into();
    assert_eq!(act(&gate, &sel, &act_a, inc_a, &w), Outcome::Active);

    // Independent SQLite writer fails initial inverse write before commit; drop gate abruptly.
    let blk = raw_db(dir.path())?;
    blk.execute_batch("BEGIN IMMEDIATE;")?;
    let rev_a = sign_rec(&k, &w, (&r2, &r3), 0x62, Some(dig_a));
    let rr = rev(&gate, &sel, &rev_a, &w);
    let pend = rr.needs_inverse.map(|p| (p.digest, p.preimage_digest));
    assert_eq!(
        (rr.outcome, pend),
        (Outcome::Unconfirmed, Some((dig_a, pre)))
    );
    drop(gate);
    blk.execute_batch("ROLLBACK;")?;
    let st: String = blk.query_row(
        "SELECT status FROM release_activations WHERE activation_digest=?1",
        [dig_a.as_slice()],
        |r| r.get(0),
    )?;
    assert_eq!(
        (
            st.as_str(),
            cnt(&blk, "SELECT count(*) FROM release_pending_inverse")?
        ),
        ("active", 0)
    );
    drop(blk);

    // Real ReleaseGate::open TWICE: reconstructs & preserves pending A with original preimage, closed admission.
    let fsel = InstalledLinuxSelection::default();
    fsel.bind_client(&UID.to_string())?;
    fsel.replace(Some(Arc::new(active_for_peer(UID, GID))))?;
    let inc_r = fsel.snapshot().incarnation;
    let bind_r = fsel.read().authenticate(Some((UID, GID)), PRINCIPAL)?;
    for _ in 0..2 {
        let g = ReleaseGate::open(dir.path())?;
        let p = g.pending_inverse().expect("pending A");
        let exp_p = (dig_a, pre, *w.service_invocation_id.as_bytes(), None);
        assert_eq!(
            (p.digest, p.preimage_digest, p.invocation_id, p.incarnation),
            exp_p
        );
        let closed = g.check_live(&fsel, &bind_r, None, |_| smp(&w));
        assert_eq!(closed, Err(ReleaseDenial::Closed));
    }

    let g = ReleaseGate::open(dir.path())?;
    let act_b = sign_rec(&k, &w, (&r2, &r3), 0x63, None);
    assert_eq!(act(&g, &fsel, &act_b, inc_r, &w), Outcome::Refused);
    let dup = rev(&g, &fsel, &rev_a, &w);
    let dup_dig = dup.needs_inverse.map(|p| p.digest);
    assert_eq!((dup.outcome, dup_dig), (Outcome::Unconfirmed, Some(dig_a)));

    // Failed drain, wrong preimage, and completion-commit failure all keep pending A intact.
    assert!(!g.confirm_inverse_complete(&fsel, None, cfm(dig_a, pre, false, NOW_UTC + 10))?);
    let bad_p = cfm(dig_a, [0xBB; 32], true, NOW_UTC + 11);
    assert!(!g.confirm_inverse_complete(&fsel, None, bad_p)?);
    let ok_c = cfm(dig_a, pre, true, NOW_UTC + 20);
    {
        let ldb = raw_db(dir.path())?;
        ldb.execute_batch("BEGIN IMMEDIATE;")?;
        assert!(g.confirm_inverse_complete(&fsel, None, ok_c).is_err());
        ldb.execute_batch("ROLLBACK;")?;
        assert!(g.pending_inverse().is_some());
    }

    // Confirmed drain + readback clears EXACTLY ONCE, completes duplicate revoke, permits fresh B.
    assert!(g.confirm_inverse_complete(&fsel, None, ok_c)?);
    assert!(!g.confirm_inverse_complete(&fsel, None, ok_c)? && g.pending_inverse().is_none());
    let done = rev(&g, &fsel, &rev_a, &w);
    assert_eq!((done.outcome, done.needs_inverse), (Outcome::Revoked, None));

    let inc_b = qok(&g, &fsel, fsel.snapshot().incarnation, (&r2, &r3), &w)?;
    assert_eq!(act(&g, &fsel, &act_b, inc_b, &w), Outcome::Active);
    drop(g);

    // Conflicting singleton pending digest on reopen fails closed preserving original rows.
    let raw = raw_db(dir.path())?;
    ins_pending(&raw, [0xFE; 32], &w.service_invocation_id, pre)?;
    drop(raw);
    assert!(ReleaseGate::open(dir.path()).is_err());
    let raw = raw_db(dir.path())?;
    let active_q = "SELECT count(*) FROM release_activations WHERE status='active'";
    let pd_q = "SELECT activation_digest FROM release_pending_inverse WHERE singleton=1";
    let pd: [u8; 32] = raw.query_row(pd_q, [], |r| r.get(0))?;
    assert_eq!((cnt(&raw, active_q)?, pd), (1, [0xFE; 32]));
    Ok(())
}

#[derive(Clone)]
struct FixedClock(Arc<AtomicI64>);
impl Clock for FixedClock {
    fn now(&self) -> VmClockReading {
        VmClockReading {
            utc_ms: self.0.load(Ordering::SeqCst),
            monotonic: Instant::now(),
        }
    }
}

fn req_a(
    vm_id: [u8; 16],
    claim_id: [u8; 16],
    tpl: [u8; 16],
    golden: (PairSlots, [ArtifactEvidence; 2]),
) -> InstalledCreateRequest {
    let request_id = RequestId {
        key: [1; 16],
        issued_at_ms: i64::try_from(NOW_UTC).unwrap(),
    };
    let disk = DiskClaim {
        staging: 128 << 20,
        images: 2 << 30,
        metadata: 64 << 20,
    };
    let cap = Capacity {
        free_bytes: 200 << 30,
        managed_bytes: 0,
    };
    let host = HostObservation {
        owner_idle: Some(true),
        logical_cpus: Some(16),
        available_ram: Some(48 << 30),
        capacity: Some(cap),
    };
    let resources = Resources {
        vcpus: 2,
        guest_ram: 2 << 30,
        overhead_ram: 256 << 20,
    };
    let writer = StorageWriterCustody {
        journal: [0x51; 32],
        boot_id: [0x52; 16],
        binding: [0x53; 32],
    };
    let storage_scope = StorageScopeCustody {
        id: claim_id,
        gid: 2001,
        anchor: [1; 16],
        baseline_objects: 8,
        baseline_bytes: 1024,
    };
    InstalledCreateRequest {
        vm_id,
        request_id,
        template_id: tpl,
        ttl_seconds: 3600,
        disk,
        host,
        resources,
        golden,
        writer,
        storage_scope,
    }
}

use crate::store::vm::installed_linux::InstalledScope;

type GoldenPair = (PairSlots, [ArtifactEvidence; 2]);

fn open_test_ctrl(
    dir: &Path,
) -> Result<(Arc<VmController<FixedClock>>, InstalledScope, GoldenPair)> {
    let fclk = FixedClock(Arc::new(AtomicI64::new(i64::try_from(NOW_UTC)?)));
    let ctrl = Arc::new(VmController::open(dir, VmPolicy::default(), fclk)?);
    let (tpl, ggen) = ([0x10; 16], [0x20; 16]);
    ctrl.installed_seed_template(tpl, ggen, "ubuntu-test", [0x33; 32])?;
    let input = EnrollmentInput {
        principal: PRINCIPAL,
        uid: UID,
        gid: GID,
        credential_incarnation: 1,
        template_id: tpl,
        golden_generation: ggen,
        binding_digest: [0x55; 32],
    };
    let scope = ctrl.installed_ensure_enrollment(&input)?;
    let golden = ctrl.installed_sealed_golden(&scope)?.expect("golden");
    Ok((ctrl, scope, golden))
}

#[test]
fn qualification_waits_for_held_public_commit() -> Result<()> {
    let (vm_dir, rel_dir) = (private_temp(), private_temp());
    let (k, pubkey) = kp(0x7B);
    let pre = [0xCC; 32];
    let w = wit(pubkey, pre, 0x71);
    let ((r2a, r3a), (r2b, r3b)) = (recs(&w, 0x81), recs(&w, 0x91));

    let sel = Arc::new(InstalledLinuxSelection::default());
    sel.bind_client(&UID.to_string())?;
    let gate = Arc::new(ReleaseGate::open(rel_dir.path())?);
    let inc_a = gate.commit_qualification(&sel, qcom(0, &r2a, &r3a), |_| smp(&w))?;
    let act_a = sign_rec(&k, &w, (&r2a, &r3a), 0xA1, None);
    let dig_a: [u8; 32] = Sha256::digest(act_a.payload()).into();
    assert_eq!(act(&gate, &sel, &act_a, inc_a, &w), Outcome::Active);
    let bind_a = sel.read().authenticate(Some((UID, GID)), PRINCIPAL)?;
    let (ctrl, scope, golden) = open_test_ctrl(vm_dir.path())?;
    let tpl = scope.template_id;

    // Forward order: pause real guarded VM tx for A AFTER guard acquisition & BEFORE SQLite commit.
    let (a_holds, rel_a) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let ((qa_tx, qa_rx), (qd_tx, qd_rx), (ad_tx, ad_rx)) =
        (mpsc::channel(), mpsc::channel(), mpsc::channel());
    let (vm_a, claim_a) = ([0xE1; 16], [0xF1; 16]);
    let (ca, ga, sa, sca, wa) = (
        ctrl.clone(),
        gate.clone(),
        sel.clone(),
        scope.clone(),
        w.clone(),
    );
    let (ba, bh, br, calls) = (
        bind_a.clone_for_dispatch(),
        a_holds.clone(),
        rel_a.clone(),
        Arc::new(AtomicBool::new(false)),
    );
    let t_a = thread::spawn(move || {
        let req = req_a(vm_a, claim_a, tpl, golden);
        let res = ca.installed_admit_create(&sca, &req, || {
            let g = ga
                .check_and_hold_live(&sa, &ba, Some(dig_a), |_| smp(&wa))
                .map_err(|_| Refusal::QualificationMissing)?;
            assert_eq!(
                (g.enrollment().primary_gid(), g.enrollment().principal()),
                (GID, PRINCIPAL)
            );
            if calls.swap(true, Ordering::SeqCst) {
                bh.wait();
                br.wait();
            }
            Ok(g)
        });
        let _ = ad_tx.send(res.map(|r| matches!(r, Ok(InstalledCreateAdmission::Fresh(_)))));
    });

    a_holds.wait();
    assert!(sel.try_lock_writer().is_err() && sel.snapshot().incarnation == inc_a);

    let (gq, sq, wq, r2q, r3q) = (
        gate.clone(),
        sel.clone(),
        w.clone(),
        r2b.clone(),
        r3b.clone(),
    );
    let t_q = thread::spawn(move || {
        let _ = qa_tx.send(());
        let ok = gq
            .commit_qualification(&sq, qcom(inc_a, &r2q, &r3q), |_| smp(&wq))
            .is_ok();
        let _ = qd_tx.send(ok);
    });

    qa_rx.recv_timeout(Duration::from_secs(5)).expect("arrived");
    assert!(qd_rx.recv_timeout(Duration::from_millis(80)).is_err());
    assert!(sel.try_lock_writer().is_err() && sel.snapshot().incarnation == inc_a);

    rel_a.wait();
    let t10 = Duration::from_secs(10);
    assert!(ad_rx.recv_timeout(t10).expect("watchdog A")?);
    assert!(!qd_rx.recv_timeout(t10).expect("watchdog Q"));
    t_a.join().expect("join A");
    t_q.join().expect("join Q");
    assert_eq!(ctrl.installed_get(&scope, vm_a)?.expect("vm_a").id, vm_a);

    // Finish A's inverse, permit B, verify stale A rolls back, then reverse order & health checks.
    let revoke_a = sign_rec(&k, &w, (&r2a, &r3a), 0xA2, Some(dig_a));
    assert_eq!(
        rev(&gate, &sel, &revoke_a, &w).outcome,
        Outcome::Unconfirmed
    );
    assert!(gate.confirm_inverse_complete(&sel, None, cfm(dig_a, pre, true, NOW_UTC + 50))?);
    let inc_b = qok(&gate, &sel, sel.snapshot().incarnation, (&r2b, &r3b), &w)?;
    assert_ne!(inc_b, inc_a);
    let act_b = sign_rec(&k, &w, (&r2b, &r3b), 0xA3, None);
    assert_eq!(act(&gate, &sel, &act_b, inc_b, &w), Outcome::Active);
    let vm_ctx = (&ctrl, &scope, vm_a);
    let ctx = (&r2b, &r3b, &act_b, &bind_a, dig_a, pre);
    verify_stale_reverse_and_health(&gate, &sel, &k, &w, vm_ctx, ctx)
}

type VmCtx<'a> = (
    &'a Arc<VmController<FixedClock>>,
    &'a InstalledScope,
    [u8; 16],
);
type RevCtx<'a> = (
    &'a ReceiptRecord,
    &'a ReceiptRecord,
    &'a SignedRecord,
    &'a super::IntakeBinding,
    [u8; 32],
    [u8; 32],
);

fn verify_stale_reverse_and_health(
    gate: &Arc<ReleaseGate>,
    sel: &Arc<InstalledLinuxSelection>,
    keypair: &Ed25519KeyPair,
    w: &LiveWitnesses,
    vm_ctx: VmCtx<'_>,
    ctx: RevCtx<'_>,
) -> Result<()> {
    let (ctrl, scope, vm_a) = vm_ctx;
    let (r2b, r3b, act_b, bind_a, dig_a, pre) = ctx;
    let stale = ctrl.installed_refusal(scope, 1, Some(vm_a), Refusal::Busy, || {
        gate.check_and_hold_live(sel, bind_a, Some(dig_a), |_| smp(w))
            .map_err(|_| Refusal::QualificationMissing)
    })?;
    assert_eq!(stale, Err(Refusal::QualificationMissing));
    let dig_b: [u8; 32] = Sha256::digest(act_b.payload()).into();
    let cancel_b = sign_rec(keypair, w, (r2b, r3b), 0xA4, Some(dig_b));
    let _ = rev(gate, sel, &cancel_b, w);
    assert!(gate.confirm_inverse_complete(sel, None, cfm(dig_b, pre, true, NOW_UTC + 60))?);
    let inc_c = sel.snapshot().incarnation;
    let (qi, qo) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let (rd_tx, rd_rx) = mpsc::channel();
    let (gc, sc, wc, bi, bo) = (gate.clone(), sel.clone(), w.clone(), qi.clone(), qo.clone());
    let (r2c, r3c) = (r2b.clone(), r3b.clone());
    let t_c = thread::spawn(move || {
        let qc = qcom(inc_c, &r2c, &r3c);
        let ok = gc
            .commit_qualification(&sc, qc, |_| {
                bi.wait();
                bo.wait();
                smp(&wc)
            })
            .is_ok();
        let _ = rd_tx.send(ok);
    });
    qi.wait();
    assert!(sel.try_lock_writer().is_err());
    qo.wait();
    let t10 = Duration::from_secs(10);
    assert!(rd_rx.recv_timeout(t10).expect("watchdog C"));
    t_c.join().expect("join C");
    let closed = gate.check_live(sel, bind_a, Some(dig_a), |_| smp(w));
    assert_eq!(closed, Err(ReleaseDenial::Closed));
    assert!(!gate.has_other_active(dig_a));
    let mut bad_w = w.clone();
    bad_w.custody_intact = false;
    assert_eq!(gate.observe_active_health(sel, |_| smp(&bad_w)), None);
    sel.clear_release();
    assert_eq!(gate.latch_unresolved_custody(sel, NOW_UTC + 70), None);
    gate.close_immediately();
    Ok(())
}

#[test]
fn post_commit_publication_failure_invalidates_receipts_and_startup_edge_cases() -> Result<()> {
    let dir = private_temp();
    let (_, pubkey) = kp(0x3D);
    let pre = [0xDD; 32];
    let w = wit(pubkey, pre, 0x3D);
    let (r2, r3) = recs(&w, 0x51);
    let sel = InstalledLinuxSelection::default();
    sel.bind_client(&UID.to_string())?;
    let gate = ReleaseGate::open(dir.path())?;

    let qc = qcom(0, &r2, &r3);
    let err = gate.commit_qualification_with_hook(&sel, qc, |_| smp(&w), |_| anyhow::bail!("fail"));
    assert!(err.is_err() && sel.snapshot().public_release.is_none());
    drop(gate);
    let raw = raw_db(dir.path())?;
    assert_eq!(cnt(&raw, "SELECT count(*) FROM release_receipts")?, 0);

    // Zero active + existing pending row on reopen STILL requires inverse.
    ins_pending(&raw, [0xAA; 32], &w.service_invocation_id, pre)?;
    drop(raw);
    let g = ReleaseGate::open(dir.path())?;
    let pend = g.pending_inverse().map(|p| (p.digest, p.preimage_digest));
    assert_eq!(pend, Some(([0xAA; 32], pre)));
    drop(g);

    // Multiple durable active rows on reopen MUST fail closed preserving original rows.
    let raw = raw_db(dir.path())?;
    raw.execute("DELETE FROM release_pending_inverse", [])?;
    let ins_a = "INSERT INTO release_activations(activation_digest,transaction_id,invocation_id,preimage_digest,enrollment_generation,status) VALUES(?1,?2,?3,?4,1,'active')";
    let inv = w.service_invocation_id.as_bytes().as_slice();
    for tag in [0x11u8, 0x22u8] {
        let (d, t) = ([tag; 32], [tag; 16]);
        raw.execute(
            ins_a,
            params![d.as_slice(), t.as_slice(), inv, pre.as_slice()],
        )?;
    }
    drop(raw);
    assert!(ReleaseGate::open(dir.path()).is_err());
    let raw = raw_db(dir.path())?;
    let q = "SELECT count(*) FROM release_activations WHERE status='active'";
    assert_eq!(cnt(&raw, q)?, 2);
    Ok(())
}
