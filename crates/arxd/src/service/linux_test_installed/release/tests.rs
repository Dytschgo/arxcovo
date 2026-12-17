#![forbid(unsafe_code)]

mod revoke_priority;

use super::{
    InverseConfirmation, LH02_SECCOMP_DIGEST, LiveWitnesses, QualificationCommit, ReceiptKey,
    ReceiptRecord, ReleaseDenial, ReleaseGate, RevokeResult, WitnessSample,
    selection_preimage_digest,
};
use crate::{
    service::{
        application::tests::private_temp,
        linux_test_installed::{InstalledLinuxSelection, SelectionSnapshot},
        linux_test_vm_enrollment::tests::{GID, PRINCIPAL, UID, active_for_peer},
        owner_cli::linux_test::{
            Bindings, ClockReading, NonzeroHex, Outcome, Purpose, ReleaseRecord, SignedRecord,
        },
    },
    vm::{InstalledCreateAdmission, Refusal, installed_linux_tests::Setup},
};
use anyhow::Result;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, mpsc},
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

#[test]
fn qualification_capability_expires_with_either_clock_and_cannot_reload_a_spend() -> Result<()> {
    use crate::service::linux_test_installed::release_store::Preparation;
    let dir = private_temp();
    let gate = Arc::new(ReleaseGate::open(dir.path())?);
    let selection = Arc::new(InstalledLinuxSelection::default());
    let inc = selection.snapshot().incarnation;
    let p = Preparation {
        nonce: [1; 32],
        transaction_id: [2; 16],
        deployment_id: [3; 16],
        release_digest: [4; 32],
        candidate_digest: [5; 32],
        invocation_id: [6; 16],
        boot_id: [7; 16],
        deadline_utc_ms: i64::try_from(EXP_UTC)?,
        deadline_monotonic_ms: i64::try_from(EXP_MONO)?,
    };
    let stage = [8; 32];
    let run = gate.reserve_preparation(&selection, p, stage, inc, clk())?;
    let live = run.lifetime();
    drop(run.hold(clk())?);
    assert!(
        gate.reserve_preparation(&selection, p, stage, inc, clk())
            .is_err()
    );
    assert!(run.check(p, [9; 32], clk()).is_err());
    for substituted in [
        Preparation {
            nonce: [10; 32],
            ..p
        },
        Preparation {
            transaction_id: [10; 16],
            ..p
        },
        Preparation {
            deployment_id: [10; 16],
            ..p
        },
        Preparation {
            release_digest: [10; 32],
            ..p
        },
        Preparation {
            candidate_digest: [10; 32],
            ..p
        },
        Preparation {
            invocation_id: [10; 16],
            ..p
        },
        Preparation {
            boot_id: [10; 16],
            ..p
        },
    ] {
        assert!(run.check(substituted, stage, clk()).is_err());
    }
    assert!(
        run.hold(ClockReading {
            utc_ms: EXP_UTC,
            ..clk()
        })
        .is_err()
    );
    assert!(
        run.hold(ClockReading {
            monotonic_ms: EXP_MONO,
            ..clk()
        })
        .is_err()
    );
    drop(live);
    assert!(run.hold(clk()).is_err());
    drop(run);
    drop(gate);
    let reopened = Arc::new(ReleaseGate::open(dir.path())?);
    assert!(
        reopened
            .reserve_preparation(&selection, p, stage, inc, clk())
            .is_err()
    );
    Ok(())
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
        observed_public: None,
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
        provenance: None,
    }
}
fn act(
    gate: &ReleaseGate,
    sel: &InstalledLinuxSelection,
    rec: &SignedRecord,
    inc: u64,
    wit: &LiveWitnesses,
) -> Outcome {
    gate.activate(
        sel,
        (rec, None),
        inc,
        |_| (wit.clone(), clk(), true),
        |_| Ok(()),
    )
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
    let qc = qcom(expected, rec_pair.0, rec_pair.1);
    gate.commit_qualification(sel, qc, |_| smp(w), |_| Ok(()))
}

#[test]
fn inverse_write_failure_reopens_pending_until_drain_and_readback() -> Result<()> {
    let dir = private_temp();
    let (k, pubkey) = kp(0x5A);
    let pre = selection_preimage_digest(None);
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

    // Failed drain, wrong restoration target, wrong readback, and completion-commit failure
    // all keep pending A intact.
    assert!(!g.confirm_inverse_complete(&fsel, None, &cfm(dig_a, pre, false, NOW_UTC + 10))?);
    let wrong_target = Some(Arc::new(active_for_peer(UID, GID)));
    assert!(!g.confirm_inverse_complete(
        &fsel,
        wrong_target,
        &cfm(dig_a, pre, true, NOW_UTC + 11)
    )?);
    let bad_p = cfm(dig_a, [0xBB; 32], true, NOW_UTC + 11);
    assert!(!g.confirm_inverse_complete(&fsel, None, &bad_p)?);
    let ok_c = cfm(dig_a, pre, true, NOW_UTC + 20);
    {
        let ldb = raw_db(dir.path())?;
        ldb.execute_batch("BEGIN IMMEDIATE;")?;
        assert!(g.confirm_inverse_complete(&fsel, None, &ok_c).is_err());
        ldb.execute_batch("ROLLBACK;")?;
        assert!(g.pending_inverse().is_some());
    }

    // Confirmed drain + readback clears EXACTLY ONCE, completes duplicate revoke, permits fresh B.
    assert!(g.confirm_inverse_complete(&fsel, None, &ok_c)?);
    assert!(!g.confirm_inverse_complete(&fsel, None, &ok_c)? && g.pending_inverse().is_none());
    let done = rev(&g, &fsel, &rev_a, &w);
    assert_eq!((done.outcome, done.needs_inverse), (Outcome::Revoked, None));

    let inc_b = qok(&g, &fsel, fsel.snapshot().incarnation, (&r2, &r3), &w)?;
    assert!(fsel.snapshot().enrollment.is_some() && inc_b != inc_r);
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

const CHILD_ENV: &str = "ARX_RELEASE_BOUNDED_CHILD";
const T5: Duration = Duration::from_secs(5);

/// Run `scenario` in a child test process so a lock-order bug cannot hang the suite: the
/// parent polls until a deadline, then kills and reaps the child.
fn bounded(name: &str, scenario: fn() -> Result<()>) -> Result<()> {
    if std::env::var_os(CHILD_ENV).is_some() {
        return scenario();
    }
    let filter = format!("service::linux_test_installed::release::tests::{name}");
    let mut child = Command::new(std::env::current_exe()?)
        .args([filter.as_str(), "--exact", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_mins(2);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            let mut out = String::new();
            child
                .stdout
                .take()
                .expect("piped")
                .read_to_string(&mut out)?;
            anyhow::ensure!(
                status.success() && out.contains("1 passed"),
                "{name}: {out}"
            );
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
    child.kill()?;
    child.wait()?;
    anyhow::bail!("{name} exceeded its deadline; child killed and reaped")
}

#[test]
fn qualification_waits_for_held_public_commit() -> Result<()> {
    bounded(
        "qualification_waits_for_held_public_commit",
        qualification_lock_order,
    )
}

fn qualification_lock_order() -> Result<()> {
    let (rel_dir, s) = (private_temp(), Setup::open()?);
    let (key, pubkey) = kp(0x7B);
    let pre = selection_preimage_digest(None);
    let wits = wit(pubkey, pre, 0x71);
    let ((r2a, r3a), (r2b, r3b)) = (recs(&wits, 0x81), recs(&wits, 0x91));
    let sel = InstalledLinuxSelection::default();
    sel.bind_client(&UID.to_string())?;
    let gate = ReleaseGate::open(rel_dir.path())?;
    let inc_a = qok(&gate, &sel, 0, (&r2a, &r3a), &wits)?;
    let act_a = sign_rec(&key, &wits, (&r2a, &r3a), 0xA1, None);
    let dig_a: [u8; 32] = Sha256::digest(act_a.payload()).into();
    assert_eq!(act(&gate, &sel, &act_a, inc_a, &wits), Outcome::Active);
    let bind_a = sel.read().authenticate(Some((UID, GID)), PRINCIPAL)?;
    let hold_a = || {
        gate.check_and_hold_live(&sel, &bind_a, Some(dig_a), |_| smp(&wits))
            .map_err(|_| Refusal::QualificationMissing)
    };
    let (arrive_tx, arrive_rx) = mpsc::channel();
    *gate.lock_arrivals.lock().expect("hook") = Some(arrive_tx);
    let vm_a = [0xE1; 16];

    // Forward: A's guarded VM tx holds gate + writer before its commit; Q arrives at the
    // shared lock boundary, waits, and is refused once A's release commit becomes durable.
    let ((held_tx, held_rx), (go_tx, go_rx)) = (mpsc::channel(), mpsc::channel::<()>());
    thread::scope(|scope| -> Result<()> {
        let (s, hold_a) = (&s, &hold_a);
        let admit = scope.spawn(move || {
            let ((req, storage), calls) = (s.new_req(vm_a, [0xF1; 16], 1, 2001), Cell::new(false));
            let res = s
                .ctrl
                .installed_admit_create(&s.scope, &req, &storage, |_| {
                    let guard = hold_a()?;
                    assert_eq!(guard.enrollment().principal(), PRINCIPAL);
                    if calls.replace(true) {
                        let _ = held_tx.send(());
                        let _ = go_rx.recv_timeout(Duration::from_secs(10));
                    }
                    Ok(guard)
                });
            res.map(|r| matches!(r, Ok(InstalledCreateAdmission::Fresh(_))))
        });
        held_rx.recv_timeout(T5)?;
        assert!(sel.try_lock_writer().is_none() && sel.snapshot().incarnation == inc_a);
        let qc = qcom(inc_a, &r2b, &r3b);
        let qual = scope.spawn(|| gate.commit_qualification(&sel, qc, |_| smp(&wits), |_| Ok(())));
        arrive_rx.recv_timeout(T5)?;
        thread::sleep(Duration::from_millis(80));
        assert!(!qual.is_finished() && sel.snapshot().incarnation == inc_a);
        go_tx.send(())?;
        assert!(admit.join().expect("join A")?);
        assert!(qual.join().expect("join Q").is_err());
        Ok(())
    })?;
    let created = s.ctrl.installed_get(&s.scope, vm_a)?.expect("vm_a");
    assert_eq!(created.id, vm_a);

    // Finish A's inverse, qualify + activate B; the stale A binding is refused afterwards.
    let revoke_a = sign_rec(&key, &wits, (&r2a, &r3a), 0xA2, Some(dig_a));
    let revoked = rev(&gate, &sel, &revoke_a, &wits);
    assert_eq!(revoked.outcome, Outcome::Unconfirmed);
    assert!(gate.confirm_inverse_complete(&sel, None, &cfm(dig_a, pre, true, NOW_UTC + 50))?);
    let inc_b = qok(&gate, &sel, sel.snapshot().incarnation, (&r2b, &r3b), &wits)?;
    let act_b = sign_rec(&key, &wits, (&r2b, &r3b), 0xA3, None);
    let dig_b: [u8; 32] = Sha256::digest(act_b.payload()).into();
    assert_eq!(act(&gate, &sel, &act_b, inc_b, &wits), Outcome::Active);
    let stale = s
        .ctrl
        .installed_refusal(&s.scope, 1, Some(vm_a), Refusal::Busy, |_| hold_a());
    assert_eq!(stale?, Err(Refusal::QualificationMissing));
    let cancel_b = sign_rec(&key, &wits, (&r2b, &r3b), 0xA4, Some(dig_b));
    let _ = rev(&gate, &sel, &cancel_b, &wits);
    assert!(gate.confirm_inverse_complete(&sel, None, &cfm(dig_b, pre, true, NOW_UTC + 60))?);
    reverse_lock_order(
        &s,
        (&gate, &sel),
        &wits,
        (&r2b, &r3b),
        (&bind_a, dig_a, vm_a),
    )
}

/// Reverse: Q pauses inside its sample holding gate + writer; A's guarded tx arrives at the
/// gate, waits without deadlock, and is refused after Q publishes.
fn reverse_lock_order(
    s: &Setup,
    (gate, sel): (&ReleaseGate, &InstalledLinuxSelection),
    wits: &LiveWitnesses,
    (r2, r3): (&ReceiptRecord, &ReceiptRecord),
    (bind_a, dig_a, vm_a): (&super::IntakeBinding, [u8; 32], [u8; 16]),
) -> Result<()> {
    let hold_a = || {
        gate.check_and_hold_live(sel, bind_a, Some(dig_a), |_| smp(wits))
            .map_err(|_| Refusal::QualificationMissing)
    };
    let inc_c = sel.snapshot().incarnation;
    let ((in_tx, in_rx), (out_tx, out_rx)) = (mpsc::channel(), mpsc::channel::<()>());
    let (a_tx, a_rx) = mpsc::channel();
    thread::scope(|scope| -> Result<()> {
        let paused = move |_: &SelectionSnapshot| {
            let _ = in_tx.send(());
            let _ = out_rx.recv_timeout(Duration::from_secs(10));
            smp(wits)
        };
        let qc = qcom(inc_c, r2, r3);
        let qual = scope.spawn(|| gate.commit_qualification(sel, qc, paused, |_| Ok(())));
        in_rx.recv_timeout(T5)?;
        assert!(sel.try_lock_writer().is_none());
        let admit = scope.spawn(|| {
            s.ctrl
                .installed_refusal(&s.scope, 2, Some(vm_a), Refusal::Busy, |_| {
                    let _ = a_tx.send(());
                    hold_a()
                })
        });
        a_rx.recv_timeout(T5)?;
        thread::sleep(Duration::from_millis(80));
        assert!(!admit.is_finished());
        out_tx.send(())?;
        assert!(qual.join().expect("join Q")? != inc_c);
        let refused = admit.join().expect("join A")?;
        assert_eq!(refused, Err(Refusal::QualificationMissing));
        Ok(())
    })?;
    let closed = gate.check_live(sel, bind_a, Some(dig_a), |_| smp(wits));
    assert!(closed == Err(ReleaseDenial::Closed) && !gate.has_other_active(dig_a));
    let mut bad_w = wits.clone();
    bad_w.custody_intact = false;
    assert_eq!(gate.observe_active_health(sel, |_| smp(&bad_w)), None);
    sel.clear_release();
    assert_eq!(gate.latch_unresolved_custody(sel, NOW_UTC + 70), None);
    gate.close_immediately();
    Ok(())
}

#[test]
fn qualification_publication_is_durably_fail_closed_and_always_turns_over() -> Result<()> {
    let dir = private_temp();
    let (_, pubkey) = kp(0x3D);
    let pre = selection_preimage_digest(None);
    let w = wit(pubkey, pre, 0x3D);
    let (r2, r3) = recs(&w, 0x51);
    let sel = InstalledLinuxSelection::default();
    sel.bind_client(&UID.to_string())?;
    let gate = ReleaseGate::open(dir.path())?;
    let receipts = |db: &Connection| cnt(db, "SELECT count(*) FROM release_receipts");

    // Post-commit publication failure with successful compensation leaves no receipts.
    let fail = |_| anyhow::bail!("fail");
    let err = gate.commit_qualification(&sel, qcom(0, &r2, &r3), |_| smp(&w), fail);
    assert!(err.is_err() && sel.snapshot().public_release.is_none());
    assert_eq!(receipts(&raw_db(dir.path())?)?, 0);

    // Failed compensation keeps `publishing` receipts durable; reopen discards them.
    let blk = raw_db(dir.path())?;
    let inc = sel.snapshot().incarnation;
    let lock = |_| {
        blk.execute_batch("BEGIN IMMEDIATE;")?;
        anyhow::bail!("fail")
    };
    assert!(
        gate.commit_qualification(&sel, qcom(inc, &r2, &r3), |_| smp(&w), lock)
            .is_err()
    );
    assert_eq!(receipts(&blk)?, 2);
    blk.execute_batch("ROLLBACK;")?;
    drop(gate);
    let gate = ReleaseGate::open(dir.path())?;
    let pending = "SELECT count(*) FROM release_qualification";
    assert_eq!((receipts(&blk)?, cnt(&blk, pending)?), (0, 0));
    let (k, _) = kp(0x3D);
    let act_x = sign_rec(&k, &w, (&r2, &r3), 0x5A, None);
    let inc = sel.snapshot().incarnation;
    assert_eq!(act(&gate, &sel, &act_x, inc, &w), Outcome::Refused);

    // A published qualification survives reopen; re-qualifying without a candidate keeps the
    // enrollment but turns the incarnation over, revoking every earlier binding.
    let inc = qok(&gate, &sel, inc, (&r2, &r3), &w)?;
    drop(gate);
    let gate = ReleaseGate::open(dir.path())?;
    assert_eq!(receipts(&blk)?, 2);
    let (before, bound) = (
        sel.snapshot(),
        sel.read().authenticate(Some((UID, GID)), PRINCIPAL)?,
    );
    let again = QualificationCommit {
        candidate: None,
        ..qcom(inc, &r2, &r3)
    };
    let next = gate.commit_qualification(&sel, again, |_| smp(&w), |_| Ok(()))?;
    let (after, enr) = (sel.snapshot(), before.enrollment.expect("enrollment"));
    assert!(next != inc && !sel.read().matches(&bound));
    assert!(Arc::ptr_eq(&enr, after.enrollment.as_ref().expect("same")));
    drop(gate);

    // A pending-only inverse (no historical activation) cannot complete and survives reopen.
    ins_pending(&blk, [0xAA; 32], &w.service_invocation_id, pre)?;
    for _ in 0..2 {
        let g = ReleaseGate::open(dir.path())?;
        let pend = g.pending_inverse().map(|p| (p.digest, p.preimage_digest));
        assert_eq!(pend, Some(([0xAA; 32], pre)));
        assert!(!g.confirm_inverse_complete(&sel, None, &cfm([0xAA; 32], pre, true, NOW_UTC))?);
    }

    // Multiple durable active rows on reopen MUST fail closed preserving original rows.
    blk.execute("DELETE FROM release_pending_inverse", [])?;
    let ins_a = "INSERT INTO release_activations(activation_digest,transaction_id,invocation_id,preimage_digest,enrollment_generation,status) VALUES(?1,?2,?3,?4,1,'active')";
    let inv = w.service_invocation_id.as_bytes().as_slice();
    for tag in [0x11u8, 0x22u8] {
        let (d, t) = ([tag; 32], [tag; 16]);
        blk.execute(
            ins_a,
            params![d.as_slice(), t.as_slice(), inv, pre.as_slice()],
        )?;
    }
    assert!(ReleaseGate::open(dir.path()).is_err());
    let q = "SELECT count(*) FROM release_activations WHERE status='active'";
    assert_eq!(cnt(&blk, q)?, 2);
    Ok(())
}

/// F-3a R2 handoff 2: the live gate spends activation and revoke nonces only in the v2
/// one-use table, and a pre-migration nonce carried in as `legacy` stays spent.
#[test]
fn live_nonces_share_the_v2_one_use_table_with_legacy_uses() -> Result<()> {
    let dir = private_temp();
    let (k, pubkey) = kp(0x5B);
    let pre = selection_preimage_digest(None);
    let w = wit(pubkey, pre, 0x32);
    let (r2, r3) = recs(&w, 0x45);
    drop(ReleaseGate::open(dir.path())?);
    // Simulate a pre-migration store holding a historic nonce 0x70.
    let raw = raw_db(dir.path())?;
    raw.execute(
        "INSERT INTO release_nonces VALUES(?1,?2,1)",
        params![[0x70u8; 32].as_slice(), [0x11u8; 16].as_slice()],
    )?;
    raw.execute_batch("DELETE FROM release_nonce_use_v2; PRAGMA user_version=1;")?;
    drop(raw);
    let sel = InstalledLinuxSelection::default();
    sel.bind_client(&UID.to_string())?;
    let gate = ReleaseGate::open(dir.path())?;
    let inc = qok(&gate, &sel, 0, (&r2, &r3), &w)?;
    let legacy = sign_rec(&k, &w, (&r2, &r3), 0x70, None);
    assert_eq!(act(&gate, &sel, &legacy, inc, &w), Outcome::Refused);
    let fresh = sign_rec(&k, &w, (&r2, &r3), 0x71, None);
    let dig: [u8; 32] = Sha256::digest(fresh.payload()).into();
    assert_eq!(act(&gate, &sel, &fresh, inc, &w), Outcome::Active);
    let raw = raw_db(dir.path())?;
    let uses = "SELECT purpose FROM release_nonce_use_v2 ORDER BY purpose";
    let mut stmt = raw.prepare(uses)?;
    let purposes: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(purposes, ["activate", "legacy"]);
    assert_eq!(
        cnt(&raw, "SELECT count(*) FROM release_nonces")?,
        1,
        "no legacy write"
    );
    // A revoke reusing the activation's nonce refuses and leaves the release active.
    let reuse = sign_rec(&k, &w, (&r2, &r3), 0x71, Some(dig));
    assert_eq!(rev(&gate, &sel, &reuse, &w).outcome, Outcome::Refused);
    let revoke = sign_rec(&k, &w, (&r2, &r3), 0x72, Some(dig));
    let first = rev(&gate, &sel, &revoke, &w);
    assert_eq!(first.needs_inverse.map(|p| p.digest), Some(dig));
    // The same signed revoke again is the same terminal transaction, not a refusal.
    let again = rev(&gate, &sel, &revoke, &w);
    assert_eq!(
        (again.outcome, again.needs_inverse.map(|p| p.digest)),
        (Outcome::Unconfirmed, Some(dig))
    );
    let revokes = "SELECT count(*) FROM release_nonce_use_v2 WHERE purpose='revoke'";
    assert_eq!(cnt(&raw, revokes)?, 1);
    Ok(())
}

/// Pairs the v1 receipts under a reserved v2 preparation for the witnesses' transaction, so the
/// next activation is tracked (journaled intent, phase and public preimage).
fn track(dir: &Path, r2: &ReceiptRecord, r3: &ReceiptRecord) -> Result<Connection> {
    use super::super::{inverse::tests::provenance, release_store};
    let raw = raw_db(dir)?;
    let mut p = provenance(0x11);
    p.lh02.id = *r2.receipt_id.as_bytes();
    p.lh03.id = *r3.receipt_id.as_bytes();
    release_store::reserve_and_record(&raw, &p, 1_000, 500)?;
    Ok(raw)
}

/// `(PRAGMA data_version, every row of every table)` read on `db`: a commit by any other
/// connection changes the first, any content change the second.
fn db_snapshot(db: &Connection) -> Result<(i64, Vec<String>)> {
    let version = cnt(db, "PRAGMA data_version")?;
    let mut tables =
        db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?;
    let tables: Vec<String> = tables
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut rows = Vec::new();
    for table in tables {
        let mut stmt = db.prepare(&format!("SELECT * FROM \"{table}\""))?;
        let width = stmt.column_count();
        let mut query = stmt.query([])?;
        while let Some(row) = query.next()? {
            let cells = (0..width)
                .map(|i| row.get_ref(i).map(|v| format!("{v:?}")))
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.push(format!("{table}:{}", cells.join("|")));
        }
    }
    rows.sort();
    Ok((version, rows))
}

fn readback_wire(k: &Ed25519KeyPair, challenge: u8, utc: u64, mono: u64) -> String {
    use crate::service::owner_cli::linux_test::ReadbackRequest;
    let payload = format!(
        r#"{{"purpose":"readback","version":1,"challenge":"{}","expires_utc_ms":{utc},"expires_monotonic_ms":{mono}}}"#,
        hex::encode([challenge; 32])
    );
    let sig = k.sign(&ReadbackRequest::signing_bytes(payload.as_bytes()).expect("bytes"));
    format!(
        r#"{{"verb":"readback","payload":{payload},"signature":"{}"}}"#,
        hex::encode(sig.as_ref())
    )
}

/// P5: a durable `published` phase that cannot be written after a possible commit withdraws
/// the publication, latches the inverse (`inverse_pending`) and answers `unconfirmed`.
#[test]
fn failed_published_phase_write_starts_the_inverse_and_is_unconfirmed() -> Result<()> {
    use super::super::{inverse::tests::absent, release_store};
    let dir = private_temp();
    let (k, pubkey) = kp(0x5A);
    let w = wit(pubkey, selection_preimage_digest(None), 0x31);
    let (r2, r3) = recs(&w, 0x41);
    let sel = InstalledLinuxSelection::default();
    sel.bind_client(&UID.to_string())?;
    let gate = ReleaseGate::open(dir.path())?;
    let inc = qok(&gate, &sel, 0, (&r2, &r3), &w)?;
    let raw = track(dir.path(), &r2, &r3)?;
    raw.execute_batch(
        "CREATE TRIGGER fail_published BEFORE UPDATE OF phase ON release_activation_intent_v2
         WHEN NEW.phase='published' BEGIN SELECT RAISE(ABORT,'injected'); END;",
    )?;
    let rec = sign_rec(&k, &w, (&r2, &r3), 0x61, None);
    let dig: [u8; 32] = Sha256::digest(rec.payload()).into();
    let out = gate.activate(
        &sel,
        (&rec, Some(absent())),
        inc,
        |_| (w.clone(), clk(), true),
        |_| Ok(()),
    );
    assert_eq!(out, Outcome::Unconfirmed);
    assert_eq!(gate.pending_inverse().map(|p| p.digest), Some(dig));
    let phase = release_store::load_phase(&raw, dig)?;
    assert_eq!(phase, Some(release_store::Phase::InversePending));
    assert!(sel.snapshot().enrollment.is_some(), "selection untouched");
    assert_eq!(
        sel.snapshot().public_release,
        None,
        "the publication was withdrawn"
    );
    Ok(())
}

/// P7: the recovery owner's signed, challenge-bound readback answers the current transaction's
/// receipt ids, expiries, candidate and phase once; a wrong key, a stale or over-long window and
/// a replayed challenge refuse, and nothing is mutated.
#[test]
fn recovery_readback_is_signed_challenge_bound_single_use_and_read_only() -> Result<()> {
    use super::super::inverse::tests::absent;
    use crate::service::owner_cli::linux_test::{ReadbackPhase, ReadbackRequest};
    let dir = private_temp();
    let (k, pubkey) = kp(0x5A);
    let w = wit(pubkey, selection_preimage_digest(None), 0x31);
    let (r2, r3) = recs(&w, 0x41);
    let sel = InstalledLinuxSelection::default();
    sel.bind_client(&UID.to_string())?;
    let gate = ReleaseGate::open(dir.path())?;
    let req = |key: &Ed25519KeyPair, c: u8, ttl: u64| {
        ReadbackRequest::parse(readback_wire(key, c, NOW_UTC + ttl, NOW_MONO + ttl).as_bytes())
            .expect("readback envelope")
    };
    let none = gate.readback(&req(&k, 0xC0, 30_000), &w, clk())?;
    assert_eq!(
        (none.phase, none.transaction_id),
        (ReadbackPhase::None, w.transaction_id)
    );

    let inc = qok(&gate, &sel, 0, (&r2, &r3), &w)?;
    let raw = track(dir.path(), &r2, &r3)?;
    raw.execute("UPDATE release_qualification SET state='publishing'", [])?;
    let interrupted = gate.readback(&req(&k, 0xBF, 30_000), &w, clk())?;
    assert_eq!(interrupted.phase, ReadbackPhase::Reserved);
    assert_eq!(
        (interrupted.lh02_receipt_id, interrupted.lh03_receipt_id),
        (None, None)
    );
    raw.execute("UPDATE release_qualification SET state='published'", [])?;
    let before = db_snapshot(&raw)?;
    let request = req(&k, 0xC1, 30_000);
    let got = gate.readback(&request, &w, clk())?;
    assert_eq!(
        got.challenge,
        request.challenge(),
        "reply echoes the challenge"
    );
    assert_eq!(got.phase, ReadbackPhase::Qualified);
    assert_eq!(
        (got.lh02_receipt_id, got.lh03_receipt_id),
        (Some(r2.receipt_id), Some(r3.receipt_id))
    );
    assert_eq!(
        (got.receipts_expire_utc_ms, got.receipts_expire_monotonic_ms),
        (Some(2_000), Some(1_500))
    );
    assert_eq!(got.candidate_digest, Some(hx(4)));
    assert!(
        gate.readback(&request, &w, clk()).is_err(),
        "replayed challenge"
    );
    let (stranger, _) = kp(0x5B);
    assert!(
        gate.readback(&req(&stranger, 0xC2, 30_000), &w, clk())
            .is_err()
    );
    assert!(
        gate.readback(&req(&k, 0xC3, 0), &w, clk()).is_err(),
        "expiry at equality"
    );
    assert!(
        gate.readback(&req(&k, 0xC4, 60_001), &w, clk()).is_err(),
        "window too long"
    );
    assert_eq!(db_snapshot(&raw)?, before, "readback committed nothing");

    let rec = sign_rec(&k, &w, (&r2, &r3), 0x61, None);
    let dig: [u8; 32] = Sha256::digest(rec.payload()).into();
    let ok = gate.activate(
        &sel,
        (&rec, Some(absent())),
        inc,
        |_| (w.clone(), clk(), true),
        |_| Ok(()),
    );
    assert_eq!(ok, Outcome::Active);
    let live = gate.readback(&req(&k, 0xC5, 30_000), &w, clk())?;
    assert_eq!(
        (live.phase, live.activation_digest),
        (ReadbackPhase::Published, NonzeroHex::from_bytes(dig))
    );
    Ok(())
}

/// A qualified release gate for the R3-05A root signer's end-to-end test
/// (`stage/install/recovery/tests.rs`): the gate holds the committed LH-02/LH-03 pair and the
/// durable qualification is published, as after a live `qualify`. The recovery key is the
/// caller's, so only that signer's records and readback requests verify. Each step samples the
/// same live witnesses and clocks and the inactive (absent) public preimage.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod qualified {
    use super::{
        ClockReading, InstalledLinuxSelection, LiveWitnesses, NOW_MONO, NOW_UTC, Outcome,
        ReleaseGate, Result, RevokeResult, SignedRecord, UID, cfm, clk, private_temp, qok, recs,
        rev, selection_preimage_digest, track, wit,
    };
    use crate::service::{
        linux_test_installed::inverse::tests::absent,
        owner_cli::linux_test::{NonzeroHex, Readback, ReadbackRequest},
    };

    pub(crate) struct Qualified {
        gate: ReleaseGate,
        selection: InstalledLinuxSelection,
        incarnation: u64,
        pub(crate) witnesses: LiveWitnesses,
        /// The receipt ids qualification committed (LH-02, LH-03).
        pub(crate) receipts: (NonzeroHex<16>, NonzeroHex<16>),
        _dir: tempfile::TempDir,
    }

    /// The live clocks every step samples.
    pub(crate) const NOW: ClockReading = ClockReading {
        utc_ms: NOW_UTC,
        monotonic_ms: NOW_MONO,
    };

    pub(crate) fn qualified(recovery_public_key: [u8; 32]) -> Result<Qualified> {
        let dir = private_temp();
        let witnesses = wit(recovery_public_key, selection_preimage_digest(None), 0x31);
        let (lh02, lh03) = recs(&witnesses, 0x41);
        let selection = InstalledLinuxSelection::default();
        selection.bind_client(&UID.to_string())?;
        let gate = ReleaseGate::open(dir.path())?;
        let incarnation = qok(&gate, &selection, 0, (&lh02, &lh03), &witnesses)?;
        let raw = track(dir.path(), &lh02, &lh03)?;
        raw.execute("UPDATE release_qualification SET state='published'", [])?;
        Ok(Qualified {
            gate,
            selection,
            incarnation,
            witnesses,
            receipts: (lh02.receipt_id, lh03.receipt_id),
            _dir: dir,
        })
    }

    impl Qualified {
        /// The service's answer to one verified `readback` request.
        pub(crate) fn readback(&self, request: &ReadbackRequest) -> Result<Readback> {
            self.gate.readback(request, &self.witnesses, clk())
        }

        /// The supervisor's `activate` step for one parsed signed record.
        pub(crate) fn activate(&self, record: &SignedRecord) -> Outcome {
            self.gate.activate(
                &self.selection,
                (record, Some(absent())),
                self.incarnation,
                |_| (self.witnesses.clone(), clk(), true),
                |_| Ok(()),
            )
        }

        /// The supervisor's `revoke` step for one parsed signed record.
        pub(crate) fn revoke(&self, record: &SignedRecord) -> RevokeResult {
            rev(&self.gate, &self.selection, record, &self.witnesses)
        }

        /// The supervisor's confirmed drain and closed restoration for a latched inverse.
        pub(crate) fn complete_inverse(&self, digest: [u8; 32]) -> Result<bool> {
            let pre = selection_preimage_digest(None);
            let confirmation = super::InverseConfirmation {
                observed_public: Some(absent()),
                ..cfm(digest, pre, true, clk().utc_ms + 20)
            };
            self.gate
                .confirm_inverse_complete(&self.selection, None, &confirmation)
        }

        /// The selection holds no public release.
        pub(crate) fn unpublished(&self) -> bool {
            self.selection.snapshot().public_release.is_none()
        }
    }
}
