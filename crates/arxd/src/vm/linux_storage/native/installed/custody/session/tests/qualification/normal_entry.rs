//! The storage custody behind the installed listener: an authenticated qualify reaches the
//! production request queue, the V24 reservation and the writer wire, in that order.
#![forbid(unsafe_code)]

use super::super::super::super::{Bound, InstalledStorageCustody};
use super::*;
use crate::service::application::tests::local_intake::installed_vm::joined;
use std::{
    path::Path,
    sync::mpsc::{self, Receiver},
};

/// `[outstanding reserved, outstanding materialized, scopes, allocations, charge]`.
type Rows = [i64; 5];

#[derive(Default)]
struct Seen {
    base: Rows,
    store: Option<Arc<VmStore>>,
    /// Durable VM and release rows at each helper effect.
    at: Vec<(u8, Rows, (i64, i64))>,
    ended: Option<Receiver<Result<()>>>,
}

fn rows(store: &VmStore) -> Result<Rows> {
    store.read_only(|db| {
        let count = |sql| crate::store::vm::count(db, sql, []);
        Ok([
            count("SELECT count(*) FROM linux_test_qualification_v1 WHERE phase='reserved'")?,
            count("SELECT count(*) FROM linux_test_qualification_v1 WHERE phase='materialized'")?,
            count("SELECT count(*) FROM linux_test_scope_v1")?,
            count("SELECT count(*) FROM linux_test_allocation_v1")?,
            i64::try_from(crate::store::vm::disk_bytes(db)?.ok_or(UNCONFIRMED)?)?,
        ])
    })
}

/// `InstalledStorageCustody::bind_store` over the scripted writer manager: the same request
/// queue, custody loop and published writer, without a provisioned `Held`.
fn bound(dir: &Path, media: &Arc<Mutex<Media>>, seen: &Arc<Mutex<Seen>>) -> joined::BindStorage {
    let (dir, media, seen) = (dir.to_path_buf(), media.clone(), seen.clone());
    Box::new(move |store, scope, clock| {
        let (ready, startup) = mpsc::sync_channel(1);
        let (requests, queue) = mpsc::sync_channel(1);
        let (ended, end) = mpsc::channel();
        let writer = PublishedWriter::default();
        {
            let mut seen = seen.lock().unwrap();
            seen.base = rows(&store)?;
            seen.store = Some(store.clone());
            seen.ended = Some(end);
        }
        let (published, served) = (writer.clone(), store.clone());
        let (dir, media, seen) = (dir.clone(), media.clone(), seen.clone());
        thread::spawn(move || {
            let by = Instant::now() + STARTUP_TIMEOUT;
            let fixture = Fixture::new();
            let mut manager = probe_manager(&fixture);
            manager.media = media;
            manager.hooks.on_effect = Some(Arc::new({
                let store = served.clone();
                move |effect: &Effect| {
                    let at = (
                        effect.opcode(),
                        rows(&store).unwrap(),
                        joined::release_rows(&dir),
                    );
                    seen.lock().unwrap().at.push(at);
                }
            }));
            GuestLedger::open_private(&served).unwrap();
            let mut custody = Custody {
                probe: manager.assignment.scope,
                owner: manager.assignment.enrollment.owner,
                store: &served,
                enrollment: &fixture.enrollment,
                manager: &manager,
                slot: SessionSlot::default(),
                published: &published,
                installed: Some((&scope, &clock)),
            };
            let ran = custody.run(None, &ready, &queue, by);
            let retired = custody.slot.retire(|link| manager.drain(link, by));
            let _ = ended.send(ran.and(retired));
        });
        startup.recv_timeout(STARTUP_TIMEOUT)??;
        let bound = OnceLock::new();
        let _ = bound.set(Bound {
            writer,
            store,
            requests,
        });
        Ok(Arc::new(InstalledStorageCustody {
            grant_requests: std::sync::atomic::AtomicUsize::default(),
            pending: Mutex::new(None),
            bound,
            descriptors: std::sync::Weak::new(),
            endpoint: [0; 32],
        }))
    })
}

/// Drives one whole service session and returns what it left behind.
fn session(disconnect: Option<Disconnect>) -> Result<([String; 3], Seen, tempfile::TempDir)> {
    let dir = private_temp();
    let media = Arc::new(Mutex::new(Media {
        disconnect,
        ..Media::default()
    }));
    let seen = Arc::<Mutex<Seen>>::default();
    let bind = bound(dir.path(), &media, &seen);
    let boot = Fixture::new().enrollment.boot;
    let outcomes = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(joined::qualify_twice_then_activate(dir.path(), boot, bind));
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    Ok((outcomes.map(|o| o.token().to_owned()), seen, dir))
}

#[test]
fn an_authenticated_qualify_joins_the_storage_probe_to_both_receipts() -> Result<()> {
    let (outcomes, seen, dir) = session(None)?;
    // The replayed preparation refuses, and the first pair still activates.
    assert_eq!(outcomes, ["qualified", "refused", "active"]);
    let base = seen.base;
    assert_eq!(base[..4], [0; 4]);
    let held =
        |reserved, materialized, owned| [reserved, materialized, owned, owned, base[4] + 8192];
    for (index, (effect, rows, release)) in seen.at.iter().enumerate() {
        // The release journal holds the spent nonce, and no receipt, at every effect.
        assert_eq!(*release, (1, 0), "{effect:?}");
        let expected = match index {
            0 => base,
            1 => held(1, 0, 0),
            _ => held(0, 1, 1),
        };
        assert_eq!(*rows, expected, "effect {index}: {effect:?}");
    }
    let opcodes: Vec<_> = seen.at.iter().map(|(opcode, ..)| *opcode).collect();
    assert_eq!(opcodes, [4, 4, 1, 4, 2, 3, 4, 4, 5], "one probe only");
    assert_eq!(joined::release_rows(dir.path()), (1, 2));
    let store = seen.store.unwrap();
    assert_eq!(rows(&store)?[..2], [0, 0]);
    assert_eq!(rows(&store)?[4], base[4], "the charge is released");
    let private: (Vec<u8>, Vec<u8>) = store.read_only(|db| {
        Ok(db.query_row(
            "SELECT nonce, preparation FROM linux_test_qualification_v1
             WHERE phase='disposed' AND stage_digest=?1",
            [joined::STAGE],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    })?;
    assert_eq!(private, joined::spent(dir.path()), "one preparation");
    seen.ended.unwrap().recv_timeout(STARTUP_TIMEOUT)??;
    Ok(())
}

#[test]
fn a_helper_lost_during_the_joined_probe_leaves_no_receipt_and_keeps_the_charge() -> Result<()> {
    let (outcomes, seen, dir) = session(Some(Disconnect::Before(Effect::StageFlat)))?;
    assert_eq!(outcomes, ["refused", "refused", "refused"]);
    assert_eq!(joined::release_rows(dir.path()), (1, 0), "spent, unpaired");
    let last = seen.at.last().unwrap();
    assert_eq!(
        last.0,
        Effect::StageFlat.opcode(),
        "nothing follows the lost effect"
    );
    let kept = rows(&seen.store.unwrap())?;
    assert_eq!(kept, [0, 1, 1, 1, seen.base[4] + 8192]);
    // The custody retires the lost writer and stays up, without one, until the service ends.
    seen.ended.unwrap().recv_timeout(STARTUP_TIMEOUT)??;
    Ok(())
}
