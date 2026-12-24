//! The storage probe's admission authority, one part at a time: a request that differs in one
//! part reserves nothing, charges nothing and never reaches a storage effect.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::{ArtifactEvidence, PairSlots, linux_installed::GoldenCatalog};

type Request<'a> = &'a mut QualificationRequest;
type EditScope = fn(&mut InstalledScope);
type EditGolden = fn(&mut [ArtifactEvidence; 2]);

/// The sealed golden as read back, with one artifact pin changed.
struct Edited<'a> {
    of: &'a dyn GoldenCatalog,
    edit: EditGolden,
}

impl GoldenCatalog for Edited<'_> {
    fn template(&self, scope: &InstalledScope) -> Result<Option<String>> {
        self.of.template(scope)
    }
    fn sealed(&self, scope: &InstalledScope) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
        Ok(self.of.sealed(scope)?.map(|(slots, mut sealed)| {
            (self.edit)(&mut sealed);
            (slots, sealed)
        }))
    }
}

/// One admission over a fresh store. `reads` is the number of helper effects it may cost.
fn admit(
    name: &str,
    reads: usize,
    scope: impl FnOnce(&mut InstalledScope),
    golden: EditGolden,
    prepare: impl FnOnce(&mut ProbeManager),
    change: impl FnOnce(&Arc<ReleaseGate>, &Arc<InstalledLinuxSelection>, Request<'_>),
) -> Result<()> {
    let setup = Setup::open()?;
    let fixture = Fixture::new();
    let store = setup.ctrl.share_native_store();
    let mut manager = probe_manager(&fixture);
    prepare(&mut manager);
    let charge = store.read_only(|db| crate::store::vm::disk_bytes(db))?;
    let catalog = Edited {
        of: &setup.ctrl,
        edit: golden,
    };
    let golden = CatalogBinding::read_back(&catalog, &setup.scope, "ubuntu-test")?;
    let mut installed = setup.scope.clone();
    scope(&mut installed);
    let request = (golden, probe_request(PREPARATION));
    let probed = live_probe_with(&fixture, &manager, &store, &installed, request, change);
    let admitted = reads == 9;
    assert_eq!(probed.is_ok(), admitted, "{name}: {:?}", probed.err());
    assert_eq!(manager.media.lock().unwrap().effects.len(), reads, "{name}");
    assert_eq!(manager.sweeps.borrow().is_empty(), !admitted, "{name}");
    store.read_only(|db| {
        let count = |sql| crate::store::vm::count(db, sql, []);
        assert_eq!(
            count("SELECT count(*) FROM linux_test_qualification_v1")?,
            i64::from(admitted),
            "{name}"
        );
        assert_eq!(crate::store::vm::disk_bytes(db)?, charge, "{name}");
        Ok(())
    })
}

/// A run whose own deadline passed after it was reserved, on one clock.
fn expired(selection: &Arc<InstalledLinuxSelection>, request: Request<'_>, utc: bool) {
    let root = private_temp();
    let gate = Arc::new(ReleaseGate::open(root.path()).unwrap());
    let clock = PairedClock::open(Box::new(KernelClock)).unwrap();
    let mut early = clock.sample().unwrap().release();
    let now = early;
    early.utc_ms -= 2_000;
    early.monotonic_ms -= 2_000;
    let after = |now: u64, passed: bool| {
        i64::try_from(if passed { now - 1_000 } else { now + 20_000 }).unwrap()
    };
    let pin = request.run.pin().unwrap();
    let preparation = Preparation {
        invocation_id: pin.invocation,
        boot_id: pin.boot,
        deadline_utc_ms: after(now.utc_ms, utc),
        deadline_monotonic_ms: after(now.monotonic_ms, !utc),
        ..probe_request(PREPARATION)
    };
    let intake = selection.read().authenticate(None, "").unwrap();
    request.run = gate
        .reserve_preparation(
            selection,
            preparation,
            [66; 32],
            intake.incarnation(),
            early,
        )
        .unwrap();
}

#[test]
fn a_probe_that_differs_in_one_part_of_its_authority_reserves_nothing() -> Result<()> {
    type Change = fn(&Arc<ReleaseGate>, &Arc<InstalledLinuxSelection>, Request<'_>);
    // Refused before the storage helper reads anything, except where a read is counted.
    let requests: [(&str, usize, Change); 9] = [
        ("unchanged", 9, |_, _, _| {}),
        ("ended lifetime", 0, |_, _, request| {
            drop(request.run.lifetime());
        }),
        ("replaced selection", 0, |_, selection, _| {
            selection.replace(None).unwrap();
        }),
        ("closed selection", 0, |_, selection, _| selection.close()),
        ("UTC deadline", 0, |_, selection, request| {
            expired(selection, request, true);
        }),
        ("monotonic deadline", 0, |_, selection, request| {
            expired(selection, request, false);
        }),
        ("active owner", 0, |_, _, request| {
            request.host.owner_idle = Some(false);
        }),
        ("disk capacity", 1, |_, _, request| {
            request.host.capacity = Some(Capacity {
                free_bytes: 0,
                managed_bytes: 0,
            });
        }),
        ("recipe digest", 1, |_, _, request| {
            request.recipe = [0x34; 32]
        }),
    ];
    for (name, reads, change) in requests {
        admit(name, reads, |_| {}, |_| {}, |_| {}, change)?;
    }
    let scopes: [(&str, usize, EditScope); 3] = [
        ("template", 1, |scope| scope.template_id = [0x11; 16]),
        ("golden generation", 1, |scope| {
            scope.golden_generation = [0x21; 16];
        }),
        ("probe group", 0, |scope| scope.gid = assignment().scope.gid),
    ];
    for (name, reads, change) in scopes {
        admit(name, reads, change, |_| {}, |_| {}, |_, _, _| {})?;
    }
    let goldens: [(&str, EditGolden); 4] = [
        ("disk digest", |[disk, _]| disk.pin.sha256[0] ^= 1),
        ("disk identity", |[disk, _]| disk.identity.file[0] ^= 1),
        ("vars digest", |[_, vars]| vars.pin.sha256[0] ^= 1),
        ("vars size", |[_, vars]| vars.pin.size += 1),
    ];
    for (name, change) in goldens {
        admit(name, 1, |_| {}, change, |_| {}, |_, _, _| {})?;
    }
    Ok(())
}

#[test]
fn authority_withdrawn_during_the_admission_read_reserves_nothing() -> Result<()> {
    let selected = Arc::new(OnceLock::<Arc<InstalledLinuxSelection>>::new());
    let seen = selected.clone();
    admit(
        "withdrawn during the read",
        1,
        |_| {},
        |_| {},
        |manager| {
            manager.hooks.on_admission = Some(Arc::new(move || {
                seen.get().unwrap().replace(None).unwrap();
            }));
        },
        |_, selection, _| {
            let _ = selected.set(selection.clone());
        },
    )
}
