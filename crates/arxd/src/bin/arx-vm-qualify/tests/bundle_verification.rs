//! Evidence bundle encoding, provenance, and verification.

use super::*;

/// A named mutation applied to a known-good value.
type Mutation<T> = (&'static str, fn(&mut T));

type Files = Vec<(FileKind, Vec<u8>)>;

fn sealed(class: Class) -> Complete<Fixture> {
    complete(class)
        .0
        .finish(&Script2::fixed(DONE))
        .expect("a complete fixture seals")
}

/// Rebuild a bundle from records: relink the chain, regroup the files and
/// recompute the manifest, as a forger with full write access would.
fn forge(mut records: Vec<Record>, origin: Origin) -> (Seal, Vec<(FileKind, Vec<u8>)>) {
    let binding = records[0].binding;
    let mut prior = [0; 32];
    for record in &mut records {
        record.origin = origin;
        record.prior = prior;
        prior = digest(&canonical(record).unwrap());
    }
    let files: Vec<(FileKind, Vec<u8>)> = FileKind::ALL
        .into_iter()
        .filter_map(|kind| {
            let group: Vec<&Record> = records.iter().filter(|r| r.stage.file() == kind).collect();
            (!group.is_empty()).then(|| (kind, canonical(&group).unwrap()))
        })
        .collect();
    (seal_for(binding, origin, &files), files)
}

fn seal_for(binding: Binding, origin: Origin, files: &[(FileKind, Vec<u8>)]) -> Seal {
    Seal {
        contract: CONTRACT,
        collector: COLLECTOR,
        origin,
        binding,
        finished_utc: T0.utc,
        manifest: files
            .iter()
            .map(|(file, bytes)| ManifestEntry {
                file: *file,
                length: bytes.len() as u64,
                sha256: digest(bytes),
            })
            .collect(),
    }
}

fn fresh(dependencies: &Dependencies) -> Fresh<'_> {
    Fresh {
        now: T0,
        boot_marker: [1; 32],
        dependencies,
    }
}

#[test]
fn a_complete_fixture_seals_and_passes_its_structural_self_check() {
    for class in [Class::Test, Class::StaticOrigin, Class::Docker] {
        let (trial, script) = complete(class);
        assert_eq!(trial.blocked_at(), None);
        assert_eq!(trial.records().len(), stages(class).len());
        assert_eq!(
            script.cleanups,
            [u16::try_from(stages(class).len() - 8).unwrap()]
        );
        let done = trial.finish(&Script2::fixed(DONE)).unwrap();
        let seal: Seal = decode(&done.seal).unwrap();
        assert_eq!(seal.origin, Origin::Fixture);
        for ((kind, bytes), entry) in done.files.iter().zip(&seal.manifest) {
            assert_eq!(
                (*kind, bytes.len() as u64, digest(bytes)),
                (entry.file, entry.length, entry.sha256)
            );
        }
        assert_eq!(check_bundle(&seal, &done.files, Origin::Fixture), Ok(()));
    }
}

#[test]
fn fixture_output_is_never_admissible_at_the_verifier() {
    let done = sealed(Class::Test);
    let dependencies = deps();
    let selection = Selection {
        seal_sha256: digest(&done.seal),
        scope: SCOPE,
    };
    assert_eq!(
        verify_native(&done.seal, &done.files, &selection, &fresh(&dependencies)),
        Err(RunError::Untrusted)
    );
}

#[test]
fn shared_reader_rejects_untrusted_seal_and_manifest_before_opening_rows() {
    let done = sealed(Class::Test);
    let dependencies = deps();
    let reading = |seal: &Seal, expected: RunError| {
        let bytes = canonical(seal).unwrap();
        let selected = Selection {
            seal_sha256: digest(&bytes),
            scope: SCOPE,
        };
        assert_eq!(
            read_native::<&[u8]>(
                bytes.as_slice(),
                bytes.len() as u64,
                |_| panic!("refused manifest opened an evidence row"),
                &selected,
                &fresh(&dependencies)
            ),
            Err(expected)
        );
    };

    let mut seal: Seal = decode(&done.seal).unwrap();
    reading(&seal, RunError::Untrusted);
    seal.origin = Origin::Native;
    seal.manifest[0].length = RECORD_LIMIT as u64 + 1;
    reading(&seal, RunError::Encoding);
    seal.manifest[0].length = 0;
    reading(&seal, RunError::Encoding);
    seal.manifest[0].length = done.files[0].1.len() as u64;
    seal.manifest[0].file = FileKind::RecipeDocker;
    reading(&seal, RunError::Encoding);
    seal.manifest[0].file = FileKind::Inputs;
    seal.manifest.push(seal.manifest[0].clone());
    reading(&seal, RunError::Incomplete);
}

#[test]
fn a_relabelled_native_forgery_fails_provenance_and_the_pinned_digest() {
    let (trial, _) = complete(Class::Test);
    let original = trial.finish(&Script2::fixed(DONE)).unwrap();
    let records: Vec<Record> = original
        .files
        .iter()
        .flat_map(|(_, bytes)| decode::<Vec<Record>>(bytes).unwrap())
        .collect();
    let mut ordered = records.clone();
    ordered.sort_by_key(|r| position(Class::Test, r.stage));
    let (seal, files) = forge(ordered, Origin::Native);
    let seal_bytes = canonical(&seal).unwrap();
    let dependencies = deps();
    // Against the independently pinned digest of the reviewed bundle.
    let pinned = Selection {
        seal_sha256: digest(&original.seal),
        scope: SCOPE,
    };
    assert_eq!(
        verify_native(&seal_bytes, &files, &pinned, &fresh(&dependencies)),
        Err(RunError::Untrusted)
    );
    // Even if the forger controls the selection, fixture-shaped effect
    // witnesses never validate under native origin.
    let forged = Selection {
        seal_sha256: digest(&seal_bytes),
        scope: SCOPE,
    };
    assert_eq!(
        verify_native(&seal_bytes, &files, &forged, &fresh(&dependencies)),
        Err(RunError::Incomplete)
    );
}

#[test]
fn strict_records_reject_duplicate_unknown_missing_and_noncanonical_fields() {
    let (trial, _) = complete(Class::Test);
    let record = trial.records()[1].clone();
    let encoded = canonical(&record).unwrap();
    assert_eq!(decode::<Record>(&encoded).unwrap(), record);
    let valid = String::from_utf8(encoded).unwrap();
    let contract = format!("\"contract\":{CONTRACT}");
    for changed in [
        valid.replacen(&contract, &format!("{contract},{contract}"), 1),
        valid.replacen(&contract, &format!(r#"{contract},"raw_path":"private""#), 1),
        valid.replacen("\"collector\":1,", "", 1),
        valid.replacen(
            "\"kind\":\"host\"",
            "\"kind\":\"host\",\"sid\":\"private\"",
            1,
        ),
        valid.replacen("{\"contract\"", "{ \"contract\"", 1),
        format!("{valid}\n"),
    ] {
        assert_ne!(changed, valid);
        assert_eq!(
            decode::<Record>(changed.as_bytes()),
            Err(RunError::Encoding),
            "{changed}"
        );
    }
    assert_eq!(
        decode::<Record>(&vec![b' '; RECORD_LIMIT + 1]),
        Err(RunError::Encoding)
    );
}

#[test]
fn every_bundle_tamper_fails_the_structural_check() {
    let done = sealed(Class::Test);
    let seal: Seal = decode(&done.seal).unwrap();
    assert_eq!(check_bundle(&seal, &done.files, Origin::Fixture), Ok(()));
    let records: Vec<Record> = {
        let mut all: Vec<Record> = done
            .files
            .iter()
            .flat_map(|(_, bytes)| decode::<Vec<Record>>(bytes).unwrap())
            .collect();
        all.sort_by_key(|r| position(Class::Test, r.stage));
        all
    };
    let rebuilt =
        |files: Vec<(FileKind, Vec<u8>)>| (seal_for(seal.binding, Origin::Fixture, &files), files);
    let mut cases: Vec<(&str, Seal, Files)> = Vec::new();

    let mut files = done.files.clone();
    files[0].1.push(b' ');
    cases.push(("byte changed without manifest", seal.clone(), files));
    let mut files = done.files.clone();
    files.push((FileKind::RecipeDocker, done.files[0].1.clone()));
    let (s, f) = rebuilt(files);
    cases.push(("surplus file", s, f));
    let mut files = done.files.clone();
    files.remove(3);
    let (s, f) = rebuilt(files);
    cases.push(("missing file", s, f));
    let mut files = done.files.clone();
    files[0].1 = vec![b' '; RECORD_LIMIT + 1];
    let (s, f) = rebuilt(files);
    cases.push(("oversize file", s, f));
    let mut files = done.files.clone();
    files.swap(1, 2);
    let (s, f) = rebuilt(files);
    cases.push(("manifest order", s, f));
    let mut s = seal.clone();
    s.manifest[2].length += 1;
    cases.push(("manifest length", s, done.files.clone()));
    let mut s = seal.clone();
    s.manifest[2].sha256[0] ^= 1;
    cases.push(("manifest hash", s, done.files.clone()));

    // A group whose records are reordered within one file, fully rehashed.
    let index = done
        .files
        .iter()
        .position(|(kind, _)| *kind == FileKind::CustodyJobCapacity)
        .unwrap();
    let mut group: Vec<Record> = decode(&done.files[index].1).unwrap();
    group.swap(0, 1);
    let mut files = done.files.clone();
    files[index].1 = canonical(&group).unwrap();
    let (s, f) = rebuilt(files);
    cases.push(("reordered group", s, f));
    // A duplicated stage inside a group.
    let mut group: Vec<Record> = decode(&done.files[index].1).unwrap();
    group.insert(1, group[0].clone());
    let mut files = done.files.clone();
    files[index].1 = canonical(&group).unwrap();
    let (s, f) = rebuilt(files);
    cases.push(("duplicate stage", s, f));
    // A noncanonical JSON spelling with a matching manifest entry.
    let mut files = done.files.clone();
    let spelled = String::from_utf8(files[1].1.clone())
        .unwrap()
        .replacen(':', ": ", 1);
    files[1].1 = spelled.into_bytes();
    let (s, f) = rebuilt(files);
    cases.push(("noncanonical spelling", s, f));
    // A broken prior link, everything else rehashed.
    let mut broken = records.clone();
    broken[4].prior[0] ^= 1;
    let mut files = Vec::new();
    for kind in FileKind::ALL {
        let group: Vec<&Record> = broken.iter().filter(|r| r.stage.file() == kind).collect();
        if !group.is_empty() {
            files.push((kind, canonical(&group).unwrap()));
        }
    }
    let (s, f) = rebuilt(files);
    cases.push(("broken prior", s, f));
    // A record moved to another scope, chain relinked.
    let mut swapped = records.clone();
    swapped[2].binding.scope = [2; 32];
    let (_, f) = forge(swapped, Origin::Fixture);
    cases.push((
        "swapped binding",
        seal_for(seal.binding, Origin::Fixture, &f),
        f,
    ));
    // A stub stage carrying another stage's witness.
    let mut stub = records.clone();
    stub[9].result = StageResult::Passed(Observation::FixtureEffect {
        stage: Stage::SuspendedChild,
    });
    let (s, f) = forge(stub, Origin::Fixture);
    cases.push(("stub stage", s, f));
    // Seal for another class.
    let mut s = seal.clone();
    s.binding.class = Class::Docker;
    cases.push(("class swapped", s, done.files.clone()));

    for (name, seal, files) in cases {
        assert!(
            check_bundle(&seal, &files, Origin::Fixture).is_err(),
            "{name}"
        );
    }
}

#[test]
fn the_verifier_checks_selection_scope_dependencies_and_time_independently() {
    let done = sealed(Class::Test);
    let records: Vec<Record> = {
        let mut all: Vec<Record> = done
            .files
            .iter()
            .flat_map(|(_, bytes)| decode::<Vec<Record>>(bytes).unwrap())
            .collect();
        all.sort_by_key(|r| position(Class::Test, r.stage));
        all
    };
    let (seal, files) = forge(records, Origin::Native);
    let bytes = canonical(&seal).unwrap();
    let dependencies = deps();
    let selection = Selection {
        seal_sha256: digest(&bytes),
        scope: SCOPE,
    };
    // Baseline: every pre-structural check passes, and the structural check
    // then refuses the fixture-shaped effect witnesses.
    assert_eq!(
        verify_native(&bytes, &files, &selection, &fresh(&dependencies)),
        Err(RunError::Incomplete)
    );
    let mut drifted = deps();
    drifted.host = Measured::Measured(HostDependency {
        windows_build: 26_100,
        windows_revision: 4_001,
        machine: [14; 16],
    });
    let mut unmeasured = deps();
    unmeasured.install_media = Measured::Unmeasured;
    let late = Instant2 {
        utc: T0.utc + MAX_VALIDITY,
        mono_ms: MAX_VALIDITY * 1000,
    };
    let rolled_back = Instant2 {
        utc: T0.utc + 10,
        mono_ms: 100_000,
    };
    let cases: Vec<(&str, Selection, Dependencies, Instant2, Hash)> = vec![
        (
            "other scope",
            Selection {
                scope: [2; 32],
                ..selection
            },
            deps(),
            T0,
            [1; 32],
        ),
        ("dependency drift", selection, drifted, T0, [1; 32]),
        ("unmeasured dependency", selection, unmeasured, T0, [1; 32]),
        (
            "expired at the exclusive boundary",
            selection,
            deps(),
            late,
            [1; 32],
        ),
        (
            "UTC behind monotonic",
            selection,
            deps(),
            rolled_back,
            [1; 32],
        ),
        ("other boot", selection, deps(), T0, [2; 32]),
    ];
    for (name, selection, dependencies, now, boot_marker) in cases {
        let fresh = Fresh {
            now,
            boot_marker,
            dependencies: &dependencies,
        };
        assert_eq!(
            verify_native(&bytes, &files, &selection, &fresh),
            Err(RunError::Untrusted),
            "{name}"
        );
    }
    let mut wrong_release = seal.clone();
    wrong_release.binding.release[0] ^= 1;
    let bytes = canonical(&wrong_release).unwrap();
    let selection = Selection {
        seal_sha256: digest(&bytes),
        scope: SCOPE,
    };
    assert_eq!(
        verify_native(&bytes, &files, &selection, &fresh(&dependencies)),
        Err(RunError::Untrusted)
    );
}

#[test]
fn every_dependency_participates_in_the_invalidation_key() {
    let base = deps();
    assert!(base.complete());
    let key = base.key(SCOPE);
    assert_ne!(base.key([2; 32]), key, "the key is scoped");
    let drifts: [Mutation<Dependencies>; 14] = [
        ("release", |d| d.release[0] ^= 1),
        ("artifact", |d| d.artifact = Measured::Measured([0; 32])),
        ("host build", |d| {
            d.host = Measured::Measured(HostDependency {
                windows_build: 26_200,
                windows_revision: 4_000,
                machine: [14; 16],
            });
        }),
        ("host revision", |d| {
            d.host = Measured::Measured(HostDependency {
                windows_build: 26_100,
                windows_revision: 4_001,
                machine: [14; 16],
            });
        }),
        ("host machine", |d| {
            d.host = Measured::Measured(HostDependency {
                windows_build: 26_100,
                windows_revision: 4_000,
                machine: [0; 16],
            });
        }),
        ("store", |d| {
            if let Measured::Measured(store) = &mut d.store {
                store.backing_file[0] ^= 1;
            }
        }),
        ("owner profile", |d| {
            d.owner_profile = Measured::Measured([0; 32]);
        }),
        ("distribution", |d| {
            d.distribution = Measured::Measured(DistributionDependency {
                receipt: [0; 32],
                manifest: stock_manifest(),
            });
        }),
        ("install media", |d| {
            d.install_media = Measured::Measured([0; 32]);
        }),
        ("recipes", |d| d.recipes = Measured::Measured([0; 32])),
        ("firmware", |d| d.firmware = Measured::Measured([0; 32])),
        ("guest protocol", |d| {
            d.guest_protocol = Measured::Measured(2);
        }),
        ("network topology", |d| {
            d.network_topology = Measured::Measured([0; 32]);
        }),
        ("policy", |d| d.policy.outer_floor_bytes += 1),
    ];
    for (name, drift) in drifts {
        let mut changed = deps();
        drift(&mut changed);
        assert_ne!(changed.key(SCOPE), key, "{name}");
        let binding = Binding {
            aggregate_backing_cap_bytes: AggregateBackingCap::M4,
            class: Class::Test,
            scope: SCOPE,
            release: release(),
            run: RUN,
            dependencies: key,
            boot: BootAnchor {
                marker: [1; 32],
                origin_mono_ms: 0,
            },
            issued_mono_ms: 0,
            issued_utc: T0.utc,
            expires_utc: T0.utc + MAX_VALIDITY,
        };
        assert!(!binding.live_at(T0.utc, changed.key(SCOPE)), "{name}");
    }
    assert_store_dependency_field_drifts(&base, key);
    // Any unmeasured dependency keeps the projection incomplete, including
    // an explicitly absent reviewed artifact.
    let mut native_like = deps();
    native_like.owner_profile = Measured::Unmeasured;
    native_like.network_topology = Measured::Unmeasured;
    assert!(!native_like.complete());
    assert_eq!(
        native_like.unmeasured(),
        ["owner_profile", "network_topology"]
    );
    let mut no_artifact = deps();
    no_artifact.artifact = Measured::Unmeasured;
    assert!(!no_artifact.complete());
    assert_eq!(no_artifact.unmeasured(), ["artifact"]);
}

fn assert_store_dependency_field_drifts(base: &Dependencies, key: [u8; 32]) {
    let mut store_fields = 0;
    let base_store = match &base.store {
        Measured::Measured(store) => store.clone(),
        Measured::Unmeasured => unreachable!(),
    };
    let store_drifts: [fn(&mut StoreDependency); 10] = [
        |s| s.trial_volume += 1,
        |s| s.trial_volume_root[0] ^= 1,
        |s| s.trial_volume_guid[0] ^= 1,
        |s| s.trial_root[0] ^= 1,
        |s| s.outer_volume += 1,
        |s| s.outer_volume_root[0] ^= 1,
        |s| s.outer_volume_guid[0] ^= 1,
        |s| s.backing_file[0] ^= 1,
        |s| s.vhd_virtual_bytes += 1,
        |s| s.inner_extent_bytes += 1,
    ];
    for drift in store_drifts {
        let mut store = base_store.clone();
        drift(&mut store);
        let mut changed = deps();
        changed.store = Measured::Measured(store);
        assert_ne!(changed.key(SCOPE), key);
        store_fields += 1;
    }
    assert_eq!(store_fields, 10);
}

#[test]
fn validity_is_seven_days_exclusive_and_clocks_must_agree() {
    let binding = Binding {
        aggregate_backing_cap_bytes: AggregateBackingCap::M4,
        class: Class::Test,
        scope: SCOPE,
        release: release(),
        run: RUN,
        dependencies: [4; 32],
        boot: BootAnchor {
            marker: [1; 32],
            origin_mono_ms: 0,
        },
        issued_mono_ms: 0,
        issued_utc: 100,
        expires_utc: 100 + MAX_VALIDITY,
    };
    assert!(binding.live_at(100, [4; 32]));
    assert!(binding.live_at(99 + MAX_VALIDITY, [4; 32]));
    assert!(!binding.live_at(100 + MAX_VALIDITY, [4; 32]));
    assert!(!binding.live_at(99, [4; 32]));
    assert!(!binding.live_at(101, [5; 32]));
    assert!(
        !Binding {
            expires_utc: 101 + MAX_VALIDITY,
            ..binding
        }
        .live_at(101, [4; 32])
    );
    assert!(
        !Binding {
            release: [0; 32],
            ..binding
        }
        .live_at(101, [4; 32])
    );
    assert!(
        !Binding {
            run: [0; 16],
            ..binding
        }
        .live_at(101, [4; 32])
    );
    assert!(
        !Binding {
            scope: [0; 32],
            ..binding
        }
        .live_at(101, [4; 32])
    );

    let start = Instant2 {
        utc: 1_000,
        mono_ms: 5_000,
    };
    assert!(clocks_agree(start, start));
    assert!(clocks_agree(
        start,
        Instant2 {
            utc: 1_010,
            mono_ms: 15_000 + CLOCK_SKEW_MS
        }
    ));
    assert!(!clocks_agree(
        start,
        Instant2 {
            utc: 1_010,
            mono_ms: 15_001 + CLOCK_SKEW_MS
        }
    ));
    assert!(!clocks_agree(
        start,
        Instant2 {
            utc: 999,
            mono_ms: 5_000
        }
    ));
    assert!(!clocks_agree(
        start,
        Instant2 {
            utc: 1_000,
            mono_ms: 4_999
        }
    ));
    assert!(!clocks_agree(
        start,
        Instant2 {
            utc: 1_100,
            mono_ms: 5_000
        }
    ));
}

#[test]
fn bounded_reads_check_the_declared_length_before_allocating() {
    assert_eq!(read_bounded(&b"{}"[..], 2), Ok(b"{}".to_vec()));
    assert_eq!(read_bounded(&b"{}"[..], 0), Err(RunError::Encoding));
    assert_eq!(
        read_bounded(&b"{}"[..], RECORD_LIMIT as u64 + 1),
        Err(RunError::Encoding)
    );
    assert_eq!(
        read_bounded(&b"{} "[..], 2),
        Err(RunError::Encoding),
        "surplus bytes"
    );
    assert_eq!(
        read_bounded(&b"{"[..], 2),
        Err(RunError::Encoding),
        "short read"
    );
    // An endless reader cannot drive allocation past the declared bound.
    assert_eq!(
        read_bounded(std::io::repeat(b' '), 64),
        Err(RunError::Encoding)
    );
}
