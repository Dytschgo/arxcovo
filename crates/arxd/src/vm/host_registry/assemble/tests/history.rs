use super::*;

#[cfg(all(windows, target_arch = "x86_64"))]
use crate::vm::host_registry::import_layout;

/// Re-review blocker 5: two prepared layouts with different inventories
/// cannot both publish one epoch. The import checks the history under its
/// lock, immediately before it writes.
#[test]
fn imports_never_publish_one_epoch_twice() {
    let fixture = Fixture::new();
    let changed = fixture_dir();
    copy_tree(fixture.context.path(), changed.path());
    put(
        changed.path(),
        "dist/sw.js",
        b"const CACHE = 'calm-life-2';\n",
    );
    // Both are assembled against the same empty store with the same epoch.
    let first = assemble(&fixture.inputs(), &fixture.out("first")).unwrap();
    let second = assemble(&fixture.inputs_for(changed.path()), &fixture.out("second")).unwrap();
    let manifest =
        |name: &str, image: &Assembled| blob(&fixture.out(name), &image.manifest.to_string());
    let store = fixture.store.path();

    assert_eq!(admit_import(store, &manifest("first", &first)), Ok(()));
    record(store, &fixture.out("first"), first.manifest);
    assert_eq!(
        admit_import(store, &manifest("second", &second)),
        Err(StoreRefusal::History)
    );
    // Re-importing the enrolled image stays idempotent.
    assert_eq!(admit_import(store, &manifest("first", &first)), Ok(()));
    // A manifest with an invalid OCI shape is also refused.
    let foreign = br#"{"schemaVersion":2}"#;
    assert_eq!(admit_import(store, foreign), Err(StoreRefusal::History));

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let registry = fixture_dir();
        let import = |name: &str, image: &Assembled| {
            import_layout(
                registry.path(),
                &fixture.out(name),
                REPOSITORY,
                image.manifest,
            )
        };
        assert!(import("first", &first).is_ok());
        let stranded_stage = format!("blobs/sha256/.import-{}", "0".repeat(32));
        put(registry.path(), &stranded_stage, b"interrupted import");
        let before = tree(registry.path());
        assert_eq!(import("second", &second), Err(StoreRefusal::History));
        assert_eq!(tree(registry.path()), before);
        assert!(import("first", &first).is_ok());
    }
}

/// An absent membership tree has no history. Existing markers and their
/// manifests must be well formed and record a consistent history.
#[test]
fn missing_or_corrupt_history_fails_closed() {
    let fixture = Fixture::new();
    let store = fixture.store.path();
    let image = assemble(&fixture.inputs(), &fixture.out("first")).unwrap();
    record(store, &fixture.out("first"), image.manifest);
    let changed = fixture_dir();
    copy_tree(fixture.context.path(), changed.path());
    put(
        changed.path(),
        "dist/sw.js",
        b"const CACHE = 'calm-life-2';\n",
    );
    let stale = Inputs {
        epoch: EPOCH,
        ..fixture.inputs_for(changed.path())
    };

    // The shared blob alone has no membership and therefore no epoch.
    fs::remove_dir_all(store.join("repositories")).unwrap();
    let unmarked = inventory(changed.path(), store).unwrap();
    assert_eq!(unmarked.epoch, unmarked.newest_mtime);
    assert!(assemble(&stale, &fixture.out("unmarked")).is_ok());

    let marker = store.join(format!(
        "repositories/{REPOSITORY}/{}",
        image.manifest.hex()
    ));
    put(
        store,
        &format!("repositories/{REPOSITORY}/{}", image.manifest.hex()),
        b"x",
    );
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "non-empty marker"
    );
    fs::write(&marker, b"").unwrap();
    assert!(inventory(fixture.context.path(), store).is_ok());

    // A marker without a manifest and one naming malformed JSON both refuse.
    let other = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
    let other_digest = Digest::of(other);
    put(
        store,
        &format!("repositories/{REPOSITORY}/{}", other_digest.hex()),
        b"",
    );
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "marker without its manifest"
    );
    put(
        store,
        &format!("blobs/sha256/{}", other_digest.hex()),
        other,
    );
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "marker pointing to an invalid manifest"
    );
    fs::remove_file(store.join(format!("repositories/{REPOSITORY}/{}", other_digest.hex())))
        .unwrap();

    // A blob that claims a record but is no valid OCI image manifest.
    let claim = serde_json::to_vec(&json!({
        "mediaType": MANIFEST_MEDIA,
        "annotations": {
            INVENTORY_ANNOTATION: Digest::of(b"x").to_string(),
            CREATED_ANNOTATION: CREATED,
        },
    }))
    .unwrap();
    let claim_digest = Digest::of(&claim).hex();
    let claim_path = store.join("blobs/sha256").join(&claim_digest);
    let claim_marker = marker.with_file_name(&claim_digest);
    fs::write(&claim_path, &claim).unwrap();
    fs::write(&claim_marker, b"").unwrap();
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "malformed claim"
    );
    fs::remove_file(&claim_marker).unwrap();
    fs::remove_file(&claim_path).unwrap();

    // Two inventories recorded at one epoch are an inconsistent history.
    let vanished = fixture_dir().path().to_path_buf();
    let second = assemble(
        &Inputs {
            store: vanished,
            ..fixture.inputs_for(changed.path())
        },
        &fixture.out("conflict"),
    );
    assert_eq!(second, Err(AssembleRefusal::Store), "a store that vanished");
    let empty = fixture_dir();
    let conflicting = assemble(
        &Inputs {
            store: empty.path().to_path_buf(),
            ..fixture.inputs_for(changed.path())
        },
        &fixture.out("conflict"),
    )
    .unwrap();
    record(store, &fixture.out("conflict"), conflicting.manifest);
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::Store),
        "conflicting epochs"
    );
}

/// A different repository may publish the conflicting image, while only
/// the Calm Life membership determines its build epochs.
#[test]
fn another_repository_cannot_change_calm_life_history() {
    let fixture = Fixture::new();
    let store = fixture.store.path();
    let inputs = fixture.inputs();
    let changed = fixture_dir();
    copy_tree(fixture.context.path(), changed.path());
    put(
        changed.path(),
        "dist/sw.js",
        b"const CACHE = 'calm-life-2';\n",
    );
    let conflicting_inputs = fixture.inputs_for(changed.path());

    let first_path = fixture.out("first");
    let first = assemble(&inputs, &first_path).unwrap();
    let conflicting_path = fixture.out("conflicting");
    let conflicting = assemble(&conflicting_inputs, &conflicting_path).unwrap();
    assert_ne!(first.manifest, conflicting.manifest);

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        import_layout(store, &first_path, REPOSITORY, first.manifest).unwrap();
        import_layout(store, &conflicting_path, "other-app", conflicting.manifest).unwrap();
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        record(store, &first_path, first.manifest);
        let name = conflicting.manifest.hex();
        let bytes = blob(&conflicting_path, &conflicting.manifest.to_string());
        put(store, &format!("blobs/sha256/{name}"), &bytes);
        put(store, &format!("repositories/other-app/{name}"), b"");
    }
    let original = inventory(fixture.context.path(), store).unwrap();
    assert_eq!(original.epoch, EPOCH);
    let rebuilt = assemble(&inputs, &fixture.out("rebuilt")).unwrap();
    assert_eq!(rebuilt.manifest, first.manifest);

    let selected = inventory(changed.path(), store).unwrap();
    assert!(selected.epoch > EPOCH);
    let next_path = fixture.out("next");
    let next = assemble(
        &Inputs {
            epoch: selected.epoch,
            ..conflicting_inputs
        },
        &next_path,
    )
    .unwrap();
    assert_ne!(next.manifest, conflicting.manifest);
    assert_eq!(
        admit_import(store, &blob(&next_path, &next.manifest.to_string())),
        Ok(())
    );
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        import_layout(store, &next_path, REPOSITORY, next.manifest).unwrap();
        let held = HeldImages::hold(store).unwrap();
        assert!(held.manifest("other-app", conflicting.manifest).is_some());
        assert!(held.manifest(REPOSITORY, next.manifest).is_some());
    }
}

#[test]
fn a_pre_4b_marker_refuses_calm_life_and_can_be_reimported_add_only() {
    let fixture = Fixture::new();
    let store = fixture.store.path();
    let inputs = fixture.inputs();
    let fresh = fixture.out("fresh");
    let built = assemble(&inputs, &fresh).unwrap();
    let built_bytes = blob(&fresh, &built.manifest.to_string());
    let layout = fixture.out("legacy");
    copy_tree(&fresh, &layout);
    let mut manifest: Value = serde_json::from_slice(&built_bytes).unwrap();
    manifest.as_object_mut().unwrap().remove("annotations");
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let legacy = Digest::of(&bytes);
    put(&layout, &format!("blobs/sha256/{}", legacy.hex()), &bytes);
    let index = json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": MANIFEST_MEDIA,
            "digest": legacy.to_string(),
            "size": bytes.len(),
        }],
    });
    put(&layout, "index.json", &serde_json::to_vec(&index).unwrap());

    assert_eq!(
        admit_import(store, &bytes),
        Err(StoreRefusal::CalmLifeInventoryMissing)
    );
    #[cfg(all(windows, target_arch = "x86_64"))]
    assert_eq!(
        import_layout(store, &layout, REPOSITORY, legacy),
        Err(StoreRefusal::CalmLifeInventoryMissing)
    );
    assert!(tree(store).is_empty());

    // Seed the files PR 4a would have enrolled before the name was reserved.
    let plan = store::SourceImage::read(&layout, legacy).unwrap();
    for (digest, _) in plan.all_blobs() {
        put(
            store,
            &format!("blobs/sha256/{}", digest.hex()),
            &blob(&layout, &digest.to_string()),
        );
    }
    record(store, &layout, legacy);
    let before = tree(store);
    assert_eq!(
        inventory(fixture.context.path(), store),
        Err(AssembleRefusal::CalmLifeInventoryMissing)
    );
    let out = fixture.out("refused");
    assert_eq!(
        assemble(&inputs, &out),
        Err(AssembleRefusal::CalmLifeInventoryMissing)
    );
    assert!(!out.exists());
    assert_eq!(
        admit_import(store, &built_bytes),
        Err(StoreRefusal::CalmLifeInventoryMissing)
    );
    #[cfg(all(windows, target_arch = "x86_64"))]
    assert_eq!(
        import_layout(store, &fresh, REPOSITORY, built.manifest),
        Err(StoreRefusal::CalmLifeInventoryMissing)
    );
    assert_eq!(tree(store), before);

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        // A normal PR 4a import already created its persistent lock.
        put(store, "import.lock", b"");
        let mut expected = tree(store);
        let imported = import_layout(store, &layout, "legacy-app", legacy).unwrap();
        assert_eq!(imported.manifest, legacy);
        assert_eq!(imported.repository, "legacy-app");
        expected.push((format!("repositories/legacy-app/{}", legacy.hex()), vec![]));
        expected.sort();
        assert_eq!(
            tree(store),
            expected,
            "the alternate marker is the only added file"
        );
        let held = HeldImages::hold(store).unwrap();
        for repository in [REPOSITORY, "legacy-app"] {
            assert_eq!(
                held.manifest(repository, legacy).as_deref(),
                Some(bytes.as_slice())
            );
        }
    }
}
