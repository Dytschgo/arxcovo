//! Pure secret binding, release resolution, epoch reservation and capacity
//! tests. They build broker state in memory only: no store, Docker, tmpfs or
//! real secret is involved.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::super::{ProjectRecord, Revision, Staged};
use super::{
    Inner, MAX_SECRET_BINDINGS, OperationKind, OperationPhase, OperationRecord, OperationStage,
    OperationState, Project, RejectCode, SecretBinding, SecretFileWitness, State, binding_key,
    build_binding_from_op, ensure_secret_binding_capacity, reserve_secret_epoch,
    resolve_release_manifest, updated_committed_bindings_if_matching,
};
use crate::compose::manifest::{Limits, ProjectManifest, ServiceSpec};
use crate::compose::wire::Desired;

const PROJECT: &str = "calm-life";
const OTHER: &str = "bold-moon";
const SLOT: &str = "admin_password";
const INCOMING: &str = "new-proj/d-new/admin_password";

fn manifest(project: &str, slots: &[&str]) -> ProjectManifest {
    let secrets: Vec<String> = slots.iter().map(|slot| (*slot).to_owned()).collect();
    ProjectManifest {
        schema: 1,
        project_id: project.to_owned(),
        services: vec![ServiceSpec {
            name: "web".to_owned(),
            image: format!("registry.example.test/calm/web@sha256:{}", "a".repeat(64)),
            platform: "linux/amd64".to_owned(),
            uid: 1000,
            gid: 1000,
            http_port: None,
            health_path: None,
            read_only_rootfs: true,
            environment: Vec::new(),
            mounts: Vec::new(),
            secrets: secrets.clone(),
            limits: Limits {
                cpu_millis: 250,
                memory_mib: 256,
                pids: 64,
            },
        }],
        volumes: Vec::new(),
        secrets,
    }
}

fn project(project: &str, slots: &[&str]) -> Project {
    Project::validate(manifest(project, slots)).expect("fixture manifest is valid")
}

fn witness(ino: u64) -> SecretFileWitness {
    SecretFileWitness {
        dev: 41,
        ino,
        uid: 1000,
        gid: 1000,
    }
}

fn binding(project: &str, digest: &str, slot: &str) -> SecretBinding {
    SecretBinding {
        project_id: project.to_owned(),
        release_digest: digest.to_owned(),
        slot: slot.to_owned(),
        epoch: 3,
        generation: 7,
        uid: 1000,
        gid: 1000,
        instance: format!("{slot}-3"),
        witness: witness(9),
    }
}

fn revision(number: u64, digest: &str, manifest: ProjectManifest) -> Revision {
    Revision {
        number,
        digest: digest.to_owned(),
        manifest,
        secret_bindings: BTreeMap::new(),
    }
}

fn record(
    committed: Option<Revision>,
    pending: Option<Revision>,
    previous: Option<Revision>,
) -> ProjectRecord {
    ProjectRecord {
        slot: 0,
        desired: Desired::Started,
        committed,
        previous,
        pending,
        last_rendered: None,
        recovery_required: false,
        observed: Vec::new(),
        observed_ids: BTreeMap::new(),
    }
}

fn staged(digest: &str, project: Project) -> Staged {
    Staged {
        digest: digest.to_owned(),
        total_bytes: 64,
        project,
    }
}

fn inner(state: State, staged: Vec<Staged>) -> Inner {
    Inner {
        state,
        staging: None,
        staged: VecDeque::from(staged),
        running: None,
        generation: None,
        private_routes: Vec::new(),
        store_uncertain: false,
    }
}

fn secret_put(epoch: Option<u64>, owner: Option<(u32, u32)>) -> OperationRecord {
    OperationRecord {
        operation_id: format!("{:032x}", 5),
        kind: OperationKind::SecretPut,
        project_id: PROJECT.to_owned(),
        revision: 2,
        generation: 7,
        phase: OperationPhase::EffectStarted,
        state: OperationState::Running,
        stage: OperationStage::Applying,
        failure: None,
        restored_previous: false,
        digest: Some("d-committed".to_owned()),
        slot: Some(SLOT.to_owned()),
        epoch,
        owner,
        secret_instance: Some("admin_password-4".to_owned()),
        file_witness: None,
        services: Vec::new(),
        baseline_complete: false,
        prior_container_ids: BTreeMap::new(),
        backup_volume: None,
        backup_database: None,
    }
}

/// Fills `secret_bindings` with `count` unpinned bindings whose keys sort after
/// every `calm-life` key.
fn fill_unpinned(state: &mut State, count: usize) -> Vec<String> {
    (0..count)
        .map(|index| {
            let slot = format!("slot_{index:03}");
            let key = binding_key("zzz-old", "d-old", &slot);
            state
                .secret_bindings
                .insert(key.clone(), binding("zzz-old", "d-old", &slot));
            key
        })
        .collect()
}

#[test]
fn build_binding_from_op_pins_every_journaled_field_and_the_witness() {
    let operation = secret_put(Some(4), Some((1001, 1002)));
    let built = build_binding_from_op(&operation, witness(77));
    assert_eq!(
        built,
        Some(SecretBinding {
            project_id: PROJECT.to_owned(),
            release_digest: "d-committed".to_owned(),
            slot: SLOT.to_owned(),
            epoch: 4,
            generation: 7,
            uid: 1001,
            gid: 1002,
            instance: "admin_password-4".to_owned(),
            witness: witness(77),
        })
    );
}

#[test]
fn build_binding_from_op_refuses_an_operation_missing_any_pinned_field() {
    assert_eq!(
        build_binding_from_op(&secret_put(None, Some((1000, 1000))), witness(1)),
        None
    );
    assert_eq!(
        build_binding_from_op(&secret_put(Some(4), None), witness(1)),
        None
    );
    for strip in 0..3 {
        let mut operation = secret_put(Some(4), Some((1000, 1000)));
        match strip {
            0 => operation.digest = None,
            1 => operation.slot = None,
            _ => operation.secret_instance = None,
        }
        assert_eq!(
            build_binding_from_op(&operation, witness(1)),
            None,
            "strip {strip}"
        );
    }
}

#[test]
fn committed_bindings_update_keeps_prior_slots_and_replaces_the_target_slot() {
    let mut committed = revision(2, "d-committed", manifest(PROJECT, &[SLOT, "db_password"]));
    let prior = binding(PROJECT, "d-committed", "db_password");
    let superseded = binding(PROJECT, "d-committed", SLOT);
    committed
        .secret_bindings
        .insert("db_password".to_owned(), prior.clone());
    committed
        .secret_bindings
        .insert(SLOT.to_owned(), superseded);
    let mut state = State::new();
    state
        .projects
        .insert(PROJECT.to_owned(), record(Some(committed), None, None));
    let inner = inner(state, Vec::new());

    let mut fresh = binding(PROJECT, "d-committed", SLOT);
    fresh.epoch = 5;
    fresh.instance = "admin_password-5".to_owned();
    let updated = updated_committed_bindings_if_matching(&inner, &fresh);
    let expected = BTreeMap::from([("db_password".to_owned(), prior), (SLOT.to_owned(), fresh)]);
    assert_eq!(updated, Some(expected));
}

#[test]
fn committed_bindings_update_refuses_other_releases_and_unknown_projects() {
    let mut state = State::new();
    let committed = revision(2, "d-committed", manifest(PROJECT, &[SLOT]));
    let pending = revision(3, "d-pending", manifest(PROJECT, &[SLOT]));
    state.projects.insert(
        PROJECT.to_owned(),
        record(Some(committed), Some(pending), None),
    );
    let pending_only = revision(1, "d-staged", manifest(OTHER, &[SLOT]));
    state
        .projects
        .insert(OTHER.to_owned(), record(None, Some(pending_only), None));
    let inner = inner(state, Vec::new());

    for (project, digest) in [
        (PROJECT, "d-pending"),
        (OTHER, "d-staged"),
        ("ghost", "d-committed"),
    ] {
        let candidate = binding(project, digest, SLOT);
        assert_eq!(
            updated_committed_bindings_if_matching(&inner, &candidate),
            None,
            "{project}/{digest}"
        );
    }
}

#[test]
fn release_resolution_prefers_the_staged_release_with_the_exact_digest() {
    let first = staged("d-first", project(PROJECT, &["first_key"]));
    let wanted = staged("d-wanted", project(PROJECT, &["wanted_key"]));
    let inner = inner(State::new(), vec![first, wanted]);
    assert_eq!(
        resolve_release_manifest(&inner, PROJECT, "d-wanted"),
        Ok(project(PROJECT, &["wanted_key"]))
    );
    assert_eq!(
        resolve_release_manifest(&inner, PROJECT, "d-first"),
        Ok(project(PROJECT, &["first_key"]))
    );
}

#[test]
fn release_resolution_rejects_a_staged_digest_owned_by_another_project() {
    let inner = inner(
        State::new(),
        vec![staged("d-other", project(OTHER, &[SLOT]))],
    );
    assert_eq!(
        resolve_release_manifest(&inner, PROJECT, "d-other"),
        Err(RejectCode::ProjectMismatch)
    );
}

#[test]
fn release_resolution_finds_committed_pending_and_previous_by_exact_digest() {
    let mut state = State::new();
    state.projects.insert(
        PROJECT.to_owned(),
        record(
            Some(revision(
                3,
                "d-committed",
                manifest(PROJECT, &["committed_key"]),
            )),
            Some(revision(
                4,
                "d-pending",
                manifest(PROJECT, &["pending_key"]),
            )),
            Some(revision(
                2,
                "d-previous",
                manifest(PROJECT, &["previous_key"]),
            )),
        ),
    );
    let inner = inner(state, Vec::new());
    for (digest, slot) in [
        ("d-committed", "committed_key"),
        ("d-pending", "pending_key"),
        ("d-previous", "previous_key"),
    ] {
        assert_eq!(
            resolve_release_manifest(&inner, PROJECT, digest),
            Ok(project(PROJECT, &[slot])),
            "{digest}"
        );
    }
    assert_eq!(
        resolve_release_manifest(&inner, PROJECT, "d-unknown"),
        Err(RejectCode::UnknownRelease)
    );
}

#[test]
fn release_resolution_rejects_a_persisted_digest_owned_by_another_project() {
    let mut state = State::new();
    state.projects.insert(
        OTHER.to_owned(),
        record(
            Some(revision(1, "d-other-committed", manifest(OTHER, &[SLOT]))),
            None,
            Some(revision(0, "d-other-previous", manifest(OTHER, &[SLOT]))),
        ),
    );
    let inner = inner(state, Vec::new());
    for digest in ["d-other-committed", "d-other-previous"] {
        assert_eq!(
            resolve_release_manifest(&inner, PROJECT, digest),
            Err(RejectCode::ProjectMismatch),
            "{digest}"
        );
    }
    // A digest no project owns is not a cross-project collision.
    assert_eq!(
        resolve_release_manifest(&inner, PROJECT, "d-unknown"),
        Err(RejectCode::UnknownProject)
    );
}

#[test]
fn release_resolution_distinguishes_unknown_release_from_unknown_project() {
    let same = inner(
        State::new(),
        vec![staged("d-staged", project(PROJECT, &[SLOT]))],
    );
    assert_eq!(
        resolve_release_manifest(&same, PROJECT, "d-unknown"),
        Err(RejectCode::UnknownRelease)
    );
    let other = inner(
        State::new(),
        vec![staged("d-staged", project(OTHER, &[SLOT]))],
    );
    assert_eq!(
        resolve_release_manifest(&other, PROJECT, "d-unknown"),
        Err(RejectCode::UnknownProject)
    );
    let empty = inner(State::new(), Vec::new());
    assert_eq!(
        resolve_release_manifest(&empty, PROJECT, "d-unknown"),
        Err(RejectCode::UnknownProject)
    );
}

#[test]
fn epoch_reservation_records_generation_and_epoch_for_a_new_key() {
    let mut state = State::new();
    assert_eq!(
        reserve_secret_epoch(&mut state, &BTreeSet::new(), INCOMING, 7, 4),
        Ok(())
    );
    assert_eq!(
        state.pending_epochs,
        BTreeMap::from([(INCOMING.to_owned(), (7, 4))])
    );
}

#[test]
fn epoch_reservation_refuses_a_new_key_when_pending_epochs_are_full() {
    let mut state = State::new();
    for index in 0..MAX_SECRET_BINDINGS {
        state
            .pending_epochs
            .insert(format!("p/d/slot_{index:03}"), (7, 1));
    }
    let before = state.pending_epochs.clone();
    assert_eq!(
        reserve_secret_epoch(&mut state, &BTreeSet::new(), INCOMING, 7, 4),
        Err(RejectCode::StoreFailure)
    );
    assert_eq!(state.pending_epochs, before);
}

#[test]
fn epoch_reservation_advances_an_existing_key_even_when_pending_epochs_are_full() {
    let mut state = State::new();
    for index in 1..MAX_SECRET_BINDINGS {
        state
            .pending_epochs
            .insert(format!("p/d/slot_{index:03}"), (7, 1));
    }
    state.pending_epochs.insert(INCOMING.to_owned(), (6, 2));
    assert_eq!(
        reserve_secret_epoch(&mut state, &BTreeSet::new(), INCOMING, 7, 3),
        Ok(())
    );
    assert_eq!(state.pending_epochs.len(), MAX_SECRET_BINDINGS);
    assert_eq!(state.pending_epochs.get(INCOMING), Some(&(7, 3)));
}

#[test]
fn epoch_reservation_reserves_nothing_when_bindings_cannot_be_reclaimed() {
    let mut state = State::new();
    fill_unpinned(&mut state, MAX_SECRET_BINDINGS);
    let staged_digests = BTreeSet::from(["d-old".to_owned()]);
    assert_eq!(
        reserve_secret_epoch(&mut state, &staged_digests, INCOMING, 7, 4),
        Err(RejectCode::StoreFailure)
    );
    assert!(state.pending_epochs.is_empty());
    assert_eq!(state.secret_bindings.len(), MAX_SECRET_BINDINGS);
}

#[test]
fn capacity_admits_without_reclaiming_below_the_bound_or_for_a_known_key() {
    let mut state = State::new();
    assert_eq!(
        ensure_secret_binding_capacity(&mut state, &BTreeSet::new(), INCOMING),
        Ok(())
    );

    let keys = fill_unpinned(&mut state, MAX_SECRET_BINDINGS - 1);
    assert_eq!(
        ensure_secret_binding_capacity(&mut state, &BTreeSet::new(), INCOMING),
        Ok(())
    );
    assert_eq!(state.secret_bindings.len(), MAX_SECRET_BINDINGS - 1);

    // A full set never reclaims for a key it already holds.
    let staged_digests = BTreeSet::from(["d-old".to_owned()]);
    state
        .secret_bindings
        .insert(INCOMING.to_owned(), binding("new-proj", "d-old", SLOT));
    assert_eq!(
        ensure_secret_binding_capacity(&mut state, &staged_digests, INCOMING),
        Ok(())
    );
    assert_eq!(state.secret_bindings.len(), MAX_SECRET_BINDINGS);
    assert!(
        keys.iter()
            .all(|key| state.secret_bindings.contains_key(key))
    );
}

#[test]
fn capacity_reclaims_exactly_the_first_unpinned_binding_when_full() {
    let mut state = State::new();
    let keys = fill_unpinned(&mut state, MAX_SECRET_BINDINGS);
    assert_eq!(
        ensure_secret_binding_capacity(&mut state, &BTreeSet::new(), INCOMING),
        Ok(())
    );
    assert_eq!(state.secret_bindings.len(), MAX_SECRET_BINDINGS - 1);
    assert!(!state.secret_bindings.contains_key(&keys[0]));
    assert!(
        keys[1..]
            .iter()
            .all(|key| state.secret_bindings.contains_key(key))
    );
}

#[test]
fn capacity_reclaims_an_over_bound_set_strictly_below_the_bound() {
    let mut state = State::new();
    let keys = fill_unpinned(&mut state, MAX_SECRET_BINDINGS + 2);
    assert_eq!(
        ensure_secret_binding_capacity(&mut state, &BTreeSet::new(), INCOMING),
        Ok(())
    );
    assert_eq!(state.secret_bindings.len(), MAX_SECRET_BINDINGS - 1);
    assert!(
        keys[..3]
            .iter()
            .all(|key| !state.secret_bindings.contains_key(key))
    );
    assert!(
        keys[3..]
            .iter()
            .all(|key| state.secret_bindings.contains_key(key))
    );
}

#[test]
fn capacity_preserves_revision_and_staged_bindings_before_reclaiming() {
    let mut state = State::new();
    let mut previous = revision(1, "d-previous", manifest(PROJECT, &["previous_key"]));
    previous
        .secret_bindings
        .insert("legacy".to_owned(), binding(PROJECT, "d-legacy", "legacy"));
    state.projects.insert(
        PROJECT.to_owned(),
        record(
            Some(revision(2, "d-committed", manifest(PROJECT, &[SLOT]))),
            Some(revision(
                3,
                "d-pending",
                manifest(PROJECT, &["pending_key"]),
            )),
            Some(previous),
        ),
    );
    let protected = [
        (PROJECT, "d-committed", SLOT),
        (PROJECT, "d-pending", "pending_key"),
        (PROJECT, "d-previous", "previous_key"),
        (PROJECT, "d-legacy", "legacy"),
        (PROJECT, "d-staged", SLOT),
    ];
    for (project, digest, slot) in protected {
        state.secret_bindings.insert(
            binding_key(project, digest, slot),
            binding(project, digest, slot),
        );
    }
    let keys = fill_unpinned(&mut state, MAX_SECRET_BINDINGS - protected.len());
    let staged_digests = BTreeSet::from(["d-staged".to_owned()]);

    assert_eq!(
        ensure_secret_binding_capacity(&mut state, &staged_digests, INCOMING),
        Ok(())
    );
    assert_eq!(state.secret_bindings.len(), MAX_SECRET_BINDINGS - 1);
    for (project, digest, slot) in protected {
        assert!(
            state
                .secret_bindings
                .contains_key(&binding_key(project, digest, slot)),
            "{digest}/{slot}"
        );
    }
    assert!(!state.secret_bindings.contains_key(&keys[0]));
}

#[test]
fn capacity_refuses_when_every_binding_is_pinned_or_staged() {
    let mut state = State::new();
    state.projects.insert(
        PROJECT.to_owned(),
        record(
            Some(revision(2, "d-committed", manifest(PROJECT, &[SLOT]))),
            None,
            None,
        ),
    );
    let pinned = binding_key(PROJECT, "d-committed", SLOT);
    state
        .secret_bindings
        .insert(pinned.clone(), binding(PROJECT, "d-committed", SLOT));
    fill_unpinned(&mut state, MAX_SECRET_BINDINGS - 1);
    let staged_digests = BTreeSet::from(["d-old".to_owned()]);
    let before: Vec<String> = state.secret_bindings.keys().cloned().collect();

    assert_eq!(
        ensure_secret_binding_capacity(&mut state, &staged_digests, INCOMING),
        Err(RejectCode::StoreFailure)
    );
    assert_eq!(
        state.secret_bindings.keys().cloned().collect::<Vec<_>>(),
        before
    );
    assert!(state.secret_bindings.contains_key(&pinned));
}
