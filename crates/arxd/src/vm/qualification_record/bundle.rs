use super::{
    COLLECTOR, Class, FileKind, MAX_TRIAL_MS, Observation, Origin, RECORD_LIMIT, Record, RunError,
    Seal, Stage, StageResult, TestRecipes, canonical, decode, digest, docker, position, stages,
};

pub(super) fn check_manifest(seal: &Seal, origin: Origin) -> Result<(), RunError> {
    let required = FileKind::ALL
        .into_iter()
        .filter(|kind| kind.required(seal.binding.class));
    if seal.contract != seal.binding.aggregate_backing_cap_bytes.contract()
        || seal.collector != COLLECTOR
        || seal.origin != origin
        || seal.manifest.len() != required.clone().count()
    {
        return Err(RunError::Incomplete);
    }
    if seal.manifest.iter().zip(required).any(|(entry, expected)| {
        entry.file != expected || !(1..=RECORD_LIMIT as u64).contains(&entry.length)
    }) {
        return Err(RunError::Encoding);
    }
    Ok(())
}

/// Structural checks shared by every origin: contract, manifest, canonical
/// group order and the linked chain. Provenance is checked by the caller.
pub fn check_bundle(
    seal: &Seal,
    files: &[(FileKind, Vec<u8>)],
    origin: Origin,
) -> Result<(), RunError> {
    bundle_rows(seal, files, origin).map(|_| ())
}

pub(super) struct BundleRows {
    pub(super) recipes: Option<TestRecipes>,
    pub(super) docker: docker::Rows,
    pub(super) last_finished_ms: u64,
}

pub(super) fn bundle_rows(
    seal: &Seal,
    files: &[(FileKind, Vec<u8>)],
    origin: Origin,
) -> Result<BundleRows, RunError> {
    let class = seal.binding.class;
    let sequence = stages(class);
    let by_position = ordered_records(seal, files, origin)?;
    let mut previous = [0; 32];
    let mut when = 0;
    let mut ubuntu = None;
    let mut windows = None;
    let mut ubuntu_endpoint = None;
    let mut windows_endpoint = None;
    let mut docker = docker::Rows::default();
    for (slot, stage) in by_position.into_iter().zip(sequence) {
        let record = slot.ok_or(RunError::Incomplete)?;
        if record.contract != seal.contract
            || record.collector != COLLECTOR
            || record.origin != origin
            || record.stage != *stage
            || record.binding != seal.binding
            || record.prior != previous
            || record.started_ms < when
            || record.finished_ms < record.started_ms
            || record.finished_ms > MAX_TRIAL_MS
            || !record.result.passes(*stage, origin)
            || !observations_within(&record)
        {
            return Err(RunError::Incomplete);
        }
        when = record.finished_ms;
        previous = digest(&canonical(&record)?);
        if let StageResult::Passed(Observation::Capacity {
            backing_allocated_bytes,
            ..
        }) = &record.result
            && !seal
                .binding
                .aggregate_backing_cap_bytes
                .fits([*backing_allocated_bytes])
        {
            return Err(RunError::Incomplete);
        }
        if origin == Origin::Native {
            docker.observe(class, record.stage, &record.result)?;
        }
        match (record.stage, record.result) {
            (
                Stage::UbuntuRecipe,
                StageResult::Passed(Observation::UbuntuRecipeVerified { recipe, .. }),
            ) => {
                ubuntu = Some(recipe);
            }
            (
                Stage::WindowsRecipe,
                StageResult::Passed(Observation::WindowsRecipeVerified { recipe, .. }),
            ) => {
                windows = Some(recipe);
            }
            (
                Stage::UbuntuInstalledEndpoint,
                StageResult::Passed(Observation::TestInstalledEndpoint {
                    recipe,
                    boot_identity,
                    ..
                }),
            ) => {
                ubuntu_endpoint = Some((recipe, boot_identity));
            }
            (
                Stage::WindowsInstalledEndpoint,
                StageResult::Passed(Observation::TestInstalledEndpoint {
                    recipe,
                    boot_identity,
                    ..
                }),
            ) => {
                windows_endpoint = Some((recipe, boot_identity));
            }
            _ => {}
        }
    }
    let recipes = if origin == Origin::Native && class == Class::Test {
        let (Some(ubuntu), Some(windows), Some((u, u_boot)), Some((w, w_boot))) =
            (ubuntu, windows, ubuntu_endpoint, windows_endpoint)
        else {
            return Err(RunError::Incomplete);
        };
        let pair = TestRecipes { ubuntu, windows };
        if (ubuntu, windows) != (u, w) || u_boot == w_boot || !pair.valid() {
            return Err(RunError::Untrusted);
        }
        Some(pair)
    } else {
        None
    };
    Ok(BundleRows {
        recipes,
        docker,
        last_finished_ms: when,
    })
}

fn ordered_records(
    seal: &Seal,
    files: &[(FileKind, Vec<u8>)],
    origin: Origin,
) -> Result<Vec<Option<Record>>, RunError> {
    check_manifest(seal, origin)?;
    if files.len() != seal.manifest.len() {
        return Err(RunError::Incomplete);
    }
    let class = seal.binding.class;
    let mut by_position: Vec<Option<Record>> = vec![None; stages(class).len()];
    for (entry, (file, bytes)) in seal.manifest.iter().zip(files) {
        if *file != entry.file
            || entry.length != bytes.len() as u64
            || entry.sha256 != digest(bytes)
        {
            return Err(RunError::Encoding);
        }
        let records: Vec<Record> = decode(bytes)?;
        let mut last = None;
        for record in records {
            let at = position(class, record.stage).ok_or(RunError::Incomplete)?;
            // One canonical group order: ascending stage position, no sort.
            if record.stage.file() != entry.file
                || last.is_some_and(|prior| at <= prior)
                || by_position[at].is_some()
            {
                return Err(RunError::Incomplete);
            }
            last = Some(at);
            by_position[at] = Some(record);
        }
    }
    Ok(by_position)
}

fn observations_within(record: &Record) -> bool {
    if let StageResult::Passed(Observation::ReserveActivity {
        controlled_faults,
        console_transitions_ms,
    }) = &record.result
    {
        controlled_faults[0].sampled_ms >= record.started_ms
            && console_transitions_ms[4] <= record.finished_ms
    } else {
        true
    }
}
