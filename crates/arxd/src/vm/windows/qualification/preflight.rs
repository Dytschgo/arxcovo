use super::{
    Activity, AggregateBackingCap, CollectMode, Distribution, Duration, ExecutionProfile, Held,
    Host, Inputs, Limits, LocalPath, MAX_ENROLLMENT_BYTES, NativeRefusal, Observation, OwnedHandle,
    PSID, PathPin, Preflight, RAM_RESERVE, StoreIdentity, Taken, VmToken, WtsAccount, activity,
    boot, canonical_sid, capacity, current_user, elapsed, empty_job, hold_release, host_resources,
    hypervisor_present, inventory, launch, local, machine_guid, platform, ram_policy, read_bounded,
    roots_disjoint, sink, stock_capacity, take, take_held, test, user_sid, windows_revision,
};
use std::{sync::Arc, time::Instant};

#[allow(
    clippy::too_many_arguments,
    reason = "one shared native collector with separate custody modes"
)]
pub(super) fn collect_preflight<E>(
    names: &impl capacity::VolumeNames,
    enrollment_file: &str,
    evidence_dir: &str,
    paused: bool,
    full_test: bool,
    mode: CollectMode<'_>,
    open_evidence: impl FnOnce(
        PathPin,
        PSID,
        &[&str],
        crate::vm::qualification_record::BootAnchor,
        Option<ram_policy::RamPolicy>,
    ) -> Result<E, NativeRefusal>,
) -> Result<(Preflight, Instant, Held, E), NativeRefusal> {
    let origin_boot_ms = boot::uptime();
    let origin = Instant::now();
    let boot = boot::capture(origin_boot_ms)?;
    let user = current_user().map_err(|_| NativeRefusal::IdentityUnverified)?;
    let user_sid = user_sid(&user);
    let path = local(enrollment_file)?;
    let source = PathPin::open(&path, false, false)?;
    let (mut enrollment, test_ram_policy, token, owner_profile) =
        validate_enrollment(&source, user_sid, full_test, mode)?;
    let aggregate_backing_cap_bytes = enrollment.aggregate_backing_cap_bytes;
    let paths = hold_preflight_paths(
        names,
        &enrollment,
        &path,
        evidence_dir,
        user_sid,
        mode,
        full_test,
    )?;
    let assets = hold_test_assets(
        &mut enrollment,
        &paths.evidence_path,
        paths.test_scope.as_ref(),
        full_test,
    )?;
    let private_values = private_values(&enrollment, enrollment_file, evidence_dir);
    // Claim once identity and every input root are held and checked. A
    // concurrent runner loses here, before any observation is taken.
    let evidence = open_evidence(
        paths.evidence_pin,
        user_sid,
        &private_values,
        boot,
        (full_test && mode.is_qualifier()).then_some(test_ram_policy),
    )?;

    let samples = observe_preflight(
        origin,
        &paths.bundle,
        &token,
        mode,
        full_test,
        test_ram_policy,
        &CapacityPins {
            names,
            trial_volume: &paths.trial_volume,
            outer_volume: &paths.outer_volume,
            trial_pin: &paths.trial_pin,
            backing_pin: &paths.backing_pin,
            test_scope: paths.test_scope.as_ref(),
            cap: aggregate_backing_cap_bytes,
        },
    );
    Ok((
        Preflight {
            aggregate_backing_cap_bytes,
            inputs: samples.inputs,
            host: samples.host,
            distribution: samples.distribution,
            limits: samples.limits,
            activity: samples.activity,
            whpx_present: samples.whpx_present,
            store: samples.store,
            owner_profile: Some(owner_profile),
            reviewed_release: paths.reviewed_release,
            test_scope: paths.test_scope.as_ref().map(|scope| scope.key),
        },
        origin,
        Held {
            bundle: samples.bundle_pins,
            source,
            release: paths.release_pins,
            scope: paths.test_scope,
            network: assets.network,
            windows_setup_vars: assets.windows_setup_vars,
            windows_recipe: assets.windows_recipe,
            ubuntu_guest: assets.ubuntu_guest,
            witness_session: assets.witness_session,
            trial: paths.trial_pin,
            backing: paths.backing_pin,
            volumes: [paths.trial_volume, paths.outer_volume],
            token,
            activity: samples.activity_collector,
            _capacity: samples.capacity_handles,
            paused,
            full_test,
            test_ram_policy,
        },
        evidence,
    ))
}

fn validate_enrollment(
    source: &PathPin,
    user_sid: PSID,
    full_test: bool,
    mode: CollectMode<'_>,
) -> Result<
    (
        ram_policy::Enrollment,
        ram_policy::RamPolicy,
        Arc<VmToken>,
        [u8; 32],
    ),
    NativeRefusal,
> {
    if !sink::held_private(&source.leaf, user_sid) {
        return Err(NativeRefusal::PathCustodyUnverified);
    }
    let bytes = read_bounded(&source.leaf, MAX_ENROLLMENT_BYTES)
        .map_err(|_| NativeRefusal::QualificationMissing)?;
    let (enrollment, test_ram_policy) =
        ram_policy::read_enrollment(&bytes, full_test, mode, boot::now().utc)?;
    let aggregate_backing_cap_bytes = enrollment.aggregate_backing_cap_bytes;
    if !full_test && !aggregate_backing_cap_bytes.is_default() {
        return Err(NativeRefusal::QualificationMissing);
    }
    // Identity first, before any root is pinned or output claimed: the
    // enrolled owner must be this process's interactive, non-elevated,
    // non-impersonating console token. An elevated or mismatched invocation
    // is refused here and writes nothing.
    let owner = canonical_sid(&enrollment.owner_sid)?;
    let token = Arc::new(
        VmToken::derive_current_user(owner).map_err(|_| NativeRefusal::IdentityUnverified)?,
    );

    let owner_profile = token
        .profile_key()
        .map_err(|_| NativeRefusal::IdentityUnverified)?;

    Ok((enrollment, test_ram_policy, token, owner_profile))
}

fn private_values<'a>(
    enrollment: &'a ram_policy::Enrollment,
    enrollment_file: &'a str,
    evidence_dir: &'a str,
) -> Vec<&'a str> {
    let mut private_values = vec![
        enrollment.owner_sid.as_str(),
        enrollment.stock_bundle.as_str(),
        enrollment.trial_root.as_str(),
        enrollment.trial_volume_guid.as_str(),
        enrollment.outer_root.as_str(),
        enrollment.backing_file.as_str(),
        enrollment_file,
        evidence_dir,
    ];
    if let Some(witness) = &enrollment.witness_session {
        private_values.push(witness.user.as_str());
        private_values.push(witness.domain.as_str());
    }
    private_values
}

struct HeldPreflightPaths {
    // Drop the held objects in reverse acquisition order on a failed claim.
    test_scope: Option<test::Scope>,
    backing_pin: PathPin,
    trial_pin: PathPin,
    evidence_pin: PathPin,
    trial_volume: capacity::AnchoredVolume,
    outer_volume: capacity::AnchoredVolume,
    release_pins: Option<[PathPin; 2]>,
    reviewed_release: Option<[u8; 32]>,
    evidence_path: LocalPath,
    bundle: LocalPath,
}

fn hold_preflight_paths(
    names: &impl capacity::VolumeNames,
    enrollment: &ram_policy::Enrollment,
    path: &LocalPath,
    evidence_dir: &str,
    user_sid: PSID,
    mode: CollectMode<'_>,
    full_test: bool,
) -> Result<HeldPreflightPaths, NativeRefusal> {
    let custody = NativeRefusal::PathCustodyUnverified;
    let aggregate_backing_cap_bytes = enrollment.aggregate_backing_cap_bytes;
    let root = local(&enrollment.trial_root)?;
    let outer = local(&enrollment.outer_root)?;
    let backing = local(&enrollment.backing_file)?;
    let bundle = local(&enrollment.stock_bundle)?;
    let evidence_path = local(evidence_dir)?;
    let (reviewed_release, release_pins) =
        match (&enrollment.execution_profile, &enrollment.release) {
            (Some(ExecutionProfile::CurrentUser), Some(release)) => {
                let image =
                    std::env::current_exe().map_err(|_| NativeRefusal::QualificationMissing)?;
                let image = local(image.to_str().ok_or(NativeRefusal::QualificationMissing)?)?;
                let (key, pins) =
                    hold_release(release, &image, &evidence_path, mode.is_foreground())?;
                (Some(key), Some(pins))
            }
            (_, None) => (None, None),
            (None, Some(_)) => return Err(NativeRefusal::IdentityUnverified),
        };
    if full_test && reviewed_release.is_none() {
        return Err(NativeRefusal::QualificationMissing);
    }
    if !roots_disjoint(path, &root, &outer, &backing, &bundle, &evidence_path) {
        return Err(custody);
    }
    // Each drive letter is resolved once, to a GUID root held for the run.
    // Every leaf is walked from its held root, so all observations of a
    // volume come from the same proven objects.
    let outer_volume = capacity::anchor_volume(names, outer.as_str())?;
    let trial_volume = capacity::anchor_volume(names, &root.as_str()[..3])?;
    // The evidence directory shares write in qualifier mode so the writer can
    // rename its committed entries relative to this held handle.
    let evidence_pin = capacity::walk(
        names,
        &outer_volume,
        &evidence_path,
        true,
        mode.is_qualifier(),
    )?;
    let trial_pin = capacity::walk(names, &trial_volume, &root, true, false)?;
    let backing_pin = capacity::walk(names, &outer_volume, &backing, false, true)?;
    if !sink::held_private(&trial_pin.leaf, user_sid)
        || !enrollment.trial_volume.matches(trial_volume.identity)
        || !trial_volume
            .guid
            .eq_ignore_ascii_case(&enrollment.trial_volume_guid)
        || !enrollment.trial_identity.matches(trial_pin.identity)
        || !enrollment.backing_identity.matches(backing_pin.identity)
        || trial_volume.guid_bytes == outer_volume.guid_bytes
        || trial_volume.identity.volume == outer_volume.identity.volume
    {
        return Err(custody);
    }
    let test_scope = if full_test {
        Some(test::Scope::hold(
            names,
            enrollment
                .storage
                .as_ref()
                .ok_or(NativeRefusal::QualificationMissing)?,
            &trial_pin,
            &backing_pin,
            [&trial_volume, &outer_volume],
            &evidence_path,
            (user_sid, mode, aggregate_backing_cap_bytes),
        )?)
    } else {
        None
    };
    Ok(HeldPreflightPaths {
        test_scope,
        backing_pin,
        trial_pin,
        evidence_pin,
        trial_volume,
        outer_volume,
        release_pins,
        reviewed_release,
        evidence_path,
        bundle,
    })
}

struct HeldTestAssets {
    witness_session: Option<WtsAccount>,
    windows_recipe: Result<launch::WindowsInputs, NativeRefusal>,
    ubuntu_guest: Result<launch::HeldAsset, NativeRefusal>,
    windows_setup_vars: Result<launch::HeldAsset, NativeRefusal>,
    network: Option<test::NetworkInputs>,
}

fn hold_test_assets(
    enrollment: &mut ram_policy::Enrollment,
    evidence_path: &LocalPath,
    test_scope: Option<&test::Scope>,
    full_test: bool,
) -> Result<HeldTestAssets, NativeRefusal> {
    let network = if full_test {
        Some(test::NetworkInputs::hold(
            enrollment
                .network
                .take()
                .ok_or(NativeRefusal::QualificationMissing)?,
            evidence_path,
        )?)
    } else {
        None
    };
    // A missing recipe asset blocks its own stage, after earlier evidence
    // can be committed. The unmodified stock VARS is never a Setup fallback.
    let recipe_asset = |input, cap| {
        if !full_test {
            return Err(NativeRefusal::InstallerPhaseUnavailable);
        }
        let held = launch::HeldAsset::open(input, evidence_path, cap)?;
        if test_scope.is_some_and(|scope| held.overlaps(&scope.recipe.root.path)) {
            return Err(NativeRefusal::PathCustodyUnverified);
        }
        Ok(held)
    };
    let windows_setup_vars = recipe_asset(
        enrollment.windows_setup_vars.as_ref(),
        super::MAX_SETUP_VARS_BYTES,
    );
    let ubuntu_guest = recipe_asset(enrollment.ubuntu_guest.as_ref(), 32 * (1 << 20));
    let windows_recipe = if full_test {
        launch::WindowsInputs::open(
            enrollment.windows_recipe.take(),
            evidence_path,
            test_scope.ok_or(NativeRefusal::QualificationMissing)?,
        )
    } else {
        Err(NativeRefusal::InstallerPhaseUnavailable)
    };
    let witness_session = match &enrollment.witness_session {
        Some(witness) => {
            let plain = |s: &str| !s.is_empty() && !s.contains('\\') && s.len() <= 128;
            if !plain(&witness.user) || !plain(&witness.domain) {
                return Err(NativeRefusal::IdentityUnverified);
            }
            Some(WtsAccount {
                user: witness.user.clone(),
                domain: witness.domain.clone(),
            })
        }
        None if full_test => return Err(NativeRefusal::QualificationMissing),
        None => None,
    };
    Ok(HeldTestAssets {
        witness_session,
        windows_recipe,
        ubuntu_guest,
        windows_setup_vars,
        network,
    })
}

struct CapacityPins<'a, N> {
    names: &'a N,
    trial_volume: &'a capacity::AnchoredVolume,
    outer_volume: &'a capacity::AnchoredVolume,
    trial_pin: &'a PathPin,
    backing_pin: &'a PathPin,
    test_scope: Option<&'a test::Scope>,
    cap: AggregateBackingCap,
}

impl<N: capacity::VolumeNames> CapacityPins<'_, N> {
    fn measure(&self) -> Result<(Limits, (OwnedHandle, capacity::HeldDevice)), NativeRefusal> {
        let Self {
            names,
            trial_volume,
            outer_volume,
            trial_pin,
            backing_pin,
            test_scope,
            cap,
        } = *self;
        let reason = NativeRefusal::DiskCeilingUnverified;
        let (vhd, facts) = capacity::fixed_vhd(names, outer_volume, backing_pin)?;
        let device = capacity::volume_extent(trial_volume, facts.disk)?;
        let sample = capacity::CapacitySample {
            provider_subtype: facts.provider_subtype,
            vhd_virtual: facts.virtual_size,
            vhd_physical: facts.physical_size,
            sector: facts.sector,
            extent_start: device.extent_start,
            extent_length: device.extent_length,
            inner: capacity::held_free(&trial_pin.leaf)?,
            outer: capacity::held_free(&outer_volume.root)?,
            backing_length: backing_pin.leaf.metadata().map_err(|_| reason)?.len(),
            backing_allocated: backing_pin.allocated,
        };
        let limits = capacity::check_capacity(&sample)?;
        if !cap.fits([limits.backing_allocated_bytes])
            || test_scope.is_some_and(|scope| !scope.aggregate_reservation_within_cap(&limits, 0))
        {
            return Err(reason);
        }
        // A drive letter rebound while the observation ran closes it.
        if !capacity::still_bound(names, trial_volume)
            || !capacity::still_bound(names, outer_volume)
        {
            return Err(reason);
        }
        Ok((limits, (vhd, device)))
    }
}

struct PreflightSamples {
    inputs: Observation<Inputs>,
    host: Taken<Host>,
    distribution: Taken<Distribution>,
    bundle_pins: Option<inventory::Bundle>,
    limits: Taken<Limits>,
    capacity_handles: Option<(OwnedHandle, capacity::HeldDevice)>,
    activity: Taken<Activity>,
    activity_collector: activity::Collector,
    whpx_present: Taken<bool>,
    store: StoreIdentity,
}

fn observe_preflight(
    origin: Instant,
    bundle: &LocalPath,
    token: &Arc<VmToken>,
    mode: CollectMode<'_>,
    full_test: bool,
    test_ram_policy: ram_policy::RamPolicy,
    pins: &CapacityPins<'_, impl capacity::VolumeNames>,
) -> PreflightSamples {
    let inputs = Observation {
        started_ms: 0,
        finished_ms: elapsed(origin),
        result: Inputs {
            held_roots: 5,
            enrollment_private: true,
            evidence_private: true,
            trial_root_private: true,
            evidence_claimed: mode.is_qualifier(),
        },
    };
    let host = take(origin, || {
        Ok(Host {
            windows_build: platform()?,
            windows_revision: windows_revision()?,
            machine: machine_guid()?,
        })
    });
    let (distribution, bundle_pins) = take_held(origin, || inventory::collect(bundle));
    let (limits, capacity_handles) = stock_capacity(
        origin,
        || pins.measure(),
        || {
            let bundle = bundle_pins
                .as_ref()
                .ok_or(NativeRefusal::DistributionUnverified)?;
            bundle.protected(token.account.0, Instant::now() + Duration::from_secs(2))
        },
        empty_job,
    );
    let activity_collector = activity::Collector::default();
    let activity = take(origin, || {
        let console_idle = activity_collector.baseline(token, mode.is_qualifier())?;
        let (active_cpus, available_ram_bytes) = if full_test && mode.is_qualifier() {
            test_ram_policy.check_preflight_host()?
        } else {
            host_resources()?
        };
        Ok(Activity {
            console_idle,
            active_cpus,
            available_ram_bytes,
            owner_ram_reserve_bytes: RAM_RESERVE,
            owner_cpu_reserve: active_cpus.div_ceil(2),
        })
    });
    let whpx_present = take(origin, hypervisor_present);
    let store = StoreIdentity {
        trial_volume: pins.trial_volume.identity.volume,
        trial_volume_root: pins.trial_volume.identity.file,
        trial_volume_guid: pins.trial_volume.guid_bytes,
        trial_root: pins.trial_pin.identity.file,
        outer_volume: pins.outer_volume.identity.volume,
        outer_volume_root: pins.outer_volume.identity.file,
        outer_volume_guid: pins.outer_volume.guid_bytes,
        backing_file: pins.backing_pin.identity.file,
    };
    PreflightSamples {
        inputs,
        host,
        distribution,
        bundle_pins,
        limits,
        capacity_handles,
        activity,
        activity_collector,
        whpx_present,
        store,
    }
}
