#[test]
fn custody_rejects_hard_links_and_retains_the_path_binding() {
    let (_dir, root) = fixture_root();
    let target = format!(r"{root}\owned.img");
    let policy = LocalPath::parse(&target).unwrap();
    let pin = PathPin::create(&policy).unwrap();
    assert!(PathPin::create(&policy).is_err());
    assert!(std::fs::rename(&target, format!(r"{root}\replacement.img")).is_err());
    drop(pin);
    std::fs::hard_link(&target, format!(r"{root}\alias.img")).unwrap();
    assert!(matches!(
        PathPin::open(&policy, false, true),
        Err(NativeRefusal::PathCustodyUnverified)
    ));
}

#[test]
fn custody_pins_the_drive_letter_to_its_volume_root() {
    let (_dir, root) = fixture_root();
    let drive = &root[..3];
    let pinned = file_identity(&open_directory(drive).unwrap(), true)
        .unwrap()
        .0;
    verify_volume_root(drive, pinned).unwrap();
    // A folder on the same volume is not that volume's root object.
    let folder = file_identity(&open_directory(&root).unwrap(), true)
        .unwrap()
        .0;
    assert_eq!(folder.volume, pinned.volume);
    assert!(verify_volume_root(drive, folder).is_err());
    // A folder spelling is not a volume mount point at all.
    assert!(verify_volume_root(&format!(r"{root}\"), pinned).is_err());
}

/// Unprivileged directory junction made with `FSCTL_SET_REPARSE_POINT`.
pub(in crate::vm) fn fixture_junction(path: &str, target: &str) {
    std::fs::create_dir(path).unwrap();
    set_junction(path, target, GENERIC_WRITE).unwrap();
}

/// Tries to make an existing directory a mount-point junction through a
/// handle with the given access.
fn set_junction(path: &str, target: &str, access: u32) -> io::Result<()> {
    // A fresh directory handle that addresses the reparse point itself.
    let handle = unsafe {
        owned(CreateFileW(
            wide(path).as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        ))
    }?;
    let substitute = wide(format!(r"\??\{target}"));
    let print = wide(target);
    let mut data = Vec::new();
    data.extend_from_slice(&0xA000_0003_u32.to_le_bytes()); // IO_REPARSE_TAG_MOUNT_POINT
    let names = u16::try_from((substitute.len() + print.len()) * 2).unwrap();
    data.extend_from_slice(&(8 + names).to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    for value in [
        0,
        (substitute.len() - 1) * 2,
        substitute.len() * 2,
        (print.len() - 1) * 2,
    ] {
        data.extend_from_slice(&u16::try_from(value).unwrap().to_le_bytes());
    }
    for unit in substitute.into_iter().chain(print) {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    let mut returned = 0;
    // The input buffer is a complete mount-point reparse record.
    succeeded(unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            handle.as_raw_handle(),
            0x0009_00A4, // FSCTL_SET_REPARSE_POINT
            data.as_ptr().cast(),
            u32::try_from(data.len()).unwrap(),
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    })
}

/// Identity of an object by name, for comparing what a walk pinned.
fn identity_of(path: &str, directory: bool) -> FileIdentity {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    file_identity(&file, directory).unwrap().0
}

#[test]
fn relative_opens_follow_the_held_parent_object_not_its_name() {
    let (_dir, root) = fixture_root();
    let original = format!(r"{root}\original");
    let elsewhere = format!(r"{root}\elsewhere");
    for dir in [&original, &elsewhere] {
        std::fs::create_dir(dir).unwrap();
        std::fs::write(format!(r"{dir}\leaf.img"), dir.as_bytes()).unwrap();
    }
    let expected = identity_of(&format!(r"{original}\leaf.img"), false);
    assert_ne!(
        identity_of(&format!(r"{elsewhere}\leaf.img"), false),
        expected
    );
    // Unlike a pin, this parent handle permits its name to change.
    let parent = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(&original)
        .unwrap();
    // Move the checked parent away and put a junction at its old name.
    std::fs::rename(&original, format!(r"{root}\moved")).unwrap();
    fixture_junction(&original, &elsewhere);
    let leaf = open_relative(&parent, "leaf.img", Node::File, true, false).unwrap();
    assert_eq!(file_identity(&leaf, false).unwrap().0, expected);
    // A multi-component name cannot leave the held parent.
    assert!(open_relative(&parent, r"x\leaf.img", Node::File, true, false).is_err());
    drop((leaf, parent));
    std::fs::remove_dir(&original).unwrap();
}

#[test]
fn custody_walk_refuses_a_component_swapped_for_a_junction_mid_walk() {
    let (_dir, root) = fixture_root();
    let a = format!(r"{root}\a");
    let b = format!(r"{a}\b");
    let elsewhere = format!(r"{root}\elsewhere");
    for dir in [&a, &b, &elsewhere] {
        std::fs::create_dir(dir).unwrap();
    }
    std::fs::write(format!(r"{b}\leaf.img"), b"b").unwrap();
    std::fs::write(format!(r"{elsewhere}\leaf.img"), b"e").unwrap();
    let path = LocalPath::parse(&format!(r"{b}\leaf.img")).unwrap();
    // Positive control: an unraced walk pins the real leaf.
    assert!(PathPin::pin_observed(&path, false, true, false, &mut |_| {}).is_ok());
    let mut swapped = false;
    let result = PathPin::pin_observed(&path, false, true, false, &mut |pinned| {
        if pinned == a {
            // `a` is pinned and `b` is not yet opened.
            std::fs::remove_file(format!(r"{b}\leaf.img")).unwrap();
            std::fs::remove_dir(&b).unwrap();
            fixture_junction(&b, &elsewhere);
            swapped = true;
        }
    });
    assert!(swapped, "the race hook did not run");
    assert!(
        result.is_err(),
        "the walk followed a junction swapped in after its parent was pinned"
    );
    std::fs::remove_dir(&b).unwrap();
}

#[test]
fn pinned_ancestors_cannot_be_renamed_or_made_junctions_during_the_walk() {
    let (_dir, root) = fixture_root();
    let a = format!(r"{root}\a");
    let b = format!(r"{a}\b");
    let elsewhere = format!(r"{root}\elsewhere");
    for dir in [&a, &b, &elsewhere] {
        std::fs::create_dir(dir).unwrap();
    }
    std::fs::write(format!(r"{b}\leaf.img"), b"b").unwrap();
    let expected = identity_of(&format!(r"{b}\leaf.img"), false);
    let path = LocalPath::parse(&format!(r"{b}\leaf.img")).unwrap();
    let mut attempts = Vec::new();
    let pin = PathPin::pin_observed(&path, false, true, false, &mut |pinned| {
        if pinned == b {
            // Both checked ancestors are held. Try to redirect each one.
            attempts.push(("rename a", std::fs::rename(&a, format!(r"{root}\a2")).err()));
            attempts.push(("rename b", std::fs::rename(&b, format!(r"{a}\b2")).err()));
            attempts.push((
                "junction a (write)",
                set_junction(&a, &elsewhere, GENERIC_WRITE).err(),
            ));
            attempts.push((
                "junction a (attributes only)",
                set_junction(&a, &elsewhere, FILE_WRITE_ATTRIBUTES).err(),
            ));
        }
    })
    .unwrap();
    assert_eq!(attempts.len(), 4, "the race hook did not run");
    for (attempt, error) in &attempts {
        assert!(
            error.is_some(),
            "{attempt} succeeded against a pinned ancestor"
        );
    }
    assert_eq!(pin.identity, expected);
    drop(pin);
    // Still plain directories: identity_of refuses a reparse point.
    identity_of(&a, true);
    identity_of(&b, true);
}

#[test]
fn custody_refuses_junction_components_and_leaves() {
    let (_dir, root) = fixture_root();
    let real = format!(r"{root}\real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(format!(r"{real}\leaf.img"), b"x").unwrap();
    let middle = format!(r"{root}\middle");
    let leaf = format!(r"{root}\leaf");
    fixture_junction(&middle, &real);
    fixture_junction(&leaf, &real);
    let path = |raw: &str| LocalPath::parse(raw).unwrap();
    let refused = |result: Result<PathPin, NativeRefusal>| {
        matches!(result, Err(NativeRefusal::PathCustodyUnverified))
    };
    // Positive controls: the same objects pin under their real spelling.
    assert!(PathPin::open(&path(&real), true, false).is_ok());
    assert!(PathPin::open(&path(&format!(r"{real}\leaf.img")), false, true).is_ok());
    assert!(PathPin::create(&path(&format!(r"{real}\control.img"))).is_ok());
    // A junction as an intermediate component.
    let through = path(&format!(r"{middle}\leaf.img"));
    assert!(refused(PathPin::open(&through, false, true)));
    assert!(refused(PathPin::open(&through, false, false)));
    assert!(refused(PathPin::create(&path(&format!(
        r"{middle}\new.img"
    )))));
    assert!(
        !Path::new(&format!(r"{real}\new.img")).exists(),
        "creation followed the junction"
    );
    // A junction as the leaf, as a directory, a file, or a creation target.
    assert!(refused(PathPin::open(&path(&leaf), true, false)));
    assert!(refused(PathPin::open(&path(&leaf), false, true)));
    assert!(refused(PathPin::create(&path(&leaf))));
    for junction in [&middle, &leaf] {
        let kind = std::fs::symlink_metadata(junction).unwrap();
        assert!(
            kind.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            "junction fixture was replaced"
        );
        std::fs::remove_dir(junction).unwrap();
    }
    assert!(Path::new(&format!(r"{real}\leaf.img")).exists());
}

#[test]
fn an_existing_writable_leaf_pin_refuses_rename_and_delete() {
    let (_dir, root) = fixture_root();
    let disk = format!(r"{root}\disk.qcow2");
    let moved = format!(r"{root}\moved.qcow2");
    std::fs::write(&disk, b"existing").unwrap();
    let pin = PathPin::open(&LocalPath::parse(&disk).unwrap(), false, true).unwrap();
    assert!(std::fs::rename(&disk, &moved).is_err(), "rename succeeded");
    assert!(std::fs::remove_file(&disk).is_err(), "delete succeeded");
    // The link count is checked once at pin time; the held pin then
    // refuses a new alias (observed as a sharing violation).
    assert!(
        std::fs::hard_link(&disk, format!(r"{root}\alias.qcow2")).is_err(),
        "hard link added to a pinned leaf"
    );
    // The consumer can still open the pinned disk for read and write.
    let consumer = OpenOptions::new().read(true).write(true).open(&disk);
    assert!(consumer.is_ok(), "pin excludes its read/write consumer");
    drop((consumer, pin));
    // Control: without the pin the same rename succeeds.
    std::fs::rename(&disk, &moved).unwrap();
}

#[tokio::test]
async fn installer_release_reopen_excludes_live_and_new_writers() {
    let (_dir, root) = fixture_root();
    let disk = format!(r"{root}\disk.qcow2");
    std::fs::write(&disk, b"candidate").unwrap();
    let pin = PathPin::open(&LocalPath::parse(&disk).unwrap(), false, true).unwrap();
    let writer = || OpenOptions::new().read(true).write(true).open(&disk);
    let live_writer = writer().unwrap();
    assert!(pin.reopen_without_writer().is_err());
    drop(live_writer);
    let guard = pin.reopen_without_writer().unwrap();
    assert!(writer().is_err());
    drop(guard);
    assert!(writer().is_ok());

    let observed = StopEvidence {
        guest_shutdown: true,
        clean_process_exit: true,
        process_exited: true,
        job_empty: true,
        workers_joined: true,
        ..StopEvidence::default()
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    assert_eq!(
        finish_release(
            observed,
            deadline,
            move || pin.reopen_without_writer(),
            move || OpenOptions::new().write(true).open(&disk).is_err(),
        )
        .await,
        StopDisposition::CleanRelease
    );
}

#[test]
fn installer_setup_refuses_stale_vars_and_requires_writer_exclusion() {
    use sha2::Digest;
    let (_dir, root) = fixture_root();
    let path = LocalPath::parse(&format!(r"{root}\setup-vars.fd")).unwrap();
    let original = b"one-shot";
    let digest = ArtifactPin {
        size: original.len() as u64,
        sha256: sha2::Sha256::digest(original).into(),
    };
    std::fs::write(path.as_str(), original).unwrap();
    let mut pin = PathPin::open(&path, false, true).unwrap();
    pin.verify_content(digest, MAX_SETUP_VARS_BYTES).unwrap();
    let expected = InstallerArtifact {
        path: &path,
        identity: pin.identity,
        pin: Some(digest),
        role: ArtifactRole::WindowsSetupVars,
    };
    let pins = [pin];
    let writer = || OpenOptions::new().write(true).open(path.as_str());

    let mut active = writer().unwrap();
    assert!(matches!(
        guard_setup_vars(&pins[0], digest),
        Err(NativeRefusal::PathCustodyUnverified)
    ));
    std::io::Write::write_all(&mut active, b"modified").unwrap();
    drop(active);
    assert_eq!(pins[0].verified_content, Some(digest));
    let (index, expected_digest) = bind_installer_pin(&expected, &pins).unwrap();
    assert!(matches!(
        guard_setup_vars(&pins[index], expected_digest.unwrap()),
        Err(NativeRefusal::PathCustodyUnverified)
    ));

    std::fs::write(path.as_str(), original).unwrap();
    let guard = guard_setup_vars(&pins[0], digest).unwrap();
    assert!(writer().is_err());
    drop(guard); // The same bound object can be opened writable at handoff.
    assert!(writer().is_ok());
}

#[tokio::test(start_paused = true)]
async fn installer_release_quarantines_stalled_reopen_and_callback_at_the_deadline() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use tokio::time::{Instant, advance};

    struct Finished(mpsc::Sender<()>);
    impl Drop for Finished {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    for stall_reopen in [true, false] {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (unblock_tx, unblock_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let guard = Finished(finished_tx);
        let wall_bound = Duration::from_secs(3);
        let latch = move || {
            entered_tx.send(()).unwrap();
            unblock_rx.recv_timeout(wall_bound).unwrap();
        };
        let (reopen_latch, callback_latch) = if stall_reopen {
            (Some(latch), None)
        } else {
            (None, Some(latch))
        };
        let callback_started = Arc::new(AtomicBool::new(false));
        let started = callback_started.clone();
        let duration = Duration::from_secs(2);
        let deadline = Instant::now() + duration;
        let mut release = Box::pin(finish_release(
            StopEvidence {
                guest_shutdown: true,
                clean_process_exit: true,
                process_exited: true,
                job_empty: true,
                workers_joined: true,
                ..StopEvidence::default()
            },
            deadline,
            move || {
                if let Some(latch) = reopen_latch {
                    latch();
                }
                Ok(guard)
            },
            move || {
                started.store(true, Ordering::Release);
                if let Some(latch) = callback_latch {
                    latch();
                }
                true
            },
        ));
        assert!(parks(release.as_mut()));
        entered_rx.recv_timeout(wall_bound).unwrap();
        advance(duration).await;
        assert_eq!(release.await, StopDisposition::ChargedQuarantine);
        assert_eq!(Instant::now(), deadline);
        assert!(finished_rx.try_recv().is_err());
        unblock_tx.send(()).unwrap();
        finished_rx.recv_timeout(wall_bound).unwrap();
        assert_eq!(callback_started.load(Ordering::Acquire), !stall_reopen);
    }
}

/// The parent of an exclusive create can be empty, so the nonempty-directory
/// rule does not protect it. Whatever the file system allows, creation
/// must not land in the junction target.
#[test]
fn a_junction_on_an_empty_pinned_parent_does_not_redirect_creation() {
    let (_dir, root) = fixture_root();
    let a = format!(r"{root}\a");
    let elsewhere = format!(r"{root}\elsewhere");
    for dir in [&a, &elsewhere] {
        std::fs::create_dir(dir).unwrap();
    }
    let path = LocalPath::parse(&format!(r"{a}\new.img")).unwrap();
    let mut converted = None;
    let result = PathPin::pin_observed(&path, false, true, true, &mut |pinned| {
        if pinned == a {
            converted = Some(set_junction(&a, &elsewhere, FILE_WRITE_ATTRIBUTES));
        }
    });
    let converted = converted.expect("the race hook did not run");
    println!(
        "empty pinned parent: junction via attribute-only handle = {:?}; walk = {}",
        converted.as_ref().map_err(io::Error::raw_os_error),
        if result.is_ok() { "pinned" } else { "refused" }
    );
    assert!(
        !Path::new(&format!(r"{elsewhere}\new.img")).exists(),
        "creation followed a junction set on a pinned parent"
    );
    // Either the conversion is refused or the relative walk refuses.
    assert!(converted.is_err() || result.is_err());
    if converted.is_ok() {
        drop(result);
        std::fs::remove_dir(&a).unwrap();
    }
}
