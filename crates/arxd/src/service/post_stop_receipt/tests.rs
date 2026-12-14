use super::*;

const BOOT: [u8; 16] = [0x1b; 16];
const INVOCATION: [u8; 16] = [0x2c; 16];
const OUTGOING: [u8; 32] = [0x3d; 32];
const INCOMING: [u8; 32] = [0x4e; 32];

fn activation(invocation: [u8; 16]) -> Activation {
    Activation {
        boot: BOOT,
        invocation,
        generation: OUTGOING,
    }
}

fn observed(receipt: Option<&[u8]>) -> Observation<'_> {
    Observation {
        settled: true,
        manager_invocation: None,
        receipt,
        generation: OUTGOING,
        runtime_clean: true,
        committing: false,
    }
}

#[test]
fn post_stop_receipt_encoding_is_canonical_and_bounded() {
    let a = activation(INVOCATION);
    let bytes = a.done();
    assert_eq!(bytes.len(), 175);
    assert!(bytes.len() <= RECEIPT_MAX);
    assert_eq!(
        Receipt::parse(&bytes),
        Some(Receipt {
            phase: Phase::Done,
            activation: a
        })
    );
    assert_eq!(
        Receipt::parse(&a.open()).map(|r| r.phase),
        Some(Phase::Open)
    );
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert_eq!(
        text,
        format!(
            "v1\nphase=done\nboot_id={}\ninvocation={}\ngeneration={}\n",
            "1b".repeat(16),
            "2c".repeat(16),
            "3d".repeat(32)
        )
    );
    let zero_invocation = text.replace(&"2c".repeat(16), &"0".repeat(32));
    let mut variants = vec![
        text.replace("v1\n", "v2\n"),
        text.replace("v1\n", ""),
        text.to_uppercase(),
        text.replace("2c2c", "2C2C"),
        text.trim_end().to_owned(),
        format!("{text}\n"),
        format!("{text}extra=1\n"),
        format!("\n{text}"),
        text.replace('\n', "\r\n"),
        text.replace("boot_id=", "boot="),
        text.replace("invocation=", "invocation= "),
        text.replacen("2c", "", 1),
        text.replacen("3d", "3d3d", 1),
        zero_invocation,
        // Unknown, missing or misplaced phases.
        text.replace("phase=done", "phase=closed"),
        text.replace("phase=done", "phase=Done"),
        text.replace("phase=done\n", ""),
        text.replace("phase=done\n", "")
            .replacen("generation=", "phase=done\ngeneration=", 1),
        // Fields out of order.
        format!(
            "v1\nphase=done\ninvocation={}\nboot_id={}\ngeneration={}\n",
            "2c".repeat(16),
            "1b".repeat(16),
            "3d".repeat(32)
        ),
        // A duplicated field.
        text.replacen(
            "invocation=",
            &format!("boot_id={}\ninvocation=", "1b".repeat(16)),
            1,
        ),
        // Boot ID with UUID hyphens is accepted only from procfs, never in a receipt.
        text.replacen(&"1b".repeat(16), "1b1b1b1b-1b1b-1b1b-1b1b-1b1b1b1b1b1b", 1),
    ];
    variants.push(String::new());
    for variant in variants {
        assert_eq!(Receipt::parse(variant.as_bytes()), None, "{variant:?}");
    }
    assert_eq!(Receipt::parse(&[0xff; 175]), None);
    let mut oversized = bytes.clone();
    oversized.resize(RECEIPT_MAX + 1, b'\n');
    assert_eq!(Receipt::parse(&oversized), None);
}

#[test]
fn post_stop_ids_and_kernel_boot_id_are_strict() {
    assert_eq!(id::<2>("0a1b"), Some([0x0a, 0x1b]));
    for bad in ["0A1B", "0a1", "0a1b2", "0000", "0a1g", "+a1b", " a1b"] {
        assert_eq!(id::<2>(bad), None, "{bad}");
    }
    let uuid = "0123abcd-4567-89ef-0123-456789abcdef\n";
    assert_eq!(
        boot_id(uuid).map(hex::encode).as_deref(),
        Some("0123abcd456789ef0123456789abcdef")
    );
    for bad in [
        "0123abcd-4567-89ef-0123-456789abcdef",
        "0123abcd-4567-89ef-0123-456789abcdef\n\n",
        "0123ABCD-4567-89ef-0123-456789abcdef\n",
        "0123abcd4567-89ef-0123-456789abcdef-\n",
        "0123abcd-4567-89ef-0123-456789abcde\n",
        "00000000-0000-0000-0000-000000000000\n",
        "0123abcd-4567-89ef-0123-4567-9abcdef\n",
    ] {
        assert_eq!(boot_id(bad), None, "{bad:?}");
    }
}

#[test]
fn post_stop_completed_receipt_of_the_outgoing_generation_passes() {
    let open = activation(INVOCATION).open();
    let done = completion(&open, &activation(INVOCATION)).unwrap();
    assert_eq!(done, activation(INVOCATION).done());
    let mut o = observed(Some(&done));
    assert_eq!(verify(&o), Ok(Settled::Completed(activation(INVOCATION))));
    // The operation may have observed the same invocation.
    o.manager_invocation = Some(INVOCATION);
    assert_eq!(verify(&o), Ok(Settled::Completed(activation(INVOCATION))));
    // A repeated post-stop of the same activation keeps the done bytes.
    assert_eq!(completion(&done, &activation(INVOCATION)).unwrap(), done);
}

/// A commit guard refuses every proof, even beside the matching `done`
/// receipt or with no receipt at all.
#[test]
fn post_stop_commit_guard_refuses_every_proof() {
    let done = activation(INVOCATION).done();
    for receipt in [Some(done.as_slice()), None] {
        for manager_invocation in [None, Some(INVOCATION)] {
            let o = Observation {
                committing: true,
                manager_invocation,
                ..observed(receipt)
            };
            assert_eq!(verify(&o), Err(Refusal::Committing));
        }
    }
    assert_eq!(Refusal::Committing.to_string(), "post-stop commit pending");
}

#[test]
fn post_stop_never_activated_requires_no_invocation_and_a_clean_runtime() {
    let clean = observed(None);
    assert_eq!(verify(&clean), Ok(Settled::NeverActivated));
    let mut o = clean;
    o.manager_invocation = Some(INVOCATION);
    assert_eq!(verify(&o), Err(Refusal::MissingEvidence));
    let mut o = clean;
    o.runtime_clean = false;
    assert_eq!(verify(&o), Err(Refusal::RuntimeResidue));
    let mut o = clean;
    o.settled = false;
    assert_eq!(verify(&o), Err(Refusal::Unsettled));
}

/// ADR 0101 required negative case: unload/reload or `reset-failed` leaves a
/// superficially good `inactive`/`success` pair with an empty `InvocationID`
/// while the activation-bound completion evidence is missing or stale.
#[test]
fn post_stop_reset_or_reloaded_unit_without_matching_done_refuses() {
    let current = activation([0x22; 16]);
    // Interrupted between open and done: the receipt is still open.
    assert_eq!(
        verify(&observed(Some(&current.open()))),
        Err(Refusal::Incomplete)
    );
    // An older activation's done while the operation observed the newer one.
    let older = activation([0x11; 16]).done();
    let mut o = observed(Some(&older));
    o.manager_invocation = Some([0x22; 16]);
    assert_eq!(verify(&o), Err(Refusal::Invocation));
    // ... and with no receipt at all.
    let mut o = observed(None);
    o.manager_invocation = Some([0x22; 16]);
    assert_eq!(verify(&o), Err(Refusal::MissingEvidence));
    // A clean re-run of the same generation completes the receipt.
    let done = completion(&current.open(), &current).unwrap();
    assert!(verify(&observed(Some(&done))).is_ok());
}

/// A receipt of an earlier host boot. An `open` one never proves, even when
/// the manager lost every invocation; a `done` one proves its own completed
/// activation; and a post-stop never completes another boot's activation.
#[test]
fn post_stop_prior_boot_receipts() {
    let prior = Activation {
        boot: [0x6a; 16],
        ..activation(INVOCATION)
    };
    let stale = prior.open();
    let o = observed(Some(&stale));
    assert_eq!(o.manager_invocation, None);
    assert_eq!(verify(&o), Err(Refusal::Incomplete));
    let mut o = observed(Some(&stale));
    o.manager_invocation = Some([0x5f; 16]);
    assert_eq!(verify(&o), Err(Refusal::Incomplete));
    let done = prior.done();
    assert_eq!(
        verify(&observed(Some(&done))),
        Ok(Settled::Completed(prior))
    );
    assert_eq!(
        completion(&stale, &activation(INVOCATION)),
        Err(Refusal::Boot)
    );
    assert_eq!(
        completion(&done, &activation(INVOCATION)),
        Err(Refusal::Boot)
    );
}

#[test]
fn post_stop_failed_or_unsuccessful_unit_refuses_even_with_a_done_receipt() {
    let done = activation(INVOCATION).done();
    let mut o = observed(Some(&done));
    o.settled = false;
    assert_eq!(verify(&o), Err(Refusal::Unsettled));
}

#[test]
fn post_stop_incoming_generation_and_newer_invocation_refuse() {
    let done = activation(INVOCATION).done();
    let mut o = observed(Some(&done));
    o.generation = INCOMING;
    assert_eq!(verify(&o), Err(Refusal::Generation));
    let mut o = observed(Some(&done));
    o.manager_invocation = Some([0x5f; 16]);
    assert_eq!(verify(&o), Err(Refusal::Invocation));
    let mut o = observed(Some(&done));
    o.runtime_clean = false;
    assert_eq!(verify(&o), Err(Refusal::RuntimeResidue));
}

#[test]
fn post_stop_malformed_receipts_refuse() {
    let mut bad = activation(INVOCATION).done();
    bad.push(b'\n');
    for receipt in [bad.as_slice(), b"", b"v1\n"] {
        assert_eq!(
            verify(&observed(Some(receipt))),
            Err(Refusal::Malformed),
            "{receipt:?}"
        );
        assert_eq!(
            completion(receipt, &activation(INVOCATION)),
            Err(Refusal::Malformed)
        );
    }
}

#[test]
fn post_stop_completion_binds_its_own_activation() {
    let open = activation(INVOCATION).open();
    let own = activation(INVOCATION);
    assert_eq!(completion(&open, &own).unwrap(), own.done());
    for (own, refusal) in [
        (
            Activation {
                generation: INCOMING,
                ..own
            },
            Refusal::Generation,
        ),
        (
            Activation {
                invocation: [0x5f; 16],
                ..own
            },
            Refusal::Invocation,
        ),
        (
            Activation {
                boot: [0x6a; 16],
                ..own
            },
            Refusal::Boot,
        ),
    ] {
        assert_eq!(completion(&open, &own), Err(refusal));
    }
}

#[test]
fn post_stop_runtime_residue_names() {
    for name in [
        b"arxd.sock".as_slice(),
        b".arxd-0123456789abcdef0123456789abcdef",
        b".arxd-",
        b".arxd-x",
    ] {
        assert!(residue(name));
    }
    for name in [
        b".".as_slice(),
        b"..",
        b"installed",
        b"arxd.sock.old",
        b"arxd",
        b".arxd",
    ] {
        assert!(!residue(name));
    }
}

#[cfg(target_os = "linux")]
mod linux_files {
    use super::super::linux::{
        complete_in, complete_with, current_boot, open_in, pending, read, running_generation, write,
    };
    use super::*;
    use std::{
        fs::File,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    };

    fn state() -> (tempfile::TempDir, File) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let handle = File::open(dir.path()).unwrap();
        (dir, handle)
    }

    fn names(dir: &tempfile::TempDir) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    }

    /// The outgoing owner's proof after a reset unit: settled, no invocation.
    fn reset_proof(handle: &File) -> Result<Settled, Refusal> {
        let receipt = read(handle, RECEIPT).unwrap();
        verify(&Observation {
            committing: pending(handle).unwrap(),
            ..observed(receipt.as_deref())
        })
    }

    #[test]
    fn post_stop_receipt_is_atomic_private_and_read_back() {
        let (dir, handle) = state();
        assert_eq!(read(&handle, RECEIPT).unwrap(), None);
        open_in(&handle, &activation(INVOCATION)).unwrap();
        let path = dir.path().join(RECEIPT);
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert_eq!(
            read(&handle, RECEIPT).unwrap(),
            Some(activation(INVOCATION).open())
        );
        // No temp names remain beside the receipt.
        assert_eq!(names(&dir), [RECEIPT]);
        complete_in(&handle, &activation(INVOCATION)).unwrap();
        assert_eq!(
            read(&handle, RECEIPT).unwrap(),
            Some(activation(INVOCATION).done())
        );
        assert_eq!(names(&dir), [RECEIPT]);
        // A clean re-run of the same generation reopens and completes.
        open_in(&handle, &activation([0x77; 16])).unwrap();
        assert_eq!(reset_proof(&handle), Err(Refusal::Incomplete));
        complete_in(&handle, &activation([0x77; 16])).unwrap();
        assert_eq!(
            reset_proof(&handle),
            Ok(Settled::Completed(activation([0x77; 16])))
        );
        assert_eq!(names(&dir), [RECEIPT]);
    }

    #[test]
    fn post_stop_completion_refuses_foreign_or_missing_open_and_writes_nothing() {
        let (_dir, handle) = state();
        assert!(complete_in(&handle, &activation(INVOCATION)).is_err());
        assert_eq!(read(&handle, RECEIPT).unwrap(), None);
        open_in(&handle, &activation(INVOCATION)).unwrap();
        for own in [
            activation([0x5f; 16]),
            Activation {
                generation: INCOMING,
                ..activation(INVOCATION)
            },
            Activation {
                boot: [0x6a; 16],
                ..activation(INVOCATION)
            },
        ] {
            assert!(complete_in(&handle, &own).is_err());
            assert_eq!(
                read(&handle, RECEIPT).unwrap(),
                Some(activation(INVOCATION).open())
            );
        }
    }

    /// ADR 0101: a failed or interrupted completion never leaves acceptable
    /// proof, even when the restoration of the open receipt fails too or
    /// never runs and the visible receipt stays `done`. A readback fault
    /// stops before the guard; every later fault before the durable commit
    /// leaves the guard, and the reset owner proof refuses. A clean retry of
    /// the same post-stop, or a clean start and stop, then passes.
    #[test]
    fn post_stop_completion_faults_leave_no_acceptable_proof() {
        use super::super::faults::ALL;
        for (label, fault, visible_done, guarded) in ALL {
            for restart in [false, true] {
                let (dir, handle) = state();
                let own = activation(INVOCATION);
                open_in(&handle, &own).unwrap();
                assert_eq!(reset_proof(&handle), Err(Refusal::Incomplete), "{label}");
                assert!(
                    complete_with(&handle, &own, Some(fault)).is_err(),
                    "{label}"
                );
                let visible = if visible_done { own.done() } else { own.open() };
                assert_eq!(read(&handle, RECEIPT).unwrap(), Some(visible), "{label}");
                assert_eq!(pending(&handle).unwrap(), guarded, "{label}");
                let expected = match (guarded, visible_done) {
                    (true, _) => Err(Refusal::Committing),
                    (false, true) => Ok(Settled::Completed(own)),
                    (false, false) => Err(Refusal::Incomplete),
                };
                assert_eq!(reset_proof(&handle), expected, "{label}");
                let next = if restart {
                    // A clean start clears the guard only with its own open.
                    let next = activation([0x77; 16]);
                    open_in(&handle, &next).unwrap();
                    assert!(!pending(&handle).unwrap(), "{label}");
                    assert_eq!(reset_proof(&handle), Err(Refusal::Incomplete), "{label}");
                    next
                } else {
                    own
                };
                complete_in(&handle, &next).unwrap();
                assert_eq!(
                    reset_proof(&handle),
                    Ok(Settled::Completed(next)),
                    "{label}"
                );
                // Only an interruption leaves its temps behind.
                let mut expected = names(&dir);
                expected.retain(|name| !name.to_string_lossy().ends_with(".tmp"));
                assert_eq!(expected, [RECEIPT], "{label}");
                if label != "interrupted after commit" {
                    assert_eq!(names(&dir), [RECEIPT], "{label}");
                }
            }
        }
    }

    /// Any object at the guard name refuses the proof; the writer refuses an
    /// unsafe guard and leaves the open receipt alone.
    #[test]
    fn post_stop_unsafe_commit_guard_refuses() {
        let own = activation(INVOCATION);
        for label in [
            "regular",
            "symlink",
            "dangling",
            "directory",
            "mode",
            "fifo",
        ] {
            let (dir, handle) = state();
            open_in(&handle, &own).unwrap();
            complete_in(&handle, &own).unwrap();
            assert_eq!(reset_proof(&handle), Ok(Settled::Completed(own)), "{label}");
            let path = dir.path().join(COMMITTING);
            match label {
                "regular" | "mode" => {
                    std::fs::write(&path, own.done()).unwrap();
                    let mode = if label == "mode" { 0o644 } else { 0o600 };
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                }
                "symlink" => symlink(RECEIPT, &path).unwrap(),
                "dangling" => symlink("missing", &path).unwrap(),
                "directory" => std::fs::create_dir(&path).unwrap(),
                _ => rustix::fs::mknodat(
                    rustix::fs::CWD,
                    &path,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                    0,
                )
                .unwrap(),
            }
            assert_eq!(reset_proof(&handle), Err(Refusal::Committing), "{label}");
            if label != "regular" {
                // Only a conforming guard of an earlier attempt is replaced.
                assert!(complete_in(&handle, &own).is_err(), "{label}");
                assert_eq!(read(&handle, RECEIPT).unwrap(), Some(own.done()), "{label}");
                assert_eq!(reset_proof(&handle), Err(Refusal::Committing), "{label}");
            } else {
                complete_in(&handle, &own).unwrap();
                assert_eq!(reset_proof(&handle), Ok(Settled::Completed(own)), "{label}");
            }
        }
    }

    #[test]
    fn post_stop_receipt_reader_refuses_unsafe_objects() {
        type Setup = fn(&std::path::Path, &[u8]);
        let bytes = activation(INVOCATION).open();
        let cases: [(&str, Setup); 7] = [
            ("symlink", |dir, bytes| {
                std::fs::write(dir.join("target"), bytes).unwrap();
                std::fs::set_permissions(
                    dir.join("target"),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
                symlink("target", dir.join(RECEIPT)).unwrap();
            }),
            ("dangling", |dir, _| {
                symlink("missing", dir.join(RECEIPT)).unwrap();
            }),
            ("hardlink", |dir, bytes| {
                let path = dir.join(RECEIPT);
                std::fs::write(&path, bytes).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                std::fs::hard_link(&path, dir.join("alias")).unwrap();
            }),
            ("oversize", |dir, _| {
                let path = dir.join(RECEIPT);
                std::fs::write(&path, vec![b'x'; RECEIPT_MAX + 1]).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }),
            ("mode", |dir, bytes| {
                let path = dir.join(RECEIPT);
                std::fs::write(&path, bytes).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }),
            ("directory", |dir, _| {
                std::fs::create_dir(dir.join(RECEIPT)).unwrap();
            }),
            ("fifo", |dir, _| {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    dir.join(RECEIPT),
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                    0,
                )
                .unwrap();
            }),
        ];
        for (label, setup) in cases {
            let (dir, handle) = state();
            setup(dir.path(), &bytes);
            let before = std::fs::symlink_metadata(dir.path().join(RECEIPT)).unwrap();
            assert!(read(&handle, RECEIPT).is_err(), "{label}");
            assert!(
                complete_in(&handle, &activation(INVOCATION)).is_err(),
                "{label}"
            );
            let after = std::fs::symlink_metadata(dir.path().join(RECEIPT)).unwrap();
            assert_eq!(
                (before.ino(), before.len()),
                (after.ino(), after.len()),
                "{label}"
            );
        }
    }

    #[test]
    fn post_stop_writer_refuses_oversize_and_keeps_the_previous_receipt() {
        let (dir, handle) = state();
        open_in(&handle, &activation(INVOCATION)).unwrap();
        assert!(write(&handle, &[b'x'; RECEIPT_MAX + 1]).is_err());
        assert_eq!(
            read(&handle, RECEIPT).unwrap(),
            Some(activation(INVOCATION).open())
        );
        assert_eq!(names(&dir), [RECEIPT]);
    }

    #[test]
    fn post_stop_procfs_boot_and_generation_match_independent_reads() {
        let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        assert_eq!(current_boot().unwrap(), boot_id(&text).unwrap());
        let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        if image.len() as u64 <= super::super::IMAGE_MAX {
            use sha2::{Digest, Sha256};
            let expected: [u8; 32] = Sha256::digest(&image).into();
            assert_eq!(running_generation().unwrap(), expected);
        } else {
            assert!(running_generation().is_err());
        }
    }
}
