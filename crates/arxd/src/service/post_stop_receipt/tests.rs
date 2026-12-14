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

fn observed<'a>(open: Option<&'a [u8]>, done: Option<&'a [u8]>) -> Observation<'a> {
    Observation {
        settled: true,
        manager_invocation: None,
        open,
        done,
        generation: OUTGOING,
        runtime_clean: true,
    }
}

#[test]
fn post_stop_receipt_encoding_is_canonical_and_bounded() {
    let a = activation(INVOCATION);
    let bytes = a.encode();
    assert_eq!(bytes.len(), 164);
    assert!(bytes.len() <= RECEIPT_MAX);
    assert_eq!(Activation::parse(&bytes), Some(a));
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert_eq!(
        text,
        format!(
            "v1\nboot_id={}\ninvocation={}\ngeneration={}\n",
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
        // Fields out of order.
        format!(
            "v1\ninvocation={}\nboot_id={}\ngeneration={}\n",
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
        assert_eq!(Activation::parse(variant.as_bytes()), None, "{variant:?}");
    }
    assert_eq!(Activation::parse(&[0xff; 164]), None);
    let mut oversized = bytes.clone();
    oversized.resize(RECEIPT_MAX + 1, b'\n');
    assert_eq!(Activation::parse(&oversized), None);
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
fn post_stop_completed_pair_of_the_outgoing_generation_passes() {
    let open = activation(INVOCATION).encode();
    let done = completion(&open, &activation(INVOCATION)).unwrap();
    assert_eq!(done, open);
    let mut o = observed(Some(&open), Some(&done));
    assert_eq!(verify(&o), Ok(Settled::Completed(activation(INVOCATION))));
    // The manager may still hold the unit with the same invocation.
    o.manager_invocation = Some(INVOCATION);
    assert_eq!(verify(&o), Ok(Settled::Completed(activation(INVOCATION))));
}

#[test]
fn post_stop_never_activated_requires_no_invocation_and_a_clean_runtime() {
    let clean = observed(None, None);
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
    let previous = activation([0x11; 16]).encode();
    let current = activation([0x22; 16]).encode();
    // Interrupted between open and done: done missing.
    assert_eq!(
        verify(&observed(Some(&current), None)),
        Err(Refusal::IncompletePair)
    );
    // Stale done of the previous invocation beside a newer open.
    assert_eq!(
        verify(&observed(Some(&current), Some(&previous))),
        Err(Refusal::Mismatch)
    );
    // A done without its open (open lost).
    assert_eq!(
        verify(&observed(None, Some(&previous))),
        Err(Refusal::IncompletePair)
    );
    // A clean re-run of the same generation repairs the pair.
    let done = completion(&current, &activation([0x22; 16])).unwrap();
    assert!(verify(&observed(Some(&current), Some(&done))).is_ok());
}

#[test]
fn post_stop_failed_or_unsuccessful_unit_refuses_even_with_receipts() {
    let open = activation(INVOCATION).encode();
    let mut o = observed(Some(&open), Some(&open));
    o.settled = false;
    assert_eq!(verify(&o), Err(Refusal::Unsettled));
}

#[test]
fn post_stop_incoming_generation_and_newer_invocation_refuse() {
    let open = activation(INVOCATION).encode();
    let mut o = observed(Some(&open), Some(&open));
    o.generation = INCOMING;
    assert_eq!(verify(&o), Err(Refusal::Generation));
    let mut o = observed(Some(&open), Some(&open));
    o.manager_invocation = Some([0x5f; 16]);
    assert_eq!(verify(&o), Err(Refusal::Invocation));
    let mut o = observed(Some(&open), Some(&open));
    o.runtime_clean = false;
    assert_eq!(verify(&o), Err(Refusal::RuntimeResidue));
}

#[test]
fn post_stop_malformed_receipts_refuse() {
    let open = activation(INVOCATION).encode();
    let mut bad = open.clone();
    bad.push(b'\n');
    for (a, b) in [
        (bad.as_slice(), open.as_slice()),
        (open.as_slice(), bad.as_slice()),
        (b"".as_slice(), open.as_slice()),
        (open.as_slice(), b"v1\n".as_slice()),
    ] {
        assert_eq!(verify(&observed(Some(a), Some(b))), Err(Refusal::Malformed));
    }
}

#[test]
fn post_stop_completion_binds_its_own_activation() {
    let open = activation(INVOCATION).encode();
    let own = activation(INVOCATION);
    assert_eq!(completion(&open, &own).unwrap(), open);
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
    assert_eq!(completion(b"v1\n", &own), Err(Refusal::Malformed));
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
    use super::super::linux::{complete_in, open_in, read, write};
    use super::*;
    use std::{
        fs::File,
        os::unix::fs::{PermissionsExt, symlink},
    };

    fn state() -> (tempfile::TempDir, File) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let handle = File::open(dir.path()).unwrap();
        (dir, handle)
    }

    #[test]
    fn post_stop_receipts_are_atomic_private_and_read_back() {
        let (dir, handle) = state();
        assert_eq!(read(&handle, OPEN).unwrap(), None);
        open_in(&handle, &activation(INVOCATION)).unwrap();
        let path = dir.path().join(OPEN);
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert_eq!(
            read(&handle, OPEN).unwrap(),
            Some(activation(INVOCATION).encode())
        );
        // No temp names remain beside the receipt.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [OPEN]);
        complete_in(&handle, &activation(INVOCATION)).unwrap();
        assert_eq!(read(&handle, DONE).unwrap(), read(&handle, OPEN).unwrap());
        // A clean re-run of the same generation rewrites both atomically.
        open_in(&handle, &activation([0x77; 16])).unwrap();
        assert_ne!(read(&handle, DONE).unwrap(), read(&handle, OPEN).unwrap());
        complete_in(&handle, &activation([0x77; 16])).unwrap();
        assert_eq!(read(&handle, DONE).unwrap(), read(&handle, OPEN).unwrap());
    }

    #[test]
    fn post_stop_completion_refuses_foreign_or_missing_open_and_writes_nothing() {
        let (dir, handle) = state();
        assert!(complete_in(&handle, &activation(INVOCATION)).is_err());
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
            assert!(!dir.path().join(DONE).exists());
        }
    }

    #[test]
    fn post_stop_receipt_reader_refuses_unsafe_objects() {
        type Setup = fn(&std::path::Path, &[u8]);
        let bytes = activation(INVOCATION).encode();
        let cases: [(&str, Setup); 7] = [
            ("symlink", |dir, bytes| {
                std::fs::write(dir.join("target"), bytes).unwrap();
                std::fs::set_permissions(
                    dir.join("target"),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
                symlink("target", dir.join(OPEN)).unwrap();
            }),
            ("dangling", |dir, _| {
                symlink("missing", dir.join(OPEN)).unwrap();
            }),
            ("hardlink", |dir, bytes| {
                let path = dir.join(OPEN);
                std::fs::write(&path, bytes).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                std::fs::hard_link(&path, dir.join("alias")).unwrap();
            }),
            ("oversize", |dir, _| {
                let path = dir.join(OPEN);
                std::fs::write(&path, vec![b'x'; RECEIPT_MAX + 1]).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }),
            ("mode", |dir, bytes| {
                let path = dir.join(OPEN);
                std::fs::write(&path, bytes).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }),
            ("directory", |dir, _| {
                std::fs::create_dir(dir.join(OPEN)).unwrap();
            }),
            ("fifo", |dir, _| {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    dir.join(OPEN),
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
            assert!(read(&handle, OPEN).is_err(), "{label}");
            assert!(
                complete_in(&handle, &activation(INVOCATION)).is_err(),
                "{label}"
            );
            assert!(!dir.path().join(DONE).exists(), "{label}");
        }
    }

    #[test]
    fn post_stop_writer_refuses_oversize_and_keeps_the_previous_receipt() {
        let (_dir, handle) = state();
        open_in(&handle, &activation(INVOCATION)).unwrap();
        assert!(write(&handle, OPEN, &[b'x'; RECEIPT_MAX + 1]).is_err());
        assert_eq!(
            read(&handle, OPEN).unwrap(),
            Some(activation(INVOCATION).encode())
        );
    }
}
