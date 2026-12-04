mod tests {
    use super::*;

    #[test]
    fn diagnostic_mode_cannot_enter_paused_preparation_or_live_sampling() {
        assert_eq!(
            require_paused(false),
            Err(NativeRefusal::DistributionUnverified)
        );
        assert_eq!(require_paused(true), Ok(()));
    }

    #[test]
    fn exact_release_binds_two_held_images_and_the_expected_current_image() {
        let scratch = tempfile::tempdir().unwrap();
        let image = |name, data: &[u8]| {
            let path = scratch.path().join(name);
            std::fs::write(&path, data).unwrap();
            ReleaseImage {
                path: path.to_str().unwrap().to_owned(),
                size: data.len() as u64,
                sha256: hex::encode(crate::vm::qualification_record::digest(data)),
            }
        };
        let mut release = ReleaseEnrollment {
            daemon: image("arxd.exe", b"reviewed daemon fixture"),
            qualifier: image("arx-vm-qualify.exe", b"reviewed qualifier fixture"),
        };
        let qualifier_path = local(&release.qualifier.path).unwrap();
        let evidence = LocalPath::parse(scratch.path().join("evidence").to_str().unwrap()).unwrap();
        let (qualified, pins) = hold_release(&release, &qualifier_path, &evidence, false).unwrap();
        let daemon = local(&release.daemon.path).unwrap();
        let (deployed, foreground_pins) = hold_release(&release, &daemon, &evidence, true).unwrap();
        assert_eq!(qualified, deployed);
        assert!(hold_release(&release, &qualifier_path, &evidence, true).is_err());
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&release.daemon.path)
                .is_err(),
            "release pin excludes writers"
        );
        assert!(
            hold_release(
                &release,
                &local(&release.daemon.path).unwrap(),
                &evidence,
                false
            )
            .is_err()
        );
        drop(pins);
        drop(foreground_pins);
        release.daemon.size += 1;
        assert!(hold_release(&release, &qualifier_path, &evidence, false).is_err());
    }

    #[test]
    fn canonical_sid_round_trips_only_exact_spellings() {
        assert!(canonical_sid("S-1-5-18").is_ok());
        assert!(canonical_sid("S-1-12-1-1111111111-2222222222-3333333333-4044444444").is_ok());
        for bad in ["s-1-5-18", "S-1-5-018", "S-1-0x5-18", "SY", "S-1-5-18 ", ""] {
            assert_eq!(
                canonical_sid(bad).err(),
                Some(NativeRefusal::IdentityUnverified),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn enrolled_roots_must_be_disjoint_and_contained() {
        let p = |raw: &str| LocalPath::parse(raw).unwrap();
        let (enrollment, root, outer, backing, bundle, evidence) = (
            p(r"C:\Owner\enrollment.json"),
            p(r"T:\trial"),
            p(r"D:\"),
            p(r"D:\Arx\trial.vhdx"),
            p(r"C:\Arx\qemu"),
            p(r"D:\Arx\evidence"),
        );
        assert!(roots_disjoint(
            &enrollment,
            &root,
            &outer,
            &backing,
            &bundle,
            &evidence
        ));
        for (name, enrollment, root, outer, backing, bundle, evidence) in [
            (
                "evidence is a drive root",
                &enrollment,
                &root,
                &outer,
                &backing,
                &bundle,
                &p(r"D:\"),
            ),
            (
                "evidence outside outer",
                &enrollment,
                &root,
                &outer,
                &backing,
                &bundle,
                &p(r"C:\e"),
            ),
            (
                "evidence holds backing",
                &enrollment,
                &root,
                &outer,
                &backing,
                &bundle,
                &p(r"D:\Arx"),
            ),
            (
                "trial root is a drive",
                &enrollment,
                &p(r"T:\"),
                &outer,
                &backing,
                &bundle,
                &evidence,
            ),
            (
                "outer is not D",
                &enrollment,
                &root,
                &p(r"E:\"),
                &backing,
                &bundle,
                &evidence,
            ),
            (
                "backing outside outer",
                &enrollment,
                &root,
                &outer,
                &p(r"C:\b.vhdx"),
                &bundle,
                &evidence,
            ),
            (
                "bundle in trial root",
                &enrollment,
                &root,
                &outer,
                &backing,
                &p(r"T:\trial\q"),
                &evidence,
            ),
            (
                "enrollment in trial root",
                &p(r"T:\trial\e.json"),
                &root,
                &outer,
                &backing,
                &bundle,
                &evidence,
            ),
            (
                "enrollment in evidence",
                &p(r"D:\Arx\evidence\e.json"),
                &root,
                &outer,
                &backing,
                &bundle,
                &evidence,
            ),
        ] {
            assert!(
                !roots_disjoint(enrollment, root, outer, backing, bundle, evidence),
                "{name}"
            );
        }
    }

    type Mutation = (&'static str, fn(&mut ConsoleEvidence));

    fn account(user: &str, domain: &str) -> Option<WtsAccount> {
        Some(WtsAccount {
            user: user.to_owned(),
            domain: domain.to_owned(),
        })
    }

    pub(super) fn console() -> ConsoleEvidence {
        let wts = WtsSample {
            session: 2,
            state: WTSActive,
            flags: WTS_SESSIONSTATE_UNLOCK.cast_signed(),
            logon: 100,
            input: 100,
            current: 100 + IDLE_TICKS,
        };
        let lsa = LsaLogon {
            logon_type: LOGON_INTERACTIVE,
            session: 2,
            logon_time: 150,
            owner: true,
            user: "Owner".to_owned(),
            domain: "AzureAD".to_owned(),
        };
        ConsoleEvidence {
            token_session: 2,
            active_console: 2,
            accounts: [account("Owner", "AzureAD"), account("Owner", "AzureAD")],
            wts: [
                wts,
                WtsSample {
                    current: wts.current + 10,
                    ..wts
                },
            ],
            lsa: [lsa.clone(), lsa],
            token_stable: true,
            now: wts.current + 20,
            local_input: None,
        }
    }

    fn console_decision(e: &ConsoleEvidence) -> Result<bool, NativeRefusal> {
        match console_source(e, activity::View::Admission)? {
            activity::Source::Wts => Ok(activity::Input::wts(e.wts[1]).idle),
            activity::Source::Local => Err(NativeRefusal::OwnerActivityUnverified),
        }
    }

    #[test]
    fn console_idle_requires_a_stable_correlated_owner_session() {
        assert_eq!(console_decision(&console()), Ok(true));
        let mut active = console();
        active.wts[1].input = active.wts[1].current - 1;
        assert_eq!(
            console_decision(&active),
            Ok(false),
            "recent input is owner activity"
        );
        // Account names compare case-insensitively on both sides.
        let mut cased = console();
        cased.accounts = [account("OWNER", "azuread"), account("OWNER", "azuread")];
        assert_eq!(console_decision(&cased), Ok(true));

        let cases: [Mutation; 25] = [
            ("unreadable WTS account", |e| e.accounts = [None, None]),
            ("LSA record names another account", |e| {
                e.lsa[0].user = "Other".to_owned();
                e.lsa[1].user = "Other".to_owned();
            }),
            ("LSA record names another domain", |e| {
                e.lsa[0].domain = "WORKGROUP".to_owned();
                e.lsa[1].domain = "WORKGROUP".to_owned();
            }),
            ("empty names on both sides", |e| {
                e.lsa[0].user = String::new();
                e.lsa[1].user = String::new();
                e.accounts = [account("", "AzureAD"), account("", "AzureAD")];
            }),
            ("qualified names on both sides", |e| {
                e.accounts = [
                    account(r"AzureAD\Owner", "AzureAD"),
                    account(r"AzureAD\Owner", "AzureAD"),
                ];
                e.lsa[0].user = r"AzureAD\Owner".to_owned();
                e.lsa[1].user = r"AzureAD\Owner".to_owned();
            }),
            ("truncated WTS name", |e| {
                e.accounts = [account("Own", "AzureAD"), account("Own", "AzureAD")];
            }),
            ("account name changed", |e| {
                e.accounts[1] = account("Owner2", "AzureAD");
            }),
            ("token incarnation changed", |e| e.token_stable = false),
            ("switched console", |e| e.active_console = 3),
            ("session mismatch", |e| e.wts[1].session = 3),
            ("disconnected", |e| e.wts[1].state = WTSDisconnected),
            ("locked", |e| {
                e.wts[0].flags = WTS_SESSIONSTATE_LOCK.cast_signed();
            }),
            ("logon incarnation changed", |e| e.wts[1].logon = 101),
            ("input before logon", |e| {
                e.wts[0].input = 99;
                e.wts[1].input = 99;
            }),
            ("WTS clock backwards", |e| {
                e.wts[1].current = e.wts[0].current - 1;
            }),
            ("stale sample", |e| {
                e.now = e.wts[1].current + LIVE_TICKS + 1;
            }),
            ("sample from the future", |e| e.now = e.wts[1].current - 1),
            ("remote LSA logon", |e| e.lsa[0].logon_type = 10),
            ("cached LSA logon", |e| e.lsa[1].logon_type = 11),
            ("LSA session differs", |e| e.lsa[1].session = 3),
            ("LSA SID differs", |e| e.lsa[0].owner = false),
            ("LSA record changed", |e| e.lsa[1].logon_time = 151),
            ("LSA names changed between samples", |e| {
                e.lsa[1].user = "Other".to_owned();
            }),
            ("LSA logon far from WTS logon", |e| {
                e.lsa[0].logon_time = 100 + LOGON_SKEW_TICKS + 1;
                e.lsa[1].logon_time = 100 + LOGON_SKEW_TICKS + 1;
            }),
            ("zero LSA logon time", |e| {
                e.lsa[0].logon_time = 0;
                e.lsa[1].logon_time = 0;
            }),
        ];
        for (name, mutate) in cases {
            let mut evidence = console();
            mutate(&mut evidence);
            assert_eq!(
                console_decision(&evidence),
                Err(NativeRefusal::OwnerActivityUnverified),
                "{name}"
            );
        }
    }

    #[test]
    fn guid_spellings_parse_to_exact_bytes() {
        assert_eq!(
            parse_guid("0123abcd-4567-89AB-cdef-0123456789ab"),
            Some([
                0x01, 0x23, 0xab, 0xcd, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
                0x89, 0xab
            ])
        );
        for bad in [
            "0123abcd-4567-89ab-cdef-0123456789a",
            "0123abcd-4567-89ab-cdef-0123456789abc",
            "0123abcd_4567-89ab-cdef-0123456789ab",
            "0123abcd-4567-89ab-cdef-0123456789ag",
            "0123abcd-4567-89ab-cdef--123456789ab",
            "{123abcd-4567-89ab-cdef-0123456789ab}",
        ] {
            assert_eq!(parse_guid(bad), None, "{bad}");
        }
    }

    /// A private file owned by the current user, as the owner enrolls it.
    fn private_file(dir: &Path, name: &str, bytes: &[u8]) -> String {
        use std::io::Write;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        };
        let user = current_user().unwrap();
        let mut text = null_mut();
        assert_ne!(
            unsafe { ConvertSidToStringSidW(user_sid(&user), &raw mut text) },
            0
        );
        let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
        let me = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) }).unwrap();
        unsafe { LocalFree(text.cast()) };
        let mut descriptor = null_mut();
        let sddl = wide(format!("O:{me}D:P(A;;FA;;;{me})"));
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &raw mut descriptor,
                    null_mut(),
                )
            },
            0
        );
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let path = dir.join(name);
        let handle = unsafe {
            CreateFileW(
                wide(&path).as_ptr(),
                FILE_GENERIC_WRITE,
                0,
                &raw const attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        unsafe { LocalFree(descriptor) };
        let mut file = File::from(unsafe { owned(handle) }.unwrap());
        file.write_all(bytes).unwrap();
        path.to_str().unwrap().to_owned()
    }

    #[test]
    fn identity_is_refused_before_any_root_is_pinned_or_output_claimed() {
        let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let evidence = root.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        let pin = r#"{"volume":1,"file":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}"#;
        // Every root is unusable, so only an identity check that runs first
        // can produce the identity refusal.
        for (index, owner) in ["S-1-5-21-1-2-3-1001", "S-1-5-018"].iter().enumerate() {
            let enrollment = format!(
                r#"{{"owner_sid":"{owner}","stock_bundle":"Q:\\missing\\qemu","trial_root":"T:\\missing","trial_volume":{pin},"trial_volume_guid":"none","trial_identity":{pin},"outer_root":"D:\\","backing_file":"D:\\missing\\trial.vhdx","backing_identity":{pin}}}"#
            );
            let file = private_file(
                root.path(),
                &format!("enrollment-{index}.json"),
                enrollment.as_bytes(),
            );
            assert_eq!(
                preflight(&file, evidence.to_str().unwrap()).err(),
                Some(NativeRefusal::IdentityUnverified),
                "{owner}"
            );
            assert_eq!(std::fs::read_dir(&evidence).unwrap().count(), 0);
        }
    }
}
