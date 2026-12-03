struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn parse(sddl: &str) -> Self {
        let mut raw = null_mut();
        // The SDDL string is NUL-terminated and the result uses LocalFree.
        succeeded(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                1,
                &raw mut raw,
                null_mut(),
            )
        })
        .unwrap();
        Self(raw)
    }

    fn dacl(&self) -> *const ACL {
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
        // The ACL view remains backed by this descriptor allocation.
        succeeded(unsafe {
            GetSecurityDescriptorDacl(self.0, &raw mut present, &raw mut dacl, &raw mut defaulted)
        })
        .unwrap();
        dacl
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0) };
    }
}

/// The current `TokenUser` allocation and its SDDL string form.
pub(super) fn current_user() -> (Vec<usize>, String) {
    // The pseudo-handle needs no close; the token handle is owned.
    let token = current_process_token(TOKEN_QUERY).unwrap();
    let data = token_data(&token, TokenUser).unwrap();
    let mut text = null_mut();
    // The SID stays inside `data`; the string is LocalFree'd after copying.
    let string = unsafe {
        let sid = (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        succeeded(ConvertSidToStringSidW(sid, &raw mut text)).unwrap();
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let string = String::from_utf16(std::slice::from_raw_parts(text, len)).unwrap();
        LocalFree(text.cast());
        string
    };
    (data, string)
}

fn create_with(path: &str, sddl: &str) -> File {
    let descriptor = Descriptor::parse(sddl);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // The descriptor outlives this synchronous exclusive creation.
    let handle = unsafe {
        owned(CreateFileW(
            wide(path).as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        ))
    }
    .unwrap();
    File::from(handle)
}

#[test]
fn vm_acl_requires_the_exact_owner_and_ordered_explicit_dacl() {
    let (_dir, root) = fixture_root();
    let (user_data, user) = current_user();
    // `user_data` backs this SID for the rest of the test.
    let me = unsafe { (*user_data.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let network = LocalSid::parse("S-1-5-2").unwrap();
    let system = LocalSid::parse("S-1-5-18").unwrap();
    let entry = |deny, sid, mask| vm_acl::Entry { deny, sid, mask };
    let expected = [
        entry(true, network.0, FILE_ALL_ACCESS),
        entry(false, me, FILE_ALL_ACCESS),
        entry(false, system.0, FILE_GENERIC_READ),
    ];
    let exact_sddl = format!("O:{user}D:P(D;;FA;;;NU)(A;;FA;;;{user})(A;;0x120089;;;SY)");
    let file = create_with(&format!(r"{root}\exact.bin"), &exact_sddl);
    // Every SID pointer is backed by a value that outlives the check.
    let check = |file: &File, owner: PSID, entries: &[vm_acl::Entry]| unsafe {
        vm_acl::exact(file, owner, entries)
    };
    assert!(check(&file, me, &expected), "positive exact match");
    assert!(!check(&file, system.0, &expected), "wrong owner");
    let reordered = [
        entry(false, me, FILE_ALL_ACCESS),
        entry(true, network.0, FILE_ALL_ACCESS),
        entry(false, system.0, FILE_GENERIC_READ),
    ];
    assert!(!check(&file, me, &reordered), "reordered entries");
    let wider = [
        entry(true, network.0, FILE_ALL_ACCESS),
        entry(false, me, FILE_ALL_ACCESS),
        entry(false, system.0, FILE_ALL_ACCESS),
    ];
    assert!(!check(&file, me, &wider), "wrong mask");
    let allowed = [
        entry(false, network.0, FILE_ALL_ACCESS),
        entry(false, me, FILE_ALL_ACCESS),
        entry(false, system.0, FILE_GENERIC_READ),
    ];
    assert!(!check(&file, me, &allowed), "deny recorded as allow");
    assert!(!check(&file, me, &expected[..2]), "unexpected extra ACE");
    let extra = create_with(
        &format!(r"{root}\extra.bin"),
        &format!("{exact_sddl}(A;;0x120089;;;WD)"),
    );
    assert!(!check(&extra, me, &expected), "extra Everyone ACE");
    let open = create_with(
        &format!(r"{root}\null.bin"),
        &format!("O:{user}D:NO_ACCESS_CONTROL"),
    );
    assert!(!check(&open, me, &expected), "null DACL");
    assert!(!check(&open, me, &[]), "null DACL with no entries");
    // Inherited and inheritable flags are never an exact explicit match.
    let only_system = [entry(false, system.0, FILE_ALL_ACCESS)];
    for (sddl, accepted) in [
        ("D:(A;;FA;;;SY)", true),
        ("D:(A;ID;FA;;;SY)", false),
        ("D:(A;OI;FA;;;SY)", false),
        ("D:(A;CIIO;FA;;;SY)", false),
        ("D:(D;;FA;;;SY)", false),
    ] {
        let descriptor = Descriptor::parse(sddl);
        // The descriptor backs the ACL for this call.
        let matched = unsafe { vm_acl::matches(descriptor.dacl(), &only_system) };
        assert_eq!(matched, accepted, "{sddl}");
    }
    // A missing DACL never matches.
    assert!(!unsafe { vm_acl::matches(null(), &[]) });
}

fn group(sid: &LocalSid, attributes: i32) -> SID_AND_ATTRIBUTES {
    SID_AND_ATTRIBUTES {
        Sid: sid.0,
        Attributes: attributes.cast_unsigned(),
    }
}

#[test]
fn dedicated_and_current_user_token_policies_stay_distinct() {
    use windows_sys::Win32::System::SystemServices::*;
    for (kind, dedicated, current) in [
        (TokenElevationTypeDefault, true, true),
        (TokenElevationTypeLimited, false, true),
        (TokenElevationTypeFull, false, false),
    ] {
        assert_eq!(TokenMode::Dedicated.accepts_elevation(kind), dedicated);
        assert_eq!(TokenMode::CurrentUser.accepts_elevation(kind), current);
    }
    let users = LocalSid::parse("S-1-5-32-545").unwrap();
    let admins = LocalSid::parse("S-1-5-32-544").unwrap();
    let hyperv = LocalSid::parse("S-1-5-32-578").unwrap();
    let system = LocalSid::parse("S-1-5-18").unwrap();
    let enabled = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
    let deny = SE_GROUP_USE_FOR_DENY_ONLY;
    for (name, entries, dedicated, current) in [
        ("ordinary group", vec![group(&users, enabled)], true, true),
        (
            "deny-only Administrators",
            vec![group(&admins, deny)],
            false,
            true,
        ),
        (
            "deny-only Hyper-V Administrators",
            vec![group(&hyperv, deny)],
            false,
            true,
        ),
        (
            "enabled Administrators",
            vec![group(&admins, enabled)],
            false,
            false,
        ),
        (
            "Administrators neither enabled nor deny-only",
            vec![group(&admins, 0)],
            false,
            false,
        ),
        (
            "deny-only but enabled",
            vec![group(&admins, deny | SE_GROUP_ENABLED)],
            false,
            false,
        ),
        (
            "enabled Hyper-V Administrators",
            vec![group(&hyperv, enabled)],
            false,
            false,
        ),
        (
            "SYSTEM even deny-only",
            vec![group(&system, deny)],
            false,
            false,
        ),
        (
            "unknown attribute bits",
            vec![group(&users, enabled | SE_GROUP_RESOURCE)],
            true,
            false,
        ),
    ] {
        assert_eq!(
            TokenMode::Dedicated.accepts_groups(&entries),
            dedicated,
            "{name}"
        );
        assert_eq!(
            TokenMode::CurrentUser.accepts_groups(&entries),
            current,
            "{name}"
        );
    }
}

#[test]
fn dedicated_mode_still_refuses_a_shared_owner_and_supervisor() {
    let same = "S-1-5-21-1-2-3-1001";
    let error = VmToken::derive_checked(same, same).err().unwrap();
    assert_eq!(error.to_string(), "owner and supervisor must differ");
    assert_eq!(
        VmToken::derive(same, same).err(),
        Some(NativeRefusal::IdentityUnverified)
    );
}

#[test]
fn restricted_child_groups_must_match_the_captured_parent_masks() {
    use windows_sys::Win32::System::SystemServices::*;
    let users = LocalSid::parse("S-1-5-32-545").unwrap();
    let interactive = LocalSid::parse("S-1-5-4").unwrap();
    let other = LocalSid::parse("S-1-5-11").unwrap();
    let enabled = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
    let parent = [group(&users, enabled), group(&interactive, enabled)];
    let policy = captured_groups(&parent).unwrap();
    assert!(verify_groups_typed(&policy, &parent).is_ok());
    for (name, child) in [
        (
            "mask changed",
            vec![
                group(&users, SE_GROUP_USE_FOR_DENY_ONLY),
                group(&interactive, enabled),
            ],
        ),
        (
            "order swapped",
            vec![group(&interactive, enabled), group(&users, enabled)],
        ),
        ("group missing", vec![group(&users, enabled)]),
        (
            "group added",
            vec![
                group(&users, enabled),
                group(&interactive, enabled),
                group(&other, enabled),
            ],
        ),
        (
            "group replaced",
            vec![group(&users, enabled), group(&other, enabled)],
        ),
    ] {
        let err = verify_groups_typed(&policy, &child).err().unwrap();
        assert_eq!(
            err.into_invalidation(),
            Invalidation::Confirmed(NativeRefusal::IdentityUnverified),
            "{name}"
        );
    }
    // An invalid SID entry fails decoding as I/O (Indeterminate), not Mismatch.
    let invalid_sid = [SID_AND_ATTRIBUTES {
        Sid: null_mut(),
        Attributes: enabled.cast_unsigned(),
    }];
    assert_eq!(
        verify_groups_typed(&policy, &invalid_sid)
            .err()
            .unwrap()
            .into_invalidation(),
        Invalidation::Indeterminate(NativeRefusal::IdentityUnverified)
    );
    // Null DACL is a measured mismatch (Ok(false)), not a GetAce error.
    let expected_acl = [vm_acl::Entry {
        deny: false,
        sid: users.0,
        mask: FILE_ALL_ACCESS,
    }];
    assert!(!unsafe { vm_acl::matches_typed(null(), &expected_acl) }.unwrap());
    // A malformed ACL whose AceCount exceeds its AclSize makes Win32 GetAce
    // fail cleanly with an OS error, which must propagate as Err (I/O /
    // Indeterminate) rather than Ok(false) (Mismatch / Confirmed).
    let mut malformed = ACL {
        AclRevision: u8::try_from(ACL_REVISION).unwrap(),
        Sbz1: 0,
        AclSize: u16::try_from(size_of::<ACL>()).unwrap(),
        AceCount: 0,
        Sbz2: 0,
    };
    assert_ne!(
        unsafe {
            InitializeAcl(
                &raw mut malformed,
                u32::try_from(size_of::<ACL>()).unwrap(),
                ACL_REVISION,
            )
        },
        0
    );
    malformed.AceCount = 1;
    let ace_err = unsafe { vm_acl::matches_typed(&raw const malformed, &expected_acl) }
        .expect_err("GetAce must fail when AceCount exceeds AclSize");
    assert_eq!(
        TokenCheckError::Io(ace_err).into_invalidation(),
        Invalidation::Indeterminate(NativeRefusal::IdentityUnverified)
    );
}

fn assert_profile_indeterminate_does_not_revoke_epoch(
    token: &VmToken,
    clone_identity: &impl Fn() -> Identity,
    groups: &[(Vec<u8>, u32)],
    failure: impl FnOnce() -> TokenCheckError,
) {
    const ID_REFUSAL: NativeRefusal = NativeRefusal::IdentityUnverified;
    let (epoch, sample) = open_test_epoch();
    let refresh = epoch.refresh(
        || {
            token
                .verify_current_profile_with(|| Ok(()), || Err(failure()), || Ok(()))
                .map_err(TokenCheckError::into_invalidation)?;
            Ok(sample)
        },
        || sample.captured,
    );
    assert_eq!(refresh, Err(Invalidation::Indeterminate(ID_REFUSAL)));
    assert!(!epoch.effects_revoked());
    assert!(
        epoch
            .refresh(
                || {
                    token
                        .verify_current_profile_with(
                            || Ok(()),
                            || Ok((clone_identity(), groups.to_vec())),
                            || Ok(()),
                        )
                        .map_err(TokenCheckError::into_invalidation)?;
                    Ok(sample)
                },
                || sample.captured,
            )
            .is_ok()
    );
}

fn assert_reverted_profile_drift_latches_confirmed(
    token: &VmToken,
    clone_identity: &impl Fn() -> Identity,
    groups: &[(Vec<u8>, u32)],
    drifted_groups: &[(Vec<u8>, u32)],
) {
    const ID_REFUSAL: NativeRefusal = NativeRefusal::IdentityUnverified;
    let (drift_epoch, sample) = open_test_epoch();
    let drifted = drift_epoch.refresh(
        || {
            token
                .verify_current_profile_with(
                    || Ok(()),
                    || Ok((clone_identity(), drifted_groups.to_vec())),
                    || Ok(()),
                )
                .map_err(TokenCheckError::into_invalidation)?;
            Ok(sample)
        },
        || sample.captured,
    );
    assert_eq!(drifted, Err(Invalidation::Confirmed(ID_REFUSAL)));
    assert!(drift_epoch.effects_revoked());
    // The underlying check passes again after revert, yet the epoch stays revoked.
    assert!(
        token
            .verify_current_profile_with(
                || Ok(()),
                || Ok((clone_identity(), groups.to_vec())),
                || Ok(()),
            )
            .is_ok()
    );
    assert_eq!(
        drift_epoch.refresh(
            || {
                token
                    .verify_current_profile_with(
                        || Ok(()),
                        || Ok((clone_identity(), groups.to_vec())),
                        || Ok(()),
                    )
                    .map_err(TokenCheckError::into_invalidation)?;
                Ok(sample)
            },
            || sample.captured,
        ),
        Err(Invalidation::Confirmed(NativeRefusal::QualificationMissing))
    );
    assert!(drift_epoch.effects_revoked());
}

fn assert_real_token_identity_errors(parent: &OwnedHandle) {
    const ID_REFUSAL: NativeRefusal = NativeRefusal::IdentityUnverified;
    // 1) A real process token against an enrolled SID that does not match
    //    is a measured mismatch -> Confirmed.
    let wrong_sid = LocalSid::parse("S-1-5-21-1-2-3-9999").unwrap();
    let mismatch =
        inspect_token_identity_typed(parent, &wrong_sid, false, TokenMode::CurrentUser, false)
            .err()
            .unwrap();
    assert_eq!(
        mismatch.into_invalidation(),
        Invalidation::Confirmed(ID_REFUSAL)
    );
    // 2) Passing a non-token handle fails GetTokenInformation with an OS
    //    error -> Indeterminate, never Confirmed.
    let temp = tempfile::tempdir().unwrap();
    let dummy_path = temp.path().join("not-a-token.bin");
    std::fs::write(&dummy_path, b"x").unwrap();
    let not_a_token = OwnedHandle::from(File::open(&dummy_path).unwrap());
    let io_err = inspect_token_identity_typed(
        &not_a_token,
        &wrong_sid,
        false,
        TokenMode::CurrentUser,
        false,
    )
    .err()
    .unwrap();
    assert_eq!(
        io_err.into_invalidation(),
        Invalidation::Indeterminate(ID_REFUSAL)
    );
}

#[test]
fn verify_current_profile_confirms_mismatch_keeps_io_indeterminate_and_latches_reverted_drift() {
    const ID_REFUSAL: NativeRefusal = NativeRefusal::IdentityUnverified;

    // Real Win32 checks on inspect_token_identity_typed:
    let parent = current_process_token(TOKEN_QUERY).unwrap();
    assert_real_token_identity_errors(&parent);

    // Construct a real VmToken snapshot from the current process token so
    // this test runs identically on interactive and CI Windows sessions.
    let stats_buf = token_data(&parent, TokenStatistics).unwrap();
    let auth = unsafe { (*stats_buf.as_ptr().cast::<TOKEN_STATISTICS>()).AuthenticationId };
    let session = u32::try_from(token_data(&parent, TokenSessionId).unwrap()[0]).unwrap();
    let logon = token_data(&parent, TokenLogonSid).unwrap();
    let groups_buf = token_data(&parent, TokenGroups).unwrap();
    let groups = captured_groups(token_entries(&groups_buf).unwrap()).unwrap();
    let clone_identity = || Identity {
        logon: logon.clone(),
        authentication: auth,
        session,
    };
    let token = VmToken {
        token: parent,
        account: LocalSid::parse("S-1-5-21-1-2-3-1001").unwrap(),
        network: LocalSid::parse("S-1-5-2").unwrap(),
        system: LocalSid::parse("S-1-5-18").unwrap(),
        identity: clone_identity(),
        mode: TokenMode::CurrentUser,
        groups: groups.clone(),
    };

    assert!(
        token
            .verify_current_profile_with(
                || Ok(()),
                || Ok((clone_identity(), groups.clone())),
                || Ok(()),
            )
            .is_ok()
    );

    let mut drifted_groups = groups.clone();
    drifted_groups.push((vec![1, 2, 3, 4], 0));
    let mut drifted_logon = clone_identity();
    drifted_logon.authentication.LowPart ^= 1;
    for outcome in [
        token.verify_current_profile_with(
            || Ok(()),
            || Ok((clone_identity(), drifted_groups.clone())),
            || Ok(()),
        ),
        token.verify_current_profile_with(
            || Ok(()),
            || Ok((drifted_logon, groups.clone())),
            || Ok(()),
        ),
        token.verify_current_profile_with(
            || Err(TokenCheckError::Mismatch("impersonation")),
            || Ok((clone_identity(), groups.clone())),
            || Ok(()),
        ),
        token.verify_current_profile_with(
            || Ok(()),
            || Ok((clone_identity(), groups.clone())),
            || Err(TokenCheckError::Mismatch("child policy drift")),
        ),
    ] {
        assert_eq!(
            outcome.err().unwrap().into_invalidation(),
            Invalidation::Confirmed(ID_REFUSAL)
        );
    }

    assert_profile_indeterminate_does_not_revoke_epoch(&token, &clone_identity, &groups, || {
        TokenCheckError::Io(io::Error::other("LSA busy"))
    });
    assert_profile_indeterminate_does_not_revoke_epoch(&token, &clone_identity, &groups, || {
        TokenCheckError::ConsoleInactive
    });
    assert_reverted_profile_drift_latches_confirmed(
        &token,
        &clone_identity,
        &groups,
        &drifted_groups,
    );
    assert_admission_closed();
}
