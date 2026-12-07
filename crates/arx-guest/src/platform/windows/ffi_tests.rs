use super::*;
use windows_sys::Win32::Security::WinLowLabelSid;

fn test_buffer(words: Vec<usize>, bytes: usize, class: TokenBufferClass) -> TokenBuffer {
    assert!(bytes <= size_of_val(words.as_slice()));
    TokenBuffer {
        words,
        bytes,
        class,
    }
}

#[test]
fn token_sid_borrows_the_query_allocation() {
    let token = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    let user = token_buffer(&token, TokenBufferClass::User).unwrap();
    let owner = token_buffer(&token, TokenBufferClass::Owner).unwrap();
    let integrity = token_buffer(&token, TokenBufferClass::Integrity).unwrap();
    let rid = integrity_rid(&token).unwrap();
    let system = sid(WinLocalSystemSid).unwrap().map(u32::to_le_bytes);
    let is_system = token_user_is(&token, WinLocalSystemSid).unwrap();
    assert_eq!(
        user.sid().unwrap() == Sid::parse(system.as_flattened()).unwrap(),
        is_system
    );
    let same_owner = token_owner_is_user(&token).unwrap();
    drop(token);

    let user = user.sid().unwrap();
    assert!(sid_string(user.psid()).unwrap().starts_with("S-1-"));
    assert_eq!(owner.sid().unwrap() == user, same_owner);
    assert_eq!(integrity.sid().unwrap().single_rid().unwrap(), rid);
}

#[test]
fn token_sid_rejects_wrong_class_and_embedded_address_outside_output() {
    let bytes = 2 * size_of::<usize>();
    for offset in [0, size_of::<usize>() + 1, bytes] {
        let mut words = vec![0; 3];
        words[0] = words.as_ptr().addr() + offset;
        assert!(
            test_buffer(words, bytes, TokenBufferClass::User)
                .sid()
                .is_err()
        );
    }

    let token = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    let groups = token_buffer(&token, TokenBufferClass::Groups).unwrap();
    assert!(groups.sid().is_err());
}

#[test]
fn sid_checks_revision_width_and_single_subauthority() {
    let low = sid(WinLowLabelSid).unwrap().map(u32::to_le_bytes);
    let administrators = sid(WinBuiltinAdministratorsSid)
        .unwrap()
        .map(u32::to_le_bytes);
    let low = low.as_flattened();
    assert_eq!(
        Sid::parse(low).unwrap().single_rid().unwrap(),
        SECURITY_MANDATORY_LOW_RID as u32
    );
    assert!(
        Sid::parse(administrators.as_flattened())
            .unwrap()
            .single_rid()
            .is_err()
    );
    assert!(Sid::parse(&low[..Sid::HEADER + 3]).is_err());
    assert!(Sid::parse(&[2, 1, 0, 0, 0, 0, 0, 16, 0, 16, 0, 0]).is_err());
    assert!(Sid::parse(&[1, 16, 0, 0, 0, 0, 0, 16]).is_err());
}

#[test]
fn allowed_ace_rejects_a_sid_that_crosses_its_boundary() {
    let mut two_aces = [0; 40];
    let kind = u8::try_from(ACCESS_ALLOWED_ACE_TYPE).unwrap();
    let [a, b, c, d] = GENERIC_ALL.to_le_bytes();
    let ace = [
        kind, 0, 20, 0, a, b, c, d, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
    ];
    two_aces[..20].copy_from_slice(&ace);
    two_aces[20..].copy_from_slice(&ace);
    let (system, next) = allowed_ace_sid(&two_aces).unwrap();
    let expected = sid(WinLocalSystemSid).unwrap().map(u32::to_le_bytes);
    assert!(system == Sid::parse(expected.as_flattened()).unwrap());
    assert_eq!(next, ace);
    assert!(allowed_ace_sid(&two_aces[..19]).is_err());
    for (offset, value) in [(0, kind + 1), (1, 1), (2, 19), (4, a ^ 1), (9, 2)] {
        let mut invalid = two_aces;
        invalid[offset] = value;
        assert!(allowed_ace_sid(&invalid).is_err());
    }
}

#[test]
fn default_dacl_verifies_a_restricted_token() {
    let source = open_token(TokenSource::CurrentProcess, TOKEN_SOURCE_ACCESS).unwrap();
    let restricted = restrict_token(&source, &[]).unwrap();
    verify_default_dacl(&restricted).unwrap();
}

#[test]
fn token_arrays_reject_missing_or_out_of_bounds_counts() {
    for words in [vec![], vec![usize::try_from(u32::MAX).unwrap(); 2]] {
        let bytes = size_of_val(words.as_slice());
        let buffer = test_buffer(words, bytes, TokenBufferClass::Groups);
        assert_eq!(
            token_entries::<SID_AND_ATTRIBUTES>(&buffer)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            privilege_entries(&buffer).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    let zero = test_buffer(vec![0], size_of::<u32>(), TokenBufferClass::Groups);
    assert!(
        token_entries::<SID_AND_ATTRIBUTES>(&zero)
            .unwrap()
            .is_empty()
    );
    assert!(privilege_entries(&zero).unwrap().is_empty());
}

#[test]
fn descriptor_owner_requires_administrators_or_system() {
    for sddl in ["O:BA", "O:SY"] {
        Descriptor::from_sddl(sddl).unwrap().admin_owner().unwrap();
    }
    for sddl in ["O:LS", "D:(A;;GA;;;SY)"] {
        let error = Descriptor::from_sddl(sddl)
            .unwrap()
            .admin_owner()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{sddl}");
    }
}

#[test]
fn descriptor_low_label_requires_one_low_no_write_up_ace() {
    Descriptor::from_sddl("S:(ML;;NW;;;LW)")
        .unwrap()
        .low_label()
        .unwrap();
    for sddl in [
        "D:(A;;GA;;;SY)",
        "S:(ML;;NW;;;ME)",
        "S:(ML;;NR;;;LW)",
        "S:(ML;;NW;;;LW)(ML;;NR;;;LW)",
    ] {
        let error = Descriptor::from_sddl(sddl)
            .unwrap()
            .low_label()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{sddl}");
    }
}

#[test]
fn native_path_query_returns_the_current_executable() {
    assert_eq!(
        fixed_path(SystemPath::Executable).unwrap(),
        std::env::current_exe().unwrap()
    );
}

#[test]
fn successful_token_open_with_invalid_output_is_refused() {
    // Only a failure in the native open may surface ERROR_NO_TOKEN. A failure
    // to adopt its result is always treated as refusal, even with that error.
    let absent = || io::Error::from_raw_os_error(ERROR_NO_TOKEN.cast_signed());
    let error = opened_token(Ok(()), || Err(absent())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.raw_os_error(), None);

    let error = opened_token(Err(absent()), || {
        panic!("failed opens cannot transfer ownership")
    })
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(ERROR_NO_TOKEN.cast_signed()));
}

#[test]
fn token_query_respects_requested_and_allocated_buffer_sizes() {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;

    let token = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    for (mut buffer, mut bytes) in [(vec![0; 1], 256), (vec![0; 256], 1)] {
        let error = token_information(
            &token,
            TokenOutput::Buffer(TokenBufferClass::User, &mut buffer),
            &mut bytes,
        )
        .unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(ERROR_INSUFFICIENT_BUFFER.cast_signed())
        );
        assert!(bytes as usize > size_of::<usize>());
        assert!(buffer.iter().all(|&word| word == 0));
    }
}

#[test]
fn linked_token_query_distinguishes_failure_from_all_success_outputs() {
    use windows_sys::Win32::Foundation::CompareObjectHandles;

    let source = open_token(TokenSource::CurrentProcess, TOKEN_DUPLICATE).unwrap();
    let mut linked = None;
    let error = token_information(&source, TokenOutput::Linked(&mut linked), &mut 0).unwrap_err();
    assert_eq!(
        error.raw_os_error(),
        Some(ERROR_ACCESS_DENIED.cast_signed())
    );
    assert!(linked.is_none());
    check_linked_token(Err(error)).unwrap();

    // Use a private token and retain a second handle to that same kernel
    // object. Even if the raw handle slot is reused, the new object cannot
    // be this token, which was never shared with other tests.
    let observer = impersonation_token(&source).unwrap();
    // SAFETY: the observer stays live. CompareObjectHandles reads the handle
    // table and can reject a closed slot without dereferencing or owning it.
    let refers_to_token = |raw| unsafe { CompareObjectHandles(raw, observer.as_raw_handle()) != 0 };
    let returned = observer.try_clone().unwrap();
    let raw = returned.as_raw_handle();
    assert!(refers_to_token(raw));
    let error = check_linked_token(Ok(Some(returned))).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!refers_to_token(raw));

    let error = check_linked_token(Ok(None)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn token_queries_distinguish_primary_thread_and_impersonation_tokens() {
    thread::spawn(|| {
        let primary =
            open_token(TokenSource::CurrentProcess, TOKEN_QUERY | TOKEN_DUPLICATE).unwrap();
        assert_eq!(
            token_dword(&primary, TokenDwordClass::Type).unwrap(),
            TokenPrimary as u32
        );
        let probe = impersonation_token(&primary).unwrap();
        assert_eq!(
            token_dword(&probe, TokenDwordClass::Type).unwrap(),
            TokenImpersonation as u32
        );
        no_thread_token(None).unwrap();

        as_restricted(&probe, || {
            let active = open_token(TokenSource::CurrentThread, TOKEN_QUERY).unwrap();
            assert_eq!(
                token_dword(&active, TokenDwordClass::Type).unwrap(),
                TokenImpersonation as u32
            );
            assert_eq!(
                no_thread_token(None).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        })
        .unwrap();
        no_thread_token(None).unwrap();

        assert!(as_restricted(&primary, || panic!("invalid token entered the scope")).is_err());
        no_thread_token(None).unwrap();

        let unwind = std::panic::catch_unwind(|| {
            let _ = as_restricted(&probe, || std::panic::panic_any(0u8));
        });
        assert_eq!(unwind.unwrap_err().downcast_ref::<u8>(), Some(&0));
        no_thread_token(None).unwrap();
    })
    .join()
    .unwrap();
}

#[test]
fn job_query_pairs_each_class_with_its_output() {
    let job = Job::new().unwrap();
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    job.query(JobQuery::Limits(&mut limits)).unwrap();
    assert_eq!(limits.BasicLimitInformation.LimitFlags, JOB_FLAGS);
    assert_eq!(limits.JobMemoryLimit, JOB_MEMORY);

    let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
        ActiveProcesses: 1,
        ..Default::default()
    };
    job.query(JobQuery::Accounting(&mut accounting)).unwrap();
    assert_eq!(accounting.ActiveProcesses, 0);
}

#[test]
fn token_entries_reads_the_trailing_array_and_rejects_an_overrun() {
    let words = |count| {
        // Four DWORDs precede the second entry's first field: the count
        // and the first entry's LUID and attributes.
        let mut bytes = Vec::new();
        for value in [count, 7u32, 0, 2, 19, 0, 4] {
            bytes.extend(value.to_ne_bytes());
        }
        bytes.resize(bytes.len().next_multiple_of(size_of::<usize>()), 0);
        bytes
            .chunks_exact(size_of::<usize>())
            .map(|chunk| usize::from_ne_bytes(chunk.try_into().unwrap()))
            .collect::<Vec<_>>()
    };

    let bytes = 7 * size_of::<u32>();
    let valid = test_buffer(words(2), bytes, TokenBufferClass::Privileges);
    let entries = token_entries::<LUID_AND_ATTRIBUTES>(&valid).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!((entries[1].Luid.LowPart, entries[1].Attributes), (19, 4));

    assert!(
        token_entries::<LUID_AND_ATTRIBUTES>(&test_buffer(
            words(2),
            bytes - 1,
            TokenBufferClass::Privileges,
        ))
        .is_err()
    );

    assert_eq!(
        token_entries::<LUID_AND_ATTRIBUTES>(&test_buffer(
            words(3),
            bytes,
            TokenBufferClass::Privileges
        ))
        .err()
        .unwrap()
        .kind(),
        io::ErrorKind::PermissionDenied
    );
}
