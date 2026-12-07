use super::*;
use windows_sys::Win32::Security::WinLowLabelSid;

#[test]
fn token_user_info_keeps_the_user_sid_available() {
    let token = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    let user = TokenUserInfo::query(&token).unwrap();
    drop(token);
    assert!(sid_string(user.sid()).unwrap().starts_with("S-1-"));
}

#[test]
fn sid_rid_requires_one_subauthority() {
    let mut low = sid(WinLowLabelSid).unwrap();
    let mut administrators = sid(WinBuiltinAdministratorsSid).unwrap();
    // SAFETY: both SID buffers are aligned and were filled by CreateWellKnownSid.
    let (rid, multiple) = unsafe {
        (
            single_sid_rid(low.as_mut_ptr().cast()),
            single_sid_rid(administrators.as_mut_ptr().cast()),
        )
    };
    assert_eq!(rid.unwrap(), SECURITY_MANDATORY_LOW_RID as u32);
    assert_eq!(
        multiple.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn default_dacl_ace_bounds_sid_before_validation() {
    let header = ACE_HEADER {
        AceType: u8::try_from(ACCESS_ALLOWED_ACE_TYPE).unwrap(),
        AceFlags: 0,
        // Eight bytes for the ACE prefix, eight for the SID header, and two DWORDs.
        AceSize: 24,
    };

    let error = read_bounded_ace_sid(header, 3, || {
        panic!("out-of-bounds SID reached validation");
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

    let text = read_bounded_ace_sid(header, 2, || Ok("S-1-5-32-544".to_owned())).unwrap();
    assert_eq!(text, "S-1-5-32-544");
}

#[test]
fn token_arrays_reject_missing_or_out_of_bounds_counts() {
    assert_eq!(
        token_groups(&[]).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        privilege_entries(&[]).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    let truncated = [usize::try_from(u32::MAX).unwrap(); 2];
    assert_eq!(
        token_groups(&truncated).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        privilege_entries(&truncated).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(token_groups(&[0]).unwrap().is_empty());
    assert!(privilege_entries(&[0]).unwrap().is_empty());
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
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

    for raw in [null_mut(), INVALID_HANDLE_VALUE] {
        let error = opened_token(Ok(()), raw).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.raw_os_error(), None);
    }
    let absent = io::Error::from_raw_os_error(ERROR_NO_TOKEN.cast_signed());
    let error = opened_token(Err(absent), null_mut()).unwrap_err();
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
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::Foundation::{CompareObjectHandles, INVALID_HANDLE_VALUE};

    let source = open_token(TokenSource::CurrentProcess, TOKEN_DUPLICATE).unwrap();
    let mut linked = TOKEN_LINKED_TOKEN::default();
    let error = token_information(&source, TokenOutput::Linked(&mut linked), &mut 0).unwrap_err();
    assert_eq!(
        error.raw_os_error(),
        Some(ERROR_ACCESS_DENIED.cast_signed())
    );
    check_linked_token(&Err(error), linked).unwrap();

    // Use a private token and retain a second handle to that same kernel
    // object. Even if the raw handle slot is reused, the new object cannot
    // be this token, which was never shared with other tests.
    let observer = impersonation_token(&source).unwrap();
    // SAFETY: the observer stays live. CompareObjectHandles reads the handle
    // table and can reject a closed slot without dereferencing or owning it.
    let refers_to_token = |raw| unsafe { CompareObjectHandles(raw, observer.as_raw_handle()) != 0 };
    let returned = observer.try_clone().unwrap();
    assert!(refers_to_token(returned.as_raw_handle()));
    let raw = returned.into_raw_handle();
    let error = check_linked_token(&Ok(()), TOKEN_LINKED_TOKEN { LinkedToken: raw }).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!refers_to_token(raw));

    for raw in [null_mut(), INVALID_HANDLE_VALUE] {
        let error =
            check_linked_token(&Ok(()), TOKEN_LINKED_TOKEN { LinkedToken: raw }).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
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

    let valid = words(2);
    let entries = token_entries::<LUID_AND_ATTRIBUTES>(&valid).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!((entries[1].Luid.LowPart, entries[1].Attributes), (19, 4));

    assert_eq!(
        token_entries::<LUID_AND_ATTRIBUTES>(&words(3))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
