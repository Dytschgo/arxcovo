use super::token::TokenBuffer;
use super::*;
use windows_sys::Win32::Security::{
    TOKEN_GROUPS, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinLocalSystemSid, WinLowLabelSid,
    WinWorldSid,
};

const SYSTEM_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

fn test_buffer(bytes: &[u8], len: usize, class: TokenBufferClass) -> TokenBuffer {
    let mut storage = TokenStorage::new(bytes.len());
    storage.bytes_mut().copy_from_slice(bytes);
    TokenBuffer::from_test_output(storage, len, class)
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
    let user_string = token_user_string(&token).unwrap();
    drop(token);

    let user = user.sid().unwrap();
    assert!(user.string().starts_with("S-1-"));
    assert_eq!(user_string, user.string());
    assert_eq!(owner.sid().unwrap() == user, same_owner);
    assert_eq!(integrity.sid().unwrap().single_rid().unwrap(), rid);
}

#[test]
fn token_sid_rejects_wrong_class_and_embedded_address_outside_output() {
    let header = size_of::<TOKEN_USER>();
    let bytes = header + SYSTEM_SID.len();
    let allocation = bytes + 4 + SYSTEM_SID.len();
    for offset in [0, size_of::<usize>(), header + 1, bytes, bytes + 4] {
        let mut storage = TokenStorage::new(allocation);
        let address = storage.bytes().as_ptr().addr() + offset;
        storage.bytes_mut()[offset..offset + SYSTEM_SID.len()].copy_from_slice(SYSTEM_SID);
        storage.bytes_mut()[..size_of::<usize>()].copy_from_slice(&address.to_ne_bytes());
        assert!(
            TokenBuffer::from_test_output(storage, bytes, TokenBufferClass::User)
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
fn fixed_sids_match_windows_notation() {
    for (kind, expected) in [
        (WinBuiltinAdministratorsSid, "S-1-5-32-544"),
        (WinBuiltinBackupOperatorsSid, "S-1-5-32-551"),
        (WinBuiltinPowerUsersSid, "S-1-5-32-547"),
        (WinLocalAccountAndAdministratorSid, "S-1-5-114"),
        (WinLocalServiceSid, "S-1-5-19"),
        (WinLocalSystemSid, "S-1-5-18"),
        (WinLowLabelSid, "S-1-16-4096"),
        (WinAuthenticatedUserSid, "S-1-5-11"),
        (WinBuiltinUsersSid, "S-1-5-32-545"),
        (WinWorldSid, "S-1-1-0"),
    ] {
        assert_eq!(sid_string(&sid(kind).unwrap()).unwrap(), expected);
    }
    assert!(sid(windows_sys::Win32::Security::WinAccountDomainAdminsSid).is_err());
}

fn sid_words(bytes: &[u8]) -> [u32; 17] {
    let mut words = [0; 17];
    for (word, chunk) in words.iter_mut().zip(bytes.chunks(4)) {
        let mut le = [0; 4];
        le[..chunk.len()].copy_from_slice(chunk);
        *word = u32::from_le_bytes(le);
    }
    words
}

#[test]
fn sid_string_matches_convert_sid_to_string_sid_notation() {
    // Expected strings were taken from ConvertSidToStringSidW on Windows 11,
    // which prints authorities of 2^32 and above as unpadded uppercase hex.
    for (bytes, expected) in [
        (&[1, 0, 0, 0, 0, 0, 0, 5][..], "S-1-5"),
        (
            &[1, 1, 0, 0, 255, 255, 255, 255, 7, 0, 0, 0],
            "S-1-4294967295-7",
        ),
        (
            &[1, 1, 0, 1, 0, 0, 0, 0xab, 2, 0, 0, 0],
            "S-1-0x1000000AB-2",
        ),
        (
            &[
                1, 2, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 5, 0, 0, 0, 255, 255, 255, 255,
            ],
            "S-1-0x123456789ABC-5-4294967295",
        ),
        (
            &[
                1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xf4, 1,
                0, 0,
            ],
            "S-1-5-21-1-2-3-500",
        ),
    ] {
        assert_eq!(Sid::parse(bytes).unwrap().string(), expected);
        assert_eq!(sid_string(&sid_words(bytes)).unwrap(), expected);
    }
    let mut widest = vec![1, 15, 0, 0, 0, 0, 0, 5];
    widest.extend((1..=15u32).flat_map(u32::to_le_bytes));
    let rids: Vec<_> = (1..=15u32).map(|rid| rid.to_string()).collect();
    let expected = format!("S-1-5-{}", rids.join("-"));
    assert_eq!(sid_string(&sid_words(&widest)).unwrap(), expected);
    assert!(sid_string(&sid_words(&[2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])).is_err());
    assert!(sid_string(&sid_words(&[1, 16, 0, 0, 0, 0, 0, 5])).is_err());
}

#[test]
fn group_attributes_compares_bounded_sid_bytes() {
    let token = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    // Every interactive and service token carries Everyone, enabled.
    let world = group_attributes(&token, &sid(WinWorldSid).unwrap()).unwrap();
    assert!(world.is_some_and(|flags| flags & GROUP_ENABLED != 0));
    // A domain SID this machine cannot have is absent, not an error.
    let absent = sid_words(&[
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xf4, 1, 0, 0,
    ]);
    assert_eq!(group_attributes(&token, &absent).unwrap(), None);
    // Same authority and leading RID as Everyone but a longer SID: EqualSid
    // compares lengths, so a prefix match must not count.
    let longer = sid_words(&[1, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(group_attributes(&token, &longer).unwrap(), None);
    let malformed = sid_words(&[2, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    assert!(group_attributes(&token, &malformed).is_err());
}

#[test]
fn descriptor_owner_is_bounded_by_the_self_relative_descriptor() {
    let admins = sid(WinBuiltinAdministratorsSid)
        .unwrap()
        .map(u32::to_le_bytes);
    let admins = Sid::parse(admins.as_flattened()).unwrap();
    let system = Descriptor::from_sddl("O:SYD:(A;;GA;;;SY)").unwrap();
    assert!(system.owner().unwrap() == Sid::SYSTEM);
    system.admin_owner().unwrap();
    let administrators = Descriptor::from_sddl("O:BAD:(A;;GA;;;BA)").unwrap();
    assert!(administrators.owner().unwrap() == admins);
    administrators.admin_owner().unwrap();
    let world = Descriptor::from_sddl("O:WDD:(A;;GA;;;WD)").unwrap();
    assert_eq!(world.owner().unwrap().string(), "S-1-1-0");
    assert!(world.admin_owner().is_err());
    // No owner at all is refused rather than read through a null address.
    let ownerless = Descriptor::from_sddl("D:(A;;GA;;;SY)").unwrap();
    assert!(ownerless.owner().is_err());
    assert!(ownerless.admin_owner().is_err());

    let path = wide_path(&std::env::current_exe().unwrap()).unwrap();
    let file = open_existing(
        &path,
        READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        0,
        HandleInheritance::Disabled,
    )
    .unwrap();
    let object = Descriptor::object(
        file.as_raw_handle(),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
    )
    .unwrap();
    assert!(object.owner().unwrap().string().starts_with("S-1-"));
}

#[test]
fn signaled_reports_a_non_waitable_handle_as_an_os_error() {
    // A token is not a dispatcher object, so the shared wait boundary must
    // surface the failed wait rather than report readiness or a timeout.
    let token = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    let error = signaled(token.as_handle(), 0).unwrap_err();
    assert!(error.raw_os_error().is_some());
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
fn restricting_sid_check_requires_a_readable_empty_list() {
    const OFFSET: usize = offset_of!(TOKEN_GROUPS, Groups);
    let bytes = [0];
    let truncated = test_buffer(&bytes, bytes.len(), TokenBufferClass::RestrictedSids);
    assert!(truncated.restricting_sids_empty().is_err());
    let empty = 0u32.to_ne_bytes();
    let wrong_class = test_buffer(&empty, empty.len(), TokenBufferClass::Groups);
    assert!(wrong_class.restricting_sids_empty().is_err());
    let empty = test_buffer(&empty, empty.len(), TokenBufferClass::RestrictedSids);
    assert!(empty.restricting_sids_empty().unwrap());

    let mut nonempty = [0; OFFSET + size_of::<SID_AND_ATTRIBUTES>()];
    nonempty[..4].copy_from_slice(&1u32.to_ne_bytes());
    let buffer = test_buffer(&nonempty, nonempty.len(), TokenBufferClass::RestrictedSids);
    assert!(!buffer.restricting_sids_empty().unwrap());
    let buffer = test_buffer(
        &nonempty,
        nonempty.len() - 1,
        TokenBufferClass::RestrictedSids,
    );
    assert!(buffer.restricting_sids_empty().is_err());

    let unreadable = open_token(TokenSource::CurrentProcess, TOKEN_DUPLICATE).unwrap();
    assert!(!no_restricting_sids(&unreadable));
}

#[test]
fn token_arrays_reject_missing_or_out_of_bounds_counts() {
    for bytes in [&[][..], &u32::MAX.to_ne_bytes()] {
        let groups = test_buffer(bytes, bytes.len(), TokenBufferClass::Groups);
        let privileges = test_buffer(bytes, bytes.len(), TokenBufferClass::Privileges);
        assert_eq!(
            groups
                .find_group(|_| panic!("invalid output reached the predicate"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            privilege_entries(&privileges).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    let bytes = 0u32.to_ne_bytes();
    let zero = test_buffer(&bytes, bytes.len(), TokenBufferClass::Groups);
    assert_eq!(
        zero.find_group(|_| panic!("zero count reached the predicate"))
            .unwrap(),
        None
    );
    assert!(privilege_entries(&zero).is_err());
    let zero = test_buffer(&bytes, bytes.len(), TokenBufferClass::Privileges);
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
fn descriptor_acl_kinds_are_checked_independently() {
    let label_only = Descriptor::from_sddl("S:(ML;;NW;;;LW)").unwrap();
    assert!(label_only.dacl().is_err());
    label_only.low_label().unwrap();

    let dacl_only = Descriptor::from_sddl("D:(A;;GA;;;SY)").unwrap();
    assert!(!dacl_only.dacl().unwrap().is_null());
    assert!(dacl_only.low_label().is_err());

    let both = Descriptor::from_sddl("D:(A;;GA;;;SY)S:(ML;;NR;;;LW)").unwrap();
    assert!(!both.dacl().unwrap().is_null());
    assert!(both.low_label().is_err());
}

#[test]
fn descriptor_acquisition_checks_inputs_and_owns_the_returned_buffer() {
    use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;

    let from_sddl = Descriptor::from_sddl("O:SYD:(A;;GA;;;SY)").unwrap();
    from_sddl.admin_owner().unwrap();
    assert!(!from_sddl.dacl().unwrap().is_null());
    assert!(Descriptor::from_sddl("O:SY\0O:LS").is_err());
    assert!(Descriptor::from_sddl("invalid").is_err());

    let root = std::env::temp_dir().join(format!("arx-ffi-descriptor-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let retained = {
        let directory = checked_file(&root, true).unwrap();
        Descriptor::object(
            directory.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
        )
        .unwrap()
    };
    assert!(!retained.dacl().unwrap().is_null());
    assert_eq!(
        Descriptor::object(null_mut(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION)
            .err()
            .and_then(|error| error.raw_os_error()),
        Some(ERROR_INVALID_HANDLE.cast_signed())
    );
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
    for (capacity, mut bytes) in [(size_of::<usize>(), 256), (256, 1)] {
        let mut buffer = TokenStorage::new(capacity);
        assert_eq!(buffer.bytes().as_ptr().addr() % align_of::<usize>(), 0);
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
        assert!(buffer.bytes().iter().all(|&byte| byte == 0));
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
fn privilege_array_reads_the_trailing_entries_and_rejects_an_overrun() {
    let bytes = |count| {
        [count, 7u32, 0, 2, 19, u32::MAX, 4]
            .map(u32::to_ne_bytes)
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
    };

    let valid = bytes(2);
    let buffer = test_buffer(&valid, valid.len(), TokenBufferClass::Privileges);
    let entries = privilege_entries(&buffer).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        (
            entries[1].Luid.LowPart,
            entries[1].Luid.HighPart,
            entries[1].Attributes
        ),
        (19, -1, 4)
    );

    let truncated = test_buffer(&valid, valid.len() - 1, TokenBufferClass::Privileges);
    assert!(privilege_entries(&truncated).is_err());
    let overrun = test_buffer(&bytes(3), valid.len(), TokenBufferClass::Privileges);
    assert_eq!(
        privilege_entries(&overrun).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn group_array_checks_each_sid_against_the_returned_buffer() {
    const START: usize = offset_of!(TOKEN_GROUPS, Groups) + size_of::<SID_AND_ATTRIBUTES>();
    let len = START + SYSTEM_SID.len();
    let buffer_at = |sid_offset: usize, returned_len| {
        let mut storage = TokenStorage::new(len);
        let base = storage.bytes().as_ptr().addr();
        let bytes = storage.bytes_mut();
        let entry = offset_of!(TOKEN_GROUPS, Groups);
        let attributes = entry + offset_of!(SID_AND_ATTRIBUTES, Attributes);
        bytes[..4].copy_from_slice(&1u32.to_ne_bytes());
        bytes[entry..entry + size_of::<usize>()]
            .copy_from_slice(&(base + sid_offset).to_ne_bytes());
        bytes[attributes..attributes + 4].copy_from_slice(&GROUP_DENY_ONLY.to_ne_bytes());
        bytes[START..].copy_from_slice(SYSTEM_SID);
        TokenBuffer::from_test_output(storage, returned_len, TokenBufferClass::Groups)
    };

    let valid = buffer_at(START, len);
    assert_eq!(
        valid
            .find_group(|sid| sid == Sid::parse(SYSTEM_SID).unwrap())
            .unwrap(),
        Some(GROUP_DENY_ONLY)
    );
    assert_eq!(valid.find_group(|_| false).unwrap(), None);
    for (offset, used) in [
        (START - 4, len),
        (START + 1, len),
        (START, len - 1),
        (len, len),
    ] {
        assert!(
            buffer_at(offset, used)
                .find_group(|_| panic!("invalid SID reached the predicate"))
                .is_err()
        );
    }
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn checked_file_distinguishes_files_and_directories_on_live_handles() {
    let path = std::env::temp_dir().join(format!("arx-ffi-readonly-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let _cleanup = Cleanup(path.clone());
    let entry = path.join("read-only.txt");
    std::fs::write(&entry, b"fixture").unwrap();
    let file = File::options().write(true).open(&entry).unwrap();
    let mut permissions = file.metadata().unwrap().permissions();
    permissions.set_readonly(true);
    file.set_permissions(permissions).unwrap();
    drop(file);

    assert!(checked_file(&path, true).is_ok());
    assert_eq!(
        checked_file(&path, false).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        checked_file(&entry, true).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let file = File::from(checked_file(&entry, false).unwrap());
    assert!(file.metadata().unwrap().permissions().readonly());
    drop(file);

    Workspace(path.clone()).remove().unwrap();
    assert_eq!(
        path.symlink_metadata().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn workspace_removes_readonly_subdirectory() {
    let root = std::env::temp_dir().join(format!("arx-ffi-readonly-dir-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let workspace = root.join("work");
    let entry = workspace.join("entry");
    std::fs::create_dir_all(&entry).unwrap();
    std::fs::write(entry.join("file.txt"), b"fixture").unwrap();
    mark_fixture_readonly(&entry);
    assert!(entry.symlink_metadata().unwrap().permissions().readonly());

    Workspace(workspace.clone()).remove().unwrap();
    assert_eq!(
        workspace.symlink_metadata().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn workspace_removes_readonly_junction_and_preserves_target() {
    let root =
        std::env::temp_dir().join(format!("arx-ffi-readonly-junction-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let workspace = root.join("work");
    std::fs::create_dir(&workspace).unwrap();
    let target = root.join("target");
    std::fs::create_dir(&target).unwrap();
    let retained = target.join("retained.txt");
    std::fs::write(&retained, b"fixture").unwrap();
    let cmd = fixed_path(SystemPath::System).unwrap().join("cmd.exe");
    let status = std::process::Command::new(cmd)
        .args(["/d", "/c", "mklink", "/J", r"work\entry", "target"])
        .current_dir(&root)
        .status()
        .unwrap();
    assert!(status.success(), "junction creation failed: {status}");
    let entry = workspace.join("entry");
    assert_ne!(
        entry.symlink_metadata().unwrap().file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
        0
    );
    assert_eq!(
        std::fs::read(entry.join("retained.txt")).unwrap(),
        b"fixture"
    );
    for path in [&entry, &target, &retained] {
        mark_fixture_readonly(path);
        assert!(path.symlink_metadata().unwrap().permissions().readonly());
    }
    let target_attributes = target.metadata().unwrap().file_attributes();
    let file_attributes = retained.metadata().unwrap().file_attributes();

    Workspace(workspace.clone()).remove().unwrap();
    assert_eq!(
        workspace.symlink_metadata().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        target.metadata().unwrap().file_attributes(),
        target_attributes
    );
    assert_eq!(
        retained.metadata().unwrap().file_attributes(),
        file_attributes
    );
    assert_eq!(std::fs::read(&retained).unwrap(), b"fixture");
}

fn mark_fixture_readonly(path: &Path) {
    let name = wide_path(path).unwrap();
    let file = File::from(
        open_existing(
            &name,
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            HandleInheritance::Disabled,
        )
        .unwrap(),
    );
    let mut permissions = file.metadata().unwrap().permissions();
    permissions.set_readonly(true);
    file.set_permissions(permissions).unwrap();
}

#[test]
fn workspace_removes_readonly_link_without_changing_other_links() {
    let root = std::env::temp_dir().join(format!("arx-ffi-readonly-link-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let workspace = root.join("work");
    std::fs::create_dir(&workspace).unwrap();
    let original = root.join("retained.txt");
    let entry = workspace.join("entry.txt");
    std::fs::write(&original, b"fixture").unwrap();
    std::fs::hard_link(&original, &entry).unwrap();
    let mut permissions = original.metadata().unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&original, permissions).unwrap();
    assert!(entry.metadata().unwrap().permissions().readonly());

    Workspace(workspace.clone()).remove().unwrap();
    assert_eq!(
        workspace.symlink_metadata().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(std::fs::read(&original).unwrap(), b"fixture");
    assert!(original.metadata().unwrap().permissions().readonly());
}

#[test]
fn checked_file_pins_file_and_directory_against_delete_access() {
    use windows_sys::Win32::{
        Foundation::ERROR_SHARING_VIOLATION, Storage::FileSystem::FILE_SHARE_DELETE,
    };

    let root = std::env::temp_dir().join(format!("arx-ffi-pin-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let file = root.join("entry.txt");
    std::fs::write(&file, b"fixture").unwrap();

    for (path, directory) in [(&file, false), (&root, true)] {
        let name = wide_path(path).unwrap();
        let open = |access| {
            open_existing(
                &name,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                HandleInheritance::Disabled,
            )
        };
        // The fixture permits DELETE access when no checked handle is live.
        drop(open(DELETE).unwrap());
        let pin = checked_file(path, directory).unwrap();
        drop(open(FILE_READ_DATA).unwrap());
        assert_eq!(
            open(DELETE).err().and_then(|error| error.raw_os_error()),
            Some(ERROR_SHARING_VIOLATION.cast_signed()),
            "DELETE access must be refused while the path is pinned (directory={directory})"
        );
        drop(pin);
        drop(open(DELETE).unwrap());
    }
}
