use super::*;
use windows_sys::Win32::{Foundation::ERROR_INVALID_NAME, Security::WinLowLabelSid};

#[test]
fn token_user_info_keeps_the_user_sid_available() {
    // SAFETY: this pseudo handle refers to the current process.
    let token = open_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY).unwrap();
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
fn scm_service_checks_termination_and_preserves_the_os_error() {
    let manager = ScHandle::manager(SC_MANAGER_CONNECT).unwrap();
    let name = wide("arx-guest/invalid");
    let unterminated = manager.service(&name[..name.len() - 1], SERVICE_QUERY_CONFIG);
    assert_eq!(
        unterminated.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    let invalid = manager.service(&name, SERVICE_QUERY_CONFIG);
    assert_eq!(
        invalid.err().unwrap().raw_os_error(),
        Some(ERROR_INVALID_NAME.cast_signed())
    );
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
