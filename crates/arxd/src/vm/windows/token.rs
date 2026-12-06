//! Execution-profile identity, restricted VM token derivation, and WTS owner activity checks.

use super::{Stdio, ptr_of, wide};
use crate::{
    security::vm_acl,
    vm::{runtime::NativeRefusal, selection_epoch::Invalidation},
    win32::{SidRef, current_process_token, equal_sid, last_error, owned, succeeded, token_data},
};
use std::{
    io,
    os::windows::io::{AsRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_TOKEN, FILETIME, LUID, LocalFree},
    Security::{
        ACL, ACL_REVISION, AddAccessAllowedAce, AddAccessDeniedAce,
        Authentication::Identity::{LsaFreeReturnBuffer, LsaGetLogonSessionData},
        Authorization::ConvertStringSidToSidW,
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, EqualSid, GetLengthSid, InitializeAcl,
        InitializeSecurityDescriptor, IsTokenRestricted, IsValidSid, IsWellKnownSid,
        LUID_AND_ATTRIBUTES, LookupAccountNameW, LookupPrivilegeNameW, PSID, SE_PRIVILEGE_ENABLED,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SID_AND_ATTRIBUTES, SetSecurityDescriptorDacl,
        SetTokenInformation, SidTypeUser, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_ELEVATION_TYPE, TOKEN_GROUPS,
        TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER,
        TokenDefaultDacl, TokenElevation, TokenElevationType, TokenElevationTypeDefault,
        TokenElevationTypeLimited, TokenGroups, TokenIntegrityLevel, TokenLogonSid, TokenPrimary,
        TokenPrivileges, TokenRestrictedSids, TokenSessionId, TokenStatistics, TokenUser,
        WRITE_RESTRICTED, WinBuiltinAdministratorsSid, WinBuiltinHyperVAdminsSid,
        WinLocalSystemSid, WinMediumLabelSid,
    },
    Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, READ_CONTROL,
        SYNCHRONIZE,
    },
    System::{
        RemoteDesktop::{
            WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory,
            WTSGetActiveConsoleSessionId, WTSINFOEX_LEVEL1_W, WTSINFOEXW, WTSListen,
            WTSQuerySessionInformationW, WTSSessionInfoEx,
        },
        SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW, GetSystemTimeAsFileTime},
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

pub(super) struct LocalSid(pub(super) PSID);

// A LocalAlloc SID has no thread affinity. This owner exposes the retained
// address only to read-only SID operations and frees it on exclusive drop.
unsafe impl Send for LocalSid {}
unsafe impl Sync for LocalSid {}

impl LocalSid {
    pub(super) fn parse(text: &str) -> io::Result<Self> {
        let mut sid = null_mut();
        // The returned SID is owned by the caller and uses LocalFree.
        succeeded(unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &raw mut sid) })?;
        Ok(Self(sid))
    }
}

impl LocalSid {
    pub(super) fn view(&self) -> SidRef<'_> {
        // SAFETY: this value owns the `ConvertStringSidToSidW` allocation
        // until drop.
        unsafe { SidRef::from_raw(self.0) }
    }
}

impl Drop for LocalSid {
    fn drop(&mut self) {
        // ConvertStringSidToSidW allocated this SID.
        unsafe { LocalFree(self.0) };
    }
}

pub(super) struct Identity {
    pub(super) logon: Vec<usize>,
    pub(super) authentication: LUID,
    pub(super) session: u32,
}

impl Identity {
    pub(super) fn logon_sid(&self) -> SidRef<'_> {
        // SAFETY: constructed only after verifying TokenLogonSid returned one
        // group, and `self.logon` owns that buffer.
        unsafe {
            let sid = (*self.logon.as_ptr().cast::<TOKEN_GROUPS>()).Groups[0].Sid;
            SidRef::from_raw(sid)
        }
    }

    pub(super) fn same_logon(&self, other: &Self) -> bool {
        // Both SIDs remain backed by the token query allocations.
        let same_sid = equal_sid(self.logon_sid(), other.logon_sid()) != 0;
        same_sid
            && self.session == other.session
            && self.authentication.LowPart == other.authentication.LowPart
            && self.authentication.HighPart == other.authentication.HighPart
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum TokenMode {
    Dedicated,
    CurrentUser,
}

impl TokenMode {
    pub(super) fn accepts_elevation(self, kind: TOKEN_ELEVATION_TYPE) -> bool {
        kind == TokenElevationTypeDefault
            || (self == Self::CurrentUser && kind == TokenElevationTypeLimited)
    }

    pub(super) fn accepts_groups(self, entries: &[SID_AND_ATTRIBUTES]) -> bool {
        use windows_sys::Win32::System::SystemServices::{
            SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_GROUP_INTEGRITY,
            SE_GROUP_INTEGRITY_ENABLED, SE_GROUP_LOGON_ID, SE_GROUP_MANDATORY, SE_GROUP_OWNER,
            SE_GROUP_USE_FOR_DENY_ONLY,
        };
        let allowed = (SE_GROUP_MANDATORY
            | SE_GROUP_ENABLED_BY_DEFAULT
            | SE_GROUP_ENABLED
            | SE_GROUP_OWNER
            | SE_GROUP_USE_FOR_DENY_ONLY
            | SE_GROUP_INTEGRITY
            | SE_GROUP_INTEGRITY_ENABLED
            | SE_GROUP_LOGON_ID)
            .cast_unsigned();
        entries.iter().all(|entry| {
            // These group SIDs come from the bounded token information query.
            let (admin, hyperv, system) = unsafe {
                (
                    IsWellKnownSid(entry.Sid, WinBuiltinAdministratorsSid) != 0,
                    IsWellKnownSid(entry.Sid, WinBuiltinHyperVAdminsSid) != 0,
                    IsWellKnownSid(entry.Sid, WinLocalSystemSid) != 0,
                )
            };
            !system
                && (self == Self::Dedicated || entry.Attributes & !allowed == 0)
                && (!(admin || hyperv)
                    || (self == Self::CurrentUser
                        && entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY.cast_unsigned() != 0
                        && entry.Attributes
                            & (SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT).cast_unsigned()
                            == 0))
        })
    }
}

/// The documented `TokenGroups` layout, bounded by its backing buffer.
pub(super) fn token_entries(groups: &[usize]) -> io::Result<&[SID_AND_ATTRIBUTES]> {
    let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    if size_of_val(groups) < offset {
        return Err(io::Error::other("invalid token group buffer"));
    }
    // The buffer starts with a TOKEN_GROUPS header and the count is checked
    // against the remaining bytes before the slice is formed.
    unsafe {
        let token_groups = groups.as_ptr().cast::<TOKEN_GROUPS>();
        let count = (*token_groups).GroupCount as usize;
        if count > (size_of_val(groups) - offset) / size_of::<SID_AND_ATTRIBUTES>() {
            return Err(io::Error::other("invalid token group count"));
        }
        Ok(std::slice::from_raw_parts(
            std::ptr::addr_of!((*token_groups).Groups).cast::<SID_AND_ATTRIBUTES>(),
            count,
        ))
    }
}

/// An owned copy of every group SID and its exact attribute mask.
pub(super) fn captured_groups(entries: &[SID_AND_ATTRIBUTES]) -> io::Result<Vec<(Vec<u8>, u32)>> {
    entries
        .iter()
        .map(|entry| {
            // Each SID is checked for validity before its length is trusted.
            unsafe {
                if IsValidSid(entry.Sid) == 0 {
                    return Err(io::Error::other("invalid token group SID"));
                }
                let len = GetLengthSid(entry.Sid) as usize;
                let bytes = std::slice::from_raw_parts(entry.Sid.cast::<u8>(), len).to_vec();
                Ok((bytes, entry.Attributes))
            }
        })
        .collect()
}

/// The restricted child must carry exactly the captured parent groups and
/// masks: same SIDs, same order, same attributes.
pub(super) fn verify_groups_typed(
    expected: &[(Vec<u8>, u32)],
    entries: &[SID_AND_ATTRIBUTES],
) -> Result<(), TokenCheckError> {
    let actual = captured_groups(entries).map_err(TokenCheckError::Io)?;
    if actual != expected {
        return Err(TokenCheckError::Mismatch(
            "VM child token groups differ from the policy",
        ));
    }
    Ok(())
}

/// Typed outcome for execution-profile and token checks feeding the
/// selection epoch. Permanent policy/profile mismatches confirm drift;
/// Win32/LSA failures and an inactive console session stay indeterminate.
#[derive(Debug)]
pub(super) enum TokenCheckError {
    /// Positive measured mismatch in token identity, profile, groups,
    /// privileges, restrictions, logon, impersonation or child default DACL.
    Mismatch(&'static str),
    /// The owner's console session is not currently active (e.g. session switch
    /// or disconnect). Fails closed without claiming permanent profile drift.
    ConsoleInactive,
    /// Win32 or LSA API/I/O failure; no drift is claimed.
    Io(io::Error),
}

impl TokenCheckError {
    pub(super) fn into_invalidation(self) -> Invalidation {
        let reason = NativeRefusal::IdentityUnverified;
        match self {
            Self::Mismatch(_) => Invalidation::Confirmed(reason),
            Self::ConsoleInactive | Self::Io(_) => Invalidation::Indeterminate(reason),
        }
    }

    pub(super) fn into_io(self) -> io::Error {
        match self {
            Self::Mismatch(message) => io::Error::other(message),
            Self::ConsoleInactive => io::Error::other("unqualified VM token"),
            Self::Io(error) => error,
        }
    }
}

pub(super) fn require_unimpersonated() -> io::Result<()> {
    require_unimpersonated_typed().map_err(TokenCheckError::into_io)
}

pub(super) fn require_unimpersonated_typed() -> Result<(), TokenCheckError> {
    let mut handle = null_mut();
    // SAFETY: the thread pseudo-handle is borrowed and the output is writable.
    // Success transfers the token handle, which is immediately taken into RAII.
    let impersonation = unsafe {
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut handle) == 0 {
            None
        } else {
            Some(owned(handle).map_err(TokenCheckError::Io)?)
        }
    };
    if impersonation.is_some() {
        return Err(TokenCheckError::Mismatch(
            "impersonation is outside the VM token policy",
        ));
    }
    if last_error() != ERROR_NO_TOKEN {
        return Err(TokenCheckError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

pub(super) fn token_identity(
    token: &OwnedHandle,
    account: &LocalSid,
    restricted: bool,
    mode: TokenMode,
) -> io::Result<Identity> {
    inspect_token_identity(token, account, restricted, mode, true)
}

/// The read-only console witness can query the anchored owner token while
/// another session is active. Every effect gate uses `token_identity` above.
pub(super) fn inspect_token_identity(
    token: &OwnedHandle,
    account: &LocalSid,
    restricted: bool,
    mode: TokenMode,
    require_active_console: bool,
) -> io::Result<Identity> {
    inspect_token_identity_typed(token, account, restricted, mode, require_active_console)
        .map_err(TokenCheckError::into_io)
}

pub(super) fn inspect_token_identity_typed(
    token: &OwnedHandle,
    account: &LocalSid,
    restricted: bool,
    mode: TokenMode,
    require_active_console: bool,
) -> Result<Identity, TokenCheckError> {
    let user = token_data(token, TokenUser).map_err(TokenCheckError::Io)?;
    let integrity = token_data(token, TokenIntegrityLevel).map_err(TokenCheckError::Io)?;
    let elevation = token_data(token, TokenElevation).map_err(TokenCheckError::Io)?;
    let elevation_kind = token_data(token, TokenElevationType).map_err(TokenCheckError::Io)?;
    let session = u32::try_from(token_data(token, TokenSessionId).map_err(TokenCheckError::Io)?[0])
        .map_err(|error| TokenCheckError::Io(io::Error::other(error)))?;
    let stats = token_data(token, TokenStatistics).map_err(TokenCheckError::Io)?;
    let groups = token_data(token, TokenGroups).map_err(TokenCheckError::Io)?;
    let logon = token_data(token, TokenLogonSid).map_err(TokenCheckError::Io)?;
    if restricted && mode == TokenMode::CurrentUser {
        let restrictions = token_data(token, TokenRestrictedSids).map_err(TokenCheckError::Io)?;
        // The query owns the pointed-to SID. Require only the enrolled user
        // in the write restriction list, as supplied to CreateRestrictedToken.
        let entries = token_entries(&restrictions).map_err(TokenCheckError::Io)?;
        let exact = match entries {
            [entry] => (unsafe { EqualSid(entry.Sid, account.0) }) != 0,
            _ => false,
        };
        if !exact {
            return Err(TokenCheckError::Mismatch(
                "unexpected VM token restrictions",
            ));
        }
    }
    // These are the documented layouts of the respective token information
    // classes, and each kernel-returned SID stays within its backing buffer.
    unsafe {
        let actual_user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let integrity = (*integrity.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())
            .Label
            .Sid;
        let stats = &*stats.as_ptr().cast::<TOKEN_STATISTICS>();
        let entries = token_entries(&groups).map_err(TokenCheckError::Io)?;
        if IsWellKnownSid(actual_user, WinLocalSystemSid) != 0
            || EqualSid(actual_user, account.0) == 0
            || IsWellKnownSid(integrity, WinMediumLabelSid) == 0
            || elevation[0] != 0
            || !i32::try_from(elevation_kind[0])
                .ok()
                .is_some_and(|kind| mode.accepts_elevation(kind))
            || session == 0
            || stats.TokenType != TokenPrimary
            || (IsTokenRestricted(token.as_raw_handle()) != 0) != restricted
            || token_entries(&logon).map_err(TokenCheckError::Io)?.len() != 1
            || !mode.accepts_groups(entries)
        {
            return Err(TokenCheckError::Mismatch("unqualified VM token"));
        }
        let mut data = null_mut();
        if LsaGetLogonSessionData(&raw const stats.AuthenticationId, &raw mut data) != 0
            || data.is_null()
        {
            return Err(TokenCheckError::Io(io::Error::other(
                "unavailable logon session",
            )));
        }
        let local = !(*data).Sid.is_null()
            && EqualSid((*data).Sid, actual_user) != 0
            && (*data).Session == session
            && (*data).LogonType == 2; // SECURITY_LOGON_TYPE::Interactive
        LsaFreeReturnBuffer(data.cast());
        if !local {
            return Err(TokenCheckError::Mismatch("unqualified VM logon"));
        }
        verify_privileges_typed(token, restricted && mode == TokenMode::CurrentUser)?;
        if require_active_console
            && mode == TokenMode::CurrentUser
            && WTSGetActiveConsoleSessionId() != session
        {
            return Err(TokenCheckError::ConsoleInactive);
        }
        Ok(Identity {
            logon,
            authentication: stats.AuthenticationId,
            session,
        })
    }
}

/// Decode the inline `TOKEN_PRIVILEGES` array from the aligned query storage.
fn privilege_entries(data: &[usize]) -> io::Result<impl Iterator<Item = LUID_AND_ATTRIBUTES> + '_> {
    use std::mem::offset_of;

    let offset = offset_of!(TOKEN_PRIVILEGES, Privileges);
    let available = size_of_val(data)
        .checked_sub(offset)
        .ok_or_else(|| io::Error::other("invalid token privilege buffer"))?;
    let mut bytes = data.iter().copied().flat_map(usize::to_ne_bytes);
    let count = u32::from_ne_bytes(std::array::from_fn(|_| {
        bytes.next().expect("validated TOKEN_PRIVILEGES header")
    })) as usize;
    if count > available / size_of::<LUID_AND_ATTRIBUTES>() {
        return Err(io::Error::other("invalid token privilege count"));
    }
    let mut bytes = bytes.skip(offset - size_of::<u32>());
    Ok((0..count).map(move |_| {
        let entry: [u8; size_of::<LUID_AND_ATTRIBUTES>()] =
            std::array::from_fn(|_| bytes.next().expect("validated privilege array length"));
        let field = |offset: usize| {
            *entry[offset..]
                .first_chunk::<4>()
                .expect("LUID_AND_ATTRIBUTES field fits in its record")
        };
        LUID_AND_ATTRIBUTES {
            Luid: LUID {
                LowPart: u32::from_ne_bytes(field(offset_of!(LUID_AND_ATTRIBUTES, Luid.LowPart))),
                HighPart: i32::from_ne_bytes(field(offset_of!(LUID_AND_ATTRIBUTES, Luid.HighPart))),
            },
            Attributes: u32::from_ne_bytes(field(offset_of!(LUID_AND_ATTRIBUTES, Attributes))),
        }
    }))
}

pub(super) fn verify_privileges_typed(
    token: &OwnedHandle,
    current_user_child: bool,
) -> Result<(), TokenCheckError> {
    let data = token_data(token, TokenPrivileges).map_err(TokenCheckError::Io)?;
    for entry in privilege_entries(&data).map_err(TokenCheckError::Io)? {
        let mut name = [0u16; 64];
        let mut size = u32::try_from(name.len()).expect("privilege name buffer fits in u32");
        // Resolve only a local privilege ID into the fixed buffer.
        succeeded(unsafe {
            LookupPrivilegeNameW(
                null(),
                &raw const entry.Luid,
                name.as_mut_ptr(),
                &raw mut size,
            )
        })
        .map_err(TokenCheckError::Io)?;
        let name = String::from_utf16(&name[..size as usize])
            .map_err(|error| TokenCheckError::Io(io::Error::other(error)))?;
        if name != "SeChangeNotifyPrivilege"
            && (current_user_child
                || entry.Attributes & SE_PRIVILEGE_ENABLED != 0
                || !matches!(
                    name.as_str(),
                    "SeShutdownPrivilege"
                        | "SeUndockPrivilege"
                        | "SeIncreaseWorkingSetPrivilege"
                        | "SeTimeZonePrivilege"
                ))
        {
            return Err(TokenCheckError::Mismatch("unqualified VM token privilege"));
        }
    }
    Ok(())
}

pub(super) const PIPE_CLIENT: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

pub(super) struct VmToken {
    pub(super) token: OwnedHandle,
    pub(super) account: LocalSid,
    pub(super) network: LocalSid,
    pub(super) system: LocalSid,
    pub(super) identity: Identity,
    pub(super) mode: TokenMode,
    /// The parent's group SIDs and masks, captured as the child policy.
    pub(super) groups: Vec<(Vec<u8>, u32)>,
}

impl VmToken {
    pub(super) fn derive(owner: &str, account: &str) -> Result<Self, NativeRefusal> {
        Self::derive_checked(owner, account).map_err(|_| NativeRefusal::IdentityUnverified)
    }

    pub(super) fn derive_checked(owner: &str, account: &str) -> io::Result<Self> {
        let owner = LocalSid::parse(owner)?;
        let account = LocalSid::parse(account)?;
        // Both SIDs are locally parsed, and the caller's process handle is a pseudo-handle.
        if equal_sid(owner.view(), account.view()) != 0 {
            return Err(io::Error::other("owner and supervisor must differ"));
        }
        Self::derive_for(account, TokenMode::Dedicated)
    }

    pub(super) fn derive_current_user(account: LocalSid) -> io::Result<Self> {
        require_unimpersonated()?;
        Self::derive_for(account, TokenMode::CurrentUser)
    }

    #[cfg(test)]
    pub(super) fn test_current_user() -> Self {
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let (_, user) = super::tests::current_user();
        let logon = token_data(&token, TokenLogonSid).unwrap();
        assert_eq!(token_entries(&logon).unwrap().len(), 1);
        let stats = token_data(&token, TokenStatistics).unwrap();
        let authentication =
            unsafe { (*stats.as_ptr().cast::<TOKEN_STATISTICS>()).AuthenticationId };
        let session = u32::try_from(token_data(&token, TokenSessionId).unwrap()[0]).unwrap();
        Self {
            token,
            account: LocalSid::parse(&user).unwrap(),
            network: LocalSid::parse("S-1-5-2").unwrap(),
            system: LocalSid::parse("S-1-5-18").unwrap(),
            identity: Identity {
                logon,
                authentication,
                session,
            },
            mode: TokenMode::CurrentUser,
            groups: Vec::new(),
        }
    }

    pub(super) fn derive_for(account: LocalSid, mode: TokenMode) -> io::Result<Self> {
        let supervisor = current_process_token(
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
        )?;
        let identity = token_identity(&supervisor, &account, false, mode)?;
        let groups = captured_groups(token_entries(&token_data(&supervisor, TokenGroups)?)?)?;
        let mut handle = null_mut();
        let restricting = SID_AND_ATTRIBUTES {
            Sid: account.0,
            Attributes: 0,
        };
        // SAFETY: the supervisor, write-restricting account SID and output
        // pointer are live for the call. Success transfers a new token handle.
        let token = unsafe {
            succeeded(CreateRestrictedToken(
                supervisor.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
                0,
                null(),
                0,
                null(),
                1,
                &raw const restricting,
                &raw mut handle,
            ))?;
            owned(handle)?
        };
        let candidate = Self {
            token,
            account,
            network: LocalSid::parse("S-1-5-2")?,
            system: LocalSid::parse("S-1-5-18")?,
            identity,
            mode,
            groups,
        };
        candidate.install_default_acl()?;
        candidate.verify(&candidate.token)?;
        Ok(candidate)
    }

    /// Private local profile key. Only a scope-bound dependency digest goes
    /// into published evidence.
    pub(super) fn profile_key(&self) -> io::Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        if self.mode != TokenMode::CurrentUser {
            return Err(io::Error::other("current-user profile required"));
        }
        let mut hash = Sha256::new();
        hash.update(b"arx-vm-execution-profile-v1/current_user");
        for sid in [self.account.0, self.identity.logon_sid().as_ptr()] {
            // Both SIDs are retained by the validated token snapshot.
            let sid = unsafe {
                if IsValidSid(sid) == 0 {
                    return Err(io::Error::other("invalid profile SID"));
                }
                std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize)
            };
            let sid_len =
                u8::try_from(sid.len()).map_err(|_| io::Error::other("invalid profile SID"))?;
            hash.update([sid_len]);
            hash.update(sid);
        }
        let luid = self.identity.authentication;
        hash.update(luid.LowPart.to_le_bytes());
        hash.update(luid.HighPart.to_le_bytes());
        hash.update(self.identity.session.to_le_bytes());
        for (sid, flags) in &self.groups {
            let sid_len =
                u8::try_from(sid.len()).map_err(|_| io::Error::other("invalid profile SID"))?;
            hash.update([sid_len]);
            hash.update(sid);
            hash.update(flags.to_le_bytes());
        }
        Ok(hash.finalize().into())
    }

    pub(super) fn verify_current_profile(&self) -> Result<(), TokenCheckError> {
        self.verify_current_profile_with(
            require_unimpersonated_typed,
            || {
                let parent = current_process_token(TOKEN_QUERY).map_err(TokenCheckError::Io)?;
                let current =
                    inspect_token_identity_typed(&parent, &self.account, false, self.mode, true)?;
                let groups_data = token_data(&parent, TokenGroups).map_err(TokenCheckError::Io)?;
                let entries = token_entries(&groups_data).map_err(TokenCheckError::Io)?;
                let groups = captured_groups(entries).map_err(TokenCheckError::Io)?;
                Ok((current, groups))
            },
            || self.verify_typed(&self.token),
        )
    }

    pub(super) fn verify_current_profile_with(
        &self,
        check_unimpersonated: impl FnOnce() -> Result<(), TokenCheckError>,
        read_parent: impl FnOnce() -> Result<(Identity, Vec<(Vec<u8>, u32)>), TokenCheckError>,
        verify_child: impl FnOnce() -> Result<(), TokenCheckError>,
    ) -> Result<(), TokenCheckError> {
        check_unimpersonated()?;
        let (current, groups) = read_parent()?;
        if !self.identity.same_logon(&current) || groups != self.groups {
            return Err(TokenCheckError::Mismatch("VM parent profile changed"));
        }
        verify_child()
    }

    pub(super) fn entries(&self) -> [vm_acl::Entry; 4] {
        [
            vm_acl::Entry {
                deny: true,
                sid: self.network.0,
                mask: FILE_ALL_ACCESS,
            },
            vm_acl::Entry {
                deny: false,
                sid: self.account.0,
                mask: FILE_ALL_ACCESS,
            },
            vm_acl::Entry {
                deny: false,
                sid: self.identity.logon_sid().as_ptr(),
                mask: PIPE_CLIENT,
            },
            vm_acl::Entry {
                deny: false,
                sid: self.system.0,
                mask: FILE_ALL_ACCESS,
            },
        ]
    }

    pub(super) fn install_default_acl(&self) -> io::Result<()> {
        let mut acl_storage = [0usize; 128];
        let acl = acl_storage.as_mut_ptr().cast::<ACL>();
        // Each ACE references a SID owned by self; Windows copies it into the ACL.
        unsafe {
            succeeded(InitializeAcl(
                acl,
                u32::try_from(size_of_val(&acl_storage)).expect("ACL storage size fits in u32"),
                ACL_REVISION,
            ))?;
            for entry in self.entries() {
                let append = if entry.deny {
                    AddAccessDeniedAce
                } else {
                    AddAccessAllowedAce
                };
                succeeded(append(acl, ACL_REVISION, entry.mask, entry.sid))?;
            }
            let info = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
            succeeded(SetTokenInformation(
                self.token.as_raw_handle(),
                TokenDefaultDacl,
                std::ptr::from_ref(&info).cast(),
                u32::try_from(size_of_val(&info)).expect("TOKEN_DEFAULT_DACL size fits in u32"),
            ))
        }
    }

    pub(super) fn verify(&self, token: &OwnedHandle) -> io::Result<()> {
        self.verify_typed(token).map_err(TokenCheckError::into_io)
    }

    pub(super) fn verify_typed(&self, token: &OwnedHandle) -> Result<(), TokenCheckError> {
        let observed = inspect_token_identity_typed(token, &self.account, true, self.mode, true)?;
        let groups_data = token_data(token, TokenGroups).map_err(TokenCheckError::Io)?;
        let entries = token_entries(&groups_data).map_err(TokenCheckError::Io)?;
        verify_groups_typed(&self.groups, entries)?;
        if !observed.same_logon(&self.identity) {
            return Err(TokenCheckError::Mismatch(
                "VM child token differs from the qualified policy",
            ));
        }
        let data = token_data(token, TokenDefaultDacl).map_err(TokenCheckError::Io)?;
        // Both identities and the ACL remain backed by the token query allocations.
        let acl_matches = unsafe {
            vm_acl::matches_typed(
                (*data.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl,
                &self.entries(),
            )
        }
        .map_err(TokenCheckError::Io)?;
        if !acl_matches {
            return Err(TokenCheckError::Mismatch(
                "VM child token differs from the qualified policy",
            ));
        }
        Ok(())
    }
}

pub(super) struct WtsBuffer<T>(pub(super) *mut T);

impl<T> Drop for WtsBuffer<T> {
    fn drop(&mut self) {
        // The WTS query or enumeration owns the compatible allocation.
        unsafe { WTSFreeMemory(self.0.cast()) };
    }
}

pub(super) fn wts_session(id: u32) -> Option<WTSINFOEX_LEVEL1_W> {
    let mut buffer = WtsBuffer(null_mut());
    let mut size = 0;
    // Only the local host and typed session info are queried.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            null_mut(),
            id,
            WTSSessionInfoEx,
            &raw mut buffer.0,
            &raw mut size,
        )
    };
    if ok == 0 || buffer.0.is_null() || (size as usize) < size_of::<WTSINFOEXW>() {
        return None;
    }
    // The API returns WTSINFOEXW bytes and the level identifies the active union member.
    let raw = unsafe { buffer.0.cast::<WTSINFOEXW>().read_unaligned() };
    if raw.Level != 1 {
        return None;
    }
    // Level 1 selects precisely this union member.
    Some(unsafe { raw.Data.WTSInfoExLevel1 })
}

pub(super) fn wts_owner_idle(owner: &LocalSid) -> Result<bool, NativeRefusal> {
    let reason = NativeRefusal::OwnerActivityUnverified;
    let mut computer = [0u16; 64];
    let mut len = u32::try_from(computer.len()).expect("computer name buffer fits in u32");
    let mut buffer = WtsBuffer(null_mut());
    let mut count = 0;
    // Resolve the local SAM name and enumerate local WTS sessions only.
    unsafe {
        if GetComputerNameExW(ComputerNameNetBIOS, computer.as_mut_ptr(), &raw mut len) == 0
            || WTSEnumerateSessionsW(null_mut(), 0, 1, &raw mut buffer.0, &raw mut count) == 0
            || buffer.0.is_null()
            || !(1..=128).contains(&count)
        {
            return Err(reason);
        }
    }
    let computer = String::from_utf16(&computer[..len as usize]).map_err(|_| reason)?;
    // Enumeration gave count records in this allocation.
    let sessions = unsafe { std::slice::from_raw_parts(buffer.0, count as usize) };
    let mut found = false;
    let mut idle = true;
    for session in sessions
        .iter()
        .filter(|session| session.SessionId != 0 && session.State != WTSListen)
    {
        let sample = wts_session(session.SessionId).ok_or(reason)?;
        let local = wts_text(&sample.DomainName).ok_or(reason)?;
        let user = wts_text(&sample.UserName).ok_or(reason)?;
        if user.is_empty() || !local.eq_ignore_ascii_case(&computer) {
            continue;
        }
        let mut sid = [0usize; 16];
        let mut sid_size = u32::try_from(size_of_val(&sid)).expect("SID buffer size fits in u32");
        let mut domain = [0u16; 64];
        let mut domain_size =
            u32::try_from(domain.len()).expect("domain name buffer length fits in u32");
        let mut kind = 0;
        // The account string is explicitly qualified by the verified local SAM.
        let matches = unsafe {
            if LookupAccountNameW(
                null(),
                wide(format!("{computer}\\{user}")).as_ptr(),
                sid.as_mut_ptr().cast(),
                &raw mut sid_size,
                domain.as_mut_ptr(),
                &raw mut domain_size,
                &raw mut kind,
            ) == 0
                || kind != SidTypeUser
                || !wts_text(&domain).is_some_and(|name| name.eq_ignore_ascii_case(&computer))
            {
                return Err(reason);
            }
            EqualSid(sid.as_mut_ptr().cast(), owner.0) != 0
        };
        if !matches {
            continue;
        }
        let current = wts_session(session.SessionId).ok_or(reason)?;
        if current.SessionId != session.SessionId
            || sample.SessionId != current.SessionId
            || sample.LogonTime <= 0
            || sample.LogonTime != current.LogonTime
            || sample.DomainName != current.DomainName
            || sample.UserName != current.UserName
            || current.SessionState != WTSActive
            || current.SessionFlags != WTS_SESSIONSTATE_UNLOCK.cast_signed()
            || current.LastInputTime < current.LogonTime
        {
            return Err(reason);
        }
        let mut time = FILETIME::default();
        // WTS and FILETIME are both in 100 ns units.
        unsafe { GetSystemTimeAsFileTime(&raw mut time) };
        let now =
            ((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)).cast_signed();
        if now
            .checked_sub(current.CurrentTime)
            .is_none_or(|age| !(0..=50_000_000).contains(&age))
        {
            return Err(reason);
        }
        let elapsed = current
            .CurrentTime
            .checked_sub(current.LastInputTime)
            .filter(|&time| time >= 0)
            .ok_or(reason)?;
        found = true;
        idle &= elapsed >= 6_000_000_000;
    }
    if found { Ok(idle) } else { Err(reason) }
}

pub(super) fn wts_text(buffer: &[u16]) -> Option<String> {
    String::from_utf16(&buffer[..buffer.iter().position(|&unit| unit == 0)?]).ok()
}

impl VmToken {
    pub(super) fn stdio(&self) -> io::Result<(Stdio, Stdio)> {
        let mut acl_storage = [0usize; 128];
        let acl = acl_storage.as_mut_ptr().cast::<ACL>();
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        // This descriptor is consumed synchronously by CreatePipe. Only the
        // exclusive supervisor and SYSTEM get access by name.
        unsafe {
            succeeded(InitializeAcl(
                acl,
                u32::try_from(size_of_val(&acl_storage)).expect("ACL storage size fits in u32"),
                ACL_REVISION,
            ))?;
            succeeded(AddAccessDeniedAce(
                acl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                self.network.0,
            ))?;
            succeeded(AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                self.account.0,
            ))?;
            succeeded(AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                self.system.0,
            ))?;
            succeeded(InitializeSecurityDescriptor(ptr_of(&mut descriptor), 1))?;
            succeeded(SetSecurityDescriptorDacl(
                ptr_of(&mut descriptor),
                1,
                acl,
                0,
            ))?;
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
                .expect("SECURITY_ATTRIBUTES size fits in u32"),
            lpSecurityDescriptor: ptr_of(&mut descriptor),
            bInheritHandle: 0,
        };
        Stdio::private(&attrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn privilege_words(fields: &[u32]) -> Vec<usize> {
        let mut bytes: Vec<_> = fields.iter().copied().flat_map(u32::to_ne_bytes).collect();
        bytes.resize(bytes.len().next_multiple_of(size_of::<usize>()), 0);
        bytes
            .as_chunks::<{ size_of::<usize>() }>()
            .0
            .iter()
            .copied()
            .map(usize::from_ne_bytes)
            .collect()
    }

    #[test]
    fn privilege_entries_preserve_signed_luids_and_full_masks() {
        let data = privilege_words(&[2, 5, u32::MAX, SE_PRIVILEGE_ENABLED, 9, 3, 0x8000_0000]);
        let entries: Vec<_> = privilege_entries(&data)
            .unwrap()
            .map(|entry| (entry.Luid.LowPart, entry.Luid.HighPart, entry.Attributes))
            .collect();
        assert_eq!(
            entries,
            [(5, -1, SE_PRIVILEGE_ENABLED), (9, 3, 0x8000_0000)]
        );
    }

    #[test]
    fn privilege_entries_reject_missing_headers_and_truncated_records() {
        assert!(privilege_entries(&[]).is_err());
        assert_eq!(privilege_entries(&[0]).unwrap().count(), 0);
        let truncated = privilege_words(&[2, 5, 0, SE_PRIVILEGE_ENABLED]);
        assert!(privilege_entries(&truncated).is_err());
        let invalid_count = privilege_words(&[u32::MAX]);
        assert!(privilege_entries(&invalid_count).is_err());
    }
}
