//! Execution-profile identity, restricted VM token derivation, and WTS owner activity checks.

use super::{Stdio, wide};
use crate::{
    security::vm_acl,
    vm::{runtime::NativeRefusal, selection_epoch::Invalidation},
    win32::{
        LocalSecurity, SidRef, TokenUserBuffer, active_console_session_id, current_process_token,
        equal_sid, filetime_ticks, is_well_known_sid, last_error, owned, sid_bytes, sid_wide,
        succeeded, token_data,
    },
};
use std::{
    io,
    mem::offset_of,
    os::windows::io::{AsRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    time::SystemTime,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_TOKEN, LUID, NTSTATUS},
    Security::{
        ACL, ACL_REVISION, AddAccessAllowedAce, AddAccessDeniedAce,
        Authentication::Identity::{
            LSA_UNICODE_STRING, LsaFreeReturnBuffer, LsaGetLogonSessionData,
            SECURITY_LOGON_SESSION_DATA,
        },
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, InitializeAcl, LUID_AND_ATTRIBUTES,
        LookupAccountNameW, LookupPrivilegeNameW, PSID, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES,
        SID_AND_ATTRIBUTES, SetTokenInformation, SidTypeUser, TOKEN_ADJUST_DEFAULT,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_ELEVATION_TYPE,
        TOKEN_GROUPS, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_TYPE,
        TokenDefaultDacl, TokenElevation, TokenElevationType, TokenElevationTypeDefault,
        TokenElevationTypeLimited, TokenGroups, TokenLogonSid, TokenPrimary, TokenPrivileges,
        TokenRestrictedSids, TokenSessionId, TokenStatistics, WRITE_RESTRICTED,
        WinBuiltinAdministratorsSid, WinBuiltinHyperVAdminsSid, WinLocalSystemSid,
        WinMediumLabelSid,
    },
    Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, READ_CONTROL,
        SYNCHRONIZE,
    },
    System::{
        RemoteDesktop::{
            WTS_INFO_CLASS, WTS_SESSION_INFOW, WTS_SESSIONSTATE_UNLOCK, WTSActive,
            WTSEnumerateSessionsW, WTSFreeMemory, WTSINFOEX_LEVEL1_W, WTSINFOEXW, WTSListen,
            WTSQuerySessionInformationW, WTSSessionInfoEx,
        },
        SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW},
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

/// A parsed SID. `.0` is the address of the `ConvertStringSidToSidW`
/// allocation that the private `LocalSecurity` owns and frees once on drop.
pub(super) struct LocalSid(pub(super) PSID, LocalSecurity);

// A LocalAlloc SID has no thread affinity. This owner exposes the retained
// address only to read-only SID operations and frees it on exclusive drop.
unsafe impl Send for LocalSid {}
unsafe impl Sync for LocalSid {}

impl LocalSid {
    pub(super) fn parse(text: &str) -> io::Result<Self> {
        let owner = LocalSecurity::sid(text)?;
        Ok(Self(owner.as_ptr().cast(), owner))
    }

    pub(super) fn view(&self) -> SidRef<'_> {
        // SAFETY: `self.1` owns the `ConvertStringSidToSidW` allocation at
        // `self.1.as_ptr()` until drop, and the view borrows `self`.
        unsafe { SidRef::from_raw(self.1.as_ptr().cast()) }
    }
}

pub(super) struct Identity {
    pub(super) logon: Vec<usize>,
    pub(super) authentication: LUID,
    pub(super) session: u32,
}

impl Identity {
    /// The single `TokenLogonSid` group SID. A buffer without a group, which
    /// construction refuses, yields a null view that equals no SID.
    pub(super) fn logon_sid(&self) -> SidRef<'_> {
        token_entries(&self.logon)
            .ok()
            .and_then(<[SID_AND_ATTRIBUTES]>::first)
            .map_or_else(SidRef::null, entry_sid)
    }

    pub(super) fn same_logon(&self, other: &Self) -> bool {
        // Both SIDs remain backed by the token query allocations. A null view
        // equals nothing.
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
            let sid = entry_sid(entry);
            let admin = is_well_known_sid(sid, WinBuiltinAdministratorsSid);
            let hyperv = is_well_known_sid(sid, WinBuiltinHyperVAdminsSid);
            let system = is_well_known_sid(sid, WinLocalSystemSid);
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

/// The SID of one group entry, borrowed no longer than the entry.
///
/// Every `SID_AND_ATTRIBUTES` this module's group checks read comes from
/// [`token_entries`] over a live token-information buffer, whose SIDs lie
/// inside that same buffer, or from a test fixture whose `LocalSid` owners
/// outlive the slice. This is the one place that trust is stated.
fn entry_sid(entry: &SID_AND_ATTRIBUTES) -> SidRef<'_> {
    // SAFETY: as documented above, the entry's SID stays valid while the
    // entry is borrowed. A null SID stays a null view, which every
    // `crate::win32` SID helper refuses without calling Win32.
    unsafe { SidRef::from_raw(entry.Sid) }
}

/// An owned copy of every group SID and its exact attribute mask.
pub(super) fn captured_groups(entries: &[SID_AND_ATTRIBUTES]) -> io::Result<Vec<(Vec<u8>, u32)>> {
    entries
        .iter()
        .map(|entry| {
            // Each SID is checked for validity before its length is trusted.
            let bytes = sid_bytes(entry_sid(entry))
                .ok_or_else(|| io::Error::other("invalid token group SID"))?;
            Ok((bytes.to_vec(), entry.Attributes))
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
    let user = TokenUserBuffer::query(token).map_err(TokenCheckError::Io)?;
    let integrity = TokenUserBuffer::query_integrity(token).map_err(TokenCheckError::Io)?;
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
            [entry] => equal_sid(entry_sid(entry), account.view()) != 0,
            _ => false,
        };
        if !exact {
            return Err(TokenCheckError::Mismatch(
                "unexpected VM token restrictions",
            ));
        }
    }
    // Each SID view stays within the query buffer that returned it.
    let actual_user = user.sid();
    let stats = token_statistics(&stats).map_err(TokenCheckError::Io)?;
    let entries = token_entries(&groups).map_err(TokenCheckError::Io)?;
    if is_well_known_sid(actual_user, WinLocalSystemSid)
        || equal_sid(actual_user, account.view()) == 0
        || !is_well_known_sid(integrity.sid(), WinMediumLabelSid)
        || elevation[0] != 0
        || !i32::try_from(elevation_kind[0])
            .ok()
            .is_some_and(|kind| mode.accepts_elevation(kind))
        || session == 0
        || stats.token_type != TokenPrimary
        || token_restricted(token) != restricted
        || token_entries(&logon).map_err(TokenCheckError::Io)?.len() != 1
        || !mode.accepts_groups(entries)
    {
        return Err(TokenCheckError::Mismatch("unqualified VM token"));
    }
    if !interactive_logon(stats.authentication, actual_user, session)
        .map_err(TokenCheckError::Io)?
    {
        return Err(TokenCheckError::Mismatch("unqualified VM logon"));
    }
    verify_privileges_typed(token, restricted && mode == TokenMode::CurrentUser)?;
    if require_active_console
        && mode == TokenMode::CurrentUser
        && active_console_session_id() != session
    {
        return Err(TokenCheckError::ConsoleInactive);
    }
    Ok(Identity {
        logon,
        authentication: stats.authentication,
        session,
    })
}

/// Whether the token carries a restricting SID list, as `IsTokenRestricted`
/// reports: a non-empty `TokenRestrictedSids` group list. A failed or
/// malformed query reads as unrestricted, as that API's `FALSE` does.
fn token_restricted(token: &OwnedHandle) -> bool {
    token_data(token, TokenRestrictedSids)
        .ok()
        .is_some_and(|data| token_entries(&data).is_ok_and(|entries| !entries.is_empty()))
}

/// The `TOKEN_STATISTICS` fields the VM policy reads.
#[derive(Clone, Copy)]
pub(super) struct TokenStats {
    pub(super) authentication: LUID,
    pub(super) token_type: TOKEN_TYPE,
}

/// Four native-endian bytes at `offset` of an aligned token query buffer.
fn ne_u32(data: &[usize], offset: usize) -> Option<u32> {
    let mut bytes = data
        .iter()
        .copied()
        .flat_map(usize::to_ne_bytes)
        .skip(offset);
    Some(u32::from_ne_bytes([
        bytes.next()?,
        bytes.next()?,
        bytes.next()?,
        bytes.next()?,
    ]))
}

/// Decode `TokenStatistics` query bytes without a typed dereference. A buffer
/// shorter than one `TOKEN_STATISTICS` is refused.
pub(super) fn token_statistics(data: &[usize]) -> io::Result<TokenStats> {
    if size_of_val(data) < size_of::<TOKEN_STATISTICS>() {
        return Err(io::Error::other("invalid token statistics buffer"));
    }
    let field = |offset| ne_u32(data, offset).expect("validated TOKEN_STATISTICS length");
    Ok(TokenStats {
        authentication: LUID {
            LowPart: field(offset_of!(TOKEN_STATISTICS, AuthenticationId.LowPart)),
            HighPart: field(offset_of!(TOKEN_STATISTICS, AuthenticationId.HighPart)).cast_signed(),
        },
        token_type: field(offset_of!(TOKEN_STATISTICS, TokenType)).cast_signed(),
    })
}

/// One `LsaGetLogonSessionData` record, released exactly once on drop. The
/// pointer is private: only [`LogonSessionData::query`] stores a non-null one.
pub(super) struct LogonSessionData(*mut SECURITY_LOGON_SESSION_DATA);

/// The `SECURITY_LOGON_SESSION_DATA` fields the VM and qualification checks
/// read, borrowed from the [`LogonSessionData`] that owns them.
pub(super) struct LogonSession<'a> {
    pub(super) logon_type: u32,
    pub(super) session: u32,
    pub(super) logon_time: i64,
    /// The record's own SID; a null view when the record carries none.
    pub(super) sid: SidRef<'a>,
    user: &'a [u16],
    domain: &'a [u16],
}

impl LogonSession<'_> {
    /// The record's user name; a malformed counted string reads as empty.
    pub(super) fn user(&self) -> String {
        utf16_or_empty(self.user)
    }

    /// The record's logon domain; a malformed counted string reads as empty.
    pub(super) fn domain(&self) -> String {
        utf16_or_empty(self.domain)
    }
}

impl LogonSessionData {
    /// Query the LSA record of `luid`. The raw `NTSTATUS` comes back with the
    /// owner so each caller keeps its own success rule; any record the LSA
    /// returned is released on drop either way.
    pub(super) fn query(luid: &LUID) -> (NTSTATUS, Self) {
        let mut record = Self(null_mut());
        // SAFETY: the LUID and out pointer live through the call, and `record`
        // takes ownership of any allocation the LSA returns.
        let status = unsafe { LsaGetLogonSessionData(luid, &raw mut record.0) };
        (status, record)
    }

    /// A view of the record, or `None` when the LSA returned none.
    pub(super) fn view(&self) -> Option<LogonSession<'_>> {
        if self.0.is_null() {
            return None;
        }
        // SAFETY: a non-null pointer is one complete record that
        // `LsaGetLogonSessionData` returned to `query`. Its SID and counted
        // string buffers lie in that same LSA allocation, which `self` keeps
        // until drop, and the view borrows `self`. `counted_units` admits only
        // a non-null buffer with an even byte length within its capacity, so
        // each slice covers exactly the units the LSA counted.
        let view = unsafe {
            let record = &*self.0;
            let (user, domain) = (&record.UserName, &record.LogonDomain);
            LogonSession {
                logon_type: record.LogonType,
                session: record.Session,
                logon_time: record.LogonTime,
                sid: SidRef::from_raw(record.Sid),
                user: counted_units(user)
                    .map_or(&[], |units| std::slice::from_raw_parts(user.Buffer, units)),
                domain: counted_units(domain).map_or(&[], |units| {
                    std::slice::from_raw_parts(domain.Buffer, units)
                }),
            }
        };
        Some(view)
    }
}

impl Drop for LogonSessionData {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the LSA allocated this record, and only this owner frees it.
            unsafe { LsaFreeReturnBuffer(self.0.cast()) };
        }
    }
}

/// The UTF-16 unit count of a counted LSA string, or `None` for a null
/// buffer, an odd byte length or a length beyond its capacity.
fn counted_units(text: &LSA_UNICODE_STRING) -> Option<usize> {
    (!text.Buffer.is_null() && text.Length.is_multiple_of(2) && text.Length <= text.MaximumLength)
        .then(|| usize::from(text.Length / 2))
}

/// Unpaired surrogates read as empty, which every name comparison refuses.
fn utf16_or_empty(units: &[u16]) -> String {
    String::from_utf16(units).unwrap_or_default()
}

/// Whether the logon session `luid` is an interactive logon of `user` in
/// `session`. An LSA failure or empty result is an error, not a mismatch.
fn interactive_logon(luid: LUID, user: SidRef<'_>, session: u32) -> io::Result<bool> {
    let (status, data) = LogonSessionData::query(&luid);
    let record = data
        .view()
        .filter(|_| status == 0)
        .ok_or_else(|| io::Error::other("unavailable logon session"))?;
    Ok(!record.sid.is_null()
        && equal_sid(record.sid, user) != 0
        && record.session == session
        && record.logon_type == 2) // SECURITY_LOGON_TYPE::Interactive
}

/// Decode the inline `TOKEN_PRIVILEGES` array from the aligned query storage.
fn privilege_entries(data: &[usize]) -> io::Result<impl Iterator<Item = LUID_AND_ATTRIBUTES> + '_> {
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
        let authentication = token_statistics(&stats).unwrap().authentication;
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
        for sid in [self.account.view(), self.identity.logon_sid()] {
            // Both SIDs are retained by the validated token snapshot.
            let sid = sid_bytes(sid).ok_or_else(|| io::Error::other("invalid profile SID"))?;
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

/// The raw WTS allocation behind [`WtsMemory`]. Private: callers outside this
/// module read WTS data only through `WtsMemory`'s bounded bytes.
struct WtsBuffer<T>(*mut T);

impl<T> Drop for WtsBuffer<T> {
    fn drop(&mut self) {
        // The WTS query or enumeration owns the compatible allocation.
        unsafe { WTSFreeMemory(self.0.cast()) };
    }
}

/// A WTS allocation together with the byte length its producing call
/// reported. Its fields are private, so only this module pairs a buffer
/// with a length, and only from that call's own result.
pub(super) struct WtsMemory<T> {
    buffer: WtsBuffer<T>,
    len: usize,
}

impl<T> WtsMemory<T> {
    /// The reported bytes of the allocation; empty when it is null.
    pub(super) fn bytes(&self) -> &[u8] {
        if self.buffer.0.is_null() {
            return &[];
        }
        // SAFETY: a non-null buffer came from a successful WTS call that
        // returned this allocation with `len` bytes (its byte count, or its
        // record count times the record size). The buffer owns the allocation
        // until drop and the slice borrows `self`.
        unsafe { std::slice::from_raw_parts(self.buffer.0.cast::<u8>(), self.len) }
    }
}

impl WtsMemory<u16> {
    /// One local `WTSQuerySessionInformationW` result for `session`.
    pub(super) fn query(session: u32, class: WTS_INFO_CLASS) -> Option<Self> {
        let mut buffer = WtsBuffer(null_mut());
        let mut size = 0;
        // SAFETY: only the local host is queried, both out pointers live
        // through the call, and `buffer` owns any returned allocation.
        let ok = unsafe {
            WTSQuerySessionInformationW(
                null_mut(),
                session,
                class,
                &raw mut buffer.0,
                &raw mut size,
            )
        };
        (ok != 0 && !buffer.0.is_null()).then(|| Self {
            buffer,
            len: size as usize,
        })
    }
}

/// `N` native-endian bytes at `offset`, or `None` past the end.
fn ne_bytes<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..)?.first_chunk().copied()
}

/// `N` native-endian UTF-16 units at `offset`, or `None` past the end.
fn ne_units<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u16; N]> {
    let (units, _) = bytes
        .get(offset..offset.checked_add(2 * N)?)?
        .as_chunks::<2>();
    let mut out = [0; N];
    for (unit, pair) in out.iter_mut().zip(units) {
        *unit = u16::from_ne_bytes(*pair);
    }
    Some(out)
}

/// Decode `WTSSessionInfoEx` bytes without a typed read. A buffer shorter
/// than one `WTSINFOEXW`, or one whose `Level` is not 1, is refused.
fn session_info_ex(bytes: &[u8]) -> Option<WTSINFOEX_LEVEL1_W> {
    if bytes.len() < size_of::<WTSINFOEXW>()
        || u32::from_ne_bytes(ne_bytes(bytes, offset_of!(WTSINFOEXW, Level))?) != 1
    {
        return None;
    }
    // The level-1 member starts the `Data` union.
    let base = offset_of!(WTSINFOEXW, Data);
    let at = |field: usize| base + field;
    let u32_at = |field| ne_bytes(bytes, at(field)).map(u32::from_ne_bytes);
    let i32_at = |field| ne_bytes(bytes, at(field)).map(i32::from_ne_bytes);
    let i64_at = |field| ne_bytes(bytes, at(field)).map(i64::from_ne_bytes);
    Some(WTSINFOEX_LEVEL1_W {
        SessionId: u32_at(offset_of!(WTSINFOEX_LEVEL1_W, SessionId))?,
        SessionState: i32_at(offset_of!(WTSINFOEX_LEVEL1_W, SessionState))?,
        SessionFlags: i32_at(offset_of!(WTSINFOEX_LEVEL1_W, SessionFlags))?,
        WinStationName: ne_units(bytes, at(offset_of!(WTSINFOEX_LEVEL1_W, WinStationName)))?,
        UserName: ne_units(bytes, at(offset_of!(WTSINFOEX_LEVEL1_W, UserName)))?,
        DomainName: ne_units(bytes, at(offset_of!(WTSINFOEX_LEVEL1_W, DomainName)))?,
        LogonTime: i64_at(offset_of!(WTSINFOEX_LEVEL1_W, LogonTime))?,
        ConnectTime: i64_at(offset_of!(WTSINFOEX_LEVEL1_W, ConnectTime))?,
        DisconnectTime: i64_at(offset_of!(WTSINFOEX_LEVEL1_W, DisconnectTime))?,
        LastInputTime: i64_at(offset_of!(WTSINFOEX_LEVEL1_W, LastInputTime))?,
        CurrentTime: i64_at(offset_of!(WTSINFOEX_LEVEL1_W, CurrentTime))?,
        IncomingBytes: u32_at(offset_of!(WTSINFOEX_LEVEL1_W, IncomingBytes))?,
        OutgoingBytes: u32_at(offset_of!(WTSINFOEX_LEVEL1_W, OutgoingBytes))?,
        IncomingFrames: u32_at(offset_of!(WTSINFOEX_LEVEL1_W, IncomingFrames))?,
        OutgoingFrames: u32_at(offset_of!(WTSINFOEX_LEVEL1_W, OutgoingFrames))?,
        IncomingCompressedBytes: u32_at(offset_of!(WTSINFOEX_LEVEL1_W, IncomingCompressedBytes))?,
        OutgoingCompressedBytes: u32_at(offset_of!(WTSINFOEX_LEVEL1_W, OutgoingCompressedBytes))?,
    })
}

/// The `(SessionId, State)` of each whole `WTS_SESSION_INFOW` record.
fn session_states(bytes: &[u8]) -> impl Iterator<Item = (u32, i32)> + '_ {
    bytes
        .chunks_exact(size_of::<WTS_SESSION_INFOW>())
        .filter_map(|record| {
            Some((
                u32::from_ne_bytes(ne_bytes(record, offset_of!(WTS_SESSION_INFOW, SessionId))?),
                i32::from_ne_bytes(ne_bytes(record, offset_of!(WTS_SESSION_INFOW, State))?),
            ))
        })
}

pub(super) fn wts_session(id: u32) -> Option<WTSINFOEX_LEVEL1_W> {
    // Only typed session info of the local host is queried.
    session_info_ex(WtsMemory::query(id, WTSSessionInfoEx)?.bytes())
}

/// Whether a WTS `CurrentTime` is at most five seconds old at `now`. An
/// unrepresentable clock or a future sample is refused.
fn wts_sample_fresh(now: SystemTime, current: i64) -> bool {
    // WTS and FILETIME are both in 100 ns units.
    filetime_ticks(now)
        .and_then(|now| now.checked_sub(current))
        .is_some_and(|age| (0..=50_000_000).contains(&age))
}

pub(super) fn wts_owner_idle(owner: &LocalSid) -> Result<bool, NativeRefusal> {
    let reason = NativeRefusal::OwnerActivityUnverified;
    let mut computer = [0u16; 64];
    let mut len = u32::try_from(computer.len()).expect("computer name buffer fits in u32");
    let mut buffer = WtsBuffer(null_mut());
    let mut count = 0;
    // SAFETY: resolve the local SAM name into the fixed buffer and enumerate
    // local WTS sessions only; `buffer` owns any returned allocation. Success
    // returned `count` whole records, so the memory spans exactly that many.
    let sessions = unsafe {
        if GetComputerNameExW(ComputerNameNetBIOS, computer.as_mut_ptr(), &raw mut len) == 0
            || WTSEnumerateSessionsW(null_mut(), 0, 1, &raw mut buffer.0, &raw mut count) == 0
            || buffer.0.is_null()
            || !(1..=128).contains(&count)
        {
            return Err(reason);
        }
        WtsMemory {
            buffer,
            len: count as usize * size_of::<WTS_SESSION_INFOW>(),
        }
    };
    let computer = String::from_utf16(&computer[..len as usize]).map_err(|_| reason)?;
    let mut found = false;
    let mut idle = true;
    for (id, _) in
        session_states(sessions.bytes()).filter(|&(id, state)| id != 0 && state != WTSListen)
    {
        let sample = wts_session(id).ok_or(reason)?;
        let local = wts_text(&sample.DomainName).ok_or(reason)?;
        let user = wts_text(&sample.UserName).ok_or(reason)?;
        if user.is_empty() || !local.eq_ignore_ascii_case(&computer) {
            continue;
        }
        let mut sid = [0u32; 32];
        let mut sid_size = u32::try_from(size_of_val(&sid)).expect("SID buffer size fits in u32");
        let mut domain = [0u16; 64];
        let mut domain_size =
            u32::try_from(domain.len()).expect("domain name buffer length fits in u32");
        let mut kind = 0;
        // SAFETY: the account string is explicitly qualified by the verified
        // local SAM; the terminated name and every out buffer live through the
        // call with the sizes passed alongside them.
        if unsafe {
            LookupAccountNameW(
                null(),
                wide(format!("{computer}\\{user}")).as_ptr(),
                sid.as_mut_ptr().cast(),
                &raw mut sid_size,
                domain.as_mut_ptr(),
                &raw mut domain_size,
                &raw mut kind,
            )
        } == 0
            || kind != SidTypeUser
            || !wts_text(&domain).is_some_and(|name| name.eq_ignore_ascii_case(&computer))
        {
            return Err(reason);
        }
        // The bounded view refuses a malformed SID, which then matches nothing.
        if SidRef::from_words(&sid).is_none_or(|sid| equal_sid(sid, owner.view()) == 0) {
            continue;
        }
        let current = wts_session(id).ok_or(reason)?;
        if current.SessionId != id
            || sample.SessionId != current.SessionId
            || sample.LogonTime <= 0
            || sample.LogonTime != current.LogonTime
            || sample.DomainName != current.DomainName
            || sample.UserName != current.UserName
            || current.SessionState != WTSActive
            || current.SessionFlags != WTS_SESSIONSTATE_UNLOCK.cast_signed()
            || current.LastInputTime < current.LogonTime
            || !wts_sample_fresh(SystemTime::now(), current.CurrentTime)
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
        let descriptor = LocalSecurity::parse(&stdio_sddl(
            self.network.view(),
            self.account.view(),
            self.system.view(),
        )?)?;
        // This descriptor is consumed synchronously by CreatePipe and freed
        // after it returns.
        let attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
                .expect("SECURITY_ATTRIBUTES size fits in u32"),
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        Stdio::private(&attrs)
    }
}

/// The private stdio pipe DACL: `FILE_ALL_ACCESS` (`FA`) denied to NETWORK,
/// then granted only to the exclusive supervisor and SYSTEM by SID, in that
/// ACE order.
fn stdio_sddl(network: SidRef<'_>, account: SidRef<'_>, system: SidRef<'_>) -> io::Result<String> {
    // A SID string is at most 184 units; a longer rendering is refused.
    let text = |sid| String::from_utf16(&sid_wide(sid, 185)?).map_err(io::Error::other);
    Ok(format!(
        "D:(D;;FA;;;{})(A;;FA;;;{})(A;;FA;;;{})",
        text(network)?,
        text(account)?,
        text(system)?
    ))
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
    fn local_sid_owns_its_allocation_and_refuses_bad_text() {
        let system = LocalSid::parse("S-1-5-18").unwrap();
        let again = LocalSid::parse("S-1-5-18").unwrap();
        let users = LocalSid::parse("S-1-5-32-545").unwrap();
        assert_eq!(system.0, system.view().as_ptr());
        assert_ne!(system.0, again.0);
        assert_ne!(equal_sid(system.view(), again.view()), 0);
        assert_eq!(equal_sid(system.view(), users.view()), 0);
        assert!(is_well_known_sid(system.view(), WinLocalSystemSid));
        assert!(LocalSid::parse("not-a-sid").is_err());
        assert!(LocalSid::parse("").is_err());
        // Each owner frees only its own allocation.
        drop(system);
        assert_eq!(sid_bytes(again.view()).map(<[u8]>::len), Some(12));
    }

    #[test]
    fn token_statistics_decode_fields_and_refuse_short_buffers() {
        let mut fields = vec![0u32; size_of::<TOKEN_STATISTICS>() / size_of::<u32>()];
        fields[offset_of!(TOKEN_STATISTICS, AuthenticationId.LowPart) / 4] = 0x3e7;
        fields[offset_of!(TOKEN_STATISTICS, AuthenticationId.HighPart) / 4] = u32::MAX;
        fields[offset_of!(TOKEN_STATISTICS, TokenType) / 4] = 2;
        let stats = token_statistics(&privilege_words(&fields)).unwrap();
        assert_eq!(stats.authentication.LowPart, 0x3e7);
        assert_eq!(stats.authentication.HighPart, -1);
        assert_eq!(stats.token_type, 2);
        let short = privilege_words(&fields[..fields.len() - 2]);
        assert!(token_statistics(&short).is_err());
        assert!(token_statistics(&[]).is_err());
        assert_eq!(ne_u32(&[usize::MAX], size_of::<usize>() - 3), None);
        assert_eq!(
            ne_u32(&[usize::MAX], size_of::<usize>() - 4),
            Some(u32::MAX)
        );

        let token = current_process_token(TOKEN_QUERY).unwrap();
        let live = token_statistics(&token_data(&token, TokenStatistics).unwrap()).unwrap();
        assert_eq!(live.token_type, TokenPrimary);
        assert!(live.authentication.LowPart != 0 || live.authentication.HighPart != 0);
        assert!(!token_restricted(&token));
    }

    #[test]
    fn captured_groups_copy_valid_sids_and_refuse_null_or_invalid_ones() {
        let users = LocalSid::parse("S-1-5-32-545").unwrap();
        let valid = SID_AND_ATTRIBUTES {
            Sid: users.0,
            Attributes: 7,
        };
        let captured = captured_groups(&[valid]).unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].1, 7);
        assert_eq!(Some(captured[0].0.as_slice()), sid_bytes(users.view()));
        let null = SID_AND_ATTRIBUTES {
            Sid: null_mut(),
            Attributes: 0,
        };
        assert!(captured_groups(&[valid, null]).is_err());
        // Revision 0 is not a SID, so its length is never trusted.
        let mut zeroed = [0usize; 4];
        let invalid = SID_AND_ATTRIBUTES {
            Sid: zeroed.as_mut_ptr().cast(),
            Attributes: 0,
        };
        assert!(captured_groups(&[invalid]).is_err());
        // The shared well-known check still refuses a SYSTEM group outright.
        let system = LocalSid::parse("S-1-5-18").unwrap();
        let system_group = SID_AND_ATTRIBUTES {
            Sid: system.0,
            Attributes: 7,
        };
        for mode in [TokenMode::Dedicated, TokenMode::CurrentUser] {
            assert!(mode.accepts_groups(&[valid]));
            assert!(!mode.accepts_groups(&[valid, system_group]));
        }
    }

    #[test]
    fn malformed_logon_buffers_view_no_sid_and_never_match() {
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let logon = token_data(&token, TokenLogonSid).unwrap();
        let identity = |logon: Vec<usize>| Identity {
            logon,
            authentication: LUID::default(),
            session: 1,
        };
        let live = identity(logon);
        assert!(!live.logon_sid().is_null());
        assert!(live.same_logon(&identity(live.logon.clone())));
        for malformed in [Vec::new(), vec![0]] {
            let broken = identity(malformed);
            assert!(broken.logon_sid().is_null());
            assert!(!broken.same_logon(&live));
            assert!(!live.same_logon(&broken));
            assert!(!broken.same_logon(&identity(Vec::new())));
        }
    }

    #[test]
    fn logon_session_query_refuses_unknown_sessions_and_other_users() {
        let unknown = interactive_logon(LUID::default(), SidRef::null(), 1).unwrap_err();
        assert_eq!(unknown.to_string(), "unavailable logon session");
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let stats = token_statistics(&token_data(&token, TokenStatistics).unwrap()).unwrap();
        let session = u32::try_from(token_data(&token, TokenSessionId).unwrap()[0]).unwrap();
        let stranger = LocalSid::parse("S-1-5-21-1-2-3-1001").unwrap();
        assert!(!interactive_logon(stats.authentication, stranger.view(), session).unwrap());
        assert!(!interactive_logon(stats.authentication, SidRef::null(), session).unwrap());
        let user = TokenUserBuffer::query(&token).unwrap();
        assert!(!interactive_logon(stats.authentication, user.sid(), u32::MAX).unwrap());
    }

    #[test]
    fn wts_session_reads_the_level_one_record_of_a_live_session_only() {
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let session = u32::try_from(token_data(&token, TokenSessionId).unwrap()[0]).unwrap();
        let info = wts_session(session).expect("own WTS session");
        assert_eq!(info.SessionId, session);
        // `u32::MAX` is `WTS_CURRENT_SESSION`, which names the same session.
        let current = wts_session(u32::MAX).expect("current WTS session");
        assert_eq!(current.SessionId, session);
        assert_eq!(current.UserName, info.UserName);
        assert!(wts_session(0x7fff_fff0).is_none());
    }

    fn counted(units: &mut [u16], length: u16, maximum: u16) -> LSA_UNICODE_STRING {
        LSA_UNICODE_STRING {
            Length: length,
            MaximumLength: maximum,
            Buffer: units.as_mut_ptr(),
        }
    }

    #[test]
    fn lsa_counted_strings_refuse_null_odd_and_overlong_buffers() {
        let mut text: Vec<u16> = "owner".encode_utf16().collect();
        assert_eq!(counted_units(&counted(&mut text, 10, 10)), Some(5));
        assert_eq!(counted_units(&counted(&mut text, 4, 10)), Some(2));
        // An empty counted string is valid and reads as empty.
        assert_eq!(counted_units(&counted(&mut text, 0, 0)), Some(0));
        assert_eq!(counted_units(&counted(&mut text, 9, 10)), None);
        assert_eq!(counted_units(&counted(&mut text, 12, 10)), None);
        let null = LSA_UNICODE_STRING {
            Length: 10,
            MaximumLength: 10,
            Buffer: null_mut(),
        };
        assert_eq!(counted_units(&null), None);
        assert_eq!(utf16_or_empty(&text), "owner");
        assert_eq!(utf16_or_empty(&[]), "");
        // An unpaired surrogate never decodes into a lossy name.
        assert_eq!(utf16_or_empty(&[0x6f, 0xd800, 0x77]), "");
    }

    #[test]
    fn logon_session_owner_views_the_live_record_and_nothing_when_null() {
        assert!(LogonSessionData(null_mut()).view().is_none());
        let (code, unknown) = LogonSessionData::query(&LUID::default());
        assert!(code < 0);
        assert!(unknown.view().is_none_or(|_| code < 0));

        let token = current_process_token(TOKEN_QUERY).unwrap();
        let stats = token_statistics(&token_data(&token, TokenStatistics).unwrap()).unwrap();
        let session = u32::try_from(token_data(&token, TokenSessionId).unwrap()[0]).unwrap();
        let user = TokenUserBuffer::query(&token).unwrap();
        let (code, data) = LogonSessionData::query(&stats.authentication);
        assert_eq!(code, 0);
        let record = data.view().expect("own logon session record");
        assert_ne!(equal_sid(record.sid, user.sid()), 0);
        assert_eq!(record.session, session);
        assert!(record.logon_time > 0);
        assert!(!record.user().is_empty());
        assert!(!record.domain().is_empty());
    }

    /// One synthetic `WTSINFOEXW` with distinct values in every field.
    fn session_info_bytes(level: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; size_of::<WTSINFOEXW>()];
        let mut put = |offset: usize, value: &[u8]| {
            bytes[offset..offset + value.len()].copy_from_slice(value);
        };
        let base = offset_of!(WTSINFOEXW, Data);
        put(offset_of!(WTSINFOEXW, Level), &level.to_ne_bytes());
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, SessionId),
            &7u32.to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, SessionState),
            &WTSActive.to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, SessionFlags),
            &(-1i32).to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, UserName),
            &0x61u16.to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, DomainName) + 2,
            &0x62u16.to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, WinStationName) + 64,
            &0x63u16.to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, LogonTime),
            &11i64.to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, LastInputTime),
            &(-12i64).to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, CurrentTime),
            &i64::MAX.to_ne_bytes(),
        );
        put(
            base + offset_of!(WTSINFOEX_LEVEL1_W, OutgoingCompressedBytes),
            &u32::MAX.to_ne_bytes(),
        );
        bytes
    }

    #[test]
    fn wts_memory_decodes_bounded_records_and_refuses_null_short_or_foreign_data() {
        let null = WtsMemory {
            buffer: WtsBuffer(null_mut::<u16>()),
            len: 64,
        };
        assert!(null.bytes().is_empty());
        assert!(session_info_ex(null.bytes()).is_none());

        let bytes = session_info_bytes(1);
        let info = session_info_ex(&bytes).expect("level-one record");
        assert_eq!(info.SessionId, 7);
        assert_eq!(info.SessionState, WTSActive);
        assert_eq!(info.SessionFlags, -1);
        assert_eq!(info.UserName[..2], [0x61, 0]);
        assert_eq!(info.DomainName[..2], [0, 0x62]);
        assert_eq!(info.WinStationName[32], 0x63);
        assert_eq!(info.LogonTime, 11);
        assert_eq!(info.LastInputTime, -12);
        assert_eq!(info.CurrentTime, i64::MAX);
        assert_eq!(info.OutgoingCompressedBytes, u32::MAX);
        assert_eq!(info.IncomingBytes, 0);
        assert!(session_info_ex(&bytes[..bytes.len() - 1]).is_none());
        assert!(session_info_ex(&session_info_bytes(2)).is_none());

        let record = size_of::<WTS_SESSION_INFOW>();
        let mut sessions = vec![0u8; 2 * record + 3];
        sessions[offset_of!(WTS_SESSION_INFOW, SessionId)..][..4]
            .copy_from_slice(&3u32.to_ne_bytes());
        sessions[record + offset_of!(WTS_SESSION_INFOW, State)..][..4]
            .copy_from_slice(&WTSListen.to_ne_bytes());
        // A trailing partial record is never decoded.
        assert_eq!(
            session_states(&sessions).collect::<Vec<_>>(),
            [(3, WTSActive), (0, WTSListen)]
        );
        assert_eq!(ne_bytes::<4>(&sessions, sessions.len() - 3), None);
        assert_eq!(ne_units::<2>(&sessions, usize::MAX), None);

        let token = current_process_token(TOKEN_QUERY).unwrap();
        let session = u32::try_from(token_data(&token, TokenSessionId).unwrap()[0]).unwrap();
        let live = WtsMemory::query(session, WTSSessionInfoEx).expect("own WTS session");
        assert!(live.bytes().len() >= size_of::<WTSINFOEXW>());
        assert!(WtsMemory::query(0x7fff_fff0, WTSSessionInfoEx).is_none());
    }

    #[test]
    fn wts_freshness_refuses_stale_future_and_unrepresentable_clocks() {
        use std::time::{Duration, UNIX_EPOCH};
        const EPOCH: i64 = 116_444_736_000_000_000;
        assert!(wts_sample_fresh(UNIX_EPOCH, EPOCH));
        assert!(wts_sample_fresh(UNIX_EPOCH, EPOCH - 50_000_000));
        assert!(!wts_sample_fresh(UNIX_EPOCH, EPOCH - 50_000_001));
        assert!(!wts_sample_fresh(UNIX_EPOCH, EPOCH + 1));
        assert!(!wts_sample_fresh(UNIX_EPOCH, i64::MIN));
        // 1601-01-01 is the FILETIME origin; nothing before it is a clock.
        let origin = UNIX_EPOCH - Duration::from_hours(3_234_576);
        assert!(wts_sample_fresh(origin, 0));
        let before = origin.checked_sub(Duration::from_secs(1));
        assert!(before.is_none_or(|time| !wts_sample_fresh(time, -10_000_000)));
        // Past `i64::MAX` ticks the clock is unrepresentable and closes.
        let ticks = (i64::MAX - EPOCH).cast_unsigned();
        let past = Duration::from_secs(ticks / 10_000_000 + 1);
        if let Some(time) = UNIX_EPOCH.checked_add(past) {
            assert!(!wts_sample_fresh(time, i64::MAX));
        }
        let now = SystemTime::now();
        assert!(wts_sample_fresh(now, filetime_ticks(now).unwrap()));
    }

    #[test]
    fn stdio_descriptor_denies_network_then_admits_supervisor_and_system_only() {
        let network = LocalSid::parse("S-1-5-2").unwrap();
        let users = LocalSid::parse("S-1-5-32-545").unwrap();
        let system = LocalSid::parse("S-1-5-18").unwrap();
        let sddl = stdio_sddl(network.view(), users.view(), system.view()).unwrap();
        assert_eq!(
            sddl,
            "D:(D;;FA;;;S-1-5-2)(A;;FA;;;S-1-5-32-545)(A;;FA;;;S-1-5-18)"
        );
        assert!(LocalSecurity::parse(&sddl).is_ok());
        assert!(stdio_sddl(network.view(), SidRef::null(), system.view()).is_err());
        let token = VmToken::test_current_user();
        let (child, parent) = token.stdio().unwrap();
        assert!(
            child
                .handles()
                .iter()
                .chain(&parent.handles())
                .all(|h| !h.is_null())
        );
    }

    #[test]
    fn restricted_child_tokens_report_their_restricting_sid_list() {
        let parent = current_process_token(TOKEN_QUERY).unwrap();
        assert!(!token_restricted(&parent));
        let (_, sid) = super::super::tests::current_user();
        match VmToken::derive_current_user(LocalSid::parse(&sid).unwrap()) {
            Ok(vm) => {
                assert!(token_restricted(&vm.token));
                let restrictions = token_data(&vm.token, TokenRestrictedSids).unwrap();
                let entries = token_entries(&restrictions).unwrap();
                assert_eq!(entries.len(), 1);
                assert_ne!(equal_sid(entry_sid(&entries[0]), vm.account.view()), 0);
            }
            // Hosted runners have no owner console token to restrict.
            Err(error) if std::env::var_os("ARX_REQUIRE_RESTRICTED_STDIO_FIXTURE").is_none() => {
                println!("SKIP restricted token check: {error}");
            }
            Err(error) => panic!("restricted token check requires the owner login: {error}"),
        }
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
