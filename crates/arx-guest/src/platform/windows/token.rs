//! Bounded storage and decoding for `GetTokenInformation` outputs.

use std::io;
use std::mem::offset_of;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::{
    Foundation::LUID,
    Security::{
        GetTokenInformation, LUID_AND_ATTRIBUTES, PSID, SECURITY_NT_AUTHORITY, SID,
        SID_AND_ATTRIBUTES, TOKEN_DEFAULT_DACL, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
        TOKEN_LINKED_TOKEN, TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_PRIVILEGES, TOKEN_USER,
        TokenDefaultDacl, TokenElevation, TokenElevationType, TokenGroups, TokenIntegrityLevel,
        TokenLinkedToken, TokenOwner, TokenPrivileges, TokenRestrictedSids, TokenSessionId,
        TokenType, TokenUser, WELL_KNOWN_SID_TYPE,
        WinBuiltinAdministratorsSid as WIN_BUILTIN_ADMINISTRATORS_SID,
        WinBuiltinBackupOperatorsSid as WIN_BUILTIN_BACKUP_OPERATORS_SID,
        WinBuiltinPowerUsersSid as WIN_BUILTIN_POWER_USERS_SID,
        WinLocalAccountAndAdministratorSid as WIN_LOCAL_ACCOUNT_AND_ADMINISTRATOR_SID,
        WinLocalServiceSid as WIN_LOCAL_SERVICE_SID, WinLocalSystemSid as WIN_LOCAL_SYSTEM_SID,
    },
    System::SystemServices::{
        DOMAIN_ALIAS_RID_ADMINS, DOMAIN_ALIAS_RID_BACKUP_OPS, DOMAIN_ALIAS_RID_POWER_USERS,
        SECURITY_BUILTIN_DOMAIN_RID, SECURITY_LOCAL_ACCOUNT_AND_ADMIN_RID,
        SECURITY_LOCAL_SERVICE_RID, SECURITY_LOCAL_SYSTEM_RID, SID_MAX_SUB_AUTHORITIES,
    },
};
#[cfg(test)]
use windows_sys::Win32::{
    Security::{
        SECURITY_MANDATORY_LABEL_AUTHORITY, SECURITY_WORLD_SID_AUTHORITY,
        WinAuthenticatedUserSid as WIN_AUTHENTICATED_USER_SID,
        WinBuiltinUsersSid as WIN_BUILTIN_USERS_SID, WinLowLabelSid as WIN_LOW_LABEL_SID,
        WinWorldSid as WIN_WORLD_SID,
    },
    System::SystemServices::{
        DOMAIN_ALIAS_RID_USERS, SECURITY_AUTHENTICATED_USER_RID, SECURITY_MANDATORY_LOW_RID,
        SECURITY_WORLD_RID,
    },
};

use super::{handle, must, refused, succeeded};

#[derive(Clone, Copy)]
#[repr(i32)]
pub(super) enum TokenBufferClass {
    User = TokenUser,
    Groups = TokenGroups,
    RestrictedSids = TokenRestrictedSids,
    Privileges = TokenPrivileges,
    Integrity = TokenIntegrityLevel,
    Owner = TokenOwner,
    DefaultDacl = TokenDefaultDacl,
}

#[derive(Clone, Copy)]
#[repr(i32)]
pub(super) enum TokenDwordClass {
    Elevation = TokenElevation,
    ElevationType = TokenElevationType,
    SessionId = TokenSessionId,
    Type = TokenType,
}

pub(super) enum TokenOutput<'a> {
    Buffer(TokenBufferClass, &'a mut TokenStorage),
    Dword(TokenDwordClass, &'a mut u32),
    Linked(&'a mut Option<OwnedHandle>),
}

pub(super) fn token_information(
    token: &OwnedHandle,
    mut output: TokenOutput<'_>,
    bytes: &mut u32,
) -> io::Result<()> {
    let mut raw_linked = TOKEN_LINKED_TOKEN::default();
    let (class, out, capacity) = match &mut output {
        TokenOutput::Buffer(class, buffer) => {
            let buffer = buffer.bytes_mut();
            let out = if buffer.is_empty() {
                null_mut()
            } else {
                buffer.as_mut_ptr().cast()
            };
            (
                *class as TOKEN_INFORMATION_CLASS,
                out,
                (*bytes as usize).min(buffer.len()),
            )
        }
        TokenOutput::Dword(class, value) => (
            *class as TOKEN_INFORMATION_CLASS,
            std::ptr::from_mut(*value).cast(),
            size_of::<u32>(),
        ),
        TokenOutput::Linked(_) => (
            TokenLinkedToken,
            (&raw mut raw_linked).cast(),
            size_of::<TOKEN_LINKED_TOKEN>(),
        ),
    };
    let capacity = u32::try_from(capacity).expect("token buffer size fits in u32");
    // SAFETY: each output supplies aligned writable storage of its declared
    // size, or a null pointer and zero capacity for a size query. The handle and
    // all outputs remain live until Win32 returns. A successful TokenLinkedToken
    // query transfers ownership of the returned handle to this call site.
    unsafe {
        succeeded(GetTokenInformation(
            token.as_raw_handle(),
            class,
            out,
            capacity,
            bytes,
        ))?;
        if let TokenOutput::Linked(owner) = output {
            *owner = handle(raw_linked.LinkedToken).ok();
        }
    }
    Ok(())
}

/// A fixed, zero-initialized allocation with a pointer-aligned writable window.
/// Keep that window stable across the query and decoding: native outputs may
/// contain pointers back into it.
pub(super) struct TokenStorage {
    allocation: Box<[u8]>,
    start: usize,
    capacity: usize,
}

impl TokenStorage {
    pub(super) fn new(capacity: usize) -> Self {
        let align = align_of::<usize>();
        let allocation = vec![0; capacity + align - 1].into_boxed_slice();
        let start = allocation.as_ptr().align_offset(align);
        Self {
            allocation,
            start,
            capacity,
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.allocation[self.start..self.start + self.capacity]
    }

    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.allocation[self.start..self.start + self.capacity]
    }
}

pub(super) struct TokenBuffer {
    storage: TokenStorage,
    len: usize,
    class: TokenBufferClass,
}

impl TokenBuffer {
    #[cfg(test)]
    pub(super) fn from_test_output(
        storage: TokenStorage,
        len: usize,
        class: TokenBufferClass,
    ) -> Self {
        assert!(len <= storage.bytes().len());
        Self {
            storage,
            len,
            class,
        }
    }

    #[cfg(test)]
    pub(super) fn as_ptr(&self) -> *const usize {
        self.bytes().as_ptr().cast()
    }

    fn bytes(&self) -> &[u8] {
        &self.storage.bytes()[..self.len]
    }

    fn bytes_at_address(&self, field: &[u8], data_start: usize) -> io::Result<&[u8]> {
        let address = usize::from_ne_bytes(field.try_into().map_err(|_| refused())?);
        let bytes = self.bytes();
        let offset = address
            .checked_sub(bytes.as_ptr().addr())
            .ok_or_else(refused)?;
        must(offset >= data_start && offset.is_multiple_of(align_of::<u32>()))?;
        // The returned slice derives from the allocation, never from the
        // integer address supplied in the output.
        bytes
            .get(offset..)
            .filter(|data| !data.is_empty())
            .ok_or_else(refused)
    }

    pub(super) fn embedded_bytes(&self) -> io::Result<&[u8]> {
        const {
            assert!(offset_of!(TOKEN_USER, User.Sid) == 0);
            assert!(offset_of!(TOKEN_OWNER, Owner) == 0);
            assert!(offset_of!(TOKEN_MANDATORY_LABEL, Label.Sid) == 0);
            assert!(offset_of!(TOKEN_DEFAULT_DACL, DefaultDacl) == 0);
        }
        let header_size = match self.class {
            TokenBufferClass::User => size_of::<TOKEN_USER>(),
            TokenBufferClass::Owner => size_of::<TOKEN_OWNER>(),
            TokenBufferClass::Integrity => size_of::<TOKEN_MANDATORY_LABEL>(),
            TokenBufferClass::DefaultDacl => size_of::<TOKEN_DEFAULT_DACL>(),
            _ => return Err(refused()),
        };
        let (address, _) = self
            .bytes()
            .split_first_chunk::<{ size_of::<usize>() }>()
            .ok_or_else(refused)?;
        self.bytes_at_address(address, header_size)
    }

    pub(super) fn sid(&self) -> io::Result<Sid<'_>> {
        must(matches!(
            self.class,
            TokenBufferClass::User | TokenBufferClass::Owner | TokenBufferClass::Integrity
        ))?;
        Sid::parse(self.embedded_bytes()?)
    }

    fn entries(&self, offset: usize, width: usize) -> io::Result<&[u8]> {
        let bytes = self.bytes();
        let (count, _) = bytes.split_first_chunk().ok_or_else(refused)?;
        let count = u32::from_ne_bytes(*count) as usize;
        if count == 0 {
            return Ok(&[]);
        }
        let available = bytes.get(offset..).ok_or_else(refused)?;
        must(count <= available.len() / width)?;
        Ok(&available[..count * width])
    }

    pub(super) fn restricting_sids_empty(&self) -> io::Result<bool> {
        must(matches!(self.class, TokenBufferClass::RestrictedSids))?;
        let entries = self.entries(
            offset_of!(TOKEN_GROUPS, Groups),
            size_of::<SID_AND_ATTRIBUTES>(),
        )?;
        Ok(entries.is_empty())
    }

    pub(super) fn find_group(
        &self,
        mut matches: impl FnMut(Sid<'_>) -> bool,
    ) -> io::Result<Option<u32>> {
        const OFFSET: usize = offset_of!(TOKEN_GROUPS, Groups);
        const WIDTH: usize = size_of::<SID_AND_ATTRIBUTES>();
        const ATTRIBUTES: usize = offset_of!(SID_AND_ATTRIBUTES, Attributes);
        const { assert!(offset_of!(SID_AND_ATTRIBUTES, Sid) == 0) }
        must(matches!(self.class, TokenBufferClass::Groups))?;
        let entries = self.entries(OFFSET, WIDTH)?;
        let data_start = OFFSET + entries.len();
        for group in entries.chunks_exact(WIDTH) {
            let sid = Sid::parse(self.bytes_at_address(&group[..size_of::<usize>()], data_start)?)?;
            if matches(sid) {
                let flags = u32::from_ne_bytes(
                    group[ATTRIBUTES..][..4]
                        .try_into()
                        .expect("DWORD attributes"),
                );
                return Ok(Some(flags));
            }
        }
        Ok(None)
    }
}

pub(super) fn privilege_entries(buffer: &TokenBuffer) -> io::Result<Vec<LUID_AND_ATTRIBUTES>> {
    const WIDTH: usize = size_of::<LUID_AND_ATTRIBUTES>();
    const {
        assert!(WIDTH == 12);
        assert!(offset_of!(LUID_AND_ATTRIBUTES, Luid.LowPart) == 0);
        assert!(offset_of!(LUID_AND_ATTRIBUTES, Luid.HighPart) == 4);
        assert!(offset_of!(LUID_AND_ATTRIBUTES, Attributes) == 8);
    }
    must(matches!(buffer.class, TokenBufferClass::Privileges))?;
    Ok(buffer
        .entries(offset_of!(TOKEN_PRIVILEGES, Privileges), WIDTH)?
        .as_chunks::<WIDTH>()
        .0
        .iter()
        .map(|entry| LUID_AND_ATTRIBUTES {
            Luid: LUID {
                LowPart: u32::from_ne_bytes(entry[..4].try_into().expect("DWORD low part")),
                HighPart: i32::from_ne_bytes(entry[4..8].try_into().expect("LONG high part")),
            },
            Attributes: u32::from_ne_bytes(entry[8..].try_into().expect("DWORD attributes")),
        })
        .collect())
}

pub(super) fn token_buffer(
    token: &OwnedHandle,
    class: TokenBufferClass,
) -> io::Result<TokenBuffer> {
    let mut bytes = 0;
    let _ = token_information(
        token,
        TokenOutput::Buffer(class, &mut TokenStorage::new(0)),
        &mut bytes,
    );
    must((1..=65536).contains(&bytes))?;
    let capacity = bytes;
    let mut storage = TokenStorage::new(capacity as usize);
    token_information(token, TokenOutput::Buffer(class, &mut storage), &mut bytes)?;
    must((1..=capacity).contains(&bytes))?;
    Ok(TokenBuffer {
        storage,
        len: bytes as usize,
        class,
    })
}

pub(super) fn token_dword(token: &OwnedHandle, class: TokenDwordClass) -> io::Result<u32> {
    let mut value = 0;
    token_information(token, TokenOutput::Dword(class, &mut value), &mut 0)?;
    Ok(value)
}

/// The fixed, domain-independent SIDs this profile uses, in DWORD-aligned
/// storage so the same value can be passed to Win32 or parsed as bytes.
pub(super) fn sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<[u32; 17]> {
    let (authority, rids): (_, &[i32]) = match kind {
        WIN_BUILTIN_ADMINISTRATORS_SID => (
            SECURITY_NT_AUTHORITY,
            &[SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS],
        ),
        WIN_BUILTIN_BACKUP_OPERATORS_SID => (
            SECURITY_NT_AUTHORITY,
            &[SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_BACKUP_OPS],
        ),
        WIN_BUILTIN_POWER_USERS_SID => (
            SECURITY_NT_AUTHORITY,
            &[SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_POWER_USERS],
        ),
        WIN_LOCAL_ACCOUNT_AND_ADMINISTRATOR_SID => (
            SECURITY_NT_AUTHORITY,
            &[SECURITY_LOCAL_ACCOUNT_AND_ADMIN_RID],
        ),
        WIN_LOCAL_SERVICE_SID => (SECURITY_NT_AUTHORITY, &[SECURITY_LOCAL_SERVICE_RID]),
        WIN_LOCAL_SYSTEM_SID => (SECURITY_NT_AUTHORITY, &[SECURITY_LOCAL_SYSTEM_RID]),
        #[cfg(test)]
        WIN_AUTHENTICATED_USER_SID => (SECURITY_NT_AUTHORITY, &[SECURITY_AUTHENTICATED_USER_RID]),
        #[cfg(test)]
        WIN_BUILTIN_USERS_SID => (
            SECURITY_NT_AUTHORITY,
            &[SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS],
        ),
        #[cfg(test)]
        WIN_LOW_LABEL_SID => (
            SECURITY_MANDATORY_LABEL_AUTHORITY,
            &[SECURITY_MANDATORY_LOW_RID],
        ),
        #[cfg(test)]
        WIN_WORLD_SID => (SECURITY_WORLD_SID_AUTHORITY, &[SECURITY_WORLD_RID]),
        _ => return Err(refused()),
    };
    let authority = authority.Value;
    let count = u8::try_from(rids.len()).expect("fixed SID subauthority count");
    let mut words = [0; 17];
    words[0] = u32::from_le_bytes([1, count, authority[0], authority[1]]);
    words[1] = u32::from_le_bytes(authority[2..].try_into().expect("trailing authority bytes"));
    for (word, rid) in words[2..].iter_mut().zip(rids) {
        *word = rid.cast_unsigned();
    }
    Ok(words)
}

#[derive(PartialEq, Eq)]
pub(super) struct Sid<'a>(&'a [u8]);

impl Sid<'static> {
    // S-1-5-18, with the NT authority and the LocalSystem RID.
    pub(super) const SYSTEM: Self = Self(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
}

impl<'a> Sid<'a> {
    pub(super) const HEADER: usize = offset_of!(SID, SubAuthority);

    pub(super) fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let [1, count, ..] = bytes else {
            return Err(refused());
        };
        must(u32::from(*count) <= SID_MAX_SUB_AUTHORITIES)?;
        let len = Self::HEADER + usize::from(*count) * size_of::<u32>();
        Ok(Self(bytes.get(..len).ok_or_else(refused)?))
    }

    pub(super) fn psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    /// Windows string notation, formatted from the bounds-checked bytes
    /// without a native allocation. Like `ConvertSidToStringSidW`, an
    /// identifier authority of 2^32 or more is unpadded uppercase hexadecimal.
    pub(super) fn string(&self) -> String {
        let authority = self.0[2..Self::HEADER]
            .iter()
            .fold(0u64, |value, &byte| value << 8 | u64::from(byte));
        let authority = if authority >> 32 == 0 {
            authority.to_string()
        } else {
            format!("0x{authority:X}")
        };
        let rids = self.0[Self::HEADER..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|rid| u32::from_le_bytes(*rid).to_string());
        let parts: Vec<_> = std::iter::once(authority).chain(rids).collect();
        // Parsing admits revision 1 only.
        format!("S-1-{}", parts.join("-"))
    }

    pub(super) fn single_rid(&self) -> io::Result<u32> {
        let rid = self.0[Self::HEADER..].try_into().map_err(|_| refused())?;
        Ok(u32::from_le_bytes(rid))
    }
}
