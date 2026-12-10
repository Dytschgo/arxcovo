//! Construction of ordered ACLs for the restricted VM token and launch desktop.

use super::{SidRef, succeeded};
use crate::security::vm_acl;
use std::{
    io,
    os::windows::io::{AsRawHandle, BorrowedHandle},
    ptr::{from_mut, null_mut},
};
use windows_sys::Win32::{
    Foundation::ERROR_INVALID_SID,
    Security::{
        ACL, ACL_REVISION, AddAccessAllowedAce, AddAccessDeniedAce, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, InitializeAcl,
        InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        SetSecurityDescriptorOwner, SetTokenInformation, TOKEN_DEFAULT_DACL, TokenDefaultDacl,
    },
};

#[derive(Clone, Copy)]
pub(crate) struct Ace<'a> {
    pub(crate) deny: bool,
    pub(crate) sid: SidRef<'a>,
    pub(crate) mask: u32,
}

impl Ace<'_> {
    pub(crate) fn raw(self) -> vm_acl::Entry {
        vm_acl::Entry {
            deny: self.deny,
            sid: self.sid.as_ptr(),
            mask: self.mask,
        }
    }
}

/// The DACL is copied into a token. A window descriptor references the
/// caller's ACL and owner until the caller supplies it to object creation.
pub(crate) enum Destination<'a> {
    Token(BorrowedHandle<'a>),
    Window {
        descriptor: &'a mut SECURITY_DESCRIPTOR,
        owner: SidRef<'a>,
    },
}

pub(crate) fn install(
    storage: &mut [usize; 128],
    entries: &[Ace<'_>],
    destination: Destination<'_>,
) -> io::Result<()> {
    let acl_size = u32::try_from(size_of_val(storage)).expect("ACL storage size fits in u32");
    let acl = storage.as_mut_ptr().cast::<ACL>();
    // SAFETY: storage is aligned and writable for acl_size bytes. Each ACE
    // borrows a live SID, which Win32 copies. The token call copies the ACL.
    // The descriptor writes only to the supplied structure. Using that
    // descriptor in a later FFI call requires keeping its ACL and owner live.
    unsafe {
        succeeded(InitializeAcl(acl, acl_size, ACL_REVISION))?;
        for entry in entries {
            if entry.sid.is_null() {
                return Err(io::Error::from_raw_os_error(
                    ERROR_INVALID_SID.cast_signed(),
                ));
            }
            let append = if entry.deny {
                AddAccessDeniedAce
            } else {
                AddAccessAllowedAce
            };
            succeeded(append(acl, ACL_REVISION, entry.mask, entry.sid.as_ptr()))?;
        }
        match destination {
            Destination::Token(token) => {
                let info = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
                succeeded(SetTokenInformation(
                    token.as_raw_handle(),
                    TokenDefaultDacl,
                    (&raw const info).cast(),
                    u32::try_from(size_of_val(&info)).expect("TOKEN_DEFAULT_DACL size fits in u32"),
                ))
            }
            Destination::Window { descriptor, owner } => {
                let descriptor = from_mut(descriptor).cast();
                succeeded(InitializeSecurityDescriptor(descriptor, 1))?;
                succeeded(SetSecurityDescriptorOwner(descriptor, owner.as_ptr(), 0))?;
                succeeded(SetSecurityDescriptorDacl(descriptor, 1, acl, 0))?;
                succeeded(SetSecurityDescriptorControl(
                    descriptor,
                    SE_DACL_PROTECTED,
                    SE_DACL_PROTECTED,
                ))
            }
        }
    }
}

/// A descriptor whose owner and DACL views stay valid while it is borrowed.
///
/// # Safety
/// Moving the implementor must preserve the descriptor and any referenced
/// storage. All such storage stays valid and unchanged through shared borrows.
pub(crate) unsafe trait Descriptor {
    fn as_descriptor(&self) -> PSECURITY_DESCRIPTOR;
}

// SAFETY: borrowing carries the same guarantee for the referent's lifetime.
unsafe impl<D: Descriptor> Descriptor for &D {
    fn as_descriptor(&self) -> PSECURITY_DESCRIPTOR {
        (**self).as_descriptor()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Inspection {
    Window,
    #[cfg(test)]
    Dacl,
}

pub(crate) struct InspectedDescriptor<D: Descriptor> {
    _descriptor: D,
    owner: PSID,
    dacl: *const ACL,
    pub(crate) ace_count: u16,
    pub(crate) protected: bool,
}

impl<D: Descriptor> InspectedDescriptor<D> {
    pub(crate) fn inspect(descriptor: D, inspection: Inspection) -> io::Result<Self> {
        let raw = descriptor.as_descriptor();
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let (mut present, mut defaulted, mut control, mut revision) = (0, 0, 0, 0);
        let window = matches!(inspection, Inspection::Window);
        // SAFETY: the descriptor keeps its views live and the out pointers
        // address writable locals. Only a non-null DACL is dereferenced.
        let ace_count = unsafe {
            if window {
                succeeded(GetSecurityDescriptorOwner(
                    raw,
                    &raw mut owner,
                    &raw mut defaulted,
                ))?;
            }
            succeeded(GetSecurityDescriptorDacl(
                raw,
                &raw mut present,
                &raw mut dacl,
                &raw mut defaulted,
            ))?;
            if window {
                if owner.is_null() || dacl.is_null() {
                    return Err(io::Error::other(
                        "incomplete window object security descriptor",
                    ));
                }
                succeeded(GetSecurityDescriptorControl(
                    raw,
                    &raw mut control,
                    &raw mut revision,
                ))?;
                (*dacl).AceCount
            } else {
                0
            }
        };
        Ok(Self {
            _descriptor: descriptor,
            owner,
            dacl,
            ace_count,
            protected: control & SE_DACL_PROTECTED != 0,
        })
    }

    pub(crate) fn owner_sid(&self) -> SidRef<'_> {
        SidRef {
            sid: self.owner,
            _lifetime: std::marker::PhantomData,
        }
    }

    pub(crate) fn dacl(&self) -> *const ACL {
        self.dacl
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32::OwnedSid;
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::Foundation::ERROR_ALLOTTED_SPACE_EXCEEDED;

    #[test]
    fn an_ace_requires_a_sid() {
        let ace = Ace {
            deny: true,
            sid: SidRef::null(),
            mask: 1,
        };
        let file = tempfile::tempfile().unwrap();
        let error =
            install(&mut [0; 128], &[ace], Destination::Token(file.as_handle())).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_INVALID_SID.cast_signed()));
    }

    #[test]
    fn build_errors_precede_destination_errors() {
        let sid = OwnedSid::parse("S-1-5-18").unwrap();
        let ace = Ace {
            deny: true,
            sid: sid.view(),
            mask: 1,
        };
        let file = tempfile::tempfile().unwrap();
        let destination = || Destination::Token(file.as_handle());
        let mut storage = [0; 128];
        let error = install(&mut storage, &[ace; 64], destination()).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(ERROR_ALLOTTED_SPACE_EXCEEDED.cast_signed())
        );
        let error = install(&mut storage, &[ace], destination()).unwrap_err();
        assert_ne!(
            error.raw_os_error(),
            Some(ERROR_ALLOTTED_SPACE_EXCEEDED.cast_signed())
        );
    }
}
