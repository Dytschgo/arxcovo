use std::io;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::ptr::null;

use windows_sys::Win32::{
    Security::{Authorization::SE_SERVICE, OWNER_SECURITY_INFORMATION},
    Storage::FileSystem::{DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER},
    System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
        QueryServiceConfig2W, QueryServiceConfigW, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_MANAGER_CREATE_SERVICE, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
        SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_PAUSE_CONTINUE, SERVICE_QUERY_CONFIG,
        SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START, SERVICE_STOP,
        SERVICE_USER_DEFINED_CONTROL, SERVICE_WIN32_OWN_PROCESS,
    },
};

use super::{Descriptor, SERVICE_NAME, as_restricted, denied, must, succeeded, wide};

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn manager(access: u32) -> io::Result<Self> {
        // SAFETY: null names select the local machine and its active database.
        Self::from_result(unsafe { OpenSCManagerW(null(), null(), access) })
    }

    fn service(&self, name: &[u16], access: u32) -> io::Result<Self> {
        must(name.last() == Some(&0))?;
        // SAFETY: name is terminated and the calling scope retains the SCM handle.
        Self::from_result(unsafe { OpenServiceW(self.0, name.as_ptr(), access) })
    }

    fn from_result(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: this SCM handle is owned by the wrapper.
        unsafe { CloseServiceHandle(self.0) };
    }
}

pub(super) fn check_scm(token: &OwnedHandle, installed: &Path) -> io::Result<()> {
    let manager = ScHandle::manager(SC_MANAGER_CONNECT)?;
    let service = manager.service(SERVICE_NAME, SERVICE_QUERY_CONFIG | READ_CONTROL)?;
    let security = Descriptor::object(service.0, SE_SERVICE, OWNER_SECURITY_INFORMATION)?;
    security.admin_owner()?;

    verify_config(&service, installed)?;

    as_restricted(token, || {
        denied(ScHandle::manager(SC_MANAGER_CREATE_SERVICE))?;
        let restricted = ScHandle::manager(SC_MANAGER_CONNECT)?;
        for access in [
            SERVICE_CHANGE_CONFIG,
            SERVICE_START,
            SERVICE_STOP,
            SERVICE_PAUSE_CONTINUE,
            SERVICE_USER_DEFINED_CONTROL,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
        ] {
            denied(restricted.service(SERVICE_NAME, access))?;
        }
        Ok(())
    })?
}

fn verify_config(service: &ScHandle, installed: &Path) -> io::Result<()> {
    let mut config = [0usize; 8192 / size_of::<usize>()];
    let mut needed = 0;
    let mut sid_type = SERVICE_SID_INFO::default();
    // SAFETY: the service remains open and both outputs are aligned and sized
    // for their queries. On success read only the returned header fields, and
    // bound each string to the original allocation before dereferencing it.
    unsafe {
        succeeded(QueryServiceConfigW(
            service.0,
            config.as_mut_ptr().cast(),
            u32::try_from(size_of_val(&config)).expect("size fits in u32"),
            &raw mut needed,
        ))?;
        let data = config.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let quoted = wide(&format!("\"{}\" serve-service", installed.display()));
        let expected_user = wide(r"NT AUTHORITY\LocalService");
        must(
            (*data).dwServiceType == SERVICE_WIN32_OWN_PROCESS
                && (*data).dwStartType == SERVICE_AUTO_START
                && config_field(&config, (*data).lpBinaryPathName) == Some(quoted.as_slice())
                && config_field(&config, (*data).lpServiceStartName)
                    == Some(expected_user.as_slice()),
        )?;
        succeeded(QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            (&raw mut sid_type).cast(),
            u32::try_from(size_of_val(&sid_type)).expect("size fits in u32"),
            &raw mut needed,
        ))?;
    }
    must(sid_type.dwServiceSidType == SERVICE_SID_TYPE_UNRESTRICTED)
}

fn config_field(buffer: &[usize], ptr: *const u16) -> Option<&[u16]> {
    let base = buffer.as_ptr();
    let offset = ptr.addr().checked_sub(base.addr())?;
    let remaining = size_of_val(buffer).checked_sub(offset)?;
    if !ptr.is_aligned() || remaining < size_of::<u16>() {
        return None;
    }
    // SAFETY: the checked offset and length cover aligned UTF-16 units in the
    // initialized buffer. Derive the pointer from the entire allocation and
    // stop reading at the terminator before forming a slice of the string.
    unsafe {
        let start = base.byte_add(offset).cast::<u16>();
        let end = (0..remaining / size_of::<u16>()).position(|index| *start.add(index) == 0)?;
        Some(std::slice::from_raw_parts(start, end + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_INVALID_NAME;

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
    fn config_field_reads_a_terminated_string_at_an_interior_offset() {
        let config = [usize::MAX, usize::from(b'P')];
        let ptr = config.as_ptr().wrapping_add(1).cast();
        assert_eq!(config_field(&config, ptr), Some(&[u16::from(b'P'), 0][..]));
    }

    #[test]
    fn config_field_refuses_out_of_bounds_unaligned_and_unterminated_strings() {
        let config = [usize::MAX; 2];
        let base = config.as_ptr();
        let invalid = [
            null(),
            base.wrapping_sub(1).cast(),
            base.wrapping_add(config.len()).cast(),
            base.wrapping_byte_add(1).cast(),
            base.cast(),
        ];
        for ptr in invalid {
            assert_eq!(config_field(&config, ptr), None);
        }
    }
}
