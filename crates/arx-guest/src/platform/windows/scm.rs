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
    // for their queries. On success read only the returned header fields.
    // Strings are located by checked offset into `config`, never dereferenced.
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
                && config_field(&config, (*data).lpBinaryPathName).as_deref()
                    == Some(quoted.as_slice())
                && config_field(&config, (*data).lpServiceStartName).as_deref()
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

/// Copies the terminated UTF-16 string that a returned config pointer names.
/// Only the address is used: it becomes a checked byte offset into `buffer`,
/// and every unit is read through bounds-checked safe indexing.
fn config_field(buffer: &[usize], ptr: *const u16) -> Option<Vec<u16>> {
    let offset = ptr.addr().checked_sub(buffer.as_ptr().addr())?;
    if !ptr.is_aligned() {
        return None;
    }
    let mut bytes = buffer
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .skip(offset);
    let mut units = Vec::new();
    while let (Some(low), Some(high)) = (bytes.next(), bytes.next()) {
        let unit = u16::from_ne_bytes([low, high]);
        units.push(unit);
        if unit == 0 {
            return Some(units);
        }
    }
    None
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
        assert_eq!(
            config_field(&config, ptr).as_deref(),
            Some(&[u16::from(b'P'), 0][..])
        );
    }

    #[test]
    fn config_field_reads_a_string_that_spans_words_up_to_the_final_unit() {
        let text: Vec<u16> = "LocalService".encode_utf16().chain([0]).collect();
        let mut config = [usize::MAX; 5];
        let units = size_of::<usize>() / size_of::<u16>();
        // Start mid-word so the string crosses word boundaries and its
        // terminator is the very last unit of the buffer.
        let start = config.len() * units - text.len();
        for (index, unit) in text.iter().enumerate() {
            let at = start + index;
            let mut word = config[at / units].to_ne_bytes();
            let byte = (at % units) * size_of::<u16>();
            word[byte..byte + 2].copy_from_slice(&unit.to_ne_bytes());
            config[at / units] = usize::from_ne_bytes(word);
        }
        let ptr = config.as_ptr().cast::<u16>().wrapping_add(start);
        assert_eq!(config_field(&config, ptr).as_deref(), Some(text.as_slice()));
        // The same string without room for its terminator is refused.
        assert_eq!(config_field(&config[..config.len() - 1], ptr), None);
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
