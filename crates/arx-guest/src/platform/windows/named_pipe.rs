//! Private named-pipe servers and their owned client endpoints.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::{from_ref, null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};

use windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_WRITE_DATA, PIPE_ACCESS_INBOUND, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_REJECT_REMOTE_CLIENTS,
};

use super::native::{HandleInheritance, handle, inheritable, open_existing, succeeded, wide};
use super::{Descriptor, must, sid_string};

fn create_local_pipe(
    name: &[u16],
    access: FILE_FLAGS_AND_ATTRIBUTES,
    output_capacity: u32,
    input_capacity: u32,
    inheritable_security: Option<&Descriptor>,
) -> io::Result<OwnedHandle> {
    if name.last() != Some(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let security = inheritable_security.map(|descriptor| SECURITY_ATTRIBUTES {
        lpSecurityDescriptor: descriptor.0,
        ..inheritable()
    });
    // SAFETY: the name is NUL-terminated, and the optional attributes refer to
    // a live security descriptor. A successful call transfers one owned handle.
    handle(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            access | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            output_capacity,
            input_capacity,
            0,
            security.as_ref().map_or(null(), from_ref),
        )
    })
}

/// Private stdin pipe. Only `client` (the service SID in production, never the
/// `LocalService` owner shared by other services) may open the client end, and
/// the connected client must be this process.
pub(super) fn stdin_pipe(
    capacity: u32,
    client: &[u32; 17],
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    static SERIAL: AtomicU32 = AtomicU32::new(0);
    let name = wide(&format!(
        r"\\.\pipe\arx-guest-stdin-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let client = sid_string(client.as_ptr().cast_mut().cast())?;
    let descriptor = Descriptor::from_sddl(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{client})"))?;
    let reader = create_local_pipe(&name, PIPE_ACCESS_INBOUND, 0, capacity, Some(&descriptor))?;
    let writer = open_existing(
        &name,
        FILE_WRITE_DATA | SYNCHRONIZE,
        0,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        HandleInheritance::Disabled,
    )?;
    // SAFETY: the live server is synchronous and its client has already
    // opened. Query the client's PID into a writable DWORD after connection.
    let pid = unsafe {
        let connection = succeeded(ConnectNamedPipe(reader.as_raw_handle(), null_mut()));
        if let Err(error) = connection
            && error.raw_os_error() != Some(ERROR_PIPE_CONNECTED.cast_signed())
        {
            return Err(error);
        }
        let mut pid = 0;
        succeeded(GetNamedPipeClientProcessId(
            reader.as_raw_handle(),
            &raw mut pid,
        ))?;
        pid
    };
    must(pid == std::process::id())?;
    Ok((reader, writer))
}

#[cfg(test)]
pub(super) fn duplex_pipe() -> (OwnedHandle, OwnedHandle) {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;

    static SERIAL: AtomicU32 = AtomicU32::new(0);
    let name = wide(&format!(
        r"\\.\pipe\arx-guest-port-test-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let server = create_local_pipe(
        &name,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        4096,
        4096,
        None,
    )
    .unwrap();
    let client = open_existing(
        &name,
        GENERIC_READ | GENERIC_WRITE,
        0,
        FILE_FLAG_OVERLAPPED,
        HandleInheritance::Disabled,
    )
    .unwrap();
    (server, client)
}
