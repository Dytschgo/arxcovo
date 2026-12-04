//! Console and named-pipe waits shared by the Windows acceptance tests.
use std::io;

fn succeeded(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `WaitNamedPipeW`. `name` must already be NUL-terminated. A missing NUL does
/// not call Win32. Failure is `last_os_error` from that call.
#[must_use = "whether a pipe instance is available"]
pub(super) fn wait_named_pipe(name: &[u16], timeout_ms: u32) -> io::Result<bool> {
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
    if name.last() != Some(&0) {
        return Err(io::Error::from_raw_os_error(123));
    }
    // SAFETY: `name` is NUL-terminated and borrowed for the call.
    let ready = unsafe { WaitNamedPipeW(name.as_ptr(), timeout_ms) };
    if ready == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(true)
    }
}

/// `FreeConsole` for the calling process.
#[must_use = "the detach result"]
pub(super) fn free_console() -> io::Result<()> {
    use windows_sys::Win32::System::Console::FreeConsole;
    // SAFETY: detaches this process from its console. No pointer is retained.
    succeeded(unsafe { FreeConsole() })
}

/// `AllocConsole` for the calling process.
#[must_use = "the allocation result"]
pub(super) fn alloc_console() -> io::Result<()> {
    use windows_sys::Win32::System::Console::AllocConsole;
    // SAFETY: allocates a console for this process. No pointer is retained.
    succeeded(unsafe { AllocConsole() })
}
