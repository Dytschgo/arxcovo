//! Process creation inside an existing Job, for programs that must not
//! outlive the process that started them.
use super::{Attributes, owned, succeeded};
use std::{
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::null,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, EXTENDED_STARTUPINFO_PRESENT,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
    STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

pub(crate) struct Suspended {
    pub process: OwnedHandle,
    /// The initial thread. Nothing runs until it is resumed.
    pub thread: OwnedHandle,
    pub pid: u32,
}

/// Creates `image` as a suspended member of `job`. The kernel assigns the Job
/// at creation, so the process never exists outside it. It inherits exactly
/// `stdio` (input, output, error), which must be inheritable, and no other
/// handle. `command` and `environment` are complete, terminated Win32 blocks.
pub(crate) fn suspended_in_job(
    job: &OwnedHandle,
    image: &Path,
    command: &mut [u16],
    environment: &[u16],
    cwd: &Path,
    stdio: [&OwnedHandle; 3],
    flags: u32,
) -> io::Result<Suspended> {
    if command.last() != Some(&0) || !environment.ends_with(&[0, 0]) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let [input, output, error] = stdio.map(AsRawHandle::as_raw_handle);
    // The kernel refuses a handle list with duplicates.
    let mut inherited = vec![input];
    for handle in [output, error] {
        if !inherited.contains(&handle) {
            inherited.push(handle);
        }
    }
    let mut attributes = Attributes::new(2)?;
    let job = job.as_raw_handle();
    attributes.insert(PROC_THREAD_ATTRIBUTE_JOB_LIST as usize, &[job])?;
    attributes.insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, &inherited)?;
    let wide = |path: &Path| -> Vec<u16> { path.as_os_str().encode_wide().chain([0]).collect() };
    let (image, cwd) = (wide(image), wide(cwd));
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb =
        u32::try_from(size_of::<STARTUPINFOEXW>()).map_err(io::Error::other)?;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.hStdInput = input;
    startup.StartupInfo.hStdOutput = output;
    startup.StartupInfo.hStdError = error;
    startup.lpAttributeList = attributes.pointer();
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every pointer names a live, terminated buffer, the attribute list
    // or `info`, all outliving the call, and `command` is writable as required.
    // Success transfers fresh process and thread handles, which are owned at once.
    let (process, thread) = unsafe {
        succeeded(CreateProcessW(
            image.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &raw const startup.StartupInfo,
            &raw mut info,
        ))?;
        (owned(info.hProcess), owned(info.hThread))
    };
    Ok(Suspended {
        process: process?,
        thread: thread?,
        pid: info.dwProcessId,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32::{
        create_file, kill_on_close_job, process_signaled, resume_thread, system_windows_directory,
    };
    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE},
        Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
        System::Threading::CREATE_NO_WINDOW,
    };

    #[test]
    fn a_process_ends_when_its_job_is_closed() {
        let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain([0]).collect() };
        let windows = String::from_utf16(&system_windows_directory(260).unwrap()).unwrap();
        let windows = Path::new(windows.trim_end_matches('\0'));
        let nul = create_file(
            &wide("NUL"),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            true,
            OPEN_EXISTING,
            0,
        )
        .unwrap();
        let job = kill_on_close_job().unwrap();
        let environment: Vec<u16> = format!("SystemRoot={}\0\0", windows.display())
            .encode_utf16()
            .collect();
        let spawn = |command: &mut [u16], environment: &[u16]| {
            suspended_in_job(
                &job,
                &windows.join(r"System32\ping.exe"),
                command,
                environment,
                windows,
                [&nul; 3],
                CREATE_NO_WINDOW,
            )
        };
        // Blocks without their end are refused before Windows reads them.
        let mut command = wide("ping -n 60 127.0.0.1");
        assert!(spawn(&mut [u16::from(b'x')], &environment).is_err());
        assert!(spawn(&mut command, &[0]).is_err());

        let child = spawn(&mut command, &environment).unwrap();
        assert_eq!(resume_thread(&child.thread), 1);
        assert!(!process_signaled(&child.process, 300).unwrap());
        drop(job);
        assert!(process_signaled(&child.process, 10_000).unwrap());
    }
}
