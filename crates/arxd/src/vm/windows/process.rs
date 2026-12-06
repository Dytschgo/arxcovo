//! Job containment, suspended process creation, child lifecycle, and serial peer binding.

use super::{VmToken, desktop, ptr_of, wide};
use crate::{
    security::vm_acl,
    service::Shutdown,
    vm::{
        paths::LocalPath,
        qemu_args::{CommandPlan, SerialName},
        runtime::{NativeRefusal, fresh_observation},
    },
    win32::{
        Attributes, handle_flags, owned, process_exit_code, process_signaled as wait,
        resume_thread, succeeded,
    },
};
use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, IntoRawHandle, OwnedHandle},
    path::Path,
    ptr::{null, null_mut},
    time::Duration,
};
#[cfg(test)]
use windows_sys::Win32::{Foundation::HANDLE, System::Threading::CreateProcessW};
use windows_sys::Win32::{
    Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_TIMEOUT},
    Security::{PSID, SECURITY_ATTRIBUTES},
    Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING,
        READ_CONTROL, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
            JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_LIMIT_INFORMATION,
            JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOBOBJECTINFOCLASS,
            JobObjectBasicAccountingInformation, JobObjectCpuRateControlInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        },
        Pipes::{CreatePipe, GetNamedPipeServerProcessId},
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT, GetProcessId,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
            WaitForSingleObject,
        },
    },
};

// The shared attribute guard, with the VM's creation-time image policy.
impl Attributes {
    pub(super) fn insert_paused_policy(&mut self) -> io::Result<()> {
        // Enforce no remote/Low-label images and prefer System32 from creation.
        let image_policy = usize::try_from((1u64 << 52) | (1u64 << 56) | (1u64 << 60))
            .map_err(io::Error::other)?;
        self.insert_words(
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
            &[image_policy],
            size_of::<u64>(),
        )?;
        // PROCESS_CREATION_CHILD_PROCESS_RESTRICTED, a DWORD policy.
        self.insert_words(
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
            &[1],
            size_of::<u32>(),
        )
    }
}

pub(super) struct Job(pub(super) OwnedHandle);

impl Job {
    pub(super) fn new(memory_limit: usize, cpu_rate: Option<u32>) -> io::Result<Self> {
        Self::with_process_limit(memory_limit, cpu_rate, None)
    }

    pub(super) fn with_process_limit(
        memory_limit: usize,
        cpu_rate: Option<u32>,
        processes: Option<u32>,
    ) -> io::Result<Self> {
        if memory_limit == 0 || cpu_rate.is_some_and(|rate| !(1..=5000).contains(&rate)) {
            return Err(io::Error::other("invalid Job limits"));
        }
        // An unnamed Job with default non-inheritable handle attributes.
        let job = Self(unsafe { owned(CreateJobObjectW(null(), null())) }?);
        let extended = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | if processes.is_some() {
                        JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                    } else {
                        0
                    },
                ActiveProcessLimit: processes.unwrap_or(0),
                ..Default::default()
            },
            JobMemoryLimit: memory_limit,
            ..Default::default()
        };
        job.set(JobObjectExtendedLimitInformation, &extended)?;
        if let Some(rate) = cpu_rate {
            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: rate },
            };
            job.set(JobObjectCpuRateControlInformation, &cpu)?;
        }
        job.verify_limits(memory_limit, cpu_rate, processes)?;
        Ok(job)
    }

    pub(super) fn verify_empty_noninheritable(&self) -> io::Result<()> {
        let flags = handle_flags(self.0.as_handle())?;
        if flags & HANDLE_FLAG_INHERIT != 0 || self.active()? != 0 {
            return Err(io::Error::other("Job is inheritable or occupied"));
        }
        Ok(())
    }

    pub(super) fn verify_limits(
        &self,
        memory_limit: usize,
        cpu_rate: Option<u32>,
        processes: Option<u32>,
    ) -> io::Result<()> {
        let expected_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | if processes.is_some() {
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            } else {
                0
            };
        if let Some(rate) = cpu_rate {
            let expected_cpu_flags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            let mut actual = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
            self.query(JobObjectCpuRateControlInformation, &mut actual)?;
            // Hard-cap flags select the CpuRate union member.
            if actual.ControlFlags != expected_cpu_flags
                || unsafe { actual.Anonymous.CpuRate } != rate
            {
                return Err(io::Error::other("Job CPU cap unavailable"));
            }
        }
        let mut actual = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        self.query(JobObjectExtendedLimitInformation, &mut actual)?;
        if actual.BasicLimitInformation.LimitFlags != expected_flags
            || actual.JobMemoryLimit != memory_limit
            || processes
                .is_some_and(|limit| actual.BasicLimitInformation.ActiveProcessLimit != limit)
        {
            return Err(io::Error::other("Job containment flags unavailable"));
        }
        Ok(())
    }

    pub(super) fn set<T>(&self, class: JOBOBJECTINFOCLASS, info: &T) -> io::Result<()> {
        // Callers supply the structure belonging to the information class.
        succeeded(unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                class,
                std::ptr::from_ref(info).cast(),
                u32::try_from(size_of::<T>()).map_err(io::Error::other)?,
            )
        })
    }

    pub(super) fn query<T>(&self, class: JOBOBJECTINFOCLASS, info: &mut T) -> io::Result<()> {
        // Callers supply the structure belonging to the information class.
        succeeded(unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                class,
                ptr_of(info),
                u32::try_from(size_of::<T>()).map_err(io::Error::other)?,
                null_mut(),
            )
        })
    }

    pub(super) fn active(&self) -> io::Result<u32> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        self.query(JobObjectBasicAccountingInformation, &mut accounting)?;
        Ok(accounting.ActiveProcesses)
    }

    pub(super) fn terminate(&self) -> io::Result<()> {
        // This is our unnamed Job, never a process opened by PID.
        crate::win32::terminate_job(self.0.as_handle(), 1)
    }
}

pub(super) struct Stdio {
    pub(super) input: OwnedHandle,
    pub(super) output: OwnedHandle,
    pub(super) error: OwnedHandle,
}

impl Stdio {
    pub(super) fn private(attributes: &SECURITY_ATTRIBUTES) -> io::Result<(Self, Self)> {
        let (input, parent_input) = anonymous_pipe(attributes, false)?;
        let (parent_output, output) = anonymous_pipe(attributes, true)?;
        let (parent_error, error) = anonymous_pipe(attributes, true)?;
        Ok((
            Self {
                input,
                output,
                error,
            },
            Self {
                input: parent_input,
                output: parent_output,
                error: parent_error,
            },
        ))
    }

    fn borrowed_handles(&self) -> [BorrowedHandle<'_>; 3] {
        [
            self.input.as_handle(),
            self.output.as_handle(),
            self.error.as_handle(),
        ]
    }

    #[cfg(test)]
    pub(super) fn handles(&self) -> [HANDLE; 3] {
        self.borrowed_handles().map(|handle| handle.as_raw_handle())
    }
}

pub(super) fn anonymous_pipe(
    attributes: &SECURITY_ATTRIBUTES,
    parent_reads: bool,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    // SAFETY: both outputs are writable and any supplied descriptor stays live
    // for CreatePipe. On success each endpoint is uniquely owned, so adopt both
    // before propagating either ownership conversion error.
    let (read, write) = unsafe {
        let mut read = null_mut();
        let mut write = null_mut();
        succeeded(CreatePipe(&raw mut read, &raw mut write, attributes, 4096))?;
        (owned(read), owned(write))
    };
    let (read, write) = (read?, write?);
    let child = if parent_reads { &write } else { &read };
    // SAFETY: the child endpoint is held open. The parent endpoint retains
    // its original non-inheritable flags.
    succeeded(unsafe {
        SetHandleInformation(
            child.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    })?;
    Ok((read, write))
}

pub(super) struct Child {
    pub(super) job: Job,
    pub(super) process: OwnedHandle,
    pub(super) suspended: Option<OwnedHandle>,
    pub(super) _desktop: Option<desktop::LaunchDesktop>,
}

impl Child {
    pub(super) fn verify_live(&self) -> io::Result<u32> {
        let mut member = 0;
        // Both handles are held from creation and cannot alias a reused PID.
        unsafe {
            succeeded(IsProcessInJob(
                self.process.as_raw_handle(),
                self.job.0.as_raw_handle(),
                &raw mut member,
            ))?;
            let pid = GetProcessId(self.process.as_raw_handle());
            if member == 0
                || pid == 0
                || WaitForSingleObject(self.process.as_raw_handle(), 0) != WAIT_TIMEOUT
            {
                return Err(io::Error::other("owned child is not live in its Job"));
            }
            Ok(pid)
        }
    }

    pub(super) fn resume(&mut self) -> io::Result<()> {
        self.verify_live()?;
        self.release_suspended()
    }

    /// Releases the retained primary thread without any further checks; the
    /// caller verifies the live Job immediately before.
    pub(super) fn release_suspended(&mut self) -> io::Result<()> {
        let thread = self
            .suspended
            .take()
            .ok_or_else(|| io::Error::other("child already resumed"))?;
        // Only the retained primary thread may be released.
        if resume_thread(&thread) != 1 {
            return Err(io::Error::other("unexpected child suspend count"));
        }
        Ok(())
    }

    pub(super) fn exited(&self) -> io::Result<bool> {
        wait(&self.process, 0)
    }

    pub(super) async fn reap(&self, deadline: tokio::time::Instant) -> io::Result<()> {
        loop {
            if self.exited()? && self.job.active()? == 0 {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            tokio::time::sleep_until(
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(10)),
            )
            .await;
        }
    }
}

#[cfg(test)]
pub(crate) fn wait_on_process_for_test(process: &OwnedHandle, millis: u32) -> io::Result<bool> {
    wait(process, millis)
}

/// The only argv sources. Production launches take a sealed `CommandPlan`
/// under the restricted token; tests may re-execute their own binary.
pub(super) enum Launch<'a> {
    Restricted {
        token: &'a VmToken,
        plan: &'a CommandPlan<'a>,
    },
    Paused {
        token: &'a VmToken,
        image: &'a LocalPath,
        args: &'a [String],
    },
    #[cfg(test)]
    Fixture { image: &'a Path, args: &'a [String] },
    #[cfg(test)]
    ContainedFixture {
        image: &'a Path,
        args: &'a [String],
        legacy_console: bool,
        token: Option<&'a VmToken>,
        interactive: bool,
    },
}

/// Creation-time Job assignment. Every production launch names one Job.
pub(super) enum Assignment<'a> {
    Job(&'a Job),
    /// Test-only control that isolates the Job-list attribute when an outer
    /// runner Job may refuse nesting. It never resumes the created process.
    #[cfg(test)]
    ControlWithoutJob,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SpawnStage {
    Recipe,
    Attributes,
    Create,
    Verify,
}

#[derive(Debug)]
pub(super) struct SpawnError {
    pub(super) stage: SpawnStage,
    pub(super) error: io::Error,
    pub(super) partial: Option<PartialChild>,
}

pub(super) struct PartialChild {
    pub(super) _process: Option<OwnedHandle>,
    pub(super) _thread: Option<OwnedHandle>,
    pub(super) _desktop: Option<desktop::LaunchDesktop>,
}

impl std::fmt::Debug for PartialChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartialChild").finish_non_exhaustive()
    }
}

pub(super) fn at(stage: SpawnStage) -> impl FnOnce(io::Error) -> SpawnError {
    move |error| SpawnError {
        stage,
        error,
        partial: None,
    }
}

pub(super) fn spawn(
    launch: &Launch<'_>,
    cwd: &Path,
    environment: &[u16],
    job: Job,
    stdio: Stdio,
) -> Result<Child, (SpawnError, Job)> {
    let result = match create_suspended(launch, cwd, environment, &Assignment::Job(&job), &stdio) {
        Ok((process, thread, desktop)) => Ok(Child {
            job,
            process,
            suspended: Some(thread),
            _desktop: desktop,
        }),
        Err(error) => Err((error, job)),
    };
    // Close the parent's copies after the spawn attempt has finished.
    drop(stdio);
    result
}

struct PreparedCommand {
    image: Vec<u16>,
    cwd: Vec<u16>,
    command: Vec<u16>,
}

fn build_command_line(
    launch: &Launch<'_>,
    cwd: &Path,
    environment: &[u16],
) -> Result<PreparedCommand, SpawnError> {
    let (image, args): (&Path, &[String]) = match launch {
        Launch::Restricted { plan, .. } => (Path::new(plan.image().as_str()), plan.args()),
        Launch::Paused { image, args, .. } => (Path::new(image.as_str()), args),
        #[cfg(test)]
        Launch::Fixture { image, args } | Launch::ContainedFixture { image, args, .. } => {
            (image, args)
        }
    };
    let recipe = |message| at(SpawnStage::Recipe)(io::Error::other(message));
    if !image.is_absolute() || !cwd.is_absolute() || !environment.ends_with(&[0, 0]) {
        return Err(recipe("invalid launch recipe"));
    }
    let image = wide(image);
    let cwd = wide(cwd);
    if image[..image.len() - 1].contains(&0) || cwd[..cwd.len() - 1].contains(&0) {
        return Err(recipe("invalid launch path"));
    }
    let mut command = Vec::new();
    quote_arg(&mut command, &image[..image.len() - 1]).map_err(at(SpawnStage::Recipe))?;
    for arg in args {
        command.push(u16::from(b' '));
        quote_arg(&mut command, &arg.encode_utf16().collect::<Vec<_>>())
            .map_err(at(SpawnStage::Recipe))?;
    }
    command.push(0);
    if command.len() > 32_767 {
        return Err(recipe("command line too long"));
    }
    Ok(PreparedCommand {
        image,
        cwd,
        command,
    })
}

fn build_launch_attributes(
    contained: bool,
    assignment: &Assignment<'_>,
    handles: [BorrowedHandle<'_>; 3],
) -> Result<Attributes, SpawnError> {
    let mut attributes =
        Attributes::new(if contained { 4 } else { 2 }).map_err(at(SpawnStage::Attributes))?;
    if contained {
        attributes
            .insert_paused_policy()
            .map_err(at(SpawnStage::Attributes))?;
    }
    let raw_handles = handles.map(|handle| handle.as_raw_handle());
    for (index, handle) in handles.into_iter().enumerate() {
        let flags = handle_flags(handle).map_err(at(SpawnStage::Attributes))?;
        if raw_handles[..index].contains(&raw_handles[index]) || flags & HANDLE_FLAG_INHERIT == 0 {
            return Err(at(SpawnStage::Attributes)(io::Error::other(
                "invalid inherited handle list",
            )));
        }
    }
    // The guard copies and owns each value until after list destruction.
    match assignment {
        Assignment::Job(job) => attributes
            .insert(
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                &[job.0.as_raw_handle()],
            )
            .map_err(at(SpawnStage::Attributes))?,
        #[cfg(test)]
        Assignment::ControlWithoutJob => {}
    }
    attributes
        .insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, &raw_handles)
        .map_err(at(SpawnStage::Attributes))?;
    Ok(attributes)
}

fn create_launch_desktop(
    launch: &Launch<'_>,
) -> Result<Option<desktop::LaunchDesktop>, SpawnError> {
    match launch {
        Launch::Paused { token, .. } | Launch::Restricted { token, .. } => Ok(Some(
            desktop::LaunchDesktop::new(token).map_err(at(SpawnStage::Attributes))?,
        )),
        // Negative controls vary one launch property at a time: the legacy
        // console probe keeps the production private desktop.
        #[cfg(test)]
        Launch::ContainedFixture {
            token: Some(token),
            interactive: false,
            ..
        } => Ok(Some(
            desktop::LaunchDesktop::new(token).map_err(at(SpawnStage::Attributes))?,
        )),
        #[cfg(test)]
        Launch::Fixture { .. } | Launch::ContainedFixture { .. } => Ok(None),
    }
}

fn launch_creation_flags(contained: bool, legacy_console: bool) -> u32 {
    // CREATE_NO_WINDOW can fail console initialization when the child
    // process policy is enforced. Start VM processes detached from consoles.
    let console = if contained && !legacy_console {
        DETACHED_PROCESS
    } else {
        CREATE_NO_WINDOW
    };
    EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | console
}

fn wrap_created_handles(
    process: PROCESS_INFORMATION,
    desktop: Option<desktop::LaunchDesktop>,
) -> Result<(OwnedHandle, OwnedHandle, Option<desktop::LaunchDesktop>), SpawnError> {
    // The kernel has created both handles and assigned the Job before any child instruction.
    let (process, thread) = unsafe { (owned(process.hProcess), owned(process.hThread)) };
    match (process, thread) {
        (Ok(process), Ok(thread)) => Ok((process, thread, desktop)),
        (process, thread) => Err(SpawnError {
            stage: SpawnStage::Verify,
            error: io::Error::other("process created without both handles"),
            partial: Some(PartialChild {
                _process: process.ok(),
                _thread: thread.ok(),
                _desktop: desktop,
            }),
        }),
    }
}

pub(super) fn create_suspended(
    launch: &Launch<'_>,
    cwd: &Path,
    environment: &[u16],
    assignment: &Assignment<'_>,
    stdio: &Stdio,
) -> Result<(OwnedHandle, OwnedHandle, Option<desktop::LaunchDesktop>), SpawnError> {
    let PreparedCommand {
        image,
        cwd,
        mut command,
    } = build_command_line(launch, cwd, environment)?;
    let handles = stdio.borrowed_handles();
    let contained = matches!(launch, Launch::Paused { .. } | Launch::Restricted { .. });
    #[cfg(test)]
    let contained = contained || matches!(launch, Launch::ContainedFixture { .. });
    let mut attributes = build_launch_attributes(contained, assignment, handles)?;
    let desktop = create_launch_desktop(launch)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb =
        u32::try_from(size_of::<STARTUPINFOEXW>()).expect("STARTUPINFOEXW size fits in u32");
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    if let Some(desktop) = &desktop {
        startup.StartupInfo.lpDesktop = desktop.path.as_ptr().cast_mut();
    }
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = handles.map(|handle| handle.as_raw_handle());
    #[cfg(test)]
    let interactive_desktop = wide(r"WinSta0\Default");
    #[cfg(test)]
    if matches!(
        launch,
        Launch::ContainedFixture {
            interactive: true,
            ..
        }
    ) {
        startup.StartupInfo.lpDesktop = interactive_desktop.as_ptr().cast_mut();
    }
    startup.lpAttributeList = attributes.pointer();
    let mut process = PROCESS_INFORMATION::default();
    #[cfg(test)]
    let legacy_console = matches!(
        launch,
        Launch::ContainedFixture {
            legacy_console: true,
            ..
        }
    );
    #[cfg(not(test))]
    let legacy_console = false;
    let flags = launch_creation_flags(contained, legacy_console);
    // Win32 receives a STARTUPINFOW pointer but reads the full extended
    // structure with EXTENDED_STARTUPINFO_PRESENT. Derive it from that allocation.
    const { assert!(std::mem::offset_of!(STARTUPINFOEXW, StartupInfo) == 0) };
    let startup_ptr = std::ptr::from_ref(&startup).cast::<STARTUPINFOW>();
    let command = command.as_mut_ptr();
    let information = std::ptr::from_mut(&mut process);
    // SAFETY: the validated strings, writable command and output buffers,
    // startup structure, and held token, stdio, Job and attributes live
    // through either process-creation call.
    let created = unsafe {
        let create_as_user = |token: &VmToken| {
            CreateProcessAsUserW(
                token.token.as_raw_handle(),
                image.as_ptr(),
                command,
                null(),
                null(),
                1,
                flags,
                environment.as_ptr().cast(),
                cwd.as_ptr(),
                startup_ptr,
                information,
            )
        };
        match launch {
            Launch::Restricted { token, .. } | Launch::Paused { token, .. } => {
                create_as_user(token)
            }
            #[cfg(test)]
            Launch::ContainedFixture {
                token: Some(token), ..
            } => create_as_user(token),
            #[cfg(test)]
            Launch::Fixture { .. } | Launch::ContainedFixture { .. } => CreateProcessW(
                image.as_ptr(),
                command,
                null(),
                null(),
                1,
                flags,
                environment.as_ptr().cast(),
                cwd.as_ptr(),
                startup_ptr,
                information,
            ),
        }
    };
    succeeded(created).map_err(at(SpawnStage::Create))?;
    drop(attributes);
    wrap_created_handles(process, desktop)
}

pub(super) fn quote_arg(out: &mut Vec<u16>, arg: &[u16]) -> io::Result<()> {
    if arg.contains(&0) {
        return Err(io::Error::other("embedded NUL in argument"));
    }
    let (quote, slash) = (u16::from(b'"'), u16::from(b'\\'));
    out.push(quote);
    let mut slashes = 0;
    for &unit in arg {
        if unit == slash {
            slashes += 1;
        } else {
            out.extend(std::iter::repeat_n(
                slash,
                if unit == quote {
                    slashes * 2 + 1
                } else {
                    slashes
                },
            ));
            out.push(unit);
            slashes = 0;
        }
    }
    out.extend(std::iter::repeat_n(slash, slashes * 2));
    out.push(quote);
    Ok(())
}

/// Begin this connection alongside stdio drain, before awaiting any QMP record.
pub(super) async fn connect_serial(
    name: &SerialName,
    child: &Child,
    owner: PSID,
    acl: &[vm_acl::Entry],
    cancel: &Shutdown,
    deadline: tokio::time::Instant,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, NativeRefusal> {
    let reason = NativeRefusal::GuestEndpointUnverified;
    let path = wide(format!(r"\\.\pipe\{}", name.basename()));
    loop {
        if cancel.is_cancelled() || tokio::time::Instant::now() >= deadline {
            return Err(reason);
        }
        child.verify_live().map_err(|_| reason)?;
        // The client can exchange data and inspect the descriptor, but has no
        // FILE_APPEND_DATA/FILE_CREATE_PIPE_INSTANCE or impersonation rights.
        // The fresh handle, if valid, is owned here until verified and registered.
        match crate::win32::create_file(
            &path,
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            0,
            None,
            false,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
        ) {
            Ok(handle) => {
                prove_serial_peer(&handle, child, owner, acl)?;
                // CreateFileW provided a unique overlapped handle; Tokio takes ownership.
                return unsafe {
                    tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(
                        handle.into_raw_handle(),
                    )
                }
                .map_err(|_| reason);
            }
            Err(error) if matches!(error.raw_os_error(), Some(2 | 231)) => {}
            Err(_) => return Err(reason),
        }
        tokio::select! {
            () = cancel.cancelled() => return Err(reason),
            () = tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + Duration::from_millis(10))) => {}
        }
    }
}

pub(super) fn prove_serial_peer(
    handle: &impl AsRawHandle,
    child: &Child,
    owner: PSID,
    acl: &[vm_acl::Entry],
) -> Result<(), NativeRefusal> {
    let reason = NativeRefusal::GuestEndpointUnverified;
    let expected = child.verify_live().map_err(|_| reason)?;
    let mut pid = 0;
    // The descriptor and server identity are both queried on this exact handle.
    let verified = unsafe {
        GetNamedPipeServerProcessId(handle.as_raw_handle(), &raw mut pid) != 0
            && pid == expected
            && vm_acl::exact(handle, owner, acl)
    };
    if !verified || child.verify_live().map_err(|_| reason)? != expected {
        return Err(reason);
    }
    Ok(())
}

impl Child {
    pub(super) fn exit_code(&self) -> Result<u32, NativeRefusal> {
        // The caller has already observed a signaled held process.
        process_exit_code(self.process.as_handle()).map_err(|_| NativeRefusal::JobUnverified)
    }
}

impl Child {
    /// Checks cancellation, the live held child and a fresh resource sample,
    /// then releases the suspended thread. Nothing runs between the resource
    /// check and `ResumeThread` except the held-child liveness recheck.
    #[cfg(test)]
    pub(super) fn resume_checked(
        &mut self,
        cancel: &Shutdown,
        revalidate: &mut dyn FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        self.resume_checked_with_handoff(cancel, None, revalidate, || {})
    }

    /// Resume only while the exclusive effect cutoff is still ahead. The
    /// cutoff and cancellation are checked after revalidation, immediately
    /// before the thread is released, so a slow sample cannot let the child
    /// start late.
    pub(super) fn resume_checked_by(
        &mut self,
        cancel: &Shutdown,
        cutoff: tokio::time::Instant,
        revalidate: &mut dyn FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        self.resume_checked_with_handoff(cancel, Some(cutoff), revalidate, || {})
    }

    pub(super) fn resume_checked_with_handoff(
        &mut self,
        cancel: &Shutdown,
        cutoff: Option<tokio::time::Instant>,
        revalidate: &mut dyn FnMut() -> Result<std::time::Instant, NativeRefusal>,
        handoff: impl FnOnce(),
    ) -> Result<(), NativeRefusal> {
        if cancel.is_cancelled() {
            return Err(NativeRefusal::JobUnverified);
        }
        self.verify_live()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        let captured = revalidate()?;
        fresh_observation(
            captured,
            std::time::Instant::now(),
            NativeRefusal::ReservesUnverified,
        )?;
        let fenced = || {
            cutoff.is_some_and(|cutoff| {
                cancel.is_cancelled() || tokio::time::Instant::now() >= cutoff
            })
        };
        if fenced() {
            return Err(NativeRefusal::JobUnverified);
        }
        handoff();
        // Release edge: the handoff may block, so cancellation and the cutoff
        // are checked again after the final Job verification. Nothing that can
        // wait sits between this check and ResumeThread.
        self.verify_live()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        if fenced() {
            return Err(NativeRefusal::JobUnverified);
        }
        self.release_suspended()
            .map_err(|_| NativeRefusal::JobUnverified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_attributes_require_distinct_inheritable_stdio_handles() {
        let security = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 0,
        };
        let (child, parent) = Stdio::private(&security).unwrap();
        let assignment = Assignment::ControlWithoutJob;
        let attributes =
            build_launch_attributes(false, &assignment, child.borrowed_handles()).unwrap();
        let expected =
            [&child.input, &child.output, &child.error].map(|handle| handle.as_raw_handle().addr());
        assert_eq!(attributes.values().len(), 1);
        assert_eq!(&*attributes.values()[0], &expected);

        let [input, output, error] = child.borrowed_handles();
        let [parent_input, parent_output, parent_error] = parent.borrowed_handles();
        for handles in [
            [input, input, error],
            [parent_input, output, error],
            [input, parent_output, error],
            [input, output, parent_error],
        ] {
            let refusal = build_launch_attributes(false, &assignment, handles)
                .err()
                .expect("unexpected handle in the inheritance list");
            assert_eq!(refusal.stage, SpawnStage::Attributes);
            assert_eq!(refusal.error.to_string(), "invalid inherited handle list");
        }
    }
}
