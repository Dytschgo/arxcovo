//! Service lifecycle and virtio-serial discovery and sessions.

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use arx_guest::serve;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_DEVICE_NOT_CONNECTED, ERROR_FILE_NOT_FOUND,
    ERROR_NO_MORE_ITEMS, ERROR_NO_SUCH_DEVICE, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_SPECIFIC_ERROR, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, READ_CONTROL,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows_sys::core::GUID;

use super::native::{
    HandleInheritance, Wait, event, finite_wait_millis, join_ready, millis_left, open_existing,
    signal, signaled, succeeded, wait_for,
};
use super::overlapped::{self, TransferError, transfer};
use super::policy::read_policy;
use super::{
    CLEANUP_BUDGET, Executor, MAX_PATH_UNITS, Profile, SELF_TEST, SERVICE_NAME, admit, run_profile,
};

pub(super) const PORT_NAME: &[u8] = b"org.arxcovo.agent.0";
const PORT_GUID: GUID = GUID::from_u128(0x6fde7521_1b65_48ae_b628_80be62016026);
const PORT_INFO_IOCTL: u32 = 0x0022_2002;
const MAX_INTERFACES: u32 = 64;
const MAX_PORT_INFO: usize = 512;
const START_BUDGET: Duration = Duration::from_secs(30);
const IO_BUDGET: Duration = Duration::from_secs(5);
const SESSION_BACKOFF: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Starting,
    Running,
    Stopping,
    Stopped,
}

struct Status {
    phase: Phase,
    handle: SERVICE_STATUS_HANDLE,
}

// SAFETY: SCM may invoke the registered callback from another thread. The opaque
// status handle is SCM-owned and only accessed under Service::status.
unsafe impl Send for Status {}

impl Phase {
    fn report(self, failed: bool) -> SERVICE_STATUS {
        let (state, controls, hint) = match self {
            Self::Starting => (
                SERVICE_START_PENDING,
                0,
                u32::try_from(START_BUDGET.as_millis()).expect("start budget fits in u32"),
            ),
            Self::Running => (
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
            ),
            Self::Stopping => (SERVICE_STOP_PENDING, 0, 4000),
            Self::Stopped => (SERVICE_STOPPED, 0, 0),
        };
        SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: if failed {
                ERROR_SERVICE_SPECIFIC_ERROR
            } else {
                0
            },
            dwServiceSpecificExitCode: u32::from(failed),
            dwCheckPoint: u32::from(hint != 0),
            dwWaitHint: hint,
        }
    }
}

impl Status {
    fn publish(&self, failed: bool) -> bool {
        ScmCall::Publish(self, &self.phase.report(failed)).run()
    }
}

pub(super) fn on_control(phase: &mut Phase, control: u32) -> (u32, bool) {
    match control {
        SERVICE_CONTROL_INTERROGATE => (NO_ERROR, false),
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if matches!(phase, Phase::Starting | Phase::Running) {
                *phase = Phase::Stopping;
                (NO_ERROR, true)
            } else {
                (NO_ERROR, false)
            }
        }
        _ => (ERROR_CALL_NOT_IMPLEMENTED, false),
    }
}

struct Service {
    stop: Arc<OwnedHandle>,
    status: Mutex<Option<Status>>,
    result: OnceLock<Result<(), &'static str>>,
}

static SERVICE: OnceLock<Service> = OnceLock::new();

enum ScmCall<'a> {
    Dispatch,
    Register(&'a mut SERVICE_STATUS_HANDLE),
    Publish(&'a Status, &'a SERVICE_STATUS),
}

impl ScmCall<'_> {
    fn run(self) -> bool {
        // SAFETY: Dispatch runs after SERVICE is initialized and uses a live,
        // terminated table. Register uses the static service name and callback
        // with no context. Publish uses a live SCM registration under the status
        // lock and borrows an initialized native report for the call.
        unsafe {
            match self {
                Self::Dispatch => {
                    StartServiceCtrlDispatcherW(service_table(SERVICE_NAME).as_ptr()) != 0
                }
                Self::Register(handle) => {
                    *handle =
                        RegisterServiceCtrlHandlerExW(SERVICE_NAME.as_ptr(), Some(control), null());
                    !handle.is_null()
                }
                Self::Publish(status, report) => SetServiceStatus(status.handle, report) != 0,
            }
        }
    }
}

fn service_table(name: &'static [u16]) -> [SERVICE_TABLE_ENTRYW; 2] {
    [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_ptr().cast_mut(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ]
}

unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    let service = SERVICE.get().expect("dispatcher initialized");
    let mut registration = service.status.lock().expect("service status lock");
    let Some(status) = registration.as_mut() else {
        return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
    };
    let (result, stopping) = on_control(&mut status.phase, code);
    if stopping {
        let _ = status.publish(false);
        signal(&service.stop);
    }
    result
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let service = SERVICE.get().expect("dispatcher initialized");
    let result = run_service(service);
    let mut registration = service.status.lock().expect("service status lock");
    if let Some(status) = registration.take() {
        let _ = Status {
            phase: Phase::Stopped,
            ..status
        }
        .publish(result.is_err());
    }
    let _ = service.result.set(result);
}

pub(crate) fn serve_service() -> Result<(), &'static str> {
    let stop = event().map_err(|_| "service cancellation unavailable")?;
    SERVICE
        .set(Service {
            stop: Arc::new(stop),
            status: Mutex::new(None),
            result: OnceLock::new(),
        })
        .map_err(|_| "service dispatcher unavailable")?;
    if !ScmCall::Dispatch.run() {
        return Err("service dispatcher unavailable");
    }
    SERVICE
        .get()
        .and_then(|service| service.result.get())
        .copied()
        .unwrap_or(Err("service status unavailable"))
}

fn run_service(service: &Service) -> Result<(), &'static str> {
    let deadline = Instant::now() + START_BUDGET;
    {
        let mut registration = service.status.lock().expect("service status lock");
        let mut handle = null_mut();
        if !ScmCall::Register(&mut handle).run() {
            return Err("service control unavailable");
        }
        let status = registration.insert(Status {
            phase: Phase::Starting,
            handle,
        });
        if !status.publish(false) {
            return Err("service status unavailable");
        }
    }

    let stop = Arc::clone(&service.stop);
    let worker = thread::Builder::new()
        .spawn(move || {
            // The self-test and its cleanup must finish inside the start budget.
            let self_test_by = deadline.checked_sub(2 * CLEANUP_BUDGET).unwrap();
            let profile = match Profile::for_service() {
                Ok(profile) => admit(profile, &read_policy(), |profile| {
                    run_profile(profile, &stop, SELF_TEST.as_bytes().to_vec(), self_test_by)
                })?,
                Err(_) => None,
            };
            let port = discover_until(&stop, deadline)?;
            Ok((port, profile))
        })
        .map_err(|_| "service startup unavailable")?;
    let startup = wait_for(worker.as_handle(), service.stop.as_handle(), Some(deadline))
        .map_err(|_| "service startup wait failed")?;
    let (port, profile) = match startup {
        Wait::Ready => join_ready(worker)??,
        Wait::Cancelled => {
            if signaled(
                worker.as_handle(),
                millis_left(Instant::now() + CLEANUP_BUDGET),
            )
            .map_err(|_| "service startup wait failed")?
            {
                let _ = join_ready(worker)?;
                return Ok(());
            }
            return Err("service startup cleanup unverified");
        }
        Wait::Deadline => return Err("service startup deadline"),
    };
    {
        let mut registration = service.status.lock().expect("service status lock");
        let status = registration.as_mut().expect("registered service");
        if status.phase == Phase::Stopping {
            return Ok(());
        }
        status.phase = Phase::Running;
        if !status.publish(false) {
            return Err("service status unavailable");
        }
    }
    let stop = Arc::clone(&service.stop);
    let worker = thread::Builder::new()
        .spawn(move || {
            serve_sessions(
                &stop,
                port,
                SESSION_BACKOFF,
                || discover_until(&stop, Instant::now() + START_BUDGET),
                |port| {
                    let session = profile
                        .as_ref()
                        .filter(|profile| profile.check_port(&port).is_ok())
                        .cloned();
                    serve_port(port, session, &stop)
                },
            )
        })
        .map_err(|_| "service worker unavailable")?;
    // The service can stay connected indefinitely, but cancellation starts a
    // bounded stop.
    match wait_for(worker.as_handle(), service.stop.as_handle(), None) {
        Ok(Wait::Ready) => join_ready(worker)?,
        Ok(Wait::Cancelled) if signaled(worker.as_handle(), 3500).unwrap_or(false) => {
            join_ready(worker)?
        }
        _ => Err("service worker cleanup unverified"),
    }
}

#[repr(C)]
pub(super) struct PortInfo {
    id: u32,
    out_vq_full: u8,
    host_connected: u8,
    guest_connected: u8,
    pub(super) name: [u8; 1],
}

pub(super) fn port_name(info: &[u8]) -> Option<&[u8]> {
    // vioserial completes with sizeof(VIRTIO_PORT_INFO) + NameString.MaximumLength.
    // Name starts at offsetof, not at the end of the fixed struct.
    let storage = info.get(offset_of!(PortInfo, name)..)?;
    let name_len = info.len().checked_sub(size_of::<PortInfo>())?;
    if name_len == 0 {
        return (storage == [0]).then_some(&[]);
    }
    let name = storage.get(..name_len)?;
    let end = name.iter().position(|byte| *byte == 0)?;
    // Ignore the byte accounted for by sizeof beyond the copied name storage.
    (end != 0 && name[end..].iter().all(|byte| *byte == 0)).then_some(&name[..end])
}

struct DeviceSet(HDEVINFO);

enum InterfacePath {
    End,
    Disappeared,
    Present(Vec<u16>),
}

fn interface_available(result: io::Result<()>, index: u32) -> Result<bool, &'static str> {
    match result {
        Ok(()) if index == MAX_INTERFACES => Err("serial interface limit"),
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_MORE_ITEMS) => {
            Ok(false)
        }
        Err(_) => Err("serial enumeration failed"),
    }
}

impl DeviceSet {
    fn present_serial() -> Result<Self, &'static str> {
        // SAFETY: fixed present-interface query, no caller-provided path or class.
        let raw = unsafe {
            SetupDiGetClassDevsW(
                &PORT_GUID,
                null(),
                null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        };
        if raw == INVALID_HANDLE_VALUE as HDEVINFO {
            return Err("serial enumeration failed");
        }
        Ok(Self(raw))
    }

    fn interface_path_at(&self, index: u32) -> Result<InterfacePath, &'static str> {
        let mut interface = SP_DEVICE_INTERFACE_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVICE_INTERFACE_DATA>()).expect("size fits in u32"),
            ..Default::default()
        };
        let mut detail = InterfaceDetail::new();
        let mut used = 0;
        let capacity = u32::try_from(size_of::<InterfaceDetail>()).expect("size fits in u32");
        // SAFETY: self owns the live set. Both output buffers have initialized
        // native headers and sufficient capacity. The detail call only uses
        // an interface successfully enumerated from this same set.
        let result = unsafe {
            let enumerated = succeeded(SetupDiEnumDeviceInterfaces(
                self.0,
                null(),
                &PORT_GUID,
                index,
                &raw mut interface,
            ));
            if !interface_available(enumerated, index)? {
                return Ok(InterfacePath::End);
            }
            succeeded(SetupDiGetDeviceInterfaceDetailW(
                self.0,
                &interface,
                (&raw mut detail).cast(),
                capacity,
                &raw mut used,
                null_mut(),
            ))
        };
        detail.finish_lookup(result, used)
    }
}

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // SAFETY: owned SetupAPI set returned by SetupDiGetClassDevsW.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

// A DWORD-aligned header followed by the full writable UTF-16 path.
#[repr(C)]
struct InterfaceDetail {
    cb_size: u32,
    path: [u16; MAX_PATH_UNITS + 2],
}

const _: () = {
    assert!(
        offset_of!(InterfaceDetail, cb_size)
            == offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, cbSize)
    );
    assert!(
        offset_of!(InterfaceDetail, path)
            == offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath)
    );
    assert!(size_of::<InterfaceDetail>() == size_of::<[u32; MAX_PATH_UNITS / 2 + 2]>());
};

impl InterfaceDetail {
    fn new() -> Self {
        Self {
            cb_size: u32::try_from(size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>())
                .expect("size fits in u32"),
            path: [0; MAX_PATH_UNITS + 2],
        }
    }

    fn path(&self, used: u32) -> Option<&[u16]> {
        let bytes = (used as usize).checked_sub(offset_of!(Self, path))?;
        if !bytes.is_multiple_of(size_of::<u16>()) {
            return None;
        }
        let path = self.path.get(..bytes / size_of::<u16>())?;
        let (&last, name) = path.split_last()?;
        (last == 0 && !name.is_empty() && !name.contains(&0)).then_some(path)
    }

    fn finish_lookup(
        &self,
        result: io::Result<()>,
        used: u32,
    ) -> Result<InterfacePath, &'static str> {
        match result {
            Ok(()) => self
                .path(used)
                .map(|path| InterfacePath::Present(path.to_vec()))
                .ok_or("serial interface detail malformed"),
            Err(error)
                if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_SUCH_DEVICE) =>
            {
                Ok(InterfacePath::Disappeared)
            }
            Err(_) => Err("serial interface detail failed"),
        }
    }
}

enum Discovery {
    Absent,
    Found(OwnedHandle),
}

enum PortProbe {
    Disappeared,
    OtherPort,
    Matched(OwnedHandle),
}

fn open_matching_port(
    path: &[u16],
    stop: &OwnedHandle,
    deadline: Instant,
) -> Result<PortProbe, &'static str> {
    let device = match open_existing(
        path,
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
        0,
        FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING,
        HandleInheritance::Disabled,
    ) {
        Ok(device) => device,
        Err(error)
            if matches!(
                error.raw_os_error().map(i32::cast_unsigned),
                Some(ERROR_FILE_NOT_FOUND | ERROR_NO_SUCH_DEVICE | ERROR_DEVICE_NOT_CONNECTED)
            ) =>
        {
            return Ok(PortProbe::Disappeared);
        }
        Err(_) => return Err("serial interface inaccessible"),
    };
    let info = transfer(
        &device,
        stop,
        Some(deadline.min(Instant::now() + IO_BUDGET)),
        vec![0; MAX_PORT_INFO],
        |device, bytes, size, pending| {
            // SAFETY: transfer holds the output buffer and OVERLAPPED through completion.
            unsafe {
                DeviceIoControl(
                    device,
                    PORT_INFO_IOCTL,
                    null(),
                    0,
                    bytes.cast(),
                    size,
                    null_mut(),
                    pending,
                )
            }
        },
    )
    .map_err(|_| "serial port information unavailable")?;
    let name = port_name(&info).ok_or("serial port information malformed")?;
    Ok(if name == PORT_NAME {
        PortProbe::Matched(device)
    } else {
        PortProbe::OtherPort
    })
}

fn discover_once(stop: &OwnedHandle, deadline: Instant) -> Result<Discovery, &'static str> {
    let devices = DeviceSet::present_serial()?;
    let mut found = None;
    for index in 0..=MAX_INTERFACES {
        if Instant::now() >= deadline || signaled(stop.as_handle(), 0).unwrap_or(true) {
            return Err("serial discovery interrupted");
        }
        let path = match devices.interface_path_at(index)? {
            InterfacePath::End => return Ok(found.map_or(Discovery::Absent, Discovery::Found)),
            InterfacePath::Disappeared => return Ok(Discovery::Absent),
            InterfacePath::Present(path) => path,
        };
        match open_matching_port(&path, stop, deadline)? {
            PortProbe::Disappeared => return Ok(Discovery::Absent),
            PortProbe::OtherPort => {}
            PortProbe::Matched(device) => {
                if found.replace(device).is_some() {
                    return Err("serial port ambiguous");
                }
            }
        }
    }
    unreachable!("bounded interface enumeration")
}

fn discover_until(stop: &OwnedHandle, deadline: Instant) -> Result<OwnedHandle, &'static str> {
    loop {
        match discover_once(stop, deadline)? {
            Discovery::Found(port) => return Ok(port),
            Discovery::Absent => {}
        }
        if Instant::now() >= deadline {
            return Err("serial discovery deadline");
        }
        if signaled(
            stop.as_handle(),
            millis_left(deadline.min(Instant::now() + Duration::from_millis(250))),
        )
        .map_err(|_| "serial discovery wait failed")?
        {
            return Err("serial discovery interrupted");
        }
    }
}

pub(super) struct Port<'a> {
    pub(super) handle: OwnedHandle,
    pub(super) stop: &'a OwnedHandle,
    pub(super) retire: &'a Cell<Option<&'static str>>,
    pub(super) read_by: Cell<Option<Instant>>,
    pub(super) write_by: Cell<Option<Instant>>,
}

impl Port<'_> {
    fn check(&self) -> io::Result<()> {
        if self.retire.get().is_some() || signaled(self.stop.as_handle(), 0)? {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }

    fn result<T>(&self, result: Result<T, TransferError>) -> io::Result<T> {
        result.map_err(|error| match error {
            TransferError::Os(error) => error,
            TransferError::Deadline => io::ErrorKind::TimedOut.into(),
            TransferError::Cancelled => io::ErrorKind::BrokenPipe.into(),
            TransferError::Undrained => {
                self.retire.set(Some("serial I/O cleanup unverified"));
                io::ErrorKind::BrokenPipe.into()
            }
        })
    }
}

impl Read for &Port<'_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        // Between frames the host may stay silent indefinitely: it sends no
        // keepalives, like the Linux adapter's host. Only cancellation ends
        // that wait. A started frame keeps its bounded deadline.
        let frame_deadline = self.read_by.get();
        let bytes = self.result(overlapped::read(
            &self.handle,
            self.stop,
            frame_deadline,
            dst.len(),
        ))?;
        if frame_deadline.is_none() && !bytes.is_empty() {
            self.read_by.set(Some(Instant::now() + IO_BUDGET));
        }
        dst[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

impl Write for &Port<'_> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        self.check()?;
        let deadline = self
            .write_by
            .get()
            .unwrap_or_else(|| Instant::now() + IO_BUDGET);
        self.write_by.set(Some(deadline));
        self.result(overlapped::write(
            &self.handle,
            self.stop,
            deadline,
            src.to_vec(),
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.read_by.set(None);
        self.write_by.set(None);
        Ok(())
    }
}

/// Serves one port session. `Ok` means the session ended without retiring:
/// host EOF, local port invalidation or cancellation.
fn serve_port(
    port: OwnedHandle,
    profile: Option<Arc<Profile>>,
    stop: &Arc<OwnedHandle>,
) -> Result<(), &'static str> {
    let retire = Cell::new(None);
    let port = Port {
        handle: port,
        stop,
        retire: &retire,
        read_by: Cell::new(None),
        write_by: Cell::new(None),
    };
    let mut executor = Executor {
        profile,
        stop,
        retire: &retire,
        policy: read_policy,
    };
    let _ = serve(&port, &port, &mut executor);
    drop(port);
    retire.get().map_or(Ok(()), Err)
}

/// Serves sessions until cancellation. After a session ends without retiring,
/// the port handle is released and bounded discovery runs again. A retired
/// session or failed rediscovery fails the service.
pub(super) fn serve_sessions(
    stop: &OwnedHandle,
    first: OwnedHandle,
    backoff: Duration,
    mut discover: impl FnMut() -> Result<OwnedHandle, &'static str>,
    mut session: impl FnMut(OwnedHandle) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut port = first;
    loop {
        session(port)?;
        let pause = finite_wait_millis(backoff.as_millis());
        if signaled(stop.as_handle(), pause).map_err(|_| "service cancellation unavailable")? {
            return Ok(());
        }
        port = match discover() {
            Ok(port) => port,
            Err(_) if signaled(stop.as_handle(), 0).unwrap_or(false) => return Ok(()),
            Err(category) => return Err(category),
        };
    }
}

#[cfg(test)]
mod scm_tests {
    use super::*;

    #[test]
    fn scm_dispatch_table_contains_one_service_and_null_terminator() {
        let name = SERVICE_NAME;
        let [entry, terminator] = service_table(name);
        assert_eq!(name.last(), Some(&0));
        assert_eq!(entry.lpServiceName.cast_const(), name.as_ptr());
        assert!(entry.lpServiceProc.is_some());
        assert!(terminator.lpServiceName.is_null());
        assert!(terminator.lpServiceProc.is_none());
    }

    #[test]
    fn scm_reports_preserve_controls_checkpoints_and_exit_codes() {
        for (phase, state, controls, checkpoint, hint) in [
            (Phase::Starting, SERVICE_START_PENDING, 0, 1, 30_000),
            (
                Phase::Running,
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
                0,
            ),
            (Phase::Stopping, SERVICE_STOP_PENDING, 0, 1, 4000),
            (Phase::Stopped, SERVICE_STOPPED, 0, 0, 0),
        ] {
            let report = phase.report(false);
            assert_eq!(report.dwServiceType, SERVICE_WIN32_OWN_PROCESS);
            assert_eq!(report.dwCurrentState, state);
            assert_eq!(report.dwControlsAccepted, controls);
            assert_eq!(report.dwCheckPoint, checkpoint);
            assert_eq!(report.dwWaitHint, hint);
            assert_eq!(report.dwWin32ExitCode, NO_ERROR);
            assert_eq!(report.dwServiceSpecificExitCode, 0);
        }

        let report = Phase::Stopped.report(true);
        assert_eq!(report.dwWin32ExitCode, ERROR_SERVICE_SPECIFIC_ERROR);
        assert_eq!(report.dwServiceSpecificExitCode, 1);
    }
}

#[cfg(test)]
mod detail_tests {
    use super::*;

    #[test]
    fn setupapi_checks_exhaustion_before_enforcing_interface_limit() {
        assert_eq!(interface_available(Ok(()), MAX_INTERFACES - 1), Ok(true));
        assert_eq!(
            interface_available(Ok(()), MAX_INTERFACES),
            Err("serial interface limit")
        );
        assert_eq!(
            interface_available(
                Err(io::Error::from_raw_os_error(
                    ERROR_NO_MORE_ITEMS.cast_signed()
                )),
                MAX_INTERFACES,
            ),
            Ok(false)
        );
        assert_eq!(
            interface_available(
                Err(io::Error::from_raw_os_error(
                    ERROR_FILE_NOT_FOUND.cast_signed()
                )),
                0,
            ),
            Err("serial enumeration failed")
        );
    }

    #[test]
    fn setupapi_distinguishes_disappeared_interfaces_from_bad_details() {
        let detail = InterfaceDetail::new();
        assert!(matches!(
            detail.finish_lookup(
                Err(io::Error::from_raw_os_error(
                    ERROR_NO_SUCH_DEVICE.cast_signed()
                )),
                0,
            ),
            Ok(InterfacePath::Disappeared)
        ));
        assert!(matches!(
            detail.finish_lookup(
                Err(io::Error::from_raw_os_error(
                    ERROR_FILE_NOT_FOUND.cast_signed()
                )),
                0,
            ),
            Err("serial interface detail failed")
        ));
        assert!(matches!(
            detail.finish_lookup(Ok(()), 0),
            Err("serial interface detail malformed")
        ));
    }

    fn returned_size(units: usize) -> u32 {
        let offset = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
        u32::try_from(offset + units * size_of::<u16>()).unwrap()
    }

    #[test]
    fn setupapi_detail_keeps_reported_utf16_units() {
        let mut detail = InterfaceDetail::new();
        assert_eq!(
            usize::try_from(detail.cb_size).unwrap(),
            size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>()
        );
        detail.path[..4].copy_from_slice(&[0x0061, 0xd800, 0, 0x0062]);
        assert_eq!(
            detail.path(returned_size(3)),
            Some([0x0061, 0xd800, 0].as_slice())
        );
        assert!(matches!(
            detail.finish_lookup(Ok(()), returned_size(3)),
            Ok(InterfacePath::Present(path)) if path == [0x0061, 0xd800, 0]
        ));
    }

    #[test]
    fn setupapi_detail_accepts_full_buffer() {
        let mut detail = InterfaceDetail::new();
        detail.path.fill(u16::from(b'a'));
        *detail.path.last_mut().unwrap() = 0;
        let capacity = u32::try_from(size_of::<InterfaceDetail>()).unwrap();
        assert_eq!(detail.path(capacity), Some(detail.path.as_slice()));
        assert_eq!(detail.path(capacity + 2), None);
    }

    #[test]
    fn setupapi_detail_rejects_malformed_lengths_and_terminators() {
        let mut detail = InterfaceDetail::new();
        assert_eq!(detail.path(returned_size(1)), None);
        detail.path[..4].copy_from_slice(&[0x0061, 0, 0x0062, 0]);
        for used in [
            0,
            returned_size(0) - 1,
            returned_size(0),
            returned_size(2) - 1,
            returned_size(3),
            returned_size(4),
            u32::MAX,
        ] {
            assert_eq!(detail.path(used), None, "returned byte count {used}");
        }
        detail.path[0] = 0;
        assert_eq!(detail.path(returned_size(2)), None);
    }
}
