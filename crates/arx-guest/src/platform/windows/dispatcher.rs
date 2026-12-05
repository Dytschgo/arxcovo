//! Service lifecycle and virtio-serial discovery and sessions.

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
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
    ERROR_SERVICE_SPECIFIC_ERROR, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
    NO_ERROR, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, READ_CONTROL,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};
use windows_sys::core::GUID;

use super::native::{
    Wait, event, handle, join_ready, millis_left, signal, signaled, succeeded, wait_for,
};
use super::overlapped::{TransferError, transfer};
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

// SCM may invoke the registered callback from another thread. The opaque
// status handle is SCM-owned and only accessed under Service::status.
unsafe impl Send for Status {}

impl Status {
    fn publish(&self, failed: bool) -> bool {
        let (state, controls, hint) = match self.phase {
            Phase::Starting => (
                SERVICE_START_PENDING,
                0,
                u32::try_from(START_BUDGET.as_millis()).expect("start budget fits in u32"),
            ),
            Phase::Running => (
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
            ),
            Phase::Stopping => (SERVICE_STOP_PENDING, 0, 4000),
            Phase::Stopped => (SERVICE_STOPPED, 0, 0),
        };
        let status = SERVICE_STATUS {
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
        };
        // SAFETY: this handle is the live registration and status is initialized.
        unsafe { SetServiceStatus(self.handle, &raw const status) != 0 }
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
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: SERVICE_NAME.as_ptr().cast_mut(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: table is terminated and lives until the dispatcher returns.
    succeeded(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
        .map_err(|_| "service dispatcher unavailable")?;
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
        // SAFETY: fixed terminated name and static callback/state.
        let handle =
            unsafe { RegisterServiceCtrlHandlerExW(SERVICE_NAME.as_ptr(), Some(control), null()) };
        if handle.is_null() {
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
    let (port, profile) = match wait_for(worker.as_raw_handle(), &service.stop, deadline)
        .map_err(|_| "service startup wait failed")?
    {
        Wait::Ready => join_ready(worker)??,
        Wait::Cancelled => {
            if signaled(
                worker.as_raw_handle(),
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
    let handles = [worker.as_raw_handle(), service.stop.as_raw_handle()];
    // SAFETY: retain the live worker and cancellation handles. The service may
    // remain connected indefinitely, but cancellation starts a bounded stop.
    match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } {
        WAIT_OBJECT_0 => join_ready(worker)?,
        1 if signaled(worker.as_raw_handle(), 3500).unwrap_or(false) => join_ready(worker)?,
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

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // SAFETY: owned SetupAPI set returned by SetupDiGetClassDevsW.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

enum Discovery {
    Absent,
    Found(OwnedHandle),
}

fn interface_device_path(
    devices: HDEVINFO,
    interface: &SP_DEVICE_INTERFACE_DATA,
) -> Result<Option<Vec<u16>>, &'static str> {
    // DWORD-aligned storage, sized to cap the returned UTF-16 path.
    let mut detail = [0u32; MAX_PATH_UNITS / 2 + 2];
    detail[0] =
        u32::try_from(size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>()).expect("size fits in u32");
    let mut used = 0;
    // SAFETY: initialized cbSize, aligned bounded storage; Windows fills the path.
    if unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            devices,
            interface,
            detail.as_mut_ptr().cast(),
            u32::try_from(size_of_val(&detail)).expect("size fits in u32"),
            &raw mut used,
            null_mut(),
        )
    } == 0
    {
        if unsafe { GetLastError() } == ERROR_NO_SUCH_DEVICE {
            return Ok(None);
        }
        return Err("serial interface detail failed");
    }
    let path_offset = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
    const {
        assert!(offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath).is_multiple_of(2));
    }
    let path_len = (used as usize)
        .checked_sub(path_offset)
        .filter(|len| *len >= 4 && *len % 2 == 0 && used as usize <= size_of_val(&detail))
        .ok_or("serial interface detail malformed")?
        / 2;
    // SAFETY: offset is u16-aligned and the length was checked against the allocation.
    let path = unsafe {
        std::slice::from_raw_parts(detail.as_ptr().cast::<u16>().add(path_offset / 2), path_len)
    };
    if path.last() != Some(&0) || path[..path.len() - 1].contains(&0) {
        return Err("serial interface detail malformed");
    }
    Ok(Some(path.to_vec()))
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
    // SAFETY: validated NUL-terminated path from this SetupAPI interface set.
    let device = handle(unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING,
            null_mut(),
        )
    });
    let device = match device {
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
    let devices = DeviceSet(raw);
    let mut found = None;
    for index in 0..=MAX_INTERFACES {
        if Instant::now() >= deadline || signaled(stop.as_raw_handle(), 0).unwrap_or(true) {
            return Err("serial discovery interrupted");
        }
        let mut interface = SP_DEVICE_INTERFACE_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVICE_INTERFACE_DATA>()).expect("size fits in u32"),
            ..Default::default()
        };
        // SAFETY: initialized, correctly sized interface output for this set.
        if unsafe {
            SetupDiEnumDeviceInterfaces(devices.0, null(), &PORT_GUID, index, &raw mut interface)
        } == 0
        {
            return if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS {
                Ok(found.map_or(Discovery::Absent, Discovery::Found))
            } else {
                Err("serial enumeration failed")
            };
        }
        if index == MAX_INTERFACES {
            return Err("serial interface limit");
        }
        let Some(path) = interface_device_path(devices.0, &interface)? else {
            return Ok(Discovery::Absent);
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
            stop.as_raw_handle(),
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
        if self.retire.get().is_some() || signaled(self.stop.as_raw_handle(), 0)? {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }

    fn result(&self, result: Result<Vec<u8>, TransferError>) -> io::Result<Vec<u8>> {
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
        let bytes = self.result(transfer(
            &self.handle,
            self.stop,
            frame_deadline,
            vec![0; dst.len()],
            |device, bytes, size, pending| {
                // SAFETY: transfer holds the mutable read buffer until completion.
                unsafe { ReadFile(device, bytes, size, null_mut(), pending) }
            },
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
        self.result(transfer(
            &self.handle,
            self.stop,
            Some(deadline),
            src.to_vec(),
            |device, bytes, size, pending| {
                // SAFETY: transfer holds the write buffer until completion.
                unsafe { WriteFile(device, bytes, size, null_mut(), pending) }
            },
        ))
        .map(|bytes| bytes.len())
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
        let pause = u32::try_from(backoff.as_millis().min(u128::from(u32::MAX - 1)))
            .expect("millis fit in u32");
        if signaled(stop.as_raw_handle(), pause).map_err(|_| "service cancellation unavailable")? {
            return Ok(());
        }
        port = match discover() {
            Ok(port) => port,
            Err(_) if signaled(stop.as_raw_handle(), 0).unwrap_or(false) => return Ok(()),
            Err(category) => return Err(category),
        };
    }
}
