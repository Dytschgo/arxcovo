//! QEMU with WHPX, attached through private named pipes and held in a Job
//! that ends with `arxd`.
//!
//! On Windows QEMU is the server of its own pipes and gives them the default
//! access rights. So `arxd` creates each name first, for this login only, and
//! keeps that first instance until QEMU's own is connected: Windows applies the
//! rights of the first instance to every later one of the same name.
use super::{Ports, Tail, arguments};
use crate::{
    vm::{
        simple::{Caps, config::Settings, guest::Guest},
        windows::{anonymous_pipe, quote_arg},
    },
    win32,
};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, OwnedHandle},
    },
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions},
    runtime::Runtime,
};
use windows_sys::Win32::{
    Foundation::GENERIC_READ,
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, SECURITY_ANONYMOUS},
    System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW},
};

const PIPES: &str = r"\\.\pipe\";
const EXIT: Duration = Duration::from_secs(10);
/// QEMU makes a pipe and then waits for its client. If one connects between
/// these two calls, QEMU misses it and waits forever, so give it a moment.
const LISTENS: Duration = Duration::from_millis(100);

/// The proxy for a VM with internet access has no named pipe yet.
pub(super) const EGRESS: Option<&str> = None;

pub(super) const ACCELERATION: [&str; 4] = [
    "-machine",
    "q35,accel=whpx,pflash0=code,pflash1=vars",
    "-cpu",
    "host",
];

pub(in super::super) struct Machine {
    /// Kills every member when its last handle closes, so also when `arxd`
    /// is ended by force. No other process has a handle.
    job: OwnedHandle,
    process: OwnedHandle,
    console: Tail,
    diagnostics: Tail,
}

/// Pipe names without the prefix. The directory is named after the VM's random
/// ID, and so are they.
fn names(dir: &Path) -> [String; 3] {
    let id = dir.file_name().unwrap_or_default().to_string_lossy();
    super::IDS.map(|port| format!("arxcovo-simple-{id}-{port}"))
}

pub(super) fn ports(dir: &Path) -> Ports {
    names(dir).map(|name| format!("pipe,path={name}"))
}

/// The first instance of a pipe name, connected to itself so that nothing
/// else can attach to it. The name has room for one more, which is QEMU's.
struct Reserved {
    _server: NamedPipeServer,
    _client: NamedPipeClient,
}

fn connect(name: &str) -> io::Result<NamedPipeClient> {
    // QEMU learns nothing about, and cannot act as, this login.
    ClientOptions::new()
        .security_qos_flags(SECURITY_ANONYMOUS)
        .open(format!("{PIPES}{name}"))
}

impl Reserved {
    fn new(name: &str) -> Result<Self> {
        let login = crate::local::current_identity()?;
        let sddl = format!("O:{login}D:P(D;;GA;;;NU)(A;;GA;;;{login})");
        let options = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(2)
            .clone();
        let server = win32::pipe_server(&format!("{PIPES}{name}"), &sddl, &options)
            .context("cannot reserve a VM pipe")?;
        let client = connect(name).context("cannot reserve a VM pipe")?;
        Ok(Self {
            _server: server,
            _client: client,
        })
    }
}

/// What this needs of either end of a pipe.
trait Pipe: Send + Sync {
    fn readable(&self) -> impl Future<Output = io::Result<()>>;
    fn writable(&self) -> impl Future<Output = io::Result<()>>;
    fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize>;
    fn try_write(&self, bytes: &[u8]) -> io::Result<usize>;
}

macro_rules! pipe {
    ($end:ty) => {
        impl Pipe for $end {
            async fn readable(&self) -> io::Result<()> {
                <$end>::readable(self).await
            }
            async fn writable(&self) -> io::Result<()> {
                <$end>::writable(self).await
            }
            fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize> {
                <$end>::try_read(self, buffer)
            }
            fn try_write(&self, bytes: &[u8]) -> io::Result<usize> {
                <$end>::try_write(self, bytes)
            }
        }
    };
}
pipe!(NamedPipeClient);
#[cfg(test)]
pipe!(NamedPipeServer);

/// One pipe as an ordinary blocking stream, for reading and writing at once.
struct Blocking<P> {
    pipe: Arc<P>,
    /// Drives the pipe, so it is dropped after it.
    runtime: Arc<Runtime>,
}

impl<P> Blocking<P> {
    fn new(pipe: P, runtime: &Arc<Runtime>) -> Self {
        Self {
            pipe: Arc::new(pipe),
            runtime: runtime.clone(),
        }
    }

    fn share(&self) -> Self {
        Self {
            pipe: self.pipe.clone(),
            runtime: self.runtime.clone(),
        }
    }
}

impl<P: Pipe> Read for Blocking<P> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            self.runtime.block_on(self.pipe.readable())?;
            match self.pipe.try_read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }
}

impl<P: Pipe> Write for Blocking<P> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            self.runtime.block_on(self.pipe.writable())?;
            match self.pipe.try_write(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn runtime() -> Result<Arc<Runtime>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("simple-vm-pipes")
        .enable_io()
        .build()?;
    Ok(Arc::new(runtime))
}

/// How many instances of a pipe exist. Windows lists that as the pipe's size,
/// and listing, unlike opening, does not connect to one.
fn instances(name: &str) -> io::Result<u64> {
    for pipe in std::fs::read_dir(PIPES)? {
        let pipe = pipe?;
        if pipe.file_name() == name {
            return Ok(pipe.metadata()?.len());
        }
    }
    Ok(0)
}

fn attach(name: &str, machine: &mut Machine, deadline: Instant) -> Result<NamedPipeClient> {
    // The reservation and QEMU's own.
    while instances(name)? < 2 {
        ensure!(!machine.exited()?, "QEMU exited at start");
        ensure!(Instant::now() < deadline, "QEMU did not make the pipe");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(LISTENS);
    connect(name).context("cannot attach to a VM pipe")
}

/// Quotes only what needs it. Windows runs a batch file, which stands in for
/// QEMU in the tests, only from a command line that starts without a quote.
fn push_arg(command: &mut Vec<u16>, arg: &OsStr) -> Result<()> {
    let arg: Vec<u16> = arg.encode_wide().collect();
    let special = |c: &u16| [b' ', b'\t', b'"'].map(u16::from).contains(c);
    if arg.is_empty() || arg.contains(&0) || arg.iter().any(special) {
        quote_arg(command, &arg)?;
    } else {
        command.extend(arg);
    }
    Ok(())
}

fn start(settings: &Settings, dir: &Path, caps: Caps) -> Result<Machine> {
    let mut command = Vec::new();
    push_arg(&mut command, settings.qemu.as_os_str())?;
    for arg in arguments(settings, caps, dir)? {
        command.push(u16::from(b' '));
        push_arg(&mut command, &arg)?;
    }
    command.push(0);
    ensure!(command.len() <= 32_767, "the QEMU command line is too long");
    // Winsock needs SystemRoot. Without SystemDrive, Windows itself makes a
    // directory of that literal name in the current one.
    let root = String::from_utf16(&win32::system_windows_directory(260)?)?;
    let drive = root.get(..2).context("no system drive")?;
    let environment: Vec<u16> = format!("SystemDrive={drive}\0SystemRoot={root}\0\0")
        .encode_utf16()
        .collect();
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())?,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    let (console, output) = anonymous_pipe(&attributes, true)?;
    let (diagnostics, error) = anonymous_pipe(&attributes, true)?;
    let nul: Vec<u16> = "NUL\0".encode_utf16().collect();
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let input = win32::create_file(&nul, GENERIC_READ, share, None, true, OPEN_EXISTING, 0)?;
    let job = win32::kill_on_close_job()?;
    // In the Job from its first instruction. Its own process group and no
    // console, so Ctrl-C reaches only arxd, which then stops it.
    let child = win32::spawn::suspended_in_job(
        &job,
        &settings.qemu,
        &mut command,
        &environment,
        dir,
        [&input, &output, &error],
        CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
    )
    .context("cannot start QEMU")?;
    ensure!(
        win32::resume_thread(&child.thread) == 1,
        "cannot start QEMU"
    );
    Ok(Machine {
        job,
        process: child.process,
        console: Tail::follow(File::from(console)),
        diagnostics: Tail::follow(File::from(diagnostics)),
    })
}

pub(in super::super) fn launch(
    settings: &Settings,
    dir: &Path,
    caps: Caps,
) -> Result<(Machine, Guest)> {
    let runtime = runtime()?;
    let entered = runtime.enter();
    let names = names(dir);
    let reserved = names
        .iter()
        .map(|name| Reserved::new(name))
        .collect::<Result<Vec<_>>>()?;
    let mut machine = start(settings, dir, caps)?;
    let deadline = Instant::now() + super::ATTACH;
    // In QEMU's own order: it waits at each pipe before it makes the next.
    let attached = names
        .iter()
        .zip(super::IDS)
        .map(|(name, port)| attach(name, &mut machine, deadline).context(port))
        .collect::<Result<Vec<_>>>();
    drop(reserved);
    drop(entered);
    match attached {
        Ok(pipes) => {
            let [agent, stdout, stderr]: [NamedPipeClient; 3] = pipes
                .try_into()
                .map_err(|_| anyhow::anyhow!("QEMU port missing"))?;
            let [agent, stdout, stderr] =
                [agent, stdout, stderr].map(|pipe| Blocking::new(pipe, &runtime));
            let guest = Guest::connect(agent.share(), agent, stdout, stderr);
            Ok((machine, guest))
        }
        Err(error) => {
            machine.kill()?;
            Err(error.context(machine.diagnostics.output().text))
        }
    }
}

impl Machine {
    pub fn exited(&mut self) -> Result<bool> {
        Ok(win32::process_signaled(&self.process, 0)?)
    }

    /// Returns only once the process is gone.
    pub fn kill(&mut self) -> Result<()> {
        win32::terminate_job(self.job.as_handle(), 1).context("cannot stop QEMU")?;
        let millis = u32::try_from(EXIT.as_millis())?;
        ensure!(
            win32::process_signaled(&self.process, millis)?,
            "QEMU did not stop"
        );
        Ok(())
    }

    /// For a tool reply, so only what the guest wrote. QEMU starts each of
    /// its own messages with its full host path; those stay in this terminal.
    pub fn log(&self) -> String {
        let diagnostics = self.diagnostics.output().text;
        if !diagnostics.trim().is_empty() {
            eprintln!("arxd: QEMU: {}", diagnostics.trim());
        }
        self.console.output().text
    }
}

/// A stand-in's side of the three ports, made and awaited as QEMU does it.
#[cfg(test)]
pub(in super::super) fn serve_ports(
    dir: &Path,
) -> ((impl Read + Send + 'static, impl Write), [impl Write; 2]) {
    let runtime = runtime().unwrap();
    let [agent, stdout, stderr] = names(dir).map(|name| {
        let _entered = runtime.enter();
        let server = ServerOptions::new()
            .max_instances(1)
            .reject_remote_clients(false)
            .create(format!("{PIPES}{name}"))
            .unwrap();
        runtime.block_on(server.connect()).unwrap();
        Blocking::new(server, &runtime)
    });
    ((agent.share(), agent), [stdout, stderr])
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    #[test]
    fn a_vm_pipe_is_taken_and_only_for_this_login() {
        let runtime = runtime().unwrap();
        let _entered = runtime.enter();
        let name = format!("arxcovo-simple-test-{}", std::process::id());
        let reserved = Reserved::new(&name).unwrap();
        // The name is taken, and nobody can attach to the reservation.
        assert!(Reserved::new(&name).is_err());
        assert_eq!(instances(&name).unwrap(), 1);
        let busy = connect(&name).unwrap_err();
        assert_eq!(busy.raw_os_error(), Some(ERROR_PIPE_BUSY.cast_signed()));

        // An instance made with default rights, as QEMU makes it, gets those
        // of the reservation, also once that is gone.
        let qemu = |name: &str| {
            ServerOptions::new()
                .max_instances(1)
                .reject_remote_clients(false)
                .create(format!("{PIPES}{name}"))
                .unwrap()
        };
        let private = |name: &str| crate::security::private(format!("{PIPES}{name}").as_ref());
        let instance = qemu(&name);
        assert_eq!(instances(&name).unwrap(), 2);
        drop(reserved);
        assert!(private(&name).is_ok());
        let other = format!("{name}-default");
        let control = qemu(&other);
        assert!(private(&other).is_err());
        drop((instance, control));
    }
}
