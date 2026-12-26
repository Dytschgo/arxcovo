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
        simple::{
            Caps,
            config::Settings,
            egress::{self, Port},
            guest::Guest,
        },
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
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
use tokio::{
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions},
    runtime::Runtime,
};
use tokio_util::sync::CancellationToken;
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
/// QEMU looks at its pipes and then sleeps until something else happens, which
/// takes seconds in an idle VM. Input on its stdin does end that sleep.
/// These two bytes are an escape sequence without a meaning, which stays in
/// QEMU's multiplexer, so the VM's console never gets them.
const WAKE: &[u8] = b"\x01.";
/// Puts that multiplexer between stdin and the console.
pub(super) const EGRESS_CONSOLE: &str = ",mux=on";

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

/// A pipe's name without the prefix. The directory is named after the VM's
/// random ID, and so is the pipe.
fn name(dir: &Path, port: &str) -> String {
    let id = dir.file_name().unwrap_or_default().to_string_lossy();
    format!("arxcovo-simple-{id}-{port}")
}

fn backend(dir: &Path, port: &str) -> String {
    format!("pipe,path={}", name(dir, port))
}

pub(super) fn ports(dir: &Path) -> Ports {
    super::IDS.map(|port| backend(dir, port))
}

/// The backend of the port for a VM with internet access.
pub(super) fn egress(dir: &Path) -> String {
    backend(dir, super::EGRESS)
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
    /// Cut the other end off, where this one can.
    fn disconnect(&self) {}
}

macro_rules! pipe {
    ($end:ty $(, $disconnect:item)?) => {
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
            $($disconnect)?
        }
    };
}
pipe!(NamedPipeClient);
#[cfg(test)]
pipe!(
    NamedPipeServer,
    fn disconnect(&self) {
        let _ = NamedPipeServer::disconnect(self);
    }
);

/// One pipe as an ordinary blocking stream, for reading and writing at once.
pub(in super::super) struct Blocking<P> {
    pipe: Arc<P>,
    /// Ends every read and write, as shutting a socket down would.
    closed: CancellationToken,
    /// Drives the pipe, so it is dropped after it.
    runtime: Arc<Runtime>,
}

impl<P> Blocking<P> {
    fn new(pipe: P, runtime: &Arc<Runtime>) -> Self {
        Self {
            pipe: Arc::new(pipe),
            closed: CancellationToken::new(),
            runtime: runtime.clone(),
        }
    }

    fn share(&self) -> Self {
        Self {
            pipe: self.pipe.clone(),
            closed: self.closed.clone(),
            runtime: self.runtime.clone(),
        }
    }

    fn wait(&self, ready: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        self.runtime
            .block_on(self.closed.run_until_cancelled(ready))
            .unwrap_or_else(|| Err(io::ErrorKind::BrokenPipe.into()))
    }
}

impl<P: Pipe + 'static> Port for Blocking<P> {
    fn share(&self) -> io::Result<Self> {
        Ok(self.share())
    }

    fn close(&self) {
        self.closed.cancel();
        self.pipe.disconnect();
    }

    /// QEMU does not notice a closed pipe, and stands still while nobody reads
    /// what it writes. A write that still waits for QEMU would even keep the
    /// pipe open. So read on, for nobody, until QEMU itself is gone.
    fn retire(self) {
        self.close();
        let mut waste = [0; 4096];
        while self.runtime.block_on(self.pipe.readable()).is_ok() {
            match self.pipe.try_read(&mut waste) {
                Ok(0) => return,
                Err(error) if error.kind() != io::ErrorKind::WouldBlock => return,
                _ => {}
            }
        }
    }
}

impl<P: Pipe> Read for Blocking<P> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            self.wait(self.pipe.readable())?;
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
            self.wait(self.pipe.writable())?;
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

/// The egress pipe, which wakes QEMU for whatever is written to it.
struct Egress<P> {
    pipe: Blocking<P>,
    wake: mpsc::SyncSender<()>,
}

impl<P: Pipe + 'static> Egress<P> {
    fn new(pipe: Blocking<P>, mut stdin: impl Write + Send + 'static) -> Result<Self> {
        // One request is enough for everything written before it is served. A
        // thread of its own, because QEMU takes one byte at a time.
        let (wake, wanted) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("simple-vm-wake".into())
            .spawn(move || while wanted.recv().is_ok() && stdin.write_all(WAKE).is_ok() {})
            .context("cannot start the VM's proxy")?;
        Ok(Self { pipe, wake })
    }
}

impl<P: Pipe> Read for Egress<P> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.pipe.read(buffer)
    }
}

impl<P: Pipe> Write for Egress<P> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.pipe.write(bytes)?;
        let _ = self.wake.try_send(());
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<P: Pipe + 'static> Port for Egress<P> {
    fn share(&self) -> io::Result<Self> {
        Ok(Self {
            pipe: self.pipe.share(),
            wake: self.wake.clone(),
        })
    }

    fn close(&self) {
        self.pipe.close();
    }

    fn retire(self) {
        self.pipe.retire();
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

/// The machine, and QEMU's stdin if it needs one.
fn start(
    settings: &Settings,
    image: &Path,
    dir: &Path,
    caps: Caps,
) -> Result<(Machine, Option<File>)> {
    let mut command = Vec::new();
    push_arg(&mut command, settings.qemu.as_os_str())?;
    for arg in arguments(settings, image, caps, dir)? {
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
    let (input, stdin) = if caps.internet {
        let (input, stdin) = anonymous_pipe(&attributes, false)?;
        (input, Some(File::from(stdin)))
    } else {
        let nul: Vec<u16> = "NUL\0".encode_utf16().collect();
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
        let input = win32::create_file(&nul, GENERIC_READ, share, None, true, OPEN_EXISTING, 0)?;
        (input, None)
    };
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
    let machine = Machine {
        job,
        process: child.process,
        console: Tail::follow(File::from(console)),
        diagnostics: Tail::follow(File::from(diagnostics)),
    };
    Ok((machine, stdin))
}

pub(in super::super) fn launch(
    settings: &Settings,
    image: &Path,
    dir: &Path,
    caps: Caps,
) -> Result<(Machine, Guest)> {
    let runtime = runtime()?;
    let entered = runtime.enter();
    let ports: Vec<_> = super::IDS
        .into_iter()
        .chain(caps.internet.then_some(super::EGRESS))
        .map(|port| (port, name(dir, port)))
        .collect();
    let reserved = ports
        .iter()
        .map(|(_, name)| Reserved::new(name))
        .collect::<Result<Vec<_>>>()?;
    let (mut machine, stdin) = start(settings, image, dir, caps)?;
    let deadline = Instant::now() + super::ATTACH;
    // In QEMU's own order: it waits at each pipe before it makes the next.
    let attached = ports
        .iter()
        .map(|(port, name)| {
            let pipe = attach(name, &mut machine, deadline).context(*port)?;
            Ok(Blocking::new(pipe, &runtime))
        })
        .collect::<Result<Vec<_>>>()
        .and_then(|mut pipes| {
            // The proxy has its own port, so neither it nor the agent ever
            // waits for the other.
            if let (Some(port), Some(stdin)) = (pipes.drain(super::IDS.len()..).next(), stdin) {
                egress::attach(Egress::new(port, stdin)?)?;
            }
            let [agent, stdout, stderr]: [Blocking<NamedPipeClient>; 3] = pipes
                .try_into()
                .map_err(|_| anyhow::anyhow!("QEMU port missing"))?;
            Ok(Guest::connect(agent.share(), agent, stdout, stderr))
        });
    drop(reserved);
    drop(entered);
    match attached {
        Ok(guest) => Ok((machine, guest)),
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

    /// No static VM runs here yet, and no other VM is asked to shut down.
    pub fn hang_up(&mut self) -> Result<()> {
        self.kill()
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
    pub fn console(&self) -> String {
        let diagnostics = self.diagnostics.output().text;
        if !diagnostics.trim().is_empty() {
            eprintln!("arxd: QEMU: {}", diagnostics.trim());
        }
        self.console.output().text
    }
}

/// Whether the pipe for a VM with internet access exists.
#[cfg(test)]
pub(in super::super) fn has_egress(dir: &Path) -> bool {
    instances(&name(dir, super::EGRESS)).unwrap() > 0
}

/// An instance of a pipe as QEMU makes it.
#[cfg(test)]
fn qemu_pipe(name: &str) -> NamedPipeServer {
    ServerOptions::new()
        .max_instances(1)
        .reject_remote_clients(false)
        .create(format!("{PIPES}{name}"))
        .unwrap()
}

/// Both ends of a new pipe, QEMU's first.
#[cfg(test)]
pub(in super::super) fn pair() -> (Blocking<NamedPipeServer>, Blocking<NamedPipeClient>) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    let name = format!("arxcovo-simple-test-{}-{count}", std::process::id());
    let runtime = runtime().unwrap();
    let _entered = runtime.enter();
    let server = qemu_pipe(&name);
    let client = connect(&name).unwrap();
    runtime.block_on(server.connect()).unwrap();
    (
        Blocking::new(server, &runtime),
        Blocking::new(client, &runtime),
    )
}

/// QEMU's end of a port.
#[cfg(test)]
type Served = Blocking<NamedPipeServer>;

/// A stand-in's side of the agent, stdout and stderr ports, and of the one for
/// internet access if there is one, made and awaited as QEMU does it.
#[cfg(test)]
pub(in super::super) fn serve_ports(dir: &Path) -> ([Served; 3], Option<Served>) {
    let runtime = runtime().unwrap();
    let serve = |port| {
        let _entered = runtime.enter();
        let server = qemu_pipe(&name(dir, port));
        runtime.block_on(server.connect()).unwrap();
        Blocking::new(server, &runtime)
    };
    let ports = super::IDS.map(serve);
    (ports, has_egress(dir).then(|| serve(super::EGRESS)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    #[test]
    fn every_write_to_the_egress_pipe_wakes_qemu() {
        let (mut qemu, host) = pair();
        let (mut woken, stdin) = io::pipe().unwrap();
        let mut host = Egress::new(host, stdin).unwrap();
        for _ in 0..3 {
            host.share().unwrap().write_all(b"data").unwrap();
            // Only now does QEMU look, and then the data is there.
            let mut wake = [0; WAKE.len()];
            woken.read_exact(&mut wake).unwrap();
            assert_eq!(wake, WAKE);
            let mut data = [0; 4];
            qemu.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"data");
        }
        // QEMU never has to take the bytes for the writes to go on.
        for _ in 0..10_000 {
            host.write_all(b"data").unwrap();
            qemu.read_exact(&mut [0; 4]).unwrap();
        }
        host.close();
        assert!(host.write_all(b"data").is_err());
        drop(host);
        woken.read_to_end(&mut Vec::new()).unwrap();
    }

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
        let private = |name: &str| crate::security::private(format!("{PIPES}{name}").as_ref());
        let instance = qemu_pipe(&name);
        assert_eq!(instances(&name).unwrap(), 2);
        drop(reserved);
        assert!(private(&name).is_ok());
        let other = format!("{name}-default");
        let control = qemu_pipe(&other);
        assert!(private(&other).is_err());
        drop((instance, control));
    }
}
