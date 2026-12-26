//! QEMU with KVM, attached through Unix sockets in the VM's own directory.
use super::{Ports, Tail, arguments};
use crate::vm::{
    Id,
    simple::{
        Caps,
        config::Settings,
        egress::{self, Port},
        guest::Guest,
        scratch::{self, SOCKETS},
    },
};
use anyhow::{Context, Result, ensure};
use std::{
    io::{self, ErrorKind},
    net::Shutdown,
    os::unix::{
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub(in super::super) struct Machine {
    child: Child,
    console: Tail,
    diagnostics: Tail,
    /// The agent's port once more, to hang it up.
    agent: Option<UnixStream>,
    /// For whoever carries the inbound connections.
    pub ingress: Option<UnixStream>,
}

pub(super) fn ports(_: &str) -> Ports {
    SOCKETS.map(|socket| format!("socket,path={socket},server=off"))
}

/// The backend of the port for a VM with internet access.
pub(super) fn egress(_: &str) -> String {
    format!("socket,path={},server=off", scratch::EGRESS)
}

/// The backend of the port for the static VM's inbound connections.
pub(super) fn ingress(_: &str) -> String {
    format!("socket,path={},server=off", scratch::INGRESS)
}

/// What the console of a VM with more than the agent's ports needs beyond that
/// of any other.
pub(super) const INPUT_CONSOLE: &str = "";
/// How the static VM is told to shut down: here by hanging up alone.
pub(super) const POWER_BUTTON: &[&str] = &[];

impl Port for UnixStream {
    fn share(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn close(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

pub(super) const ACCELERATION: [&str; 8] = [
    // The machine dies with the thread that started it, even on SIGKILL.
    "-run-with",
    "exit-with-parent=on",
    "-sandbox",
    "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
    "-machine",
    "q35,accel=kvm,pflash0=code,pflash1=vars",
    "-cpu",
    "host",
];

fn accept(listener: &UnixListener, child: &mut Child, deadline: Instant) -> Result<UnixStream> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
        ensure!(child.try_wait()?.is_none(), "QEMU exited at start");
        ensure!(Instant::now() < deadline, "QEMU did not attach its ports");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `exit-with-parent` follows the calling thread, so that thread must stay
/// alive for as long as the machine should.
pub(in super::super) fn launch(
    settings: &Settings,
    image: &Path,
    dir: &Path,
    id: Id,
    caps: Caps,
) -> Result<(Machine, Guest)> {
    let listeners = SOCKETS
        .into_iter()
        .chain(caps.internet.then_some(scratch::EGRESS))
        .chain(caps.ingress.then_some(scratch::INGRESS))
        .map(|name| UnixListener::bind(dir.join(name)).context("cannot bind a VM socket"))
        .collect::<Result<Vec<_>>>()?;
    let mut child = Command::new(&settings.qemu)
        .args(arguments(settings, image, caps, &hex::encode(id))?)
        .current_dir(dir)
        .env_clear()
        // Ctrl-C reaches arxd, which then stops the machine itself.
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot start QEMU")?;
    let console = Tail::follow(child.stdout.take().context("QEMU console missing")?);
    let diagnostics = Tail::follow(child.stderr.take().context("QEMU stderr missing")?);
    let mut machine = Machine {
        child,
        console,
        diagnostics,
        agent: None,
        ingress: None,
    };
    let deadline = Instant::now() + super::ATTACH;
    let attached = listeners
        .iter()
        .map(|listener| accept(listener, &mut machine.child, deadline))
        .collect::<Result<Vec<_>>>()
        .and_then(|mut streams| {
            // The proxy has its own port, so neither it nor the agent ever
            // waits for the other.
            let mut more = streams.drain(SOCKETS.len()..);
            if let Some(port) = caps.internet.then(|| more.next()).flatten() {
                egress::attach(port)?;
            }
            machine.ingress = more.next();
            drop(more);
            let [agent, stdout, stderr]: [UnixStream; 3] = streams
                .try_into()
                .map_err(|_| anyhow::anyhow!("QEMU port missing"))?;
            machine.agent = Some(agent.try_clone()?);
            Ok(Guest::connect(agent.try_clone()?, agent, stdout, stderr))
        });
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
        Ok(self.child.try_wait()?.is_some())
    }

    /// Tell the guest to shut down. It finds the agent's port hung up, whatever
    /// it is doing, and its agent ends; see the static VM's unit in `seed.rs`.
    pub fn hang_up(&mut self) -> Result<()> {
        // An error means the machine is already gone.
        let _ = self.agent.take().map(|port| port.shutdown(Shutdown::Both));
        self.exited().map(|_| ())
    }

    /// How much memory the guest has really taken by now, or 0 if unknown.
    pub fn resident_bytes(&self) -> u64 {
        std::fs::read_to_string(format!("/proc/{}/status", self.child.id()))
            .ok()
            .and_then(|status| {
                let line = status
                    .lines()
                    .find_map(|line| line.strip_prefix("RssAnon:"))?;
                line.trim().strip_suffix(" kB")?.parse::<u64>().ok()
            })
            .map_or(0, |kib| kib.saturating_mul(1024))
    }

    /// What the guest writes to its serial port, for as long as the machine
    /// runs. Never QEMU's own messages; those are in `diagnostics`.
    pub fn serial(&self) -> Tail {
        self.console.clone()
    }

    /// For a tool reply, so only what the guest wrote. QEMU's own messages can contain host paths,
    /// so they stay in this terminal.
    pub fn console(&self) -> String {
        let diagnostics = self.diagnostics.output().text;
        if !diagnostics.trim().is_empty() {
            eprintln!("arxd: QEMU: {}", diagnostics.trim());
        }
        self.console.output().text
    }

    /// Returns only once the process is gone and reaped.
    pub fn kill(&mut self) -> Result<()> {
        // An error means it had already exited; `wait` settles which.
        let _ = self.child.kill();
        self.child.wait().context("cannot reap QEMU")?;
        Ok(())
    }
}
