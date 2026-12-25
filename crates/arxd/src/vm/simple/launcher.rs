//! Starts and kills one QEMU/KVM process. A later Windows port replaces this
//! file (WHPX, named pipes) and keeps the rest.
use super::{
    Caps, STDERR_PORT, STDOUT_PORT,
    config::Settings,
    guest::{Guest, Tail},
    scratch::{DISK, SEED, SOCKETS, VARS},
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{
    ffi::OsString,
    io::ErrorKind,
    os::unix::{
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ATTACH: Duration = Duration::from_secs(15);

pub(super) struct Machine {
    child: Child,
    console: Tail,
    diagnostics: Tail,
}

/// Every host path travels inside JSON, so none can add a QEMU option. The
/// writable files are named relative to the VM's own directory.
pub(super) fn arguments(settings: &Settings, caps: Caps) -> Result<Vec<OsString>> {
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .context("asset path is not UTF-8")
    };
    let file = |name: String, read_only: bool| json!({"driver":"file","filename":name,"read-only":read_only});
    let node = |name: &str, driver: &str, read_only: bool, file: serde_json::Value| json!({"node-name":name,"driver":driver,"read-only":read_only,"file":file});
    let mut disk = node("disk", "qcow2", false, file(DISK.into(), false));
    disk["backing"] = "base".into();
    disk["discard"] = "unmap".into();
    disk["file"]["discard"] = "unmap".into();

    let mut args: Vec<String> = [
        "-name",
        "arxcovo-simple-vm",
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-no-reboot",
        // No network card at all, so no inbound, outbound or host access.
        "-nic",
        "none",
        // The machine dies with the thread that started it, even on SIGKILL.
        "-run-with",
        "exit-with-parent=on",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-machine",
        "q35,accel=kvm,pflash0=code,pflash1=vars",
        "-cpu",
        "host",
    ]
    .map(str::to_owned)
    .into();
    args.extend([
        "-smp".into(),
        caps.vcpus.to_string(),
        "-m".into(),
        format!("{}M", caps.memory_mib),
    ]);
    for blockdev in [
        node(
            "code",
            "raw",
            true,
            file(text(&settings.firmware_code)?, true),
        ),
        node("vars", "raw", false, file(VARS.into(), false)),
        node("base", "qcow2", true, file(text(&settings.image)?, true)),
        disk,
        node("seed", "raw", true, file(SEED.into(), true)),
    ] {
        args.extend(["-blockdev".into(), blockdev.to_string()]);
    }
    for device in [
        "virtio-blk-pci,drive=disk,bootindex=0",
        "virtio-blk-pci,drive=seed",
        "virtio-rng-pci",
        "virtio-serial-pci,id=ports",
    ] {
        args.extend(["-device".into(), device.into()]);
    }
    for (socket, port) in
        SOCKETS
            .iter()
            .zip([crate::vm::qemu_args::GUEST_PORT, STDOUT_PORT, STDERR_PORT])
    {
        let id = socket.trim_end_matches(".sock");
        args.extend([
            "-chardev".into(),
            format!("socket,id={id},path={socket},server=off"),
            "-device".into(),
            format!("virtserialport,bus=ports.0,chardev={id},name={port}"),
        ]);
    }
    args.extend(
        [
            "-chardev",
            "stdio,id=console,signal=off",
            "-serial",
            "chardev:console",
        ]
        .map(str::to_owned),
    );
    Ok(args.into_iter().map(Into::into).collect())
}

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
pub(super) fn launch(settings: &Settings, dir: &Path, caps: Caps) -> Result<(Machine, Guest)> {
    let listeners = SOCKETS
        .iter()
        .map(|name| UnixListener::bind(dir.join(name)).context("cannot bind a VM socket"))
        .collect::<Result<Vec<_>>>()?;
    let mut child = Command::new(&settings.qemu)
        .args(arguments(settings, caps)?)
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
    };
    let deadline = Instant::now() + ATTACH;
    let attached = listeners
        .iter()
        .map(|listener| accept(listener, &mut machine.child, deadline))
        .collect::<Result<Vec<_>>>()
        .and_then(|streams| {
            let [agent, stdout, stderr]: [UnixStream; 3] = streams
                .try_into()
                .map_err(|_| anyhow::anyhow!("QEMU port missing"))?;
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

    /// Returns only once the process is gone and reaped.
    pub fn kill(&mut self) -> Result<()> {
        // An error means it had already exited; `wait` settles which.
        let _ = self.child.kill();
        self.child.wait().context("cannot reap QEMU")?;
        Ok(())
    }

    pub fn log(&self) -> String {
        format!(
            "{}\n{}",
            self.diagnostics.output().text,
            self.console.output().text
        )
    }
}
