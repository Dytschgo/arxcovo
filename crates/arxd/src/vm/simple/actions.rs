//! One GitHub Actions runner in a disposable VM (ADR 0109). The controller
//! owns the job claim. This process owns only the VM. Neither JSON-RPC nor an
//! on-disk host file carries the registration.
use super::{
    Caps,
    command::Progress,
    config,
    guest::Command,
    host::{Host, State},
    stop_signal,
};
use crate::{service::Shutdown, vm::Id};
use arx_guest::ScriptStatus;
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{self, Receiver, RecvTimeoutError, TryRecvError},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

type Payload = Zeroizing<Vec<u8>>;
const MAX_CONFIG: usize = 65_536;
const POLL: Duration = Duration::from_millis(500);
const IMAGE: &str = "actions-runner";
const MARKER: &[u8] = b"YXJ4LW9mZmxpbmU=";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Probe,
    Run,
}

impl Mode {
    fn parse(args: &[OsString]) -> Option<(Self, PathBuf)> {
        let mode = match args {
            [verb, option, _] if verb == "probe" && option == "--config" => Self::Probe,
            [verb, option, _, consent]
                if verb == "run" && option == "--config" && consent == "--github-egress" =>
            {
                Self::Run
            }
            _ => return None,
        };
        let path = PathBuf::from(&args[2]);
        path.is_absolute().then_some((mode, path))
    }

    fn caps(self) -> Caps {
        Caps {
            lifetime_seconds: if self == Self::Run { 2400 } else { 420 },
            internet: self == Self::Run,
            ..Caps::DEFAULT
        }
    }

    fn image(self) -> Option<&'static str> {
        (self == Self::Run).then_some(IMAGE)
    }
}

/// The spelling of the server config's state directory is part of the
/// opt-in. Never open the state of an ordinary simple-mode daemon by default.
fn dedicated(state: &Path, settings: &config::Settings, mode: Mode) -> bool {
    state.file_name().is_some_and(|name| name == "actions-vms")
        && settings.enabled
        && settings.transfer_dir.is_none()
        && settings.static_vm.is_none()
        && settings.dashboard_status.is_none()
        && (mode == Mode::Probe || settings.images.contains_key(IMAGE))
}

/// Accept a single bounded standard base64 line. Do not parse GitHub's
/// configuration on the host. The runner in the guest does that.
fn read_config(reader: &mut impl Read) -> Option<Payload> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_CONFIG));
    let mut block = Zeroizing::new([0_u8; 4096]);
    loop {
        let count = reader.read(&mut block[..]).ok()?;
        if count == 0 {
            return None;
        }
        let bytes = &block[..count];
        let complete = bytes.last() == Some(&b'\n');
        let data = &bytes[..count - usize::from(complete)];
        if line.len() + data.len() > MAX_CONFIG || data.contains(&b'\n') {
            return None;
        }
        line.extend_from_slice(data);
        if complete {
            break;
        }
    }
    let end = line
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(line.len());
    if line.is_empty()
        || !line.len().is_multiple_of(4)
        || line.len() - end > 2
        || !line[end..].iter().all(|byte| *byte == b'=')
        || !line[..end]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return None;
    }
    Some(line)
}

/// Sender lifetime follows the controller's pipe. EOF, a malformed frame,
/// or even one extra byte cancels the attempt. A blocked OS read must not
/// delay teardown or force a Tokio runtime to wait for stdin on exit.
fn controller(mut stdin: impl Read + Send + 'static) -> Option<Receiver<Payload>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("actions-pipe".into())
        .spawn(move || {
            if let Some(line) = read_config(&mut stdin)
                && tx.send(line).is_ok()
            {
                let mut extra = Zeroizing::new([0_u8; 1]);
                let _ = stdin.read(&mut extra[..]);
            }
        })
        .ok()?;
    Some(rx)
}

struct Control {
    stop: Shutdown,
    pipe: Option<Receiver<Payload>>,
}

impl Control {
    fn active(&self) -> Result<(), ()> {
        if self.stop.is_cancelled()
            || self
                .pipe
                .as_ref()
                .is_some_and(|pipe| !matches!(pipe.try_recv(), Err(TryRecvError::Empty)))
        {
            return Err(());
        }
        Ok(())
    }

    fn registration(&self, output: &mut impl Write) -> Result<Payload, ()> {
        self.active()?;
        let Some(pipe) = &self.pipe else {
            return Ok(Zeroizing::new(MARKER.to_vec()));
        };
        output
            .write_all(b"ready\n")
            .and_then(|()| output.flush())
            .map_err(|_| ())?;
        let deadline = Instant::now() + Duration::from_secs(90);
        while !self.stop.is_cancelled() && Instant::now() < deadline {
            match pipe.recv_timeout(POLL) {
                Ok(line) => return Ok(line),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        Err(())
    }
}

const CHECK: &str = r#"set -eu
test "$(id -u)" != 0
test "$(stat -f -c %T /dev/shm)" = tmpfs
test -w /dev/shm
test ! -e /dev/shm/arxcovo-jit
test ! -L /dev/shm/arxcovo-jit
"#;

const RUNNER_CHECK: &str = r#"umask 077
test -n "$https_proxy"
cd /opt/actions-runner
test -w .
test -x ./bin/Runner.Listener
test ! -e .runner
test ! -e .credentials
test ! -e .credentials_rsaparams
mkdir -m 700 /tmp/arxcovo-runner-home
export HOME=/tmp/arxcovo-runner-home
./bin/Runner.Listener --version >/dev/null 2>&1
"#;

// The shell and the command the host sees contain only constant text.
// Only the guest's runner gets the transient input. GitHub's CommandSettings
// masks jitconfig and removes ACTIONS_RUNNER_INPUT_* before running a job.
const CONSUME: &str = r#"exec >/dev/null 2>&1
set -eu
umask 077
file=/dev/shm/arxcovo-jit
test -f "$file"
test ! -L "$file"
test "$(stat -c %a "$file")" = 600
test "$(stat -c %u "$file")" = "$(id -u)"
exec 3< "$file"
rm -- "$file"
payload=$(cat <&3)
exec 3<&-
test ! -e "$file"
test -n "$payload"
"#;
const PROBE: &str = r#"test "$payload" = "YXJ4LW9mZmxpbmU="
test -z "${https_proxy-}"
"#;
const LISTEN: &str = r#"cd /opt/actions-runner
export HOME=/tmp/arxcovo-runner-home
export ACTIONS_RUNNER_INPUT_JITCONFIG="$payload"
unset payload
exec ./bin/Runner.Listener run
"#;

fn command(
    host: &Host,
    id: Id,
    control: &Control,
    script: String,
    timeout_s: u32,
) -> Result<(), ()> {
    control.active()?;
    let cmd = Command {
        script,
        timeout_s,
        as_root: false,
    };
    let mut result = host.run(id, cmd, POLL).map_err(|_| ())?;
    loop {
        control.active()?;
        match result.progress {
            Progress::Running { .. } => {
                result = host.run_status(id, &result.run_id, POLL).map_err(|_| ())?;
            }
            Progress::Finished {
                status: ScriptStatus::Exited,
                exit_code: Some(0),
            } => return Ok(()),
            Progress::Finished { .. } => return Err(()),
        }
    }
}

fn attempt(
    host: &Arc<Host>,
    mode: Mode,
    control: &Control,
    output: &mut impl Write,
) -> Result<(), ()> {
    control.active()?;
    let id = host.create(mode.caps(), mode.image()).map_err(|_| ())?.id;
    let deadline = Instant::now() + Duration::from_mins(5);
    loop {
        control.active()?;
        let status = host.status(POLL).ok_or(())?;
        if status.id != id || Instant::now() >= deadline {
            return Err(());
        }
        match status.state {
            State::Starting => {}
            State::Running => break,
            _ => return Err(()),
        }
    }
    let (check, run, seconds) = match mode {
        Mode::Run => (RUNNER_CHECK, LISTEN, 1800),
        Mode::Probe => ("", PROBE, 30),
    };
    command(host, id, control, [CHECK, check].concat(), 45)?;
    let payload = control.registration(output)?;
    control.active()?;
    host.put_runner_config(id, payload).map_err(|_| ())?;
    command(host, id, control, [CONSUME, run].concat(), seconds)
}

fn worker(path: &Path, mode: Mode, stop: Shutdown) -> Result<(), ()> {
    let loaded = config::load(path).map_err(|_| ())?;
    let state = &loaded.config.state_dir;
    if !dedicated(state, &loaded.settings, mode) {
        return Err(());
    }
    let pipe = match mode {
        Mode::Run => Some(controller(io::stdin()).ok_or(())?),
        Mode::Probe => None,
    };
    let control = Control { stop, pipe };
    control.active()?;
    let host = Host::open(state, loaded.settings).map_err(|_| ())?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        loaded.state.verify(state).map_err(|_| ())?;
        drop(loaded.state);
        attempt(&host, mode, &control, &mut io::stdout())
    }));
    let removed = host.shutdown().map_err(|_| ());
    result.map_err(|_| ())??;
    removed
}

/// One controller-only CLI invocation. Only fixed words cross stdout. Success
/// requires both the runner (or offline probe) and confirmed VM teardown.
pub async fn actions_vm(args: &[OsString]) -> i32 {
    let Some((mode, path)) = Mode::parse(args) else {
        eprintln!(
            "arxd: usage: arxd actions-vm probe --config FILE | arxd actions-vm run --config FILE --github-egress"
        );
        return 2;
    };
    let stop = Shutdown::default();
    let signal = stop.clone();
    let mut task = tokio::task::spawn_blocking(move || worker(&path, mode, stop));
    let result = tokio::select! {
        end = &mut task => end,
        _ = stop_signal() => {
            signal.cancel();
            task.await
        }
    };
    let success = matches!(result, Ok(Ok(())));
    let status = if success { "done" } else { "failed" };
    let written = writeln!(io::stdout().lock(), "{status}").is_ok();
    i32::from(!success || !written)
}
