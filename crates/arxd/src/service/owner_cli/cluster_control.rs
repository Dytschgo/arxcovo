//! Explicit owner client. No standard stream is used for transfer.
use crate::service::cluster_owner::{self, Failure, Paste, Reply, Request};
use rustix::{
    process,
    termios::{self, QueueSelector},
};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    signal::unix::{Signal, SignalKind, signal},
    time::{Instant, sleep_until, timeout, timeout_at},
};

const INPUT_WAIT: Duration = Duration::from_secs(60);
const DISCARD_WINDOW: Duration = Duration::from_millis(200);
const DISPLAY_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
enum Action {
    Mint,
    Join,
}

fn parse(args: &[OsString]) -> Option<(Action, PathBuf, u32)> {
    let [service, control, verb, endpoint, path, daemon, uid] = args else {
        return None;
    };
    if service != "service"
        || control != "cluster-control"
        || endpoint != "--socket"
        || daemon != "--daemon-uid"
    {
        return None;
    }
    let action = match verb.to_str()? {
        "mint" => Action::Mint,
        "join" => Action::Join,
        _ => return None,
    };
    let path = Path::new(path);
    let uid = uid.to_str()?;
    if !cluster_owner::address(path)
        || uid.is_empty()
        || uid.len() > 10
        || !uid.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let uid = uid.parse().ok()?;
    (uid != 0 && uid != u32::MAX).then(|| (action, path.into(), uid))
}

#[derive(Debug, PartialEq, Eq)]
enum ControlError {
    Refused,
    Unknown,
    TerminalRestore,
}

impl From<Failure> for ControlError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Refused => Self::Refused,
            Failure::Unknown => Self::Unknown,
        }
    }
}

pub(super) fn run(args: &[OsString]) -> i32 {
    let Some((action, path, daemon)) = parse(args) else {
        eprintln!(
            "arxd: usage: arxd service cluster-control mint|join --socket PATH --daemon-uid UID"
        );
        return 2;
    };
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ControlError::Refused)
        .and_then(|runtime| runtime.block_on(control(action, &path, daemon)));
    match result {
        Ok(()) => 0,
        Err(ControlError::Refused) => {
            eprintln!("arxd: cluster-control-refused");
            6
        }
        Err(ControlError::TerminalRestore) => {
            eprintln!("arxd: cluster-control-terminal-restore-failed");
            6
        }
        Err(ControlError::Unknown) => {
            eprintln!("arxd: cluster-control-unknown");
            8
        }
    }
}

async fn control(action: Action, path: &Path, daemon: u32) -> Result<(), ControlError> {
    let mut signals = Signals::new().map_err(|_| ControlError::Refused)?;
    let tty = Terminal::open().map_err(|_| ControlError::Refused)?;
    let request = match action {
        Action::Mint => Request::Mint,
        Action::Join => Request::Join(tty.acquire_paste(&mut signals, INPUT_WAIT).await?),
    };
    let mut submitted = false;
    tokio::select! {
        biased;
        _ = signals.interrupted() => {
            Err(if submitted { ControlError::Unknown } else { ControlError::Refused })
        }
        result = execute(&tty, request, path, daemon, &mut submitted) => result.map_err(Into::into),
    }
}

async fn execute(
    tty: &Terminal,
    request: Request,
    path: &Path,
    daemon: u32,
    submitted: &mut bool,
) -> Result<(), Failure> {
    let stream = cluster_owner::connect(path, daemon).await?;
    tty.foreground().map_err(|_| Failure::Refused)?;
    *submitted = true;
    match cluster_owner::request(stream, request).await? {
        Reply::Minted(paste) => timeout(DISPLAY_WAIT, tty.display(&paste))
            .await
            .map_err(|_| Failure::Unknown)?
            .map_err(|_| Failure::Unknown),
        Reply::Joined => Ok(()),
        Reply::Refused => Err(Failure::Refused),
        Reply::Unknown => Err(Failure::Unknown),
    }
}

struct Signals([Signal; 8]);

impl Signals {
    fn new() -> io::Result<Self> {
        Ok(Self([
            signal(SignalKind::interrupt())?,
            signal(SignalKind::terminate())?,
            signal(SignalKind::hangup())?,
            signal(SignalKind::quit())?,
            signal(SignalKind::from_raw(libc::SIGTSTP))?,
            signal(SignalKind::from_raw(libc::SIGTTIN))?,
            signal(SignalKind::from_raw(libc::SIGTTOU))?,
            signal(SignalKind::from_raw(libc::SIGPIPE))?,
        ]))
    }

    async fn interrupted(&mut self) {
        let [int, term, hup, quit, tstp, ttin, ttou, pipe] = &mut self.0;
        tokio::select! {
            _ = int.recv() => {}
            _ = term.recv() => {}
            _ = hup.recv() => {}
            _ = quit.recv() => {}
            _ = tstp.recv() => {}
            _ = ttin.recv() => {}
            _ = ttou.recv() => {}
            _ = pipe.recv() => {}
        }
    }
}

struct Terminal(AsyncFd<File>);

impl Terminal {
    fn open() -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
            .open("/dev/tty")?;
        let tty = Self(AsyncFd::new(file)?);
        tty.foreground()?;
        Ok(tty)
    }

    fn foreground(&self) -> io::Result<()> {
        let file = self.0.get_ref();
        foreground_owned(
            || termios::tcgetsid(file),
            || process::getsid(None),
            || termios::tcgetpgrp(file),
            // Rustix assumes this syscall succeeds. A policy can deny it;
            // libc's -1 then fails to match the terminal's positive group.
            // SAFETY: getpgrp takes no arguments and returns a pid_t.
            || unsafe { libc::getpgrp() },
        )
    }

    async fn acquire_paste(
        &self,
        signals: &mut Signals,
        input_wait: Duration,
    ) -> Result<Paste, ControlError> {
        // Own the mode outside the cancellable reader. Refusal, timeout and
        // signals all finish the protected input boundary before returning.
        let mode = NoEcho::enter(self)?;
        let paste = tokio::select! {
            biased;
            _ = signals.interrupted() => Err(ControlError::Refused),
            result = timeout(input_wait, self.read_paste()) => {
                result.map_err(|_| ControlError::Refused)
                    .and_then(|value| value.map_err(|_| ControlError::Refused))
            }
        };
        if paste.is_err() {
            self.discard_suffix().await;
        }
        mode.restore()?;
        paste
    }

    async fn discard_suffix(&self) {
        let _ = without_sigttou(|| flush_input(self.0.get_ref()));
        let until = Instant::now() + DISCARD_WINDOW;
        #[cfg(test)]
        tests::observe_suffix_drain();
        let mut chunk = InputChunk([0; 1024]);
        while Instant::now() < until {
            let Ok(Ok(mut ready)) = timeout_at(until, self.0.readable()).await else {
                break;
            };
            if let Ok(read) = ready.try_io(|file| file.get_ref().read(&mut chunk.0))
                && !matches!(read, Ok(1..))
            {
                break;
            }
        }
        // Keep the mode protected even if the descriptor reported a read
        // error before the window ended. The guard attempts the final flush.
        sleep_until(until).await;
    }

    async fn read_paste(&self) -> io::Result<Paste> {
        let mut paste = Paste::empty();
        let mut chunk = InputChunk([0; 1024]);
        loop {
            self.foreground()?;
            let mut ready = self.0.readable().await?;
            let Ok(read) = ready.try_io(|fd| fd.get_ref().read(&mut chunk.0)) else {
                continue;
            };
            let size = read?;
            if size == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let bytes = &chunk.0[..size];
            if let Some(end) = bytes.iter().position(|&byte| byte == b'\n') {
                if end + 1 != size
                    || !paste.extend(&bytes[..end])
                    || !cluster_owner::paste_shape(paste.bytes())
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                // A second already queued chunk belongs to the same input.
                let trailing = self.0.get_ref().read(&mut chunk.0[..1]);
                if !trailing.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(paste);
            }
            if !paste.extend(bytes) || !bytes.iter().all(u8::is_ascii_graphic) {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }

    async fn display(&self, paste: &Paste) -> io::Result<()> {
        for mut bytes in [paste.bytes(), b"\n"] {
            while !bytes.is_empty() {
                self.foreground()?;
                let mut ready = self.0.writable().await?;
                if let Ok(n) = ready.try_io(|fd| fd.get_ref().write(bytes)) {
                    let n = n?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    bytes = &bytes[n..];
                }
            }
        }
        Ok(())
    }
}

// Each lookup runs only after the previous check passes, as in a direct
// short-circuit expression. A negative current group never matches the
// terminal's group, which rustix represents only as a positive pid.
fn foreground_owned(
    terminal_session: impl FnOnce() -> rustix::io::Result<process::Pid>,
    session: impl FnOnce() -> rustix::io::Result<process::Pid>,
    terminal_group: impl FnOnce() -> rustix::io::Result<process::Pid>,
    current_group: impl FnOnce() -> libc::pid_t,
) -> io::Result<()> {
    if terminal_session().is_ok_and(|terminal| session() == Ok(terminal))
        && terminal_group().is_ok_and(|group| group.as_raw_pid() == current_group())
    {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

struct InputChunk([u8; 1024]);

impl Drop for InputChunk {
    fn drop(&mut self) {
        cluster_owner::wipe(&mut self.0);
    }
}

struct NoEcho<'a> {
    file: &'a File,
    original: libc::termios,
    active: bool,
}

impl<'a> NoEcho<'a> {
    fn enter(tty: &'a Terminal) -> Result<Self, ControlError> {
        tty.foreground().map_err(|_| ControlError::Refused)?;
        let file = tty.0.get_ref();
        let original = read_terminal_mode(file).map_err(|_| ControlError::Refused)?;
        let input = paste_input_mode(original);

        let guard = Self {
            file,
            original,
            active: true,
        };
        if set_mode(file, &input, false).is_err() {
            guard.restore()?;
            return Err(ControlError::Refused);
        }
        Ok(guard)
    }

    fn restore(mut self) -> Result<(), ControlError> {
        self.active = false;
        set_mode(self.file, &self.original, true).map_err(|_| ControlError::TerminalRestore)
    }
}

impl Drop for NoEcho<'_> {
    fn drop(&mut self) {
        if self.active && set_mode(self.file, &self.original, true).is_err() {
            eprintln!("arxd: cluster-control-terminal-restore-failed");
        }
    }
}

fn paste_input_mode(mut mode: libc::termios) -> libc::termios {
    // Linux glibc and musl cfmakeraw masks with the paste overrides folded in:
    // translate CR to NL, disable EXTPROC, and read one byte without a timer.
    mode.c_iflag &= !(libc::IGNBRK
        | libc::BRKINT
        | libc::PARMRK
        | libc::ISTRIP
        | libc::INLCR
        | libc::IGNCR
        | libc::IXON);
    mode.c_iflag |= libc::ICRNL;
    mode.c_oflag &= !libc::OPOST;
    mode.c_lflag &=
        !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN | libc::EXTPROC);
    mode.c_cflag = (mode.c_cflag & !(libc::CSIZE | libc::PARENB)) | libc::CS8;
    mode.c_cc[libc::VMIN] = 1;
    mode.c_cc[libc::VTIME] = 0;
    mode
}

// Preserve the host libc ioctl behavior for reads, writes and restoration.
// A policy may permit TCGETS/TCSETS while denying TCGETS2/TCSETS2 with EPERM.
// Rustix 1.1.6's Linux raw backend does not fall back on that error.
fn read_terminal_mode(file: &File) -> io::Result<libc::termios> {
    let mut mode = std::mem::MaybeUninit::uninit();
    // SAFETY: The file owns a live descriptor and tcgetattr writes into mode.
    let status = unsafe { libc::tcgetattr(file.as_raw_fd(), mode.as_mut_ptr()) };
    tty_result(status)?;
    // SAFETY: The successful tcgetattr initialized mode.
    Ok(unsafe { mode.assume_init() })
}

fn write_terminal_mode(file: &File, mode: &libc::termios) -> io::Result<()> {
    // SAFETY: The file owns a live descriptor and mode is initialized.
    let status = unsafe { libc::tcsetattr(file.as_raw_fd(), libc::TCSANOW, mode) };
    tty_result(status)
}

fn verify_mode(actual: &libc::termios, expected: &libc::termios) -> io::Result<()> {
    let matches = actual.c_iflag == expected.c_iflag
        && actual.c_oflag == expected.c_oflag
        && actual.c_cflag == expected.c_cflag
        && actual.c_lflag == expected.c_lflag
        && actual.c_line == expected.c_line
        && actual.c_cc == expected.c_cc;
    // SAFETY: Both termios values are initialized and stay borrowed.
    let (actual_input, expected_input, actual_output, expected_output) = unsafe {
        (
            libc::cfgetispeed(actual),
            libc::cfgetispeed(expected),
            libc::cfgetospeed(actual),
            libc::cfgetospeed(expected),
        )
    };
    if matches && actual_input == expected_input && actual_output == expected_output {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn flush_input(file: &File) -> io::Result<()> {
    termios::tcflush(file, QueueSelector::IFlush).map_err(Into::into)
}

fn set_mode(file: &File, mode: &libc::termios, restoring: bool) -> io::Result<()> {
    without_sigttou(|| {
        let discarded = flush_input(file);
        if !restoring && discarded.is_err() {
            return discarded;
        }

        // Attempt restoration even when discard fails. Read back even after an
        // unsuccessful change, since a driver can apply only part of a request.
        let changed = write_terminal_mode(file, mode);
        let verified = read_terminal_mode(file).and_then(|actual| {
            #[cfg(test)]
            let actual = tests::transition_readback(actual, restoring);
            verify_mode(&actual, mode)
        });
        changed.and(verified).and(discarded)
    })
}

fn without_sigttou(operation: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    // Block SIGTTOU on this thread so restoration works even after a job-control
    // foreground change. Neither ioctl waits for the output queue to drain.
    with_signal_mask(SignalMask::BlockSigttou, operation)
}

#[derive(Clone, Copy)]
enum SignalMask {
    BlockSigttou,
    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    SetEmpty,
}

/// Only for the fresh synchronous Linux bootstrap, before any worker starts.
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn set_empty_signal_mask() -> io::Result<()> {
    with_signal_mask(SignalMask::SetEmpty, || Ok(()))
}

fn with_signal_mask(
    mode: SignalMask,
    operation: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut mask = std::mem::MaybeUninit::uninit();
    let mut previous = std::mem::MaybeUninit::uninit();
    let save = matches!(mode, SignalMask::BlockSigttou);
    // SAFETY: sigemptyset initializes mask on success. pthread_sigmask borrows
    // that storage and writes the previous mask only when given its pointer.
    let status = unsafe {
        tty_result(libc::sigemptyset(mask.as_mut_ptr()))?;
        let (how, old_mask) = if save {
            tty_result(libc::sigaddset(mask.as_mut_ptr(), libc::SIGTTOU))?;
            (libc::SIG_BLOCK, previous.as_mut_ptr())
        } else {
            (libc::SIG_SETMASK, std::ptr::null_mut())
        };
        libc::pthread_sigmask(how, mask.as_ptr(), old_mask)
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    let result = operation();
    if save {
        // SAFETY: successful SIG_BLOCK wrote the previous mask.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, previous.as_ptr(), std::ptr::null_mut())
        };
    }
    result
}

fn tty_result(status: libc::c_int) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests;
