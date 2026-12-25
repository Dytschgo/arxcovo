//! The connection to the guest agent. It needs only byte streams, so another
//! platform's launcher can supply pipes instead of Unix sockets.
//!
//! The agent protocol returns a status and an exit code but no output, and
//! stays unchanged. Each script is prefixed with a redirection of its stdout
//! and stderr to two further virtio ports, which the host only ever reads.
use super::{STDERR_PORT, STDOUT_PORT};
use anyhow::{Context, Result, bail, ensure};
use arx_guest::{
    MAX_SCRIPT, MAX_TIMEOUT_S, MIN_TIMEOUT_S, PROTOCOL_VERSION, Request, Response, ScriptExecution,
    ScriptStatus, read_frame, write_frame,
};
use std::{
    collections::VecDeque,
    io::{Read, Write},
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

/// What the host keeps of one stream: its last bytes, however much was sent.
pub(super) const TAIL: usize = 64 * 1024;
const HELLO_EVERY: Duration = Duration::from_secs(3);
/// The guest's own timeout result may arrive this much later than its budget.
const REPLY_SLACK: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const SETTLE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Kept {
    bytes: VecDeque<u8>,
    total: u64,
}

#[derive(Clone, Default)]
pub(super) struct Tail(Arc<Mutex<Kept>>);

impl Tail {
    /// Read `source` to its end on its own thread and never stop early, so a
    /// chatty guest can fill neither host memory nor a blocked pipe.
    pub fn follow(source: impl Read + Send + 'static) -> Self {
        let tail = Self::default();
        let kept = tail.clone();
        std::thread::spawn(move || {
            let mut source = source;
            let mut chunk = [0; 8192];
            while let Ok(count @ 1..) = source.read(&mut chunk) {
                kept.push(&chunk[..count]);
            }
        });
        tail
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, chunk: &[u8]) {
        let mut kept = self.lock();
        kept.total += chunk.len() as u64;
        kept.bytes.extend(chunk);
        let excess = kept.bytes.len().saturating_sub(TAIL);
        kept.bytes.drain(..excess);
    }

    fn total(&self) -> u64 {
        self.lock().total
    }

    fn take(&self) -> Output {
        let kept = std::mem::take(&mut *self.lock());
        Output {
            truncated: kept.total > kept.bytes.len() as u64,
            text: printable(&Vec::from(kept.bytes)),
        }
    }

    pub fn text(&self) -> String {
        printable(&Vec::from(self.lock().bytes.clone()))
    }
}

/// Guest bytes reach a terminal and an MCP client. Keep text, tabs and line
/// breaks, and nothing that a terminal would interpret.
fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .replace("\r\n", "\n")
        .chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => char::REPLACEMENT_CHARACTER,
            c => c,
        })
        .collect()
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Output {
    pub text: String,
    pub truncated: bool,
}

#[derive(Debug)]
pub(super) struct Finished {
    pub status: ScriptStatus,
    pub exit_code: Option<u32>,
    pub stdout: Output,
    pub stderr: Output,
}

pub(super) struct Guest {
    writer: Box<dyn Write + Send>,
    frames: Receiver<Response>,
    stdout: Tail,
    stderr: Tail,
    next_id: u32,
}

fn prefix() -> String {
    format!("exec >/dev/virtio-ports/{STDOUT_PORT} 2>/dev/virtio-ports/{STDERR_PORT}\n")
}

/// The longest script a caller may send.
pub(super) fn max_script() -> usize {
    MAX_SCRIPT - prefix().len()
}

impl Guest {
    pub fn connect(
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
        stdout: impl Read + Send + 'static,
        stderr: impl Read + Send + 'static,
    ) -> Self {
        let (sender, frames) = mpsc::sync_channel(64);
        std::thread::spawn(move || {
            let mut reader = reader;
            while let Ok(Some(frame)) = read_frame::<Response>(&mut reader) {
                if sender.send(frame).is_err() {
                    break;
                }
            }
        });
        Self {
            writer: Box::new(writer),
            frames,
            stdout: Tail::follow(stdout),
            stderr: Tail::follow(stderr),
            next_id: 1,
        }
    }

    /// Greet until the agent of this boot answers. Firmware can open the port
    /// first and swallow a greeting, so one is not enough.
    pub fn ready(&mut self, deadline: Instant) -> Result<()> {
        let mut issued = Vec::new();
        while Instant::now() < deadline {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce)
                .map_err(|_| anyhow::anyhow!("no randomness for a greeting"))?;
            let challenge = hex::encode(nonce);
            issued.push(challenge.clone());
            write_frame(
                &mut self.writer,
                &Request::Hello {
                    version: PROTOCOL_VERSION,
                    challenge,
                },
            )?;
            match self.frames.recv_timeout(HELLO_EVERY) {
                Ok(Response::HelloAck {
                    challenge,
                    script_execution,
                    ..
                }) if issued.contains(&challenge) => {
                    ensure!(
                        script_execution == ScriptExecution::Available,
                        "the guest agent cannot run scripts"
                    );
                    return Ok(());
                }
                Ok(_) => bail!("unexpected guest agent reply"),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => bail!("guest connection closed"),
            }
        }
        bail!("the guest agent did not answer in time")
    }

    /// Any error leaves the exchange in an unknown state; the caller must not
    /// use this connection again.
    pub fn run(&mut self, script: &str, timeout_s: u32) -> Result<Finished> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).context("guest request IDs exhausted")?;
        self.stdout.take();
        self.stderr.take();
        write_frame(
            &mut self.writer,
            &Request::RunScript {
                id,
                script: prefix() + script,
                timeout_s,
            },
        )?;
        let deadline = Instant::now() + Duration::from_secs(timeout_s.into()) + REPLY_SLACK;
        let (status, exit_code) = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.frames.recv_timeout(left) {
                // Answers to greetings the guest had not read before `ready`.
                Ok(Response::HelloAck { .. }) => {}
                Ok(Response::ScriptResult {
                    id: echo,
                    status,
                    exit_code,
                }) if echo == id => break (status, exit_code),
                Ok(_) => bail!("unexpected guest agent reply"),
                Err(RecvTimeoutError::Timeout) => bail!("the guest agent did not reply in time"),
                Err(RecvTimeoutError::Disconnected) => bail!("guest connection closed"),
            }
        };
        self.settle();
        Ok(Finished {
            status,
            exit_code,
            stdout: self.stdout.take(),
            stderr: self.stderr.take(),
        })
    }

    /// The script's processes are gone when its result arrives. Wait only for
    /// bytes already on their way through the other two ports.
    fn settle(&self) {
        let deadline = Instant::now() + SETTLE;
        let mut seen = (self.stdout.total(), self.stderr.total());
        while Instant::now() < deadline {
            std::thread::sleep(QUIET);
            let now = (self.stdout.total(), self.stderr.total());
            if now == seen {
                return;
            }
            seen = now;
        }
    }
}

pub(super) fn valid_request(script: &str, timeout_s: u32) -> bool {
    (1..=max_script()).contains(&script.len())
        && !script.contains('\0')
        && (MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(&timeout_s)
}
