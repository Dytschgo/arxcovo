//! The connection to the guest agent. It needs only byte streams, so another
//! platform's launcher can supply pipes instead of Unix sockets.
//!
//! Simple mode's protocol returns a status and an exit code but no output. A
//! script's stdout and stderr arrive through two further virtio ports, which
//! the host only ever reads.
use anyhow::{Context, Result, bail};
use arx_guest::{
    ScriptStatus, read_frame,
    simple::{PROTOCOL_VERSION, SimpleRequest, SimpleResponse},
    write_frame,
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
/// The guest allows itself 10 seconds to clean up.
const REPLY_SLACK: Duration = Duration::from_secs(20);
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

    fn clear(&self) {
        *self.lock() = Kept::default();
    }

    pub fn output(&self) -> Output {
        let (bytes, total) = {
            let kept = self.lock();
            (Vec::from(kept.bytes.clone()), kept.total)
        };
        Output {
            truncated: total > bytes.len() as u64,
            text: printable(&bytes),
        }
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Output {
    pub text: String,
    pub truncated: bool,
}

/// One script and how to run it.
#[derive(Clone, Debug)]
pub(super) struct Command {
    pub script: String,
    pub timeout_s: u32,
    pub as_root: bool,
}

#[derive(Clone, Debug)]
pub(super) struct Finished {
    pub status: ScriptStatus,
    pub exit_code: Option<u32>,
    pub stdout: Output,
    pub stderr: Output,
}

pub(super) struct Guest {
    writer: Box<dyn Write + Send>,
    frames: Receiver<SimpleResponse>,
    stdout: Tail,
    stderr: Tail,
    next_id: u32,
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
            while let Ok(Some(frame)) = read_frame::<SimpleResponse>(&mut reader) {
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
                &SimpleRequest::SimpleHello {
                    version: PROTOCOL_VERSION,
                    challenge,
                },
            )?;
            match self.frames.recv_timeout(HELLO_EVERY) {
                Ok(SimpleResponse::SimpleHelloAck { challenge, .. })
                    if issued.contains(&challenge) =>
                {
                    return Ok(());
                }
                Ok(_) => bail!("unexpected guest agent reply"),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => bail!("guest connection closed"),
            }
        }
        bail!("the guest agent did not answer in time")
    }

    /// Forget the previous command's output. What arrives from now on can be
    /// read through these while [`Self::run`] is still waiting.
    pub fn begin(&self) -> (Tail, Tail) {
        self.stdout.clear();
        self.stderr.clear();
        (self.stdout.clone(), self.stderr.clone())
    }

    /// Call [`Self::begin`] first. Any error leaves the exchange in an unknown
    /// state; the caller must not use this connection again.
    pub fn run(&mut self, command: &Command) -> Result<Finished> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).context("guest request IDs exhausted")?;
        write_frame(
            &mut self.writer,
            &SimpleRequest::SimpleRunScript {
                id,
                script: command.script.clone(),
                timeout_s: command.timeout_s,
                as_root: command.as_root,
            },
        )?;
        let deadline = Instant::now() + Duration::from_secs(command.timeout_s.into()) + REPLY_SLACK;
        let (status, exit_code) = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.frames.recv_timeout(left) {
                // Answers to greetings the guest had not read before `ready`.
                Ok(SimpleResponse::SimpleHelloAck { .. }) => {}
                Ok(SimpleResponse::SimpleScriptResult {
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
            stdout: self.stdout.output(),
            stderr: self.stderr.output(),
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
