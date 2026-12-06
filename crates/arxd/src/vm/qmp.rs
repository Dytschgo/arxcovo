#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
use super::qemu_distribution::EnrolledLinuxDistribution;
use super::{
    qualification_record::{PausedCheck, PausedQmpStep},
    runtime::{InstallerPhase, InstallerStage},
};
use crate::service::Shutdown;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{future::Future, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    time::{Instant, timeout_at},
};

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
pub(crate) mod guarded_stdin;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
pub(super) mod refusal_trace;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(super) mod test_vm_start;

const DEFAULT_QMP_VERSION: [u16; 3] = [11, 1, 3];
const MAX_RECORD: usize = 65_536;
const MAX_EVENTS: u8 = 64;
const SETUP: Duration = Duration::from_secs(10);
const POWERDOWN: Duration = Duration::from_secs(30);
const INSTALLER_STOP_GRACE: Duration = Duration::from_secs(2);
const SETUP_PROGRESS: Duration = Duration::from_hours(1);
const MAX_SETUP_RESETS: u8 = 16;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelError {
    Timeout,
    Cancelled,
    Io,
    Eof,
    Oversize,
    Invalid,
    Unexpected,
    Remote,
    Closed,
    /// The caller's live resource revalidation refused the transition.
    Refused,
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
impl From<guarded_stdin::GuardedWriteError> for ChannelError {
    fn from(error: guarded_stdin::GuardedWriteError) -> Self {
        match error {
            guarded_stdin::GuardedWriteError::Expired => Self::Timeout,
            guarded_stdin::GuardedWriteError::Cancelled => Self::Cancelled,
            guarded_stdin::GuardedWriteError::Poisoned => Self::Io,
        }
    }
}

pub(super) async fn bounded<T>(
    cancel: &Shutdown,
    deadline: Instant,
    action: impl Future<Output = Result<T, ChannelError>>,
) -> Result<T, ChannelError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(ChannelError::Cancelled),
        result = timeout_at(deadline, action) => {
            let value = result.map_err(|_| ChannelError::Timeout)??;
            // Tokio polls ready I/O before an expired timer. The cutoff is
            // absolute, so a result completed at or after it still refuses.
            if Instant::now() >= deadline {
                return Err(ChannelError::Timeout);
            }
            Ok(value)
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunStatus {
    Prelaunch,
    Running,
    Paused,
    Shutdown,
    GuestPanicked,
    InternalError,
    IoError,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    running: bool,
    #[serde(rename = "status")]
    state: RunStatus,
    #[serde(rename = "singlestep")]
    _single_step: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Greeting {
    #[serde(rename = "QMP")]
    qmp: GreetingBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GreetingBody {
    version: Version,
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Version {
    qemu: Release,
    package: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    major: u16,
    minor: u16,
    micro: u16,
}

type Record = ResponseRecord<Value>;

#[derive(Deserialize)]
#[serde(untagged)]
enum ResponseRecord<T> {
    Reply(Reply<T>),
    Error(RemoteError),
    Event(Event),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply<T> {
    id: u64,
    #[serde(rename = "return")]
    result: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteError {
    id: u64,
    error: ErrorBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBody {
    class: String,
    desc: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    #[serde(rename = "event")]
    name: String,
    data: Option<serde_json::Map<String, Value>>,
    timestamp: Option<Timestamp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Timestamp {
    #[serde(rename = "seconds")]
    _seconds: i64,
    microseconds: i32,
}

impl Event {
    /// The envelope check shared by every event, port events included.
    fn envelope(&self) -> Result<(), ChannelError> {
        if self.name.is_empty()
            || self.name.len() > 64
            || self
                .timestamp
                .as_ref()
                .is_some_and(|t| !(-1..1_000_000).contains(&t.microseconds))
        {
            return Err(ChannelError::Invalid);
        }
        Ok(())
    }

    fn guest_shutdown(&self) -> Result<bool, ChannelError> {
        self.envelope()?;
        if self.name != "SHUTDOWN" {
            return Ok(false);
        }
        let data = self.data.as_ref().ok_or(ChannelError::Invalid)?;
        let guest = data
            .get("guest")
            .and_then(Value::as_bool)
            .ok_or(ChannelError::Invalid)?;
        let reason = data
            .get("reason")
            .and_then(Value::as_str)
            .ok_or(ChannelError::Invalid)?;
        Ok(guest && reason == "guest-shutdown")
    }
}

struct Stream<R, W> {
    reader: BufReader<R>,
    writer: W,
    next_id: u64,
    /// The record read so far. Persisting it makes `record` cancel-safe.
    pending: Vec<u8>,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Stream<R, W> {
    /// Cancel-safe: a dropped call keeps its partial record for the next one.
    async fn record<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, ChannelError> {
        self.read_record(false).await
    }

    async fn read_record<T: serde::de::DeserializeOwned>(
        &mut self,
        object_only: bool,
    ) -> Result<T, ChannelError> {
        loop {
            match self.reader.read_u8().await {
                Ok(b'\n') => break,
                Ok(_) if self.pending.len() == MAX_RECORD => return Err(ChannelError::Oversize),
                Ok(byte) => self.pending.push(byte),
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(ChannelError::Eof);
                }
                Err(_) => return Err(ChannelError::Io),
            }
        }
        let bytes = std::mem::take(&mut self.pending);
        if object_only && bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
            return Err(ChannelError::Invalid);
        }
        serde_json::from_slice(&bytes).map_err(|_| ChannelError::Invalid)
    }

    fn prepare_command(&mut self, command: &Command<'_>) -> Result<(u64, String), ChannelError> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(ChannelError::Closed)?;
        let (name, arguments) = match command {
            Command::Capabilities => ("qmp_capabilities", None),
            Command::Status => ("query-status", None),
            #[cfg(any(test, all(windows, target_arch = "x86_64")))]
            Command::RefusalTrace => ("x-query-arx-refusal-trace", None),
            #[cfg(any(test, all(windows, target_arch = "x86_64")))]
            Command::DriftArm(arm) => ("x-arx-drift-arm", Some(arm.arguments().clone())),
            #[cfg(any(test, all(windows, target_arch = "x86_64")))]
            Command::DriftRelease => ("x-arx-drift-release", None),
            #[cfg(any(test, target_os = "linux", all(windows, target_arch = "x86_64")))]
            Command::Accelerators => ("query-accelerators", None),
            Command::Continue => ("cont", None),
            Command::Powerdown => ("system_powerdown", None),
            #[cfg(any(test, all(windows, target_arch = "x86_64")))]
            Command::Quit => ("quit", None),
            Command::Screendump(filename) => (
                "screendump",
                Some(serde_json::json!({
                    "filename": filename, "format": "png", "device": "arxdisplay0", "head": 0
                })),
            ),
        };
        let request = match arguments {
            Some(arguments) => {
                format!("{{\"execute\":\"{name}\",\"id\":{id},\"arguments\":{arguments}}}\r\n")
            }
            None => format!("{{\"execute\":\"{name}\",\"id\":{id}}}\r\n"),
        };
        Ok((id, request))
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    async fn await_reply(&mut self, id: u64, events: &mut Events) -> Result<Value, ChannelError> {
        self.await_reply_as(id, events, false).await
    }

    async fn await_reply_as<T: serde::de::DeserializeOwned>(
        &mut self,
        id: u64,
        events: &mut Events,
        object_only: bool,
    ) -> Result<T, ChannelError> {
        loop {
            let record = if let Some(installer) = &events.installer {
                let deadline = installer.deadline();
                let record = timeout_at(deadline, self.read_record(object_only))
                    .await
                    .map_err(|_| ChannelError::Timeout)??;
                if Instant::now() >= deadline {
                    return Err(ChannelError::Timeout);
                }
                record
            } else {
                self.read_record(object_only).await?
            };
            match record {
                ResponseRecord::Reply(reply) if reply.id == id => return Ok(reply.result),
                ResponseRecord::Error(error) if error.id == id => {
                    if error.error.class.is_empty() || error.error.desc.is_empty() {
                        return Err(ChannelError::Invalid);
                    }
                    return Err(ChannelError::Remote);
                }
                ResponseRecord::Event(event) => events.observe(event)?,
                _ => return Err(ChannelError::Unexpected),
            }
        }
    }

    async fn command(
        &mut self,
        command: Command<'_>,
        events: &mut Events,
    ) -> Result<Value, ChannelError> {
        self.command_reply(command, events, false).await
    }

    async fn command_reply<T: serde::de::DeserializeOwned>(
        &mut self,
        command: Command<'_>,
        events: &mut Events,
        object_only: bool,
    ) -> Result<T, ChannelError> {
        let (id, request) = self.prepare_command(&command)?;
        self.writer
            .write_all(request.as_bytes())
            .await
            .map_err(|_| ChannelError::Io)?;
        self.writer.flush().await.map_err(|_| ChannelError::Io)?;
        self.await_reply_as(id, events, object_only).await
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    async fn command_guarded(
        &mut self,
        guarded: &guarded_stdin::GuardedStdin,
        cutoff: guarded_stdin::TrialCutoff,
        command: Command<'_>,
        events: &mut Events,
    ) -> Result<Value, ChannelError> {
        let (id, request) = self.prepare_command(&command)?;
        guarded
            .write_guarded(request.into_bytes(), cutoff)
            .await
            .map_err(ChannelError::from)?;
        self.await_reply(id, events).await
    }
}

enum Command<'a> {
    Capabilities,
    Status,
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    RefusalTrace,
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    DriftArm(&'a refusal_trace::DriftArm),
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    DriftRelease,
    #[cfg(any(test, target_os = "linux", all(windows, target_arch = "x86_64")))]
    Accelerators,
    Continue,
    Powerdown,
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    Quit,
    Screendump(&'a str),
}

#[derive(Default)]
struct Events {
    count: u8,
    guest_shutdown: bool,
    prelaunch_only: bool,
    installer: Option<InstallerEvents>,
}

impl Events {
    fn observe(&mut self, event: Event) -> Result<(), ChannelError> {
        if self.count == MAX_EVENTS {
            return Err(ChannelError::Oversize);
        }
        self.count += 1;
        if self.prelaunch_only
            && matches!(
                event.name.as_str(),
                "RESUME" | "RESET" | "STOP" | "SHUTDOWN"
            )
        {
            return Err(ChannelError::Unexpected);
        }
        if let Some(installer) = &mut self.installer {
            self.guest_shutdown |= installer.observe(event)?;
            return Ok(());
        }
        self.guest_shutdown |= event.guest_shutdown()?;
        Ok(())
    }
}

struct InstallerEvents {
    stage: InstallerStage,
    progress: Option<Instant>,
    stop_by: Option<Instant>,
    resets: u8,
    active: bool,
}

impl InstallerEvents {
    fn start(&mut self) {
        self.active = true;
        if self.stage.phase() == InstallerPhase::WindowsSetup {
            self.progress = Some(Instant::now() + SETUP_PROGRESS);
        }
    }

    fn deadline(&self) -> Instant {
        [self.progress, self.stop_by]
            .into_iter()
            .flatten()
            .fold(self.stage.deadline(), Instant::min)
    }

    fn observe(&mut self, event: Event) -> Result<bool, ChannelError> {
        event.envelope()?;
        match event.name.as_str() {
            "SHUTDOWN" if self.active && event.guest_shutdown()? => Ok(true),
            "RESET" if self.active && self.stop_by.is_none() => {
                let data = event.data.ok_or(ChannelError::Invalid)?;
                if self.stage.phase() != InstallerPhase::WindowsSetup
                    || self.resets == MAX_SETUP_RESETS
                    || data.get("guest").and_then(Value::as_bool) != Some(true)
                    || data.get("reason").and_then(Value::as_str) != Some("guest-reset")
                {
                    return Err(ChannelError::Unexpected);
                }
                self.resets += 1;
                self.progress = Some(Instant::now() + SETUP_PROGRESS);
                Ok(false)
            }
            "STOP" if self.active && self.stop_by.is_none() && event.data.is_none() => {
                self.stop_by = Some(Instant::now() + INSTALLER_STOP_GRACE);
                Ok(false)
            }
            "RESET" | "SHUTDOWN" | "STOP" | "GUEST_PANICKED" | "GUEST_CRASHLOADED" | "WATCHDOG"
            | "BLOCK_IO_ERROR" | "SUSPEND" | "SUSPEND_DISK" => Err(ChannelError::Unexpected),
            _ => Ok(false),
        }
    }
}

enum HandshakeMode {
    Ordinary,
    Installer(InstallerStage),
    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    Prelaunch(Instant),
}

fn verify_greeting(greeting: GreetingBody, required: [u16; 3]) -> Result<(), PausedCheck> {
    const MAX_PACKAGE_BYTES: u32 = 256;
    const MAX_CAPABILITIES: u32 = 16;
    const MAX_CAPABILITY_BYTES: u32 = 64;
    let release = greeting.version.qemu;
    let measured = [release.major, release.minor, release.micro];
    if measured != required {
        return Err(PausedCheck::QmpGreetingVersion { measured, required });
    }
    let package_bytes = u32::try_from(greeting.version.package.len()).unwrap_or(u32::MAX);
    if package_bytes > MAX_PACKAGE_BYTES {
        return Err(PausedCheck::QmpGreetingPackageBytes {
            measured_bytes: package_bytes,
            maximum_bytes: MAX_PACKAGE_BYTES,
        });
    }
    let capability_count = u32::try_from(greeting.capabilities.len()).unwrap_or(u32::MAX);
    if capability_count > MAX_CAPABILITIES {
        return Err(PausedCheck::QmpGreetingCapabilityCount {
            measured_count: capability_count,
            maximum_count: MAX_CAPABILITIES,
        });
    }
    if let Some(length) = greeting
        .capabilities
        .iter()
        .map(|cap| u32::try_from(cap.len()).unwrap_or(u32::MAX))
        .find(|length| !(1..=MAX_CAPABILITY_BYTES).contains(length))
    {
        return Err(PausedCheck::QmpGreetingCapabilityBytes {
            measured_bytes: length,
            minimum_bytes: 1,
            maximum_bytes: MAX_CAPABILITY_BYTES,
        });
    }
    Ok(())
}

/// Protocol engine. Native callers supply the owned ends of the private
/// transport bound to the same held child.
pub struct Qmp<R, W> {
    stream: Option<Stream<R, W>>,
    started: bool,
    installer: Option<Events>,
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    guarded: Option<guarded_stdin::GuardedStdin>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl<R, W> Qmp<R, W> {
    /// Drops the underlying QMP stream so no further commands can be sent.
    pub(in crate::vm) fn close_stream(&mut self) {
        self.stream = None;
    }

    #[cfg(test)]
    pub(in crate::vm) fn is_stream_closed(&self) -> bool {
        self.stream.is_none()
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Qmp<R, W> {
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) fn for_fixture_test(reader: R, writer: W) -> Self {
        Self {
            stream: Some(Stream {
                reader: BufReader::new(reader),
                writer,
                next_id: 1,
                pending: Vec::new(),
            }),
            started: true,
            installer: None,
            guarded: None,
        }
    }

    pub(super) async fn screendump(&mut self, filename: &str) -> Result<(), ChannelError> {
        if self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        let result = bounded(
            &Shutdown::default(),
            Instant::now() + Duration::from_secs(2),
            async {
                empty(
                    &stream
                        .command(Command::Screendump(filename), &mut Events::default())
                        .await?,
                )
            },
        )
        .await;
        if result.is_ok() || result == Err(ChannelError::Remote) {
            self.stream = Some(stream);
        }
        result
    }

    /// Complete the initial QMP greeting and capability negotiation.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] if the handshake times out, is cancelled, fails I/O, or receives an invalid greeting/reply.
    pub async fn handshake(reader: R, writer: W, cancel: &Shutdown) -> Result<Self, ChannelError> {
        Self::handshake_for(
            reader,
            writer,
            cancel,
            HandshakeMode::Ordinary,
            || {},
            |_| {},
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn handshake_prelaunch(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        cutoff: Instant,
    ) -> Result<Self, ChannelError> {
        Self::handshake_for(
            reader,
            writer,
            cancel,
            HandshakeMode::Prelaunch(cutoff),
            || {},
            |_| {},
        )
        .await
    }

    /// Complete the initial QMP handshake bound to an installer `stage`.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] if the handshake times out, is cancelled, fails I/O, or receives an invalid greeting/reply.
    pub async fn installer_handshake(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        stage: InstallerStage,
    ) -> Result<Self, ChannelError> {
        Self::handshake_for(
            reader,
            writer,
            cancel,
            HandshakeMode::Installer(stage),
            || {},
            |_| {},
        )
        .await
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) async fn handshake_diagnosed(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        on_capabilities: impl FnOnce(),
        report: impl FnMut(PausedCheck),
    ) -> Result<Self, ChannelError> {
        Self::handshake_for(
            reader,
            writer,
            cancel,
            HandshakeMode::Ordinary,
            on_capabilities,
            report,
        )
        .await
    }

    /// Negotiate QMP using the version of the enrolled Linux distribution.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] for cancellation, timeout, I/O or protocol refusal.
    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    pub async fn handshake_with_distribution(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        distribution: EnrolledLinuxDistribution,
    ) -> Result<Self, ChannelError> {
        Self::handshake_for_version(
            reader,
            writer,
            cancel,
            HandshakeMode::Ordinary,
            distribution.pin().qmp_version,
            || {},
            |_| {},
        )
        .await
    }

    /// Negotiate QMP for an enrolled Linux distribution before the prelaunch cutoff.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] for cancellation, timeout, I/O or protocol refusal.
    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    pub async fn handshake_prelaunch_with_distribution(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        cutoff: Instant,
        distribution: EnrolledLinuxDistribution,
    ) -> Result<Self, ChannelError> {
        Self::handshake_for_version(
            reader,
            writer,
            cancel,
            HandshakeMode::Prelaunch(cutoff),
            distribution.pin().qmp_version,
            || {},
            |_| {},
        )
        .await
    }

    /// Negotiate QMP for an enrolled Linux distribution within an installer stage.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] for cancellation, timeout, I/O or protocol refusal.
    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    pub async fn installer_handshake_with_distribution(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        stage: InstallerStage,
        distribution: EnrolledLinuxDistribution,
    ) -> Result<Self, ChannelError> {
        Self::handshake_for_version(
            reader,
            writer,
            cancel,
            HandshakeMode::Installer(stage),
            distribution.pin().qmp_version,
            || {},
            |_| {},
        )
        .await
    }

    async fn handshake_for(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        mode: HandshakeMode,
        on_capabilities: impl FnOnce(),
        report: impl FnMut(PausedCheck),
    ) -> Result<Self, ChannelError> {
        Self::handshake_for_version(
            reader,
            writer,
            cancel,
            mode,
            DEFAULT_QMP_VERSION,
            on_capabilities,
            report,
        )
        .await
    }

    async fn handshake_for_version(
        reader: R,
        writer: W,
        cancel: &Shutdown,
        mode: HandshakeMode,
        required: [u16; 3],
        on_capabilities: impl FnOnce(),
        mut report: impl FnMut(PausedCheck),
    ) -> Result<Self, ChannelError> {
        let (stage, prelaunch_cutoff): (_, Option<Instant>) = match mode {
            HandshakeMode::Ordinary => (None, None),
            HandshakeMode::Installer(stage) => (Some(stage), None),
            #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
            HandshakeMode::Prelaunch(cutoff) => (None, Some(cutoff)),
        };
        let mut stream = Stream {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            pending: Vec::new(),
        };
        let mut events = Events {
            prelaunch_only: prelaunch_cutoff.is_some(),
            installer: stage.map(|stage| InstallerEvents {
                stage,
                progress: None,
                stop_by: None,
                resets: 0,
                active: false,
            }),
            ..Events::default()
        };
        let setup = setup_deadline(stage);
        let deadline = prelaunch_cutoff.map_or(setup, |stop| stop.min(setup));
        if prelaunch_cutoff.is_some() {
            check_observation_cutoff(cancel, deadline)?;
        }
        bounded(cancel, deadline, async {
            let Greeting { qmp: greeting } = stream.record().await.inspect_err(|error| {
                report(PausedCheck::QmpChannel {
                    step: PausedQmpStep::Greeting,
                    error: *error,
                });
            })?;
            if let Err(failure) = verify_greeting(greeting, required) {
                report(failure);
                return Err(ChannelError::Invalid);
            }
            if prelaunch_cutoff.is_some() {
                check_observation_cutoff(cancel, deadline)?;
            }
            on_capabilities();
            stream
                .command(Command::Capabilities, &mut events)
                .await
                .and_then(|value| empty(&value))
                .inspect_err(|error| {
                    report(PausedCheck::QmpChannel {
                        step: PausedQmpStep::Capabilities,
                        error: *error,
                    });
                })
        })
        .await?;
        Ok(Self {
            stream: Some(stream),
            started: false,
            installer: stage.map(|_| events),
            #[cfg(any(test, all(windows, target_arch = "x86_64")))]
            guarded: None,
        })
    }

    /// Query the QEMU run status over QMP.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] if the channel is closed, times out, is cancelled, or returns an invalid status payload.
    pub async fn status(&mut self, cancel: &Shutdown) -> Result<RunStatus, ChannelError> {
        if self.started && self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }
        let mut events = self.installer.take().unwrap_or_default();
        let deadline = setup_deadline(events.installer.as_ref().map(|installer| installer.stage));
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        let status = bounded(cancel, deadline, async {
            let result = stream.command(Command::Status, &mut events).await?;
            let status: Status =
                serde_json::from_value(result).map_err(|_| ChannelError::Invalid)?;
            if status.running != (status.state == RunStatus::Running) {
                return Err(ChannelError::Invalid);
            }
            Ok(status.state)
        })
        .await?;
        self.installer = events.installer.is_some().then_some(events);
        self.stream = Some(stream);
        Ok(status)
    }

    /// Checks which accelerator the held paused QEMU child actually initialized.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) async fn verify_whpx(&mut self, cancel: &Shutdown) -> Result<(), ChannelError> {
        self.verify_whpx_diagnosed(cancel, |_| {}).await
    }

    /// As `verify_whpx`, reporting the specific accelerator refusal. The query
    /// keeps the setup deadline and cancellation, and a refusal consumes the
    /// stream.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) async fn verify_whpx_diagnosed(
        &mut self,
        cancel: &Shutdown,
        report: impl FnOnce(PausedCheck),
    ) -> Result<(), ChannelError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Accelerators {
            enabled: String,
            present: Vec<String>,
        }
        const MAX_ACCELERATORS: u32 = 8;

        let mut events = self.installer.take().unwrap_or_default();
        let deadline = setup_deadline(events.installer.as_ref().map(|installer| installer.stage));
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        let response = bounded(cancel, deadline, async {
            stream.command(Command::Accelerators, &mut events).await
        })
        .await?;
        let actual: Accelerators =
            serde_json::from_value(response).map_err(|_| ChannelError::Invalid)?;
        let present_count = u32::try_from(actual.present.len()).unwrap_or(u32::MAX);
        let whpx_count = u32::try_from(
            actual
                .present
                .iter()
                .filter(|name| name.as_str() == "whpx")
                .count(),
        )
        .unwrap_or(u32::MAX);
        let failure = if actual.enabled != "whpx" {
            PausedCheck::WhpxNotEnabled
        } else if present_count > MAX_ACCELERATORS {
            PausedCheck::WhpxAcceleratorCount {
                measured_count: present_count,
                maximum_count: MAX_ACCELERATORS,
            }
        } else if whpx_count != 1 {
            PausedCheck::WhpxPresenceCount {
                measured_count: whpx_count,
                required_count: 1,
            }
        } else if actual.present.iter().any(|name| {
            !matches!(
                name.as_str(),
                "hvf" | "kvm" | "mshv" | "nvmm" | "qtest" | "tcg" | "whpx" | "xen"
            )
        }) {
            PausedCheck::WhpxUnknownAccelerator
        } else {
            self.installer = events.installer.is_some().then_some(events);
            self.stream = Some(stream);
            return Ok(());
        };
        report(failure);
        Err(ChannelError::Unexpected)
    }

    /// Observe active KVM on an owned QEMU child held at prelaunch. Both
    /// read-only queries share the earlier of the caller's cutoff and the
    /// QMP setup deadline.
    ///
    /// This is a protocol observation. The adapter must enforce the pause
    /// continuously through termination, including after the last reply.
    ///
    /// # Errors
    ///
    /// Refuses invalid replies, any state other than KVM at prelaunch, and
    /// channel errors. A failed observation consumes the stream.
    #[cfg(any(test, target_os = "linux"))]
    pub async fn observe_kvm_prelaunch(
        &mut self,
        cancel: &Shutdown,
        cutoff: Instant,
    ) -> Result<(), ChannelError> {
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        if self.started || self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }

        let deadline = cutoff.min(setup_deadline(None));
        let mut events = Events {
            prelaunch_only: true,
            ..Events::default()
        };
        bounded(cancel, deadline, async {
            check_observation_cutoff(cancel, deadline)?;
            let AcceleratorInfo::Object { enabled, present } = stream
                .command_reply(Command::Accelerators, &mut events, true)
                .await?;
            if enabled != Accelerator::Kvm
                || !present.contains(&Accelerator::Kvm)
                || present.len() > 8
                || present
                    .iter()
                    .enumerate()
                    .any(|(i, name)| present[..i].contains(name))
            {
                return Err(ChannelError::Unexpected);
            }

            check_observation_cutoff(cancel, deadline)?;
            let PrelaunchStatus::Object { running, status } = stream
                .command_reply(Command::Status, &mut events, true)
                .await?;
            if running || status != RunStatus::Prelaunch {
                return Err(ChannelError::Unexpected);
            }
            check_observation_cutoff(cancel, deadline)
        })
        .await?;
        self.stream = Some(stream);
        Ok(())
    }

    /// One-time release of the `-S` hold. `revalidate` runs after the
    /// prelaunch status receipt and before `cont`; `false` sends no `cont`
    /// and closes the channel.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] if already started, revalidation refuses, the channel fails, or the transition times out.
    pub async fn release_startup_hold(
        &mut self,
        cancel: &Shutdown,
        revalidate: impl FnOnce() -> bool,
    ) -> Result<(), ChannelError> {
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        if self.started {
            return Err(ChannelError::Unexpected);
        }
        let mut events = self.installer.take().unwrap_or_default();
        let deadline = setup_deadline(events.installer.as_ref().map(|events| events.stage));
        bounded(cancel, deadline, async {
            let result = stream.command(Command::Status, &mut events).await?;
            let status: Status =
                serde_json::from_value(result).map_err(|_| ChannelError::Invalid)?;
            if status.running || status.state != RunStatus::Prelaunch || events.guest_shutdown {
                return Err(ChannelError::Unexpected);
            }
            if events.installer.is_some() && Instant::now() >= deadline {
                return Err(ChannelError::Timeout);
            }
            if !revalidate() {
                return Err(ChannelError::Refused);
            }
            if let Some(installer) = &mut events.installer {
                if Instant::now() >= deadline {
                    return Err(ChannelError::Timeout);
                }
                installer.start();
            }
            empty(&stream.command(Command::Continue, &mut events).await?)?;
            if events.installer.is_none() && events.guest_shutdown {
                return Err(ChannelError::Unexpected);
            }
            Ok(())
        })
        .await?;
        self.installer = events.installer.is_some().then_some(events);
        self.stream = Some(stream);
        self.started = true;
        Ok(())
    }

    /// Observe guest poweroff with no command and keep the owned stream
    /// open until the caller has reaped the child. STOP alone is insufficient.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] if not in an active installer stage, cancelled, timed out, or an unexpected record arrives.
    pub async fn observe_installer_shutdown(
        &mut self,
        cancel: &Shutdown,
    ) -> Result<(), ChannelError> {
        let events = self.installer.as_mut().ok_or(ChannelError::Unexpected)?;
        let stream = self.stream.as_mut().ok_or(ChannelError::Closed)?;
        if !self.started {
            return Err(ChannelError::Unexpected);
        }
        while !events.guest_shutdown {
            let installer = events.installer.as_ref().ok_or(ChannelError::Unexpected)?;
            let deadline = installer.deadline();
            if Instant::now() >= deadline {
                return Err(ChannelError::Timeout);
            }
            let Record::Event(event) = bounded(cancel, deadline, stream.record()).await? else {
                return Err(ChannelError::Unexpected);
            };
            events.observe(event)?;
        }
        if cancel.is_cancelled() {
            return Err(ChannelError::Cancelled);
        }
        let installer = events.installer.as_ref().ok_or(ChannelError::Unexpected)?;
        if Instant::now() >= installer.deadline() {
            return Err(ChannelError::Timeout);
        }
        Ok(())
    }

    /// QEMU's control-plane exit for the diskless firmware probe. Require
    /// the matching empty reply and a clean stream EOF inside one cutoff.
    /// The caller still owns all process, Job and writer release checks.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(super) async fn quit(self, cancel: &Shutdown, cutoff: Instant) -> Result<(), ChannelError> {
        if !self.started || self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }
        let mut stream = self.stream.ok_or(ChannelError::Closed)?;
        let deadline = cutoff.min(Instant::now() + INSTALLER_STOP_GRACE);
        bounded(cancel, deadline, async {
            let mut events = Events::default();
            empty(&stream.command(Command::Quit, &mut events).await?)?;
            loop {
                match stream.record().await {
                    Ok(Record::Event(event)) => events.observe(event)?,
                    Err(ChannelError::Eof)
                        if stream.pending.is_empty() && !events.guest_shutdown =>
                    {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                    Ok(_) => return Err(ChannelError::Unexpected),
                }
            }
        })
        .await
    }

    /// Checks boot uptime, poison, cancellation, and the monotonic clock
    /// (sampled last) in the same order as `write_guarded_pipe`. Equality on
    /// either clock means closed.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    fn guarded_entry_open(
        guarded: &guarded_stdin::GuardedStdin,
        cancel: &Shutdown,
        cutoff: guarded_stdin::TrialCutoff,
    ) -> Result<(), ChannelError> {
        if !guarded.uptime_open(cutoff) {
            return Err(ChannelError::Timeout);
        }
        if guarded.is_poisoned() {
            return Err(ChannelError::Io);
        }
        if cancel.is_cancelled() {
            return Err(ChannelError::Cancelled);
        }
        if !guarded.monotonic_open(cutoff) || Instant::now() >= cutoff.deadline() {
            return Err(ChannelError::Timeout);
        }
        Ok(())
    }

    /// Transitions a started non-installer QMP channel into guarded stdin mode
    /// after startup `cont` has settled. Enforces the full dual-clock
    /// `TrialCutoff` alongside poison and cancellation (checking boot uptime
    /// first, then poison, then cancellation, and the monotonic clock last).
    /// Any refusal, expiry on either clock, cancellation, or dropped future
    /// during the handoff poisons `guarded` and consumes the QMP stream.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(in crate::vm) async fn enter_guarded_mode(
        &mut self,
        guarded: guarded_stdin::GuardedStdin,
        cancel: &Shutdown,
        cutoff: guarded_stdin::TrialCutoff,
    ) -> Result<(), ChannelError> {
        if !self.started || self.installer.is_some() || self.guarded.is_some() {
            guarded.poison();
            self.stream = None;
            return Err(ChannelError::Unexpected);
        }
        let Some(stream) = self.stream.take() else {
            guarded.poison();
            return Err(ChannelError::Closed);
        };
        let deadline = cutoff.deadline();
        let result = {
            let mut abort = PoisonOnGuardedAbort::new(&guarded);
            let result = bounded(cancel, deadline, async {
                Self::guarded_entry_open(&guarded, cancel, cutoff)?;
                guarded
                    .enter_guarded_mode()
                    .await
                    .map_err(ChannelError::from)?;
                Self::guarded_entry_open(&guarded, cancel, cutoff)
            })
            .await;
            match result {
                Ok(()) => {
                    // Re-check uptime, poison, cancellation, and monotonic
                    // cutoff (last) immediately before committing guarded
                    // entry and restoring the stream.
                    let commit = Self::guarded_entry_open(&guarded, cancel, cutoff);
                    if commit.is_ok() {
                        abort.complete();
                    }
                    commit
                }
                Err(error) => Err(error),
            }
        };
        if result.is_ok() {
            self.stream = Some(stream);
            self.guarded = Some(guarded);
        }
        result
    }

    /// Consumes the channel. Success is guest evidence only, independent of
    /// process exit, Job-empty, worker joins and artifact release.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] if the channel is closed or unstarted, cancelled, timed out, or guest shutdown is not observed.
    pub async fn powerdown(self, cancel: &Shutdown) -> Result<(), ChannelError> {
        let deadline = Instant::now() + POWERDOWN;
        #[cfg(any(test, all(windows, target_arch = "x86_64")))]
        {
            self.powerdown_by(cancel, guarded_stdin::TrialCutoff::monotonic(deadline))
                .await
        }
        #[cfg(not(any(test, all(windows, target_arch = "x86_64"))))]
        {
            let mut this = self;
            let mut stream = this.stream.take().ok_or(ChannelError::Closed)?;
            if !this.started || this.installer.is_some() {
                return Err(ChannelError::Unexpected);
            }
            bounded(cancel, deadline, async {
                let mut events = Events::default();
                empty(&stream.command(Command::Powerdown, &mut events).await?)?;
                while !events.guest_shutdown {
                    match stream.record().await? {
                        Record::Event(event) => events.observe(event)?,
                        _ => return Err(ChannelError::Unexpected),
                    }
                }
                Ok(())
            })
            .await
        }
    }

    /// Consumes the channel under a caller-supplied cutoff, routing through
    /// `GuardedStdin` when guarded mode is active.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(in crate::vm) async fn powerdown_by(
        mut self,
        cancel: &Shutdown,
        cutoff: guarded_stdin::TrialCutoff,
    ) -> Result<(), ChannelError> {
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        if !self.started || self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }
        let deadline = cutoff.deadline().min(Instant::now() + POWERDOWN);
        let cutoff = cutoff.restrict_deadline(deadline);
        let guarded = self.guarded.as_ref();
        let result = bounded(cancel, cutoff.deadline(), async {
            let mut events = Events::default();
            if Instant::now() >= cutoff.deadline() {
                return Err(ChannelError::Timeout);
            }
            let reply = match guarded {
                Some(guarded) => {
                    stream
                        .command_guarded(guarded, cutoff, Command::Powerdown, &mut events)
                        .await?
                }
                None => stream.command(Command::Powerdown, &mut events).await?,
            };
            empty(&reply)?;
            while !events.guest_shutdown {
                match stream.record().await? {
                    Record::Event(event) => events.observe(event)?,
                    _ => return Err(ChannelError::Unexpected),
                }
            }
            Ok(())
        })
        .await;
        if guarded.is_some_and(guarded_stdin::GuardedStdin::is_poisoned) {
            return Err(ChannelError::Io);
        }
        result
    }
}

fn setup_deadline(stage: Option<InstallerStage>) -> Instant {
    let deadline = Instant::now() + SETUP;
    stage.map_or(deadline, |stage| deadline.min(stage.deadline()))
}

/// Bounds the events a readiness wait may skip while watching one port.
#[derive(Default)]
pub struct PortWatch {
    skipped: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortChange {
    id: String,
    open: bool,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Qmp<R, W> {
    /// Next `VSERPORT_CHANGE` for the virtio-serial port device `port`, as
    /// `open`. Available only after the startup `cont`, while no command is
    /// outstanding, so any reply is unexpected. Events for other ports and
    /// other bounded events are skipped and counted; a malformed port event,
    /// any `SHUTDOWN`, or more than `MAX_EVENTS` skips refuses. Cancel-safe:
    /// the stream stays in place and partial records persist.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`] if the channel is closed, receives a malformed or unexpected event, or exceeds `MAX_EVENTS`.
    pub async fn port_change(
        &mut self,
        port: &str,
        watch: &mut PortWatch,
    ) -> Result<bool, ChannelError> {
        if !self.started || self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }
        let stream = self.stream.as_mut().ok_or(ChannelError::Closed)?;
        loop {
            let Record::Event(event) = stream.record().await? else {
                return Err(ChannelError::Unexpected);
            };
            event.envelope()?;
            if event.name == "VSERPORT_CHANGE" {
                let data = event.data.ok_or(ChannelError::Invalid)?;
                let change: PortChange = serde_json::from_value(Value::Object(data))
                    .map_err(|_| ChannelError::Invalid)?;
                if change.id.is_empty() || change.id.len() > 128 {
                    return Err(ChannelError::Invalid);
                }
                if change.id == port {
                    return Ok(change.open);
                }
            } else if event.name == "SHUTDOWN" {
                event.guest_shutdown()?;
                return Err(ChannelError::Unexpected);
            } else {
                event.guest_shutdown()?;
            }
            if watch.skipped == MAX_EVENTS {
                return Err(ChannelError::Oversize);
            }
            watch.skipped += 1;
        }
    }
}

fn empty(value: &Value) -> Result<(), ChannelError> {
    if value.as_object().is_some_and(serde_json::Map::is_empty) {
        Ok(())
    } else {
        Err(ChannelError::Invalid)
    }
}

// QEMU v11.1.3 qapi/accelerator.json. The named untagged variant requires
// a JSON object and preserves duplicate-field errors during typed decoding.
#[cfg(any(test, target_os = "linux"))]
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum AcceleratorInfo {
    Object {
        enabled: Accelerator,
        present: Vec<Accelerator>,
    },
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Accelerator {
    Hvf,
    Kvm,
    Mshv,
    Nvmm,
    Qtest,
    Tcg,
    Whpx,
    Xen,
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum PrelaunchStatus {
    Object { running: bool, status: RunStatus },
}

pub(super) fn check_observation_cutoff(
    cancel: &Shutdown,
    deadline: Instant,
) -> Result<(), ChannelError> {
    if cancel.is_cancelled() {
        return Err(ChannelError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(ChannelError::Timeout);
    }
    Ok(())
}

#[cfg(test)]
mod kvm_tests;
#[cfg(test)]
mod version_pin_tests;

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod accelerator_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn installer_status_preserves_the_stage_for_dispatch() {
        use crate::vm::runtime::{InstallerBudget, InstallerPhase, InstallerRecipe};

        let (host, simulated) = tokio::io::duplex(1024);
        let (reader, writer) = tokio::io::split(host);
        let stage = InstallerBudget::start(InstallerRecipe::Ubuntu)
            .stage(InstallerPhase::UbuntuInstall, Duration::from_secs(5))
            .unwrap();
        let mut qmp = Qmp {
            stream: Some(Stream {
                reader: BufReader::new(reader),
                writer,
                next_id: 1,
                pending: Vec::new(),
            }),
            started: false,
            installer: Some(Events {
                installer: Some(InstallerEvents {
                    stage,
                    progress: None,
                    stop_by: None,
                    resets: 0,
                    active: false,
                }),
                ..Events::default()
            }),
            guarded: None,
        };
        let cancel = Shutdown::default();
        tokio::join!(
            async {
                let mut peer = BufReader::new(simulated);
                for (name, id, reply) in [
                    (
                        "query-status",
                        1,
                        r#"{"running":false,"status":"prelaunch"}"#,
                    ),
                    (
                        "query-status",
                        2,
                        r#"{"running":false,"status":"prelaunch"}"#,
                    ),
                    ("cont", 3, "{}"),
                ] {
                    let mut command = String::new();
                    peer.read_line(&mut command).await.unwrap();
                    assert_eq!(
                        command,
                        format!("{{\"execute\":\"{name}\",\"id\":{id}}}\r\n")
                    );
                    peer.get_mut()
                        .write_all(format!("{{\"return\":{reply},\"id\":{id}}}\r\n").as_bytes())
                        .await
                        .unwrap();
                }
            },
            async {
                assert_eq!(qmp.status(&cancel).await, Ok(RunStatus::Prelaunch));
                assert_eq!(qmp.release_startup_hold(&cancel, || true).await, Ok(()));
                assert!(
                    qmp.installer
                        .as_ref()
                        .unwrap()
                        .installer
                        .as_ref()
                        .unwrap()
                        .active
                );
            },
        );
    }

    #[tokio::test(start_paused = true)]
    async fn silent_accelerator_respects_setup_deadline_and_cancellation() {
        for interrupt in [false, true] {
            let (host, simulated) = tokio::io::duplex(1024);
            let (reader, writer) = tokio::io::split(host);
            let mut qmp = Qmp {
                stream: Some(Stream {
                    reader: BufReader::new(reader),
                    writer,
                    next_id: 1,
                    pending: Vec::new(),
                }),
                started: false,
                installer: None,
                guarded: None,
            };
            let cancel = Shutdown::default();
            let mut peer = BufReader::new(simulated);
            let ((), result) = tokio::join!(
                async {
                    let mut command = String::new();
                    peer.read_line(&mut command).await.unwrap();
                    assert!(command.contains("query-accelerators"));
                    if interrupt {
                        cancel.cancel();
                    }
                },
                tokio::time::timeout(SETUP * 2, qmp.verify_whpx(&cancel))
            );
            assert_eq!(
                result.unwrap(),
                Err(if interrupt {
                    ChannelError::Cancelled
                } else {
                    ChannelError::Timeout
                })
            );
            assert!(qmp.stream.is_none());
        }
    }

    #[tokio::test]
    async fn paused_trial_requires_typed_whpx_selection() {
        for (response, accepted) in [
            (r#"{"enabled":"whpx","present":["whpx","tcg"]}"#, true),
            (r#"{"enabled":"tcg","present":["whpx","tcg"]}"#, false),
            (r#"{"enabled":"whpx","present":["tcg"]}"#, false),
            (r#"{"enabled":"whpx","present":["whpx","whpx"]}"#, false),
            (
                r#"{"enabled":"whpx","present":["whpx"],"extra":true}"#,
                false,
            ),
        ] {
            let (host, simulated) = tokio::io::duplex(1024);
            let (reader, writer) = tokio::io::split(host);
            let mut qmp = Qmp {
                stream: Some(Stream {
                    reader: BufReader::new(reader),
                    writer,
                    next_id: 1,
                    pending: Vec::new(),
                }),
                started: false,
                installer: None,
                guarded: None,
            };
            let cancel = Shutdown::default();
            let ((), result) = tokio::join!(
                async {
                    let mut peer = BufReader::new(simulated);
                    let mut command = String::new();
                    peer.read_line(&mut command).await.unwrap();
                    assert_eq!(command, "{\"execute\":\"query-accelerators\",\"id\":1}\r\n");
                    peer.get_mut()
                        .write_all(format!("{{\"return\":{response},\"id\":1}}\r\n").as_bytes())
                        .await
                        .unwrap();
                },
                qmp.verify_whpx(&cancel)
            );
            assert_eq!(result.is_ok(), accepted, "{response}");
        }
    }
}

#[cfg(test)]
mod quit_tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    #[tokio::test]
    async fn quit_requires_correlated_reply_and_bounded_clean_eof() {
        let empty_reply = b"{\"return\":{},\"id\":1}\r\n".as_slice();
        for (reply, close, expected) in [
            (empty_reply, true, Ok(())),
            (b"".as_slice(), true, Err(ChannelError::Eof)),
            (
                b"{\"return\":{},\"id\":2}\r\n".as_slice(),
                true,
                Err(ChannelError::Unexpected),
            ),
            (
                b"{\"return\":{},\"id\":1}\r\n{".as_slice(),
                true,
                Err(ChannelError::Eof),
            ),
            (empty_reply, false, Err(ChannelError::Timeout)),
        ] {
            let (host, simulated) = tokio::io::duplex(1024);
            let (reader, writer) = tokio::io::split(host);
            let qmp = Qmp {
                stream: Some(Stream {
                    reader: BufReader::new(reader),
                    writer,
                    next_id: 1,
                    pending: Vec::new(),
                }),
                started: true,
                installer: None,
                guarded: None,
            };
            let cancel = Shutdown::default();
            let deadline = Instant::now() + Duration::from_millis(250);
            let ((), result) = tokio::join!(
                async {
                    let mut peer = BufReader::new(simulated);
                    let mut command = String::new();
                    peer.read_line(&mut command).await.unwrap();
                    assert_eq!(command, "{\"execute\":\"quit\",\"id\":1}\r\n");
                    peer.get_mut().write_all(reply).await.unwrap();
                    if !close {
                        tokio::time::sleep_until(deadline).await;
                        // Keep the peer alive past the deadline.
                        tokio::task::yield_now().await;
                    }
                },
                qmp.quit(&cancel, deadline),
            );
            assert_eq!(result, expected);
        }
    }
}

/// Latch poison if a guarded operation is dropped or leaves incomplete evidence.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
struct PoisonOnGuardedAbort<'a> {
    stdin: &'a guarded_stdin::GuardedStdin,
    complete: bool,
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
impl<'a> PoisonOnGuardedAbort<'a> {
    fn new(stdin: &'a guarded_stdin::GuardedStdin) -> Self {
        Self {
            stdin,
            complete: false,
        }
    }

    fn complete(&mut self) {
        self.complete = true;
    }
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
impl Drop for PoisonOnGuardedAbort<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.stdin.poison();
        }
    }
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod fixture_shutdown;

#[cfg(test)]
mod fixture_shutdown_tests;
