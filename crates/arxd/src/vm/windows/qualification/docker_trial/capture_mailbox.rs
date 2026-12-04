//! One local, owner-private mailbox for a separately operated capture signer.
use super::{
    Capture, CaptureRequest, Duration, Hash, LocalPath, MAX_TRIAL_MS, NativeRefusal, Node, PSID,
    PathPin, Serialize, Shutdown, Write, boot, digest, file_identity, fixture_schedule, inventory,
    open_relative, read_bounded, require_held_private, sink, witness,
};
use std::ops::Range;

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;
const ARM_WAIT: Duration = Duration::from_mins(2);
const CAPTURE_WAIT: Duration = Duration::from_mins(15);
const POLL: Duration = Duration::from_millis(50);

pub(in crate::vm::windows::qualification) struct Mailbox {
    root: PathPin,
    cancel: Shutdown,
    origin_ms: u64,
    armed: Option<Hash>,
}

impl Mailbox {
    pub(in crate::vm::windows::qualification) fn open(
        path: &LocalPath,
        owner: PSID,
        forbidden: &[&LocalPath],
        origin_ms: u64,
        cancel: Shutdown,
    ) -> Result<Self, NativeRefusal> {
        if path.is_drive_root() || forbidden.iter().any(|root| path.overlaps(root)) {
            return Err(NETWORK);
        }
        let root = PathPin::open(path, true, true).map_err(|_| NETWORK)?;
        if !sink::held_private(&root.leaf, owner) || !sink::empty(&root.leaf)? {
            return Err(NETWORK);
        }
        Ok(Self {
            root,
            cancel,
            origin_ms,
            armed: None,
        })
    }

    fn require_current(&self) -> Result<(), NativeRefusal> {
        if self.cancel.is_cancelled() {
            return Err(NETWORK);
        }
        inventory::binding(&self.root).map_err(|_| NETWORK)?;
        require_held_private(&self.root.leaf).map_err(|_| NETWORK)
    }

    fn write(&self, staging: &str, name: &str, bytes: &[u8]) -> Result<(), NativeRefusal> {
        self.require_current()?;
        let mut file = sink::create_hidden(&self.root.leaf, staging).map_err(|_| NETWORK)?;
        file.write_all(bytes).map_err(|_| NETWORK)?;
        file.sync_all().map_err(|_| NETWORK)?;
        self.require_current()?;
        sink::rename_within(&file, &self.root.leaf, name).map_err(|_| NETWORK)
    }

    fn reply(
        &self,
        name: &str,
        max: u64,
        cutoff_ms: u64,
        wait: Duration,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        let local_cutoff = boot::uptime()
            .saturating_add(u64::try_from(wait.as_millis()).expect("wait fits in u64"));
        let cutoff = local_cutoff.min(self.origin_ms.saturating_add(cutoff_ms));
        let mut next_sample = 0;
        loop {
            self.require_current()?;
            if boot::uptime() >= next_sample {
                current()?;
                next_sample = boot::uptime().saturating_add(1000);
            }
            if boot::uptime() >= cutoff {
                return Err(NETWORK);
            }
            match open_relative(&self.root.leaf, name, Node::File, false, false) {
                Ok(file) => {
                    let (identity, _) = file_identity(&file, false).map_err(|_| NETWORK)?;
                    if identity.volume != self.root.identity.volume {
                        return Err(NETWORK);
                    }
                    require_held_private(&file).map_err(|_| NETWORK)?;
                    let bytes = read_bounded(&file, max).map_err(|_| NETWORK)?;
                    self.require_current()?;
                    if boot::uptime() >= cutoff {
                        return Err(NETWORK);
                    }
                    current()?;
                    if boot::uptime() >= cutoff {
                        return Err(NETWORK);
                    }
                    return Ok(bytes);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::thread::sleep(POLL);
                }
                Err(_) => return Err(NETWORK),
            }
        }
    }

    fn publish_started(
        &mut self,
        request: &CaptureRequest<'_>,
        window: Range<u64>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        #[derive(Serialize)]
        struct Started {
            request_sha256: Hash,
            origin_uptime_ms: u64,
            window_start_ms: u64,
            cutoff_ms: u64,
        }
        let encoded = serde_json::to_vec(request).map_err(|_| NETWORK)?;
        let challenge = digest(&encoded);
        if self.armed.take() != Some(challenge)
            || window.start < request.issued_ms
            || window.end != request.cutoff_ms
            || window.start >= window.end
        {
            return Err(NETWORK);
        }
        let started = serde_json::to_vec(&Started {
            request_sha256: challenge,
            origin_uptime_ms: self.origin_ms,
            window_start_ms: window.start,
            cutoff_ms: window.end,
        })
        .map_err(|_| NETWORK)?;
        self.write(".started.tmp", "started.json", &started)?;
        Ok(started)
    }
}

impl Capture for Mailbox {
    fn arm(
        &mut self,
        request: &CaptureRequest<'_>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        let encoded = serde_json::to_vec(request).map_err(|_| NETWORK)?;
        if self.armed.is_some()
            || request.origin_port == 0
            || request.issued_ms >= request.cutoff_ms
            || request.cutoff_ms > MAX_TRIAL_MS
            || !sink::empty(&self.root.leaf)?
        {
            return Err(NETWORK);
        }
        self.write(".request.tmp", "request.json", &encoded)?;
        let reply = self.reply("armed.sig", 64, request.cutoff_ms, ARM_WAIT, current)?;
        self.armed = Some(digest(&encoded));
        Ok(reply)
    }

    fn fixture(
        &mut self,
        request: &CaptureRequest<'_>,
        window: Range<u64>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        self.publish_started(request, window.clone())?;
        self.reply(
            "capture.bin",
            (64 + witness::MAX_CAPTURE_BYTES) as u64,
            window.end,
            CAPTURE_WAIT,
            current,
        )
    }

    fn start_live_fixture(
        &mut self,
        request: &CaptureRequest<'_>,
        window: Range<u64>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        self.publish_started(request, window)
    }

    fn live_step(
        &mut self,
        step: u16,
        window: Range<u64>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        self.live_reply(
            &format!("step-{step:03}.bin"),
            fixture_schedule::STEP_MAX,
            window,
            current,
        )
    }

    fn live_attempt(&mut self, row: u8, record: &[u8]) -> Result<(), NativeRefusal> {
        if record.len() > 4096 {
            return Err(NETWORK);
        }
        self.write(
            &format!(".attempt-{row:03}.tmp"),
            &format!("attempt-{row:03}.json"),
            record,
        )
    }

    fn live_lease_ready(&mut self, record: &[u8]) -> Result<(), NativeRefusal> {
        if record.len() > 4096 {
            return Err(NETWORK);
        }
        self.write(".lease-ready.tmp", "lease-ready.json", record)
    }

    fn live_refusals(&mut self, raw: &[u8]) -> Result<(), NativeRefusal> {
        if !(1..=65_536).contains(&raw.len()) {
            return Err(NETWORK);
        }
        self.write(".refusals.tmp", "refusals.json", raw)
    }

    fn live_report(
        &mut self,
        window: Range<u64>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        self.live_reply(
            "capture.bin",
            (64 + witness::MAX_CAPTURE_BYTES) as u64,
            window,
            current,
        )
    }

    fn live_composite(
        &mut self,
        row: u8,
        window: Range<u64>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        self.live_reply(&format!("row-{row:03}.json"), 4096, window, current)
    }
}

impl Mailbox {
    fn live_reply(
        &self,
        name: &str,
        max: u64,
        window: Range<u64>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        let end = window.end.min(
            window
                .start
                .saturating_add(u64::try_from(CAPTURE_WAIT.as_millis()).unwrap_or(u64::MAX)),
        );
        self.reply(name, max, end, CAPTURE_WAIT, current)
    }
}
