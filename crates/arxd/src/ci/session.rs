//! A small MCP client over the authenticated local bridge, inside this process.
//! Every wait and every line is bounded, and one call runs at a time.
use crate::local::{AUTH_TIMEOUT, ClientConfig, FRAME_LIMIT, RESPONSE_LIMIT, bridge_with};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};

/// Opens the byte stream to the daemon that one client file names. `None` when
/// that file is refused. Tests supply their own.
pub(super) type Connect = Arc<dyn Fn(&Path) -> Option<DuplexStream> + Send + Sync>;

/// Connect, authenticate and initialize, each within the bridge's own limit.
const OPEN_BUDGET: Duration = AUTH_TIMEOUT.saturating_mul(3);
/// A reply and its newline.
const LINE_LIMIT: u64 = RESPONSE_LIMIT as u64 + 1;
/// Notifications that may come before a reply.
const MAX_SKIPPED: usize = 64;

/// The installed client files: file privacy, credential and kernel peer
/// identity are checked exactly as for `arxd mcp-stdio`.
pub(super) fn installed_clients() -> Connect {
    Arc::new(|path: &Path| {
        let config = ClientConfig::load(path).ok()?;
        let (near, far) = tokio::io::duplex(RESPONSE_LIMIT);
        let (input, output) = tokio::io::split(far);
        // It ends when `near` is dropped, and `near` reads EOF when it fails.
        tokio::spawn(bridge_with(config, input, output));
        Some(near)
    })
}

/// Why a call has no value.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CallError {
    /// The request never left this process.
    Unsent,
    /// The daemon answered with a protocol error. `outcome` is the audited one,
    /// when the daemon gives it.
    Answered {
        code: i64,
        message: String,
        outcome: Option<String>,
    },
    /// The tool itself answered with an error.
    Tool(String),
    /// An answer that is not one of the shapes above.
    Malformed,
    /// The request may have arrived, and its answer did not.
    Lost,
}

pub(super) struct Session {
    stream: BufReader<DuplexStream>,
    next_id: u64,
    /// Set while a call is under way, and for good when it is cut short: a late
    /// answer must never be read as the answer to another call.
    broken: bool,
}

impl Session {
    pub(super) async fn open(connect: &Connect, client: &Path) -> Option<Self> {
        let mut session = Self {
            stream: BufReader::new(connect(client)?),
            next_id: 1,
            broken: false,
        };
        tokio::time::timeout(OPEN_BUDGET, session.initialize())
            .await
            .ok()??;
        Some(session)
    }

    pub(super) fn usable(&self) -> bool {
        !self.broken
    }

    async fn initialize(&mut self) -> Option<()> {
        let hello = json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "arxd-ci", "version": env!("CARGO_PKG_VERSION")},
        });
        self.exchange("initialize", &hello).await.ok()?;
        self.write("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .ok()
    }

    /// Call one tool once. The value is the JSON object in its text answer.
    pub(super) async fn call(
        &mut self,
        tool: &str,
        arguments: &Value,
        budget: Duration,
    ) -> Result<Value, CallError> {
        let params = json!({"name": tool, "arguments": arguments});
        let result = tokio::time::timeout(budget, self.exchange("tools/call", &params))
            .await
            .map_err(|_| CallError::Lost)??;
        let value = result["content"][0]["text"]
            .as_str()
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
            .filter(Value::is_object)
            .ok_or(CallError::Malformed)?;
        if result["isError"] == true {
            return Err(value["error"]
                .as_str()
                .map_or(CallError::Malformed, |reason| {
                    CallError::Tool(reason.to_owned())
                }));
        }
        Ok(value)
    }

    async fn exchange(&mut self, method: &str, params: &Value) -> Result<Value, CallError> {
        let id = self.next_id;
        let mut frame =
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        frame.push('\n');
        if self.broken || frame.len() > FRAME_LIMIT {
            return Err(CallError::Unsent);
        }
        self.next_id += 1;
        self.broken = true;
        self.write(&frame).await?;
        for _ in 0..MAX_SKIPPED {
            let line = self.line().await.ok_or(CallError::Lost)?;
            let mut reply: Value = serde_json::from_slice(&line).map_err(|_| CallError::Lost)?;
            if reply["id"] != id || reply.get("method").is_some() {
                continue;
            }
            self.broken = false;
            if let Some(error) = reply.get("error") {
                return Err(CallError::Answered {
                    code: error["code"].as_i64().unwrap_or_default(),
                    message: error["message"].as_str().unwrap_or_default().to_owned(),
                    outcome: error["data"]["outcome"].as_str().map(str::to_owned),
                });
            }
            return reply
                .get_mut("result")
                .map(Value::take)
                .ok_or(CallError::Malformed);
        }
        Err(CallError::Lost)
    }

    async fn write(&mut self, frame: &str) -> Result<(), CallError> {
        self.stream
            .write_all(frame.as_bytes())
            .await
            .map_err(|_| CallError::Lost)
    }

    async fn line(&mut self) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        (&mut self.stream)
            .take(LINE_LIMIT)
            .read_until(b'\n', &mut line)
            .await
            .ok()?;
        (line.pop() == Some(b'\n')).then_some(line)
    }
}
