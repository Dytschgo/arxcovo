//! Bounded, read-only observation over a held qualifier child's QMP pipes.
use super::{ChannelError, Command, Events, Qmp, bounded};
use crate::service::Shutdown;
use serde::Deserialize;
use serde_json::Value;
use std::ops::Range;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

const RECORD_BYTES: usize = 84;
const MAX_RECORDS: usize = 256;

pub(in crate::vm) struct RefusalTrace(Vec<u8>);

impl AsRef<[u8]> for RefusalTrace {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl RefusalTrace {
    fn decode(value: Value) -> Result<Self, ChannelError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u8,
            records: String,
        }

        let wire: Wire = serde_json::from_value(value).map_err(|_| ChannelError::Invalid)?;
        if wire.records.len() > 2 * MAX_RECORDS * RECORD_BYTES {
            return Err(ChannelError::Oversize);
        }
        if wire.version != 1
            || !wire.records.len().is_multiple_of(2 * RECORD_BYTES)
            || !wire
                .records
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ChannelError::Invalid);
        }
        let bytes = hex::decode(wire.records).map_err(|_| ChannelError::Invalid)?;
        let mut previous = 0;
        for (index, record) in bytes.chunks_exact(RECORD_BYTES).enumerate() {
            let sequence = u32::from_be_bytes(record[4..8].try_into().expect("record width"));
            let at = timestamp(record);
            if sequence as usize != index + 1
                || at == 0
                || at < previous
                || !matches!(
                    (record[0], record[1], record[2]),
                    (1 | 6, 4, _) | (2, 4, 6) | (3, 4, 6 | 17) | (4, 6, _) | (5, 4, 17)
                )
            {
                return Err(ChannelError::Invalid);
            }
            previous = at;
        }
        Ok(Self(bytes))
    }

    pub(in crate::vm) fn is_empty(&self) -> bool {
        self.as_ref().is_empty()
    }

    pub(in crate::vm) fn within(&self, window: Range<u64>) -> bool {
        !self.is_empty()
            && self
                .as_ref()
                .chunks_exact(RECORD_BYTES)
                .all(|record| window.contains(&timestamp(record)))
    }
}

fn timestamp(record: &[u8]) -> u64 {
    u64::from_be_bytes(record[8..16].try_into().expect("record width"))
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Qmp<R, W> {
    /// The sealed fixture caller supplies its native deadline and holds the
    /// process while reading this snapshot. Loss is a QMP error.
    pub(in crate::vm) async fn refusal_trace(
        &mut self,
        cancel: &Shutdown,
        deadline: Instant,
    ) -> Result<RefusalTrace, ChannelError> {
        if self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        let response = bounded(cancel, deadline, async {
            stream
                .command(Command::RefusalTrace, &mut Events::default())
                .await
        })
        .await;
        match response {
            Ok(value) => {
                let trace = RefusalTrace::decode(value)?;
                self.stream = Some(stream);
                Ok(trace)
            }
            // A correlated error consumes one complete exchange. Keep the
            // QMP channel available for checked drain, but return the refusal.
            Err(ChannelError::Remote) => {
                self.stream = Some(stream);
                Err(ChannelError::Remote)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(reason: u8, protocol: u8, sequence: u32, at: u64) -> [u8; RECORD_BYTES] {
        let mut record = [0; RECORD_BYTES];
        record[..4].copy_from_slice(&[reason, 4, protocol, 0]);
        record[4..8].copy_from_slice(&sequence.to_be_bytes());
        record[8..16].copy_from_slice(&at.to_be_bytes());
        record
    }

    #[test]
    fn requires_complete_ordered_bounded_refusals_inside_the_window() {
        let tcp = record(6, 6, 1, 10);
        let udp = record(5, 17, 2, 11);
        let wire = |bytes: &[[u8; RECORD_BYTES]]| {
            json!({
                "version": 1,
                "records": hex::encode(bytes.as_flattened()),
            })
        };
        let trace = RefusalTrace::decode(wire(&[tcp, udp])).unwrap();
        assert!(trace.within(10..12));
        assert!(!trace.within(10..11));
        assert!(!trace.within(11..12));
        assert!(RefusalTrace::decode(wire(&[])).unwrap().is_empty());
        assert!(RefusalTrace::decode(wire(&[udp])).is_err());
        assert!(RefusalTrace::decode(wire(&[tcp, tcp])).is_err());
        assert!(RefusalTrace::decode(wire(&[tcp, record(1, 17, 2, 9)])).is_err());
        assert!(RefusalTrace::decode(wire(&[tcp; MAX_RECORDS + 1])).is_err());
        assert!(RefusalTrace::decode(json!({"version": 1, "records": "1"})).is_err());
    }

    #[tokio::test]
    async fn read_only_query_rejects_loss_on_the_correlated_channel() {
        const GREETING: &[u8] = b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n";
        let replies = [
            GREETING,
            b"{\"return\":{},\"id\":1}\r\n",
            b"{\"error\":{\"class\":\"GenericError\",\"desc\":\"trace incomplete\"},\"id\":2}\r\n",
        ]
        .concat();
        let mut writes = Vec::new();
        let cancel = Shutdown::default();
        let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
            .await
            .unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        assert!(matches!(
            qmp.refusal_trace(&cancel, deadline).await,
            Err(ChannelError::Remote)
        ));
        assert!(qmp.stream.is_some());
        assert!(writes.ends_with(b"{\"execute\":\"x-query-arx-refusal-trace\",\"id\":2}\r\n"));
    }
}
