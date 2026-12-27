//! One bounded JSON message in each direction, each ended by a TLS close.
use anyhow::{Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) const REQUEST_MAX: usize = 64 * 1024;
pub(super) const REPLY_MAX: usize = 1024 * 1024;

pub(super) async fn send(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
    limit: usize,
) -> Result<()> {
    let payload = serde_json::to_vec(value)?;
    ensure!((1..=limit).contains(&payload.len()), "message size");
    stream.write_u32(u32::try_from(payload.len())?).await?;
    stream.write_all(&payload).await?;
    // The receiver requires this close, so a cut or second message is refused.
    stream.shutdown().await?;
    Ok(())
}

pub(super) async fn receive<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> Result<T> {
    let size = usize::try_from(stream.read_u32().await?)?;
    ensure!((1..=limit).contains(&size), "message size");
    let mut payload = vec![0; size];
    stream.read_exact(&mut payload).await?;
    ensure!(stream.read(&mut [0]).await? == 0, "trailing message bytes");
    crate::local::check_json(&payload)?;
    Ok(serde_json::from_slice(&payload)?)
}
