//! Shutdown-only resume on the fixture channel that already entered guarded mode.
use super::{
    ChannelError, Command, Events, POWERDOWN, PoisonOnGuardedAbort, Qmp, Record, RunStatus, Status,
    bounded, empty, guarded_stdin::TrialCutoff,
};
use crate::service::Shutdown;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Qmp<R, W> {
    /// Consume the held channel. The only permitted writes are a paused-state
    /// query, one resume, and powerdown. A lost reply, cancelled future or late
    /// completion poisons the same worker that owns the guard after startup.
    pub(in crate::vm) async fn resume_for_fixture_shutdown(
        mut self,
        cancel: &Shutdown,
        trial: TrialCutoff,
    ) -> Result<(), ChannelError> {
        let guarded = self.guarded.take().ok_or(ChannelError::Unexpected)?;
        let mut abort = PoisonOnGuardedAbort::new(&guarded);
        let mut stream = self.stream.take().ok_or(ChannelError::Closed)?;
        if !self.started || self.installer.is_some() {
            return Err(ChannelError::Unexpected);
        }
        let cutoff = trial.restrict_deadline(Instant::now() + POWERDOWN);
        let check = || Self::guarded_entry_open(&guarded, cancel, cutoff);
        let mut events = Events::default();
        bounded(cancel, cutoff.deadline(), async {
            check()?;
            let reply = stream
                .command_guarded(&guarded, cutoff, Command::Status, &mut events)
                .await?;
            check()?;
            let status: Status =
                serde_json::from_value(reply).map_err(|_| ChannelError::Invalid)?;
            if status.running || status.status != RunStatus::Paused || events.guest_shutdown {
                return Err(ChannelError::Unexpected);
            }
            for command in [Command::Continue, Command::Powerdown] {
                check()?;
                let reply = stream
                    .command_guarded(&guarded, cutoff, command, &mut events)
                    .await?;
                check()?;
                empty(reply)?;
            }
            while !events.guest_shutdown {
                let record = stream.record().await?;
                check()?;
                match record {
                    Record::Event(event) => events.observe(event)?,
                    _ => return Err(ChannelError::Unexpected),
                }
            }
            Ok(())
        })
        .await?;
        check()?;
        abort.complete();
        Ok(())
    }
}
