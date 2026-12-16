//! During a create turnover the old writer is withdrawn before drain. Only the
//! custody thread's synchronous release sample may witness the pending binding.
//! Writer grants and all other threads still require the published writer.
#![forbid(unsafe_code)]

use super::super::{PublishedWriter, UNCONFIRMED, WriterBinding, WriterHealth};
use super::CreateAuthority;
use anyhow::{Result, ensure};
use std::{cell::RefCell, sync::Arc, time::Instant};

enum Witness {
    Writer(WriterHealth),
    Drained(WriterHealth),
}

struct Sample {
    writer: PublishedWriter,
    binding: WriterBinding,
    witness: Witness,
}

thread_local! {
    static SAMPLE: RefCell<Option<Sample>> = const { RefCell::new(None) };
}

struct ClearSample;

impl Drop for ClearSample {
    fn drop(&mut self) {
        SAMPLE.with(|slot| slot.take());
    }
}

impl PublishedWriter {
    pub(in super::super::super) fn observed(&self) -> Result<WriterBinding> {
        SAMPLE.with_borrow(|slot| {
            let Some(sample) = slot.as_ref().filter(|s| Arc::ptr_eq(&self.0, &s.writer.0)) else {
                return self.get();
            };
            // Check liveness inside the release sample, after any wait for its locks.
            match &sample.witness {
                Witness::Writer(peer) => peer.check()?,
                Witness::Drained(incumbent) => incumbent.check_manager()?,
            }
            ensure!(
                !self.0.fenced.load(std::sync::atomic::Ordering::Acquire),
                UNCONFIRMED
            );
            Ok(sample.binding)
        })
    }
}

pub(in super::super) struct Turnover<'a> {
    writer: &'a PublishedWriter,
    pub(in super::super) prior: WriterBinding,
    incumbent: WriterHealth,
    authority: &'a CreateAuthority,
}

impl<'a> Turnover<'a> {
    pub(super) fn withdraw(
        writer: &'a PublishedWriter,
        prior: WriterBinding,
        authority: &'a CreateAuthority,
        by: Instant,
    ) -> Result<Self> {
        // The live sample reads the publication, so take its lock only afterwards.
        let _held = authority.checkpoint(None, by)?;
        let mut current = writer.0.current.lock().map_err(|_| UNCONFIRMED)?;
        ensure!(
            current
                .as_ref()
                .is_some_and(|(binding, _)| *binding == prior),
            UNCONFIRMED
        );
        let (_, incumbent) = current.take().ok_or(UNCONFIRMED)?;
        Ok(Self {
            writer,
            prior,
            incumbent,
            authority,
        })
    }

    pub(in super::super) fn sample<T>(
        &self,
        binding: WriterBinding,
        peer: Option<&WriterHealth>,
        check: impl FnOnce(&'a CreateAuthority) -> Result<T>,
    ) -> Result<T> {
        // Between confirmed drain and rendezvous only the pinned manager remains.
        // Every later edge checks the new peer and its manager together.
        let witness = match peer {
            Some(peer) => Witness::Writer(peer.clone()),
            None => Witness::Drained(self.incumbent.clone()),
        };
        ensure!(SAMPLE.with_borrow(Option::is_none), UNCONFIRMED);
        SAMPLE.set(Some(Sample {
            writer: self.writer.clone(),
            binding,
            witness,
        }));
        let _clear = ClearSample;
        check(self.authority)
    }
}
