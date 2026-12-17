//! Two records on one authenticated sequence. No media escapes without the close receipt.
#![forbid(unsafe_code)]

use super::{
    Activation, ClaimScope, Context, Effect, Record, Reply, UNCONFIRMED, Work, WriterLink,
    effect_wire, wire,
};
use anyhow::{Result, ensure};
use std::{fs::File, time::Instant};

impl WriterLink {
    pub(in super::super) fn restart_media(
        &mut self,
        scope: ClaimScope,
        active: &Activation,
        work: Work,
        by: Instant,
    ) -> Result<[File; 2]> {
        let result = if self.request.scope == scope {
            self.transfer(active, work, by)
        } else {
            Err(UNCONFIRMED.into())
        };
        self.failed |= result.is_err();
        result
    }

    pub(in super::super) fn birth_media(
        &mut self,
        scope: ClaimScope,
        active: &Activation,
        work: Work,
        by: Instant,
    ) -> Result<[File; 3]> {
        let result = if self.request.scope == scope {
            self.transfer(active, work, by)
        } else {
            Err(UNCONFIRMED.into())
        };
        self.failed |= result.is_err();
        result
    }

    /// ADR 0101 B08-B: one read-only record on this authenticated sequence. The
    /// reply carries the 32-byte measurement and refuses any descriptor.
    pub(in super::super) fn measure_seed(
        &mut self,
        scope: ClaimScope,
        active: &Activation,
        work: Work,
        by: Instant,
    ) -> Result<[u8; 32]> {
        let result = (|| {
            ensure!(
                self.request.scope == scope
                    && matches!(work.effect, Effect::MeasureSeed { .. })
                    && work.owner.is_none(),
                UNCONFIRMED
            );
            match self.perform(*active, work, None, by)? {
                Reply::Measured { verity } if verity != [0; 32] => Ok(verity),
                _ => Err(UNCONFIRMED.into()),
            }
        })();
        self.failed |= result.is_err();
        result
    }

    fn transfer<const N: usize>(
        &mut self,
        active: &Activation,
        work: Work,
        by: Instant,
    ) -> Result<[File; N]> {
        self.check()?;
        ensure!(
            matches!(
                (&work.effect, N),
                (Effect::RestartMedia { .. }, 2) | (Effect::BirthMedia { .. }, 3)
            ),
            UNCONFIRMED
        );
        work.effect.check(*active)?;
        let context = Context {
            qualification: &self.request,
            activation: *active,
        };
        let request = Record {
            operation: work.effect.opcode(),
            sequence: self.sequence.next()?,
            deadline: effect_wire::deadline(by)?,
            body: work,
        };
        wire::send_packet(&self.socket, &context.encode(&request, false)?, by)?;
        let receive = |expected, limit| {
            let (reply, files): (Record<Reply>, _) = context.receive_bounded(
                &self.socket,
                &self.peer,
                true,
                request.sequence,
                by,
                limit,
            )?;
            ensure!(
                reply.operation == request.operation
                    && reply.deadline == request.deadline
                    && reply.body == expected,
                UNCONFIRMED
            );
            Ok::<_, anyhow::Error>(files)
        };
        let pair: [_; N] = receive(Reply::Media, N)?
            .try_into()
            .map_err(|_| UNCONFIRMED)?;
        receive(Reply::Complete, 0)?;
        self.check()?;
        Ok(pair.map(File::from))
    }
}
