//! Protected snapshot lifetime. The trusted custody adapter
//! supplies protection and EOF observations. Nothing here observes the OS.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Step {
    Acquire,
    InitialNames,
    Reopen,
    HeldBytes,
    FreshBytes,
    LastNames,
    LastHeld,
    LastFresh,
}

pub(in super::super) struct Sample<'a> {
    pub files: Files<'a>,
    pub protected: bool,
    pub complete: bool,
}

impl Sample<'_> {
    fn verify(&self, expected: Files<'_>) -> Checked<()> {
        if self.protected && self.complete && self.files == expected {
            Ok(())
        } else {
            Err(Stop::Custody)
        }
    }
}

pub(super) struct Snapshot<'a> {
    request: Request<'a>,
    passwd: Vec<u8>,
    group: Vec<u8>,
    ids: (u32, u32),
}

impl<'a> Snapshot<'a> {
    pub(super) fn acquire<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock>(
        request: Request<'a>,
        rt: &mut Runtime<'_, K, M, C, T>,
        until: Ns,
    ) -> Checked<Self> {
        let expected = rt.pins.view.files;
        let held = rt.custody.sample(Step::Acquire, until)?;
        held.verify(expected)?;
        let passwd = held.files.passwd.to_vec();
        let group = held.files.group.to_vec();
        let ids = with_local_rows(&passwd, &group, |rows| {
            Ok(request.prepare(rows)?.local_ids())
        })
        .map_err(Stop::Local)?;
        rt.tick(until)?;
        rt.custody
            .sample(Step::InitialNames, until)?
            .verify(expected)?;
        Ok(Self {
            request,
            passwd,
            group,
            ids,
        })
    }

    pub(super) fn local_ids(&self) -> (u32, u32) {
        self.ids
    }

    pub(super) fn finish<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock>(
        self,
        answers: Answers<'_>,
        session: &mut Session<'_, '_, K, M, C, T>,
    ) -> Checked<Agreement> {
        // Rebuild scoped rows from the same private bytes, never from a new
        // name lookup. A disagreement counts only after custody and live evidence
        // still hold, just as they must for an agreement.
        let decision = with_local_rows(&self.passwd, &self.group, |rows| {
            Ok(self.request.prepare(rows)?.compare(answers))
        })
        .map_err(Stop::Local)?
        .map_err(Stop::Compare);

        // Both rereads must match the original bytes. Recheck identities
        // and protection after the last reread, then the still-live peer.
        let expected = Files {
            passwd: &self.passwd,
            group: &self.group,
            ..session.rt.pins.view.files
        };
        for step in [
            Step::Reopen,
            Step::HeldBytes,
            Step::FreshBytes,
            Step::LastNames,
            Step::LastHeld,
            Step::LastFresh,
        ] {
            session.tick()?;
            session
                .rt
                .custody
                .sample(step, session.until)?
                .verify(expected)?;
        }
        session.check()?;
        decision
    }
}
