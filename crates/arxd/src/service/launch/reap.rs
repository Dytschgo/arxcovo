//! The one reap policy of a refused or abandoned launch (ADR 0101 D2-2 C2).
//!
//! A refusal kills the held subtree, then requires a **terminal** wait receipt for the
//! birth child within one bounded window, then a bounded proof that the subtree drained.
//! `Pending` past the window, a lost wait custody and an unknown status are errors, never
//! success. An uncertain spawn whose pidfd is absent can never yield a receipt: its outcome
//! stays unresolved and the reap is an error even when the subtree drains, so the caller
//! keeps the failure instead of reporting a clean refusal.
#![forbid(unsafe_code)]

use anyhow::{Result, bail};

/// One wait observation of the birth child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Exit {
    /// No status yet.
    Pending,
    /// A terminal receipt: exited, killed or dumped.
    Terminal,
    /// Another waiter consumed the status, or the child is not ours.
    Lost,
    /// A status that is not a terminal receipt.
    Unknown,
}

/// The kernel steps of one reap, replaceable by tests.
pub(crate) trait Reaper {
    /// Kills the held subtree.
    fn kill(&mut self) -> Result<()>;
    /// One non-blocking wait on the birth child's pidfd; `None` when there is no pidfd.
    fn wait(&mut self) -> Result<Option<Exit>>;
    /// The held subtree has no process left.
    fn drained(&mut self) -> Result<bool>;
    /// A monotonic clock in milliseconds.
    fn now_ms(&mut self) -> u64;
    /// Waits a short while between observations.
    fn pause(&mut self);
}

/// Kills, requires a terminal receipt and a drained subtree within `window_ms`.
///
/// # Errors
///
/// A failed kill, wait or drain observation; no terminal receipt or no drain within the
/// window; a lost or unknown status; or an absent pidfd (an unresolved outcome).
pub(crate) fn reap(r: &mut impl Reaper, window_ms: u64) -> Result<()> {
    r.kill()?;
    let until = r.now_ms().saturating_add(window_ms);
    let receipt = loop {
        match r.wait()? {
            None => break false,
            Some(Exit::Terminal) => break true,
            Some(Exit::Lost) => bail!("birth child wait custody lost"),
            Some(Exit::Unknown) => bail!("birth child status unknown"),
            Some(Exit::Pending) if r.now_ms() < until => r.pause(),
            Some(Exit::Pending) => bail!("birth child not reaped"),
        }
    };
    loop {
        if r.drained()? {
            break;
        }
        if r.now_ms() >= until {
            bail!("actor subtree not drained");
        }
        r.pause();
    }
    if !receipt {
        bail!("uncertain spawn without a pidfd: outcome unresolved");
    }
    Ok(())
}

/// Every failure of `steps`, joined into one error; each step has already run.
///
/// # Errors
///
/// Any step that failed, all of them named.
pub(crate) fn join(steps: impl IntoIterator<Item = Result<()>>) -> Result<()> {
    let failed: Vec<String> = steps
        .into_iter()
        .filter_map(|step| step.err().map(|error| format!("{error:#}")))
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        bail!("{}", failed.join("; "))
    }
}

/// `error` with any cleanup failure attached; a cleanup failure is never dropped.
pub(crate) fn refusal(error: anyhow::Error, cleanup: Result<()>) -> anyhow::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup) => error.context(format!("cleanup failed: {cleanup:#}")),
    }
}

/// The one cleanup guard of a born child: `attempt` is every fallible step after the
/// accept, and on any of its errors `cleanup` (reap and retire) runs exactly once. On
/// success nothing runs, and the caller builds its owner infallibly from the result, so no
/// error can drop the birth handle unreaped.
///
/// # Errors
///
/// The attempt's error, with any cleanup failure attached.
pub(crate) fn settle<P>(attempt: Result<P>, cleanup: impl FnOnce() -> Result<()>) -> Result<P> {
    attempt.map_err(|error| refusal(error, cleanup()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Script {
        waits: Vec<Result<Option<Exit>>>,
        drains: Vec<bool>,
        kill: bool,
        clock: u64,
        log: Vec<&'static str>,
    }

    impl Script {
        fn new(waits: Vec<Result<Option<Exit>>>, drains: Vec<bool>) -> Self {
            Self {
                waits,
                drains,
                kill: true,
                clock: 0,
                log: Vec::new(),
            }
        }
    }

    impl Reaper for Script {
        fn kill(&mut self) -> Result<()> {
            self.log.push("kill");
            if self.kill {
                Ok(())
            } else {
                bail!("kill refused")
            }
        }
        fn wait(&mut self) -> Result<Option<Exit>> {
            self.log.push("wait");
            if self.waits.is_empty() {
                Ok(Some(Exit::Pending))
            } else {
                self.waits.remove(0)
            }
        }
        fn drained(&mut self) -> Result<bool> {
            self.log.push("drained");
            Ok(!self.drains.is_empty() && self.drains.remove(0))
        }
        fn now_ms(&mut self) -> u64 {
            self.clock
        }
        fn pause(&mut self) {
            self.clock += 10;
        }
    }

    #[test]
    fn a_delayed_terminal_receipt_then_a_drain_reaps() {
        let mut r = Script::new(
            vec![
                Ok(Some(Exit::Pending)),
                Ok(Some(Exit::Pending)),
                Ok(Some(Exit::Terminal)),
            ],
            vec![false, true],
        );
        reap(&mut r, 100).unwrap();
        assert_eq!(
            r.log,
            ["kill", "wait", "wait", "wait", "drained", "drained"],
            "a delayed wait is polled, never read as success while pending"
        );
    }

    #[test]
    fn pending_past_the_window_is_an_error_not_a_reap() {
        let mut r = Script::new(Vec::new(), vec![true]);
        let error = reap(&mut r, 50).unwrap_err().to_string();
        assert!(error.contains("not reaped"), "{error}");
        assert!(
            !r.log.contains(&"drained"),
            "no drain is claimed for a live child"
        );
    }

    #[test]
    fn lost_unknown_and_failed_waits_are_errors() {
        for (wait, want) in [
            (Ok(Some(Exit::Lost)), "custody lost"),
            (Ok(Some(Exit::Unknown)), "status unknown"),
            (Err(anyhow::anyhow!("waitid EINVAL")), "EINVAL"),
        ] {
            let mut r = Script::new(vec![wait], vec![true]);
            let error = reap(&mut r, 100).unwrap_err().to_string();
            assert!(error.contains(want), "{error}");
        }
    }

    #[test]
    fn an_absent_pidfd_keeps_the_outcome_unresolved_even_when_drained() {
        let mut r = Script::new(vec![Ok(None)], vec![true]);
        let error = reap(&mut r, 100).unwrap_err().to_string();
        assert!(error.contains("unresolved"), "{error}");
        assert_eq!(
            r.log,
            ["kill", "wait", "drained"],
            "it still kills and drains"
        );
    }

    #[test]
    fn a_failed_kill_or_a_subtree_that_never_drains_is_an_error() {
        let mut r = Script::new(vec![Ok(Some(Exit::Terminal))], vec![true]);
        r.kill = false;
        assert!(reap(&mut r, 100).is_err());
        assert_eq!(r.log, ["kill"]);

        let mut r = Script::new(vec![Ok(Some(Exit::Terminal))], Vec::new());
        let error = reap(&mut r, 50).unwrap_err().to_string();
        assert!(error.contains("not drained"), "{error}");
    }

    #[test]
    fn a_post_accept_error_runs_the_cleanup_once_and_keeps_its_failure() {
        let mut runs = 0;
        // A metadata read after the accept fails: the birth child is still reaped.
        let failed: Result<u8> = settle(Err(anyhow::anyhow!("B1 image metadata")), || {
            runs += 1;
            Ok(())
        });
        assert_eq!(format!("{:#}", failed.unwrap_err()), "B1 image metadata");
        assert_eq!(runs, 1);
        let kept = settle::<u8>(Err(anyhow::anyhow!("B1 image metadata")), || {
            join([
                Err(anyhow::anyhow!("not reaped")),
                Ok(()),
                Err(anyhow::anyhow!("leaf kept")),
            ])
        });
        let error = format!("{:#}", kept.unwrap_err());
        assert!(
            error.contains("B1 image metadata")
                && error.contains("cleanup failed: not reaped; leaf kept"),
            "{error}"
        );
        let mut ran = false;
        assert_eq!(
            settle(Ok(7), || {
                ran = true;
                Ok(())
            })
            .unwrap(),
            7
        );
        assert!(!ran, "an accepted registration keeps its child");
        assert!(join([Ok(()), Ok(())]).is_ok());
    }
}
