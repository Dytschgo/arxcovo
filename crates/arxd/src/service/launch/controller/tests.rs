use super::*;
use crate::service::launch::eligibility::{Cell, EligibilitySource, decode};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl Log {
    fn push(&self, entry: impl Into<String>) {
        self.0.lock().unwrap().push(entry.into());
    }
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

/// How the roster checks behave.
#[derive(Clone, Copy, Default, PartialEq)]
enum Roster {
    #[default]
    Passes,
    Fails,
    /// The first check fails, every later one succeeds.
    FailsOnce,
}

#[derive(Clone, Copy, Default)]
struct Faults {
    rewalk: bool,
    spawn: Option<u8>,
    strip: bool,
    roster: Roster,
    /// The error a drain returns, if any.
    drain: Option<&'static str>,
}

struct Fake {
    log: Arc<Log>,
    cell: Arc<Cell>,
    faults: Faults,
    rosters: u32,
}

impl Fake {
    fn state(&self) -> String {
        format!("{:?}", decode(self.cell.word().unwrap()).unwrap().state)
    }
}

impl SlotKernel for Fake {
    type Placement = u32;
    type Child = u32;
    type Unknown = &'static str;

    fn rewalk(&mut self, placement: &u32) -> Result<()> {
        self.log
            .push(format!("rewalk {placement} in {}", self.state()));
        if self.faults.rewalk {
            anyhow::bail!("leaf moved")
        }
        Ok(())
    }
    fn spawn(&mut self, placement: &u32) -> Spawned<u32, &'static str> {
        self.log.push(format!("spawn {placement}"));
        match self.faults.spawn {
            None => Spawned::Born(placement + 1000),
            Some(0) => Spawned::NeverCreated,
            Some(_) => Spawned::Unknown("pidfd kept"),
        }
    }
    fn strip_p8(&mut self) -> Result<()> {
        self.log.push(format!("strip in {}", self.state()));
        if self.faults.strip {
            anyhow::bail!("readback")
        }
        Ok(())
    }
    fn verify_roster(&mut self) -> Result<()> {
        self.log.push("roster");
        self.rosters += 1;
        if self.faults.roster == Roster::Fails
            || (self.faults.roster == Roster::FailsOnce && self.rosters == 1)
        {
            anyhow::bail!("surprise thread")
        }
        Ok(())
    }
    fn drain(
        &mut self,
        placement: u32,
        child: Option<u32>,
        unknown: Option<&'static str>,
    ) -> Result<()> {
        self.log
            .push(format!("drain {placement} {child:?} {unknown:?}"));
        if let Some(error) = self.faults.drain {
            anyhow::bail!("{error}")
        }
        Ok(())
    }
}

struct SharedSink(Arc<Cell>);

impl EligibilitySink for SharedSink {
    fn commit(&self, word: u64) -> Result<()> {
        self.0.commit(word)
    }
}

/// Runs one slot with `requests` issued from an "ordinary" thread, then returns the log,
/// the replies and the final state.
fn run(
    faults: Faults,
    eligible: bool,
    requests: impl FnOnce(&LaunchPort<u32, u32>) -> Vec<String> + Send + 'static,
) -> (Vec<String>, Vec<String>, String, ExitCode) {
    let log = Arc::new(Log::default());
    let cell = Arc::new(Cell::new(1));
    let mut kernel = Fake {
        log: log.clone(),
        cell: cell.clone(),
        faults,
        rosters: 0,
    };
    let mut slot = Slot::open(SharedSink(cell.clone()), eligible).unwrap();
    let (port, guard, queue) = channel();
    let ordinary = std::thread::spawn(move || {
        let replies = requests(&port);
        guard.finish(ExitCode::Clean);
        replies
    });
    let code = serve_slot(&mut kernel, &mut slot, &queue);
    let replies = ordinary.join().unwrap();
    (log.take(), replies, kernel.state(), code)
}

fn launch(port: &LaunchPort<u32, u32>, placement: u32) -> String {
    match port.launch(placement) {
        Reply::Born(born) => format!("born {} at {}", born.child, born.placement),
        Reply::Refused(Ok(())) => "refused".into(),
        Reply::Refused(Err(error)) => format!("refused, cleanup failed: {error}"),
    }
}

#[test]
fn a_claim_publishes_transition_spawns_then_strips_and_closes_before_replying() {
    let (log, replies, state, code) = run(Faults::default(), true, |port| {
        vec![launch(port, 7), launch(port, 8)]
    });
    assert_eq!(
        log,
        [
            "rewalk 7 in InTransition",
            "spawn 7",
            "strip in InTransition",
            "roster"
        ]
    );
    assert_eq!(
        replies,
        ["born 1007 at 7", "refused"],
        "one claim per activation"
    );
    assert_eq!(state, "Closed");
    assert_eq!(code, ExitCode::Clean);
}

#[test]
fn stopping_test_closes_the_eligible_slot_before_ordinary_return() {
    use crate::service::linux_test_installed::{InstalledControlEntry, InstalledLinuxSelection};

    for shutdown in [false, true] {
        let (log, replies, state, code) = run(Faults::default(), true, move |port| {
            let selection = Arc::new(InstalledLinuxSelection::default());
            let mut entry = InstalledControlEntry::new(
                selection.clone(),
                std::path::PathBuf::new(),
                Arc::new(|_, _, _| None),
                Arc::new(|_| None),
            );
            Arc::get_mut(&mut entry)
                .unwrap()
                .set_launch_port(port.clone());
            if shutdown {
                entry.stop_accepting();
            } else {
                entry.close_test().unwrap();
            }
            assert_eq!(selection.is_closed(), shutdown);
            let reply = launch(port, 7);
            entry.stop_accepting();
            vec![reply]
        });
        assert_eq!(replies, ["refused"]);
        assert_eq!(log, ["strip in InTransition", "roster"]);
        assert_eq!(state, "Closed");
        assert_eq!(code, ExitCode::Clean);
    }
}

#[test]
fn every_failed_or_uncertain_spawn_still_strips_closes_and_drains() {
    for (spawn, drained) in [
        (Some(0), "drain 7 None None"),
        (Some(1), "drain 7 None Some(\"pidfd kept\")"),
    ] {
        let faults = Faults {
            spawn,
            ..Faults::default()
        };
        let (log, replies, state, _) = run(faults, true, |port| vec![launch(port, 7)]);
        assert_eq!(
            log,
            [
                "rewalk 7 in InTransition",
                "spawn 7",
                "strip in InTransition",
                "roster",
                drained
            ]
        );
        assert_eq!((replies[0].as_str(), state.as_str()), ("refused", "Closed"));
    }
    let faults = Faults {
        rewalk: true,
        ..Faults::default()
    };
    let (log, replies, state, _) = run(faults, true, |port| vec![launch(port, 7)]);
    assert_eq!(
        log,
        [
            "rewalk 7 in InTransition",
            "strip in InTransition",
            "roster",
            "drain 7 None None"
        ]
    );
    assert_eq!((replies[0].as_str(), state.as_str()), ("refused", "Closed"));
}

#[test]
fn a_failed_readback_or_roster_never_publishes_closed_and_kills_the_child() {
    for (faults, cause) in [
        (
            Faults {
                strip: true,
                ..Faults::default()
            },
            "readback",
        ),
        (
            Faults {
                roster: Roster::Fails,
                ..Faults::default()
            },
            "surprise thread",
        ),
    ] {
        let (log, replies, state, code) = run(faults, true, |port| vec![launch(port, 7)]);
        assert_eq!(
            replies,
            [format!(
                "refused, cleanup failed: launch slot close: {cause}"
            )],
            "a failed close is never a clean refusal, even after a good drain"
        );
        assert!(
            log.contains(&"drain 7 Some(1007) None".to_string()),
            "{log:?}"
        );
        assert_eq!(
            state, "InTransition",
            "never Closed after a failed readback"
        );
        assert_eq!(code, ExitCode::Layout, "the activation cannot end cleanly");
    }
}

#[test]
fn a_never_eligible_slot_refuses_every_launch_without_any_kernel_step() {
    let (log, replies, state, code) = run(Faults::default(), false, |port| {
        vec![launch(port, 7), port.close().to_string()]
    });
    assert!(log.is_empty(), "{log:?}");
    assert_eq!(replies, ["refused", "true"]);
    assert_eq!((state.as_str(), code), ("Closed", ExitCode::Clean));
}

#[test]
fn close_and_cancel_strip_p8_and_the_ordinary_return_ends_the_loop() {
    let (log, replies, state, code) = run(Faults::default(), true, |port| {
        vec![port.close().to_string(), launch(port, 7)]
    });
    assert_eq!(log, ["strip in InTransition", "roster"]);
    assert_eq!(replies, ["true", "refused"]);
    assert_eq!((state.as_str(), code), ("Closed", ExitCode::Clean));

    let (log, _, state, _) = run(Faults::default(), true, |port| {
        port.cancel();
        Vec::new()
    });
    assert_eq!(log, ["strip in InTransition", "roster"]);
    assert_eq!(state, "Closed");

    // Returning without any request still closes the slot before the loop ends.
    let (log, _, state, code) = run(Faults::default(), true, |_| Vec::new());
    assert_eq!(log, ["strip in InTransition", "roster"]);
    assert_eq!((state.as_str(), code), ("Closed", ExitCode::Clean));
}

#[test]
fn the_loop_ends_on_ordinary_return_even_while_port_clones_live() {
    let log = Arc::new(Log::default());
    let cell = Arc::new(Cell::new(1));
    let mut kernel = Fake {
        log: log.clone(),
        cell: cell.clone(),
        faults: Faults::default(),
        rosters: 0,
    };
    let mut slot = Slot::open(SharedSink(cell), true).unwrap();
    let (port, guard, queue) = channel::<u32, u32>();
    let kept = port.clone();
    let ordinary = std::thread::spawn(move || {
        drop(port);
        // An unwinding ordinary thread still ends the loop through its guard.
        let _guard = guard;
        panic!("ordinary runtime failed");
    });
    assert_eq!(serve_slot(&mut kernel, &mut slot, &queue), ExitCode::Layout);
    assert!(ordinary.join().is_err());
    // Requests after the loop refuse.
    drop(queue);
    assert!(matches!(kept.launch(9), Reply::Refused(Ok(()))));
}

#[test]
fn a_failed_drain_is_carried_by_the_refusal_and_ends_the_activation_as_layout() {
    let faults = Faults {
        spawn: Some(1),
        drain: Some("subtree not drained"),
        ..Faults::default()
    };
    let (log, replies, state, code) = run(faults, true, |port| vec![launch(port, 7)]);
    assert_eq!(
        replies,
        ["refused, cleanup failed: drain: subtree not drained"],
        "never a clean refusal"
    );
    assert!(log.contains(&"drain 7 None Some(\"pidfd kept\")".to_string()));
    assert_eq!((state.as_str(), code), ("Closed", ExitCode::Layout));
}

#[test]
fn a_lost_reply_drains_the_born_child_and_a_failed_drain_is_not_swallowed() {
    for (drain, want) in [
        (None, ExitCode::Clean),
        (Some("subtree not drained"), ExitCode::Layout),
    ] {
        let log = Arc::new(Log::default());
        let cell = Arc::new(Cell::new(1));
        let mut kernel = Fake {
            log: log.clone(),
            cell: cell.clone(),
            faults: Faults {
                drain,
                ..Faults::default()
            },
            rosters: 0,
        };
        let mut slot = Slot::open(SharedSink(cell), true).unwrap();
        let (port, guard, queue) = channel::<u32, u32>();
        let ordinary = std::thread::spawn(move || {
            // A requester that gives up before the reply: its receiver is gone.
            let (reply, answer) = sync_channel(1);
            drop(answer);
            port.0.send(Request::Launch(7, reply)).unwrap();
            guard.finish(ExitCode::Clean);
        });
        let code = serve_slot(&mut kernel, &mut slot, &queue);
        ordinary.join().unwrap();
        assert!(
            log.take().contains(&"drain 7 Some(1007) None".to_string()),
            "the unclaimed child is drained"
        );
        assert_eq!(code, want, "drain failure {drain:?}");
    }
}

#[test]
fn a_one_shot_close_failure_stays_failed_after_a_successful_retry() {
    let faults = Faults {
        roster: Roster::FailsOnce,
        ..Faults::default()
    };
    // In a claim: the drain succeeds, the failed roster is still carried.
    let (log, replies, state, code) = run(faults, true, |port| vec![launch(port, 7)]);
    assert_eq!(
        replies,
        ["refused, cleanup failed: launch slot close: surprise thread"]
    );
    assert_eq!(
        log,
        [
            "rewalk 7 in InTransition",
            "spawn 7",
            "strip in InTransition",
            "roster",
            "drain 7 Some(1007) None",
            "strip in InTransition",
            "roster"
        ],
        "the ordinary return retries the close"
    );
    assert_eq!(
        (state.as_str(), code),
        ("Closed", ExitCode::Layout),
        "the retry closes the slot but never makes the activation clean"
    );

    // An explicit close: the failed close answers `false` and the return stays `Layout`.
    let (log, replies, state, code) = run(faults, true, |port| vec![port.close().to_string()]);
    assert_eq!(replies, ["false"]);
    assert_eq!(
        log,
        [
            "strip in InTransition",
            "roster",
            "strip in InTransition",
            "roster"
        ]
    );
    assert_eq!((state.as_str(), code), ("Closed", ExitCode::Layout));

    // A cancel's close result is not ignored either.
    let (_, _, state, code) = run(faults, true, |port| {
        port.cancel();
        Vec::new()
    });
    assert_eq!((state.as_str(), code), ("Closed", ExitCode::Layout));
}
