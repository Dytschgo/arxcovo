//! The launch slot's eligibility state and its versioned observers (ADR 0101 S1, D2-2 C2).
//!
//! The original main TID is the slot's only writer. It publishes one aligned 64-bit word
//! per change: `state | !state << 8 | revision << 16 | check << 56`, a 40-bit revision
//! that never wraps and a check byte over the other seven. One atomic store commits all of
//! it, so a reader sees an old or a new word, never a mix; a torn or forged word fails the
//! complement or check byte and reads as unknown. Every census of the service's threads is
//! bracketed by two reads that must be equal, stable (never `InTransition`) and taken while
//! the pinned main task is still live; only then may the pinned main hold `CAP_SETPCAP` in
//! its permitted set, and only while the slot is `Eligible`.
//!
//! A production activation is never eligible: it publishes nothing, the absent source
//! reads as `Closed`, and every census applies the strict closed predicate.

#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use std::sync::atomic::{AtomicU64, Ordering};

/// The largest revision; the slot refuses to publish past it.
pub(crate) const REVISION_MAX: u64 = (1 << 40) - 1;

/// The three slot states. `Closed` is terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum State {
    Closed = 0,
    Eligible = 1,
    InTransition = 2,
}

/// One decoded, consistent word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub(crate) revision: u64,
    pub(crate) state: State,
}

fn check_byte(low: u64) -> u8 {
    low.to_le_bytes()[..7]
        .iter()
        .fold(0xa5, |acc, byte| acc.rotate_left(1) ^ byte)
}

/// The committed word for `snapshot`, or `None` past [`REVISION_MAX`] or at revision 0.
pub(crate) fn encode(snapshot: Snapshot) -> Option<u64> {
    if snapshot.revision == 0 || snapshot.revision > REVISION_MAX {
        return None;
    }
    let state = snapshot.state as u64;
    let low = state | ((!state & 0xff) << 8) | (snapshot.revision << 16);
    Some(low | (u64::from(check_byte(low)) << 56))
}

/// The snapshot a committed word names, or `None` for any word [`encode`] never produces.
pub(crate) fn decode(word: u64) -> Option<Snapshot> {
    let low = word & ((1 << 56) - 1);
    let state = match word & 0xff {
        0 => State::Closed,
        1 => State::Eligible,
        2 => State::InTransition,
        _ => return None,
    };
    let snapshot = Snapshot {
        revision: (low >> 16) & REVISION_MAX,
        state,
    };
    (encode(snapshot) == Some(word)).then_some(snapshot)
}

/// The writer side: one atomic commit of a whole word.
pub(crate) trait EligibilitySink {
    /// Commits `word`; the observable state changes exactly at this store.
    fn commit(&self, word: u64) -> Result<()>;
}

/// The reader side of a published slot.
pub(crate) trait EligibilitySource {
    /// The current committed word.
    fn word(&self) -> Option<u64>;
    /// The pinned main TID of the publishing activation.
    fn main(&self) -> u32;
    /// The pinned main task is still the same live task.
    fn main_live(&self) -> bool;
}

/// The main TID's slot. Only `serve_slot` on the original main TID holds one.
pub(crate) struct Slot<S> {
    sink: S,
    current: Snapshot,
}

impl<S: EligibilitySink> Slot<S> {
    /// Publishes the activation's first state: `Eligible` only when the main TID armed its
    /// monitor and kept P8; otherwise `Closed` from the start.
    pub(crate) fn open(sink: S, eligible: bool) -> Result<Self> {
        let current = Snapshot {
            revision: 1,
            state: if eligible {
                State::Eligible
            } else {
                State::Closed
            },
        };
        sink.commit(encode(current).ok_or_else(|| anyhow::anyhow!("eligibility revision"))?)?;
        Ok(Self { sink, current })
    }

    pub(crate) fn state(&self) -> State {
        self.current.state
    }

    fn publish(&mut self, state: State) -> Result<()> {
        let next = Snapshot {
            revision: self.current.revision + 1,
            state,
        };
        let word = encode(next).ok_or_else(|| anyhow::anyhow!("eligibility revision wrapped"))?;
        self.sink.commit(word)?;
        self.current = next;
        Ok(())
    }

    /// `Eligible → InTransition`, before a claim or a close.
    pub(crate) fn begin(&mut self) -> Result<()> {
        ensure!(
            self.current.state == State::Eligible,
            "launch slot not eligible"
        );
        self.publish(State::InTransition)
    }

    /// `InTransition → Closed`, only after P8 is gone and the roster read back.
    pub(crate) fn close(&mut self) -> Result<()> {
        ensure!(
            self.current.state == State::InTransition,
            "launch slot not in transition"
        );
        self.publish(State::Closed)
    }
}

/// An in-memory slot word: the source and sink of tests and of hosts without the sealed
/// snapshot. The pinned main is this process's original main TID.
pub(crate) struct Cell {
    word: AtomicU64,
    main: u32,
}

impl Cell {
    pub(crate) fn new(main: u32) -> Self {
        Self {
            word: AtomicU64::new(0),
            main,
        }
    }
}

impl EligibilitySink for Cell {
    fn commit(&self, word: u64) -> Result<()> {
        self.word.store(word, Ordering::Release);
        Ok(())
    }
}

impl EligibilitySink for &Cell {
    fn commit(&self, word: u64) -> Result<()> {
        (*self).commit(word)
    }
}

impl EligibilitySource for Cell {
    fn word(&self) -> Option<u64> {
        Some(self.word.load(Ordering::Acquire))
    }
    fn main(&self) -> u32 {
        self.main
    }
    fn main_live(&self) -> bool {
        true
    }
}

/// Runs `census` between two reads of `source`, which must decode to the same stable
/// snapshot while the pinned main stays live. `None` (no published source) is a
/// never-eligible activation: the census runs against `Closed`.
///
/// # Errors
///
/// An unreadable, torn, in-transition or changed snapshot, a lost main, or the census's.
pub(crate) fn bracket<T>(
    source: Option<&dyn EligibilitySource>,
    census: impl FnOnce(State) -> Result<T>,
) -> Result<T> {
    let Some(source) = source else {
        return census(State::Closed);
    };
    let read = || -> Result<Snapshot> {
        let snapshot = source
            .word()
            .and_then(decode)
            .ok_or_else(|| anyhow::anyhow!("eligibility snapshot unreadable"))?;
        ensure!(
            snapshot.state != State::InTransition && source.main_live(),
            "eligibility in transition or main lost"
        );
        Ok(snapshot)
    };
    let before = read()?;
    let result = census(before.state)?;
    ensure!(read()? == before, "eligibility changed during census");
    Ok(result)
}

/// Whether `tid` may hold `CAP_SETPCAP` in its permitted set under `state`: only the pinned
/// main, only while `Eligible`.
pub(crate) fn may_hold_setpcap(state: State, tid: u32, main: u32) -> bool {
    state == State::Eligible && tid == main && main != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_round_trip_and_reject_every_other_value() {
        for state in [State::Closed, State::Eligible, State::InTransition] {
            for revision in [1, 2, 0xffff, REVISION_MAX] {
                let s = Snapshot { revision, state };
                let word = encode(s).unwrap();
                assert_eq!(decode(word), Some(s));
                for bit in 0..64 {
                    assert_ne!(decode(word ^ (1 << bit)), Some(s), "bit {bit}");
                }
            }
        }
        assert_eq!(
            encode(Snapshot {
                revision: 0,
                state: State::Closed
            }),
            None
        );
        assert_eq!(
            encode(Snapshot {
                revision: REVISION_MAX + 1,
                state: State::Closed
            }),
            None
        );
        assert_eq!(decode(0), None);
        assert_eq!(decode(u64::MAX), None);
        // A torn mix of two valid words is not a valid word.
        let a = encode(Snapshot {
            revision: 7,
            state: State::Eligible,
        })
        .unwrap();
        let b = encode(Snapshot {
            revision: 8,
            state: State::InTransition,
        })
        .unwrap();
        let torn = (a & 0xffff_ffff) | (b & !0xffff_ffff);
        assert_eq!(decode(torn), None);
    }

    #[test]
    fn the_slot_moves_only_forward_and_never_reopens() {
        let cell = Cell::new(17);
        let mut slot = Slot::open(&cell, true).unwrap();
        assert_eq!(slot.state(), State::Eligible);
        assert!(slot.close().is_err(), "close needs a transition");
        slot.begin().unwrap();
        assert_eq!(
            decode(cell.word().unwrap()).unwrap().state,
            State::InTransition
        );
        assert!(slot.begin().is_err());
        slot.close().unwrap();
        let closed = decode(cell.word().unwrap()).unwrap();
        assert_eq!((closed.state, closed.revision), (State::Closed, 3));
        assert!(slot.begin().is_err(), "a closed slot never reopens");

        let never = Cell::new(17);
        let mut slot = Slot::open(&never, false).unwrap();
        assert_eq!(decode(never.word().unwrap()).unwrap().state, State::Closed);
        assert!(slot.begin().is_err());
    }

    #[test]
    fn a_lost_commit_leaves_the_published_state_unchanged() {
        struct Lost;
        impl EligibilitySink for Lost {
            fn commit(&self, _: u64) -> Result<()> {
                anyhow::bail!("lost")
            }
        }
        assert!(Slot::open(Lost, true).is_err());
    }

    #[test]
    fn a_census_needs_two_equal_stable_reads_and_a_live_main() {
        struct Dead;
        impl EligibilitySource for Dead {
            fn word(&self) -> Option<u64> {
                encode(Snapshot {
                    revision: 1,
                    state: State::Eligible,
                })
            }
            fn main(&self) -> u32 {
                17
            }
            fn main_live(&self) -> bool {
                false
            }
        }

        let cell = Cell::new(17);
        let mut slot = Slot::open(&cell, true).unwrap();
        assert_eq!(cell.main(), 17);
        assert_eq!(bracket(Some(&cell), Ok).unwrap(), State::Eligible);
        assert_eq!(bracket(None, Ok).unwrap(), State::Closed);
        // A change between the two reads refuses.
        let changed = bracket(Some(&cell), |_| {
            cell.word.store(
                encode(Snapshot {
                    revision: 9,
                    state: State::Eligible,
                })
                .unwrap(),
                Ordering::Release,
            );
            Ok(())
        });
        assert!(changed.is_err());
        cell.word.store(
            encode(Snapshot {
                revision: 1,
                state: State::Eligible,
            })
            .unwrap(),
            Ordering::Release,
        );
        slot.begin().unwrap();
        assert!(bracket(Some(&cell), Ok).is_err(), "in transition");
        cell.word.store(0x1234, Ordering::Release);
        assert!(bracket(Some(&cell), Ok).is_err(), "torn");
        assert!(bracket(Some(&Dead), Ok).is_err(), "main lost");
    }

    #[test]
    fn only_the_pinned_main_may_hold_setpcap_and_only_while_eligible() {
        assert!(may_hold_setpcap(State::Eligible, 17, 17));
        assert!(!may_hold_setpcap(State::Eligible, 18, 17));
        assert!(!may_hold_setpcap(State::Closed, 17, 17));
        assert!(!may_hold_setpcap(State::InTransition, 17, 17));
        assert!(!may_hold_setpcap(State::Eligible, 0, 0));
    }
}
