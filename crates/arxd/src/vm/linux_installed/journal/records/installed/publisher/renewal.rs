//! The old receipt is irreversibly discarded at withdrawal, before the drain.
#![forbid(unsafe_code)]
use super::*;
use crate::vm::linux_test_admission::network::{GuestNetwork, Listener};

const DAY: Duration = Duration::from_secs(86400);
const TTL: Duration = Duration::from_secs(8 * 86400);
const BACKOFF: Duration = Duration::from_secs(300);
const DRAIN: Duration = Duration::from_secs(6);

pub(in crate::vm) fn issue(
    subject: NetworkSubject,
    issued: TimePair,
    challenge: Id,
    report: &[u8],
    witnesses: [Listener; 4],
) -> Option<NetworkReceipt> {
    let completed_challenge =
        crate::vm::guest::network_probe::restricted_report(report, &challenge)?;
    if challenge == [0; 16]
        || witnesses
            .iter()
            .any(|w| !w.positive_control || !w.settled || w.tcp_accepts != 0 || w.udp_receipts != 0)
    {
        return None;
    }
    let expires = TimePair {
        monotonic: issued.monotonic.checked_add(TTL)?,
        utc_ms: issued
            .utc_ms
            .checked_add(i64::try_from(TTL.as_millis()).ok()?)?,
    };
    Some(NetworkReceipt {
        subject,
        issued,
        expires,
        challenge,
        completed_challenge,
        witnesses,
        guest: GuestNetwork::RestrictedDhcp,
    })
}

fn valid(r: NetworkReceipt, subject: NetworkSubject, now: TimePair) -> bool {
    r.subject == subject
        && r.issued.monotonic <= now.monotonic
        && r.issued.utc_ms <= now.utc_ms
        && now.monotonic < r.expires.monotonic
        && now.utc_ms < r.expires.utc_ms
}

#[derive(Default)]
pub(super) struct Renewal {
    held: Option<NetworkReceipt>,
    drain: Option<Instant>,
    retry: Option<Instant>,
}

#[derive(PartialEq, Eq, Debug)]
enum Step {
    Hold,
    Withdraw,
    Probe,
    Serve,
}

impl Renewal {
    /// Return true only after the record is withdrawn and the drain is complete.
    pub(super) fn update(
        &mut self,
        dir: &Directory,
        now: TimePair,
        subject: NetworkSubject,
        ready: bool,
        refresh: impl FnOnce(&Self) -> Option<()>,
    ) -> anyhow::Result<bool> {
        match self.tick(now, subject, ready) {
            Step::Serve => {
                // A missing connection, fact set or fresh sample stops refresh.
                // Keep the last capture unchanged so the reader ages it out.
                let _ = refresh(self);
            }
            Step::Withdraw => {
                dir.remove()?;
                self.withdrawn(Instant::now());
            }
            Step::Hold => dir.remove()?,
            Step::Probe => {
                dir.remove()?;
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn tick(&mut self, now: TimePair, subject: NetworkSubject, ready: bool) -> Step {
        if let Some(end) = self.drain {
            if now.monotonic < end {
                return Step::Hold;
            }
            self.drain = None;
            if ready {
                return Step::Probe;
            }
            self.complete(now, subject, None);
            return Step::Hold;
        }
        self.held = self.held.filter(|&r| valid(r, subject, now));
        let due = self.held.is_none_or(|r| {
            now.monotonic.saturating_duration_since(r.issued.monotonic) >= DAY
                || now.utc_ms.saturating_sub(r.issued.utc_ms) >= 86_400_000
        });
        if due && ready && self.retry.is_none_or(|t| t <= now.monotonic) {
            self.held = None;
            return Step::Withdraw;
        }
        if self.held.is_some() {
            Step::Serve
        } else {
            Step::Hold
        }
    }
    fn withdrawn(&mut self, at: Instant) {
        self.drain = Some(at + DRAIN);
    }
    pub(super) fn complete(
        &mut self,
        now: TimePair,
        subject: NetworkSubject,
        result: Option<NetworkReceipt>,
    ) {
        self.held = result.filter(|&r| valid(r, subject, now));
        self.retry = self.held.is_none().then(|| now.monotonic + BACKOFF);
    }
    pub(super) fn receipt(
        &self,
        subject: NetworkSubject,
        now: TimePair,
        capture: Instant,
    ) -> Option<NetworkReceipt> {
        self.held
            .filter(|&r| valid(r, subject, now) && r.issued.monotonic <= capture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn subject() -> NetworkSubject {
        NetworkSubject {
            host_boot: [1; 16],
            stack: [2; 32],
            recipe: [3; 32],
        }
    }
    fn listeners() -> [Listener; 4] {
        [Listener {
            positive_control: true,
            settled: true,
            tcp_accepts: 0,
            udp_receipts: 0,
        }; 4]
    }
    fn report() -> String {
        format!("ARXNET4 {} 1111 1 FTLFSSLSS\n", hex::encode([7; 16]))
    }
    fn pair(at: Instant, t: u32) -> TimePair {
        TimePair {
            monotonic: at + Duration::from_secs(t.into()),
            utc_ms: i64::from(t) * 1000,
        }
    }
    #[test]
    fn early_drop_needs_all_controls_no_arrivals_and_the_current_nonce() {
        let now = pair(Instant::now(), 0);
        let run = |nonce, w| issue(subject(), now, nonce, report().as_bytes(), w);
        let r = run([7; 16], listeners()).unwrap();
        assert!(run([8; 16], listeners()).is_none());
        for i in 0..4 {
            for n in 0..4 {
                let mut w = listeners();
                match n {
                    0 => w[i].tcp_accepts = 1,
                    1 => w[i].udp_receipts = 1,
                    2 => w[i].positive_control = false,
                    _ => w[i].settled = false,
                }
                assert!(run([7; 16], w).is_none());
            }
        }
        for wrong in [
            NetworkSubject {
                host_boot: [9; 16],
                ..subject()
            },
            NetworkSubject {
                stack: [9; 32],
                ..subject()
            },
            NetworkSubject {
                recipe: [9; 32],
                ..subject()
            },
        ] {
            assert!(!valid(r, wrong, now));
        }
        assert!(!valid(
            r,
            subject(),
            TimePair {
                utc_ms: r.expires.utc_ms,
                ..now
            }
        ));
        assert!(!valid(
            r,
            subject(),
            TimePair {
                monotonic: r.expires.monotonic,
                ..now
            }
        ));
        assert!(!valid(r, subject(), TimePair { utc_ms: -1, ..now }));
    }
    #[test]
    fn disconnect_preserves_capture_but_failed_renewal_withholds_through_backoff() {
        use super::super::super::files::fresh;
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ids = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        let dir = Directory::lock(path, ids).unwrap();
        let leaf = path.join("linux-test-guest.v1");
        let capture = Instant::now();
        let time = |seconds| pair(capture, seconds);
        let mut state = Renewal::default();
        let receipt = issue(
            subject(),
            time(0),
            [7; 16],
            report().as_bytes(),
            listeners(),
        );
        state.complete(time(0), subject(), receipt);
        assert!(
            !state
                .update(&dir, time(0), subject(), true, |_| {
                    dir.replace(b"last capture", ids, || true).ok()
                })
                .unwrap()
        );
        for second in [1, 4, 5] {
            assert!(
                !state
                    .update(&dir, time(second), subject(), true, |_| None)
                    .unwrap()
            );
            assert_eq!(std::fs::read(&leaf).unwrap(), b"last capture");
            assert_eq!(fresh(capture, time(second).monotonic), second < 5);
        }
        let blocked = |_: &Renewal| -> Option<()> { panic!("must not publish while withdrawn") };
        assert!(
            !state
                .update(&dir, time(86400), subject(), true, blocked)
                .unwrap()
        );
        assert!(!leaf.exists());
        // Advance the drain with the same synthetic clock as the receipt.
        state.withdrawn(time(86400).monotonic);
        assert!(
            state
                .update(&dir, time(86406), subject(), true, blocked)
                .unwrap()
        );
        state.complete(time(86406), subject(), None);
        assert!(
            !state
                .update(&dir, time(86705), subject(), true, blocked)
                .unwrap()
        );
        assert!(!leaf.exists());
    }

    #[test]
    fn renewal_deferral_preserves_but_post_withdrawal_failure_cannot_resurrect() {
        let at = Instant::now();
        let time = |t| pair(at, t);
        for preflight in [true, false] {
            let mut state = Renewal::default();
            let step = |s: &mut Renewal, t, ok| s.tick(time(t), subject(), ok);
            let receipt = |t| {
                issue(
                    subject(),
                    time(t),
                    [7; 16],
                    report().as_bytes(),
                    listeners(),
                )
            };
            assert_eq!(step(&mut state, 0, false), Step::Hold);
            assert_eq!(step(&mut state, 1, true), Step::Withdraw);
            state.withdrawn(time(1).monotonic);
            assert_eq!(step(&mut state, 6, true), Step::Hold);
            assert_eq!(step(&mut state, 7, true), Step::Probe);
            state.complete(time(9), subject(), receipt(7));
            assert!(
                state
                    .receipt(subject(), time(10), time(6).monotonic)
                    .is_none()
            );
            assert_eq!(step(&mut state, 86407, false), Step::Serve);
            assert_eq!(step(&mut state, 86408, true), Step::Withdraw);
            state.withdrawn(time(86408).monotonic);
            assert!(state.held.is_none());
            let next = step(&mut state, 86414, preflight);
            if preflight {
                assert_eq!(next, Step::Probe);
                state.complete(time(86414), subject(), None);
            } else {
                assert_eq!(next, Step::Hold);
            }
            assert_eq!(step(&mut state, 86713, true), Step::Hold);
            assert!(state.held.is_none());
            assert_eq!(step(&mut state, 86714, true), Step::Withdraw);
            state.withdrawn(time(86714).monotonic);
            assert_eq!(step(&mut state, 86720, true), Step::Probe);
            state.complete(time(86722), subject(), receipt(86720));
            assert_eq!(step(&mut state, 86723, true), Step::Serve);
            assert_eq!(step(&mut state, 86720 + 8 * 86400, false), Step::Hold);
        }
    }
}
