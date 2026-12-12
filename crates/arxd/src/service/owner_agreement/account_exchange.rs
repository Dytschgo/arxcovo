//! In-memory, single-use proof harness. The decoder, collectors, codec and
//! comparison run on synthetic bytes. All trust observations (including
//! qualification, time and same-view custody) are scripted, never established.
//! No live identity, transport, clock enforcement or execution authority.
#![forbid(unsafe_code)]

use super::super::super::super::account_codec::{self as codec, Epoch, Operation};
use super::super::super::super::owner_compare::Prepared;
use super::*;

const EPOCH: Epoch = Epoch {
    boot: [1; 16],
    release: [2; 32],
};
const CUTOFF: u64 = 100;

// Each peer token stands for the entire independently verified sender
// identity in that direction, including task, invocation and image pins.
// Name targets and held bytes are separate observations for both files.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Observed {
    requester: u8,
    responder: u8,
    epoch: Epoch,
    policy_view: u8,
    name_targets: [u8; 2],
    held_passwd: &'static [u8],
    held_groups: &'static [u8],
}

// Trusted fixture pins, never learned from a first observation or a frame.
const PINNED: Observed = Observed {
    requester: 1,
    responder: 2,
    epoch: EPOCH,
    policy_view: 3,
    name_targets: [4, 5],
    held_passwd: PASSWD,
    held_groups: GROUPS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Send,
    Serve,
    Reply,
    Receive,
    Final,
}

#[derive(Debug, PartialEq, Eq)]
enum Stop {
    Local(Refusal),
    Observation(Stage),
    Clock(Stage),
    Lookup(Error),
    Frame(codec::Error),
    Compare(Refusal),
}

// Explicit trusted call sites. Bound checks retain the original decimal
// spelling and GID locally. Neither a reply nor a stored ID selects a mode.
#[derive(Clone, Copy)]
enum Site<'a> {
    Bind,
    Revalidate(&'a str, u32),
    Preflight(&'a str, u32),
}

impl<'a> Site<'a> {
    fn request(self) -> (Operation, Request<'a>) {
        let bound = |identity, primary_gid| Request::Bound {
            login: LOGIN,
            identity,
            primary_gid,
        };
        match self {
            Self::Bind => (Operation::Bind, BIND),
            Self::Revalidate(id, gid) => (Operation::Revalidate, bound(id, gid)),
            Self::Preflight(id, gid) => (Operation::Preflight, bound(id, gid)),
        }
    }
}

// One deterministic sequence per synthetic scenario. Issuance burns the
// challenge even on failure. This is not a source of production freshness.
#[derive(Default)]
struct Scenario(u8);

impl Scenario {
    fn issue(&mut self) -> Exchange {
        self.0 = self.0.checked_add(1).expect("fixture exhausted");
        Exchange {
            challenge: [self.0; 32],
            service_epoch: EPOCH,
            observations: [Some(PINNED); 5],
            times: [10, 20, 30, 40, 50],
        }
    }
}

// No Clone, retry or second completion. The test may damage either payload
// in flight. Only the codec sees the resulting untrusted bytes.
struct Exchange {
    challenge: [u8; 32],
    service_epoch: Epoch,
    observations: [Option<Observed>; 5],
    times: [u64; 5],
}

impl Exchange {
    fn intact(self, site: Site<'_>, host: &mut Fixture) -> Result<Agreement, Stop> {
        self.run(site, host, |_, _| {})
    }

    fn run(
        self,
        site: Site<'_>,
        host: &mut Fixture,
        mut in_flight: impl FnMut(Stage, &mut Vec<u8>),
    ) -> Result<Agreement, Stop> {
        let (operation, request) = site.request();
        let login = request.login().map_err(Stop::Local)?;
        let exchange = |prepared: Prepared<'_>| {
            let (local_uid, local_gid) = prepared.local_ids();
            let original = codec::Call {
                operation,
                challenge: self.challenge,
                epoch: PINNED.epoch,
                deadline_ns: CUTOFF,
                local_uid,
                local_gid,
                login,
            };
            let mut last = 0;
            let mut check = |stage: Stage| {
                let now = self.times[stage as usize];
                if now < last || now >= original.deadline_ns {
                    return Err(Stop::Clock(stage));
                }
                last = now;
                if self.observations[stage as usize] != Some(PINNED) {
                    return Err(Stop::Observation(stage));
                }
                Ok(now)
            };

            let candidate = collect(login, &mut provider(false), &mut Evidence::qualified())
                .map_err(Stop::Lookup)?;
            let mut query =
                codec::encode_request(original, check(Stage::Send)?).map_err(Stop::Frame)?;
            in_flight(Stage::Send, &mut query);
            let received = codec::decode_request(&query, self.service_epoch, check(Stage::Serve)?)
                .map_err(Stop::Frame)?;
            // Model the one outstanding authenticated request. The service
            // would not independently know the original challenge in reality.
            if received != original {
                return Err(Stop::Frame(codec::Error::Context));
            }
            let records =
                collect(received.login, host, &mut Evidence::qualified()).map_err(Stop::Lookup)?;
            let mut reply = codec::encode_reply(received, records.lookups(), check(Stage::Reply)?)
                .map_err(Stop::Frame)?;
            in_flight(Stage::Reply, &mut reply);
            let mut raw = [0; codec::GROUPS];
            let facts = codec::decode_reply(&reply, original, check(Stage::Receive)?, &mut raw)
                .map_err(Stop::Frame)?;
            let provisional = prepared
                .compare(Answers {
                    candidate: candidate.lookups(),
                    host: facts,
                })
                .map_err(Stop::Compare)?;
            check(Stage::Final)?;
            Ok(provisional)
        };
        with_local_rows(PINNED.held_passwd, PINNED.held_groups, |rows| {
            request.prepare(rows).map(exchange)
        })
        .map_err(Stop::Local)?
    }
}

#[test]
fn matching_then_independent_alternate_primary_refuses_at_comparison() {
    let mut scenario = Scenario::default();
    let bound = scenario
        .issue()
        .intact(Site::Bind, &mut provider(false))
        .unwrap();
    assert_eq!(
        (bound.uid, bound.primary_gid, bound.administrative),
        (USER.uid, BASE.gid, false)
    );
    let id = bound.uid.to_string();
    let revalidate = Site::Revalidate(&id, bound.primary_gid);
    let preflight = Site::Preflight(&id, bound.primary_gid);
    for (site, op) in [
        (revalidate, Operation::Revalidate),
        (preflight, Operation::Preflight),
    ] {
        let agreed = scenario
            .issue()
            .run(site, &mut provider(false), |stage, bytes| {
                if stage == Stage::Send {
                    let sent = codec::decode_request(bytes, EPOCH, 10).unwrap();
                    assert!(sent.operation == op);
                    assert_eq!(
                        (sent.local_uid, sent.local_gid),
                        (bound.uid, bound.primary_gid)
                    );
                }
            })
            .unwrap();
        assert_eq!(
            (agreed.uid, agreed.primary_gid),
            (bound.uid, bound.primary_gid)
        );
    }
    for site in [Site::Bind, revalidate, preflight] {
        let mut changed = provider(true);
        assert_eq!(
            scenario.issue().intact(site, &mut changed).err(),
            Some(Stop::Compare(Refusal::Disagreement))
        );
        assert_eq!(changed.calls[2], Call::Primary(1073));
        assert_eq!(
            changed.calls[3],
            Call::Membership(LOGIN.as_bytes().to_vec(), 1073)
        );
    }
    for site in [
        Site::Revalidate("01061", bound.primary_gid),
        Site::Preflight(&id, 1073),
    ] {
        assert_eq!(
            scenario.issue().intact(site, &mut provider(false)).err(),
            Some(Stop::Compare(Refusal::StoredIdsChanged))
        );
    }
}

#[test]
fn membership_only_drift_and_unavailable_host_are_distinct() {
    let mut scenario = Scenario::default();
    let mut host = provider(false);
    host.raw = &[BASE.gid];
    assert_eq!(
        scenario.issue().intact(Site::Bind, &mut host).err(),
        Some(Stop::Compare(Refusal::Disagreement))
    );
    let mut missing = provider(false);
    missing.fail = Some(1);
    assert_eq!(
        scenario.issue().intact(Site::Bind, &mut missing).err(),
        Some(Stop::Lookup(Error::Unavailable))
    );
}

#[test]
fn replay_of_either_frame_fails_even_after_an_unsuccessful_call() {
    let mut scenario = Scenario::default();
    let mut old_request = Vec::new();
    let mut old_reply = Vec::new();
    let mut first = scenario.issue();
    first.observations[Stage::Final as usize] = None;
    let result = first.run(
        Site::Bind,
        &mut provider(false),
        |stage, bytes| match stage {
            Stage::Send => old_request.clone_from(bytes),
            Stage::Reply => old_reply.clone_from(bytes),
            _ => unreachable!(),
        },
    );
    assert_eq!(result.err(), Some(Stop::Observation(Stage::Final)));
    for (direction, old) in [(Stage::Send, old_request), (Stage::Reply, old_reply)] {
        let mut host = provider(false);
        let replay = scenario.issue().run(Site::Bind, &mut host, |stage, bytes| {
            if stage == direction {
                bytes.clone_from(&old);
            }
        });
        assert_eq!(replay.err(), Some(Stop::Frame(codec::Error::Context)));
        assert_eq!(host.calls.is_empty(), direction == Stage::Send);
    }
}

#[test]
fn no_extra_data_or_extension_of_the_original_cutoff() {
    let mut scenario = Scenario::default();
    for direction in [Stage::Send, Stage::Reply] {
        let extra = scenario
            .issue()
            .run(Site::Bind, &mut provider(false), |stage, bytes| {
                if stage == direction {
                    bytes.extend_from_within(..);
                }
            });
        assert_eq!(extra.err(), Some(Stop::Frame(codec::Error::Malformed)));
        let mut longer_reply = None;
        let extended = scenario
            .issue()
            .run(Site::Bind, &mut provider(false), |stage, bytes| {
                if stage == Stage::Send {
                    let call = codec::decode_request(bytes, EPOCH, 10).unwrap();
                    let longer = codec::Call {
                        deadline_ns: CUTOFF + 1,
                        ..call
                    };
                    if direction == Stage::Send {
                        *bytes = codec::encode_request(longer, 10).unwrap();
                    } else {
                        longer_reply = Some(
                            codec::encode_reply(
                                longer,
                                checked(&mut provider(false)).lookups(),
                                30,
                            )
                            .unwrap(),
                        );
                    }
                } else if let Some(forged) = longer_reply.take() {
                    *bytes = forged;
                }
            });
        assert_eq!(extended.err(), Some(Stop::Frame(codec::Error::Context)));
    }
}

#[test]
fn wrong_or_changed_sender_loss_and_expiry_at_every_boundary() {
    let mut scenario = Scenario::default();
    for stage in [
        Stage::Send,
        Stage::Serve,
        Stage::Reply,
        Stage::Receive,
        Stage::Final,
    ] {
        for observation in [
            None,
            Some(Observed {
                requester: 9,
                ..PINNED
            }),
            Some(Observed {
                responder: 9,
                ..PINNED
            }),
        ] {
            let mut trial = scenario.issue();
            trial.observations[stage as usize] = observation;
            assert_eq!(
                trial.intact(Site::Bind, &mut provider(false)).err(),
                Some(Stop::Observation(stage))
            );
        }
        let mut late = scenario.issue();
        late.times[stage as usize] = CUTOFF;
        assert_eq!(
            late.intact(Site::Bind, &mut provider(false)).err(),
            Some(Stop::Clock(stage))
        );
    }
    let mut backwards = scenario.issue();
    backwards.times[Stage::Final as usize] = 39;
    assert_eq!(
        backwards.intact(Site::Bind, &mut provider(false)).err(),
        Some(Stop::Clock(Stage::Final))
    );
}

#[test]
fn stale_service_generation_view_names_and_held_contents_refuse() {
    let mut scenario = Scenario::default();
    let stale = Epoch {
        release: [7; 32],
        ..EPOCH
    };
    let mut service = scenario.issue();
    service.service_epoch = stale;
    let mut host = provider(false);
    assert_eq!(
        service.intact(Site::Bind, &mut host).err(),
        Some(Stop::Frame(codec::Error::Context))
    );
    assert!(host.calls.is_empty());

    for stage in [Stage::Receive, Stage::Final] {
        for changed in [
            Observed {
                epoch: stale,
                ..PINNED
            },
            Observed {
                epoch: Epoch {
                    boot: [7; 16],
                    ..EPOCH
                },
                ..PINNED
            },
            Observed {
                policy_view: 9,
                ..PINNED
            },
            Observed {
                name_targets: [8, 5],
                ..PINNED
            },
            Observed {
                name_targets: [4, 8],
                ..PINNED
            },
            Observed {
                held_passwd: b"changed",
                ..PINNED
            },
            Observed {
                held_groups: b"changed",
                ..PINNED
            },
        ] {
            let mut trial = scenario.issue();
            trial.observations[stage as usize] = Some(changed);
            assert_eq!(
                trial.intact(Site::Bind, &mut provider(false)).err(),
                Some(Stop::Observation(stage))
            );
        }
    }
    // A failing comparison must win over a final observation failure.
    let mut both = scenario.issue();
    both.observations[Stage::Final as usize] = None;
    assert_eq!(
        both.intact(Site::Bind, &mut provider(true)).err(),
        Some(Stop::Compare(Refusal::Disagreement))
    );
}
