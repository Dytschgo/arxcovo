use super::{
    super::tests::{
        BIND, Bus, CALL, EPOCH, Handle, ROLES, Time, VIEW, Wire, lab, qualified, reply,
    },
    *,
};
use crate::service::native::owner_handles::AccountFixture;
use lookup::tests::paired::provider;
use std::{cell::Cell, rc::Rc};

#[path = "owner_paths_tests.rs"]
mod paths;

#[derive(Default)]
struct Trace {
    backing_calls: Cell<usize>,
    stale_at: Cell<Option<usize>>,
    replace_at: Cell<Option<usize>>,
    expire: Cell<bool>,
    expires_after_tighten: Cell<bool>,
    cutoff: Cell<Ns>,
    watches_dropped: Cell<usize>,
    peer_checks: Cell<usize>,
}

struct Timer(Rc<Trace>);
impl Clock for Timer {
    fn now(&mut self) -> Observation<Ns> {
        Ok(if self.0.expire.get() {
            self.0.cutoff.get()
        } else {
            5
        })
    }
}

impl Watch for Timer {
    fn tighten(&mut self, until: Ns) -> Observation<()> {
        assert!(until < self.0.cutoff.get());
        self.0.cutoff.set(until);
        self.0.expire.set(self.0.expires_after_tighten.get());
        Ok(())
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.0.watches_dropped.set(self.0.watches_dropped.get() + 1);
    }
}

struct Source {
    role: Role,
    backing: Backing,
    trace: Rc<Trace>,
    fixture: AccountFixture,
}

impl Evidence<Handle> for Source {
    type Deadline = Timer;
    type Pin = FileId;

    fn enforce(&mut self, role: Role, until: Ns) -> Observation<Timer> {
        assert!(role == self.role);
        self.trace.cutoff.set(until);
        Ok(Timer(self.trace.clone()))
    }

    fn backing(&mut self, role: Role, until: Ns) -> Observation<Backing> {
        assert!(role == self.role);
        assert_eq!(until, self.trace.cutoff.get());
        let n = self.trace.backing_calls.get() + 1;
        self.trace.backing_calls.set(n);
        if self.trace.replace_at.get() == Some(n) {
            self.fixture.replace(Database::Group, VIEW.files.group);
        }
        let mut value = self.backing;
        if self.trace.stale_at.get() == Some(n) {
            value.image[0] ^= 1;
        }
        Ok(value)
    }

    fn launches(&mut self, until: Ns) -> Observation<Launches> {
        assert_eq!(until, self.trace.cutoff.get());
        Ok(Launches {
            epoch: EPOCH,
            candidate: VIEW.candidate_launch,
            service: VIEW.service_launch,
        })
    }

    fn pin(&mut self, original: &Handle, until: Ns) -> Observation<FileId> {
        assert_eq!(until, self.trace.cutoff.get());
        Ok(original.task.pidfs)
    }

    fn peer(&mut self, pin: &FileId, original: Option<&Handle>, until: Ns) -> Observation<Peer> {
        assert_eq!(until, self.trace.cutoff.get());
        self.trace.peer_checks.set(self.trace.peer_checks.get() + 1);
        if original.is_some_and(|h| &h.task.pidfs != pin) {
            return Err(Missing);
        }
        let (role, launch) = match self.role {
            Role::Candidate => (Role::Service, VIEW.service_launch),
            Role::Service => (Role::Candidate, VIEW.candidate_launch),
        };
        Ok(Peer {
            role,
            launch,
            epoch: EPOCH,
            policy: VIEW.policy,
            pidfs: *pin,
            invocation: [5; 16],
        })
    }
}

fn inputs(role: Role) -> (Pins<'static>, Wire, Bus, Source, Time) {
    let fx = lab(role);
    let fixture = AccountFixture::new(VIEW.files.passwd, VIEW.files.group);
    let objects = Handles::open(fixture.clone(), &mut || Ok(()))
        .unwrap()
        .objects();
    let mut pins = fx.pins;
    pins.view.files.held = leaf_ids(objects);
    pins.view.files.named = pins.view.files.held;
    let source = Source {
        role,
        backing: Backing {
            epoch: EPOCH,
            policy: VIEW.policy,
            image: [18; 32],
            objects,
        },
        trace: Rc::default(),
        fixture,
    };
    (pins, fx.kernel, fx.manager, source, fx.clock)
}

type Rig = Resolver<'static, Wire, Bus, Source, Time, AccountFixture>;
fn rig(role: Role) -> (Rig, Rc<Trace>) {
    let (pins, kernel, manager, source, clock) = inputs(role);
    let trace = source.trace.clone();
    let fixture = source.fixture.clone();
    let resolver = Resolver::with_origin(
        role,
        pins,
        source.backing,
        (kernel, manager, source, clock),
        fixture,
    )
    .unwrap();
    (resolver, trace)
}

fn client(r: &mut Rig, site: Site<'_>, challenge: u8, drift: bool) -> Checked<Agreement> {
    r.run(100, |rt| {
        rt.kernel.reset();
        rt.kernel.challenge = [challenge; 32];
        rt.kernel.incoming = reply(
            Call {
                operation: site.parts().0,
                challenge: rt.kernel.challenge,
                ..CALL
            },
            drift,
        );
        rt.client_inner(site, 100, qualified, Some(&mut provider(false)))
    })
}

fn service(r: &mut Rig) -> Checked<()> {
    r.run(120, |rt| {
        rt.kernel.reset();
        rt.serve_inner(120, qualified, Some(&mut provider(false)))
    })
}

#[test]
fn fixed_resolver_checks_enrollment_and_requests_before_accessing_live_accounts() {
    let (pins, kernel, manager, source, clock) = inputs(Role::Service);
    let mut stale = source.backing;
    stale.objects[3].ino = 0;
    assert!(matches!(
        Resolver::fresh_boot(Role::Service, pins, stale, kernel, manager, source, clock),
        Err(Stop::Enrollment)
    ));

    let (pins, kernel, manager, source, clock) = inputs(Role::Candidate);
    let mut r = Resolver::fresh_boot(
        Role::Candidate,
        pins,
        source.backing,
        kernel,
        manager,
        source,
        clock,
    )
    .unwrap();
    assert_eq!(
        r.client(Site::Bind("123"), 100, |_| qualified(100)).err(),
        Some(Stop::Local(Refusal::InvalidLogin))
    );
    assert_eq!(r.serve(120, qualified), Err(Stop::Enrollment));
    assert!(r.runtime.kernel.limits.is_empty());
}

#[test]
fn candidate_keeps_replay_state_with_fresh_native_reads_at_each_site() {
    let (mut r, trace) = rig(Role::Candidate);
    let answer = client(&mut r, BIND, 1, false).unwrap();
    assert_eq!(
        (answer.uid, answer.primary_gid, answer.administrative),
        (1061, 1072, false)
    );
    for (site, challenge) in [
        (Site::Revalidate("fixture", "1061", 1072), 2),
        (Site::Preflight("fixture", "1061", 1072), 3),
    ] {
        client(&mut r, site, challenge, false).unwrap();
    }
    assert_eq!(client(&mut r, BIND, 3, false).err(), Some(Stop::Replay));
    assert!(trace.peer_checks.get() > 3);
    assert_eq!(trace.watches_dropped.get(), 4);
}

#[test]
fn candidate_late_backing_loss_or_new_inode_overrides_agreement_and_disagreement() {
    for disagreement in [false, true] {
        let (mut good, baseline) = rig(Role::Candidate);
        assert_eq!(
            client(&mut good, BIND, 7, disagreement).err(),
            disagreement.then_some(Stop::Compare(Refusal::Disagreement))
        );
        let final_check = baseline.backing_calls.get();
        assert!(final_check > 16);
        for replace in [false, true] {
            let (mut r, trace) = rig(Role::Candidate);
            if replace {
                // Replace before the final native re-open, keeping the bytes identical.
                trace.replace_at.set(Some(final_check - 1));
            } else {
                // Lose independent proof after the final native reads.
                trace.stale_at.set(Some(final_check));
            }
            assert_eq!(
                client(&mut r, BIND, 7, disagreement).err(),
                Some(Stop::Missing)
            );
            assert!(!r.runtime.kernel.sent.is_empty());
            assert_eq!(trace.watches_dropped.get(), 1);
            assert!(r.runtime.custody.active.is_none());
            if !replace {
                assert_eq!(client(&mut r, BIND, 7, false).err(), Some(Stop::Replay));
            }
        }
    }
}

#[test]
fn service_rechecks_native_names_on_its_last_bracket_and_preserves_replay() {
    let (mut control, baseline) = rig(Role::Service);
    service(&mut control).unwrap();
    assert_eq!(control.runtime.draining.len(), 1);
    assert_eq!(baseline.cutoff.get(), 100);
    let final_check = baseline.backing_calls.get();
    assert!(final_check > 4);

    for (check, replaced, sent) in [
        (final_check - 3, true, false),
        (final_check - 1, true, true),
        (final_check, false, true),
    ] {
        let (mut r, trace) = rig(Role::Service);
        if replaced {
            trace.replace_at.set(Some(check));
        } else {
            trace.stale_at.set(Some(check));
        }
        assert_eq!(service(&mut r), Err(Stop::Missing));
        assert_eq!(!r.runtime.kernel.sent.is_empty(), sent);
        assert!(r.runtime.draining.is_empty());
        assert_eq!(trace.watches_dropped.get(), 1);
        if !replaced {
            assert_eq!(service(&mut r), Err(Stop::Replay));
        }
    }
}

#[test]
fn stale_enrolled_mount_refuses_both_roles_and_expiry_at_tightening_stops_service() {
    for role in ROLES {
        let (mut r, _) = rig(role);
        r.runtime.custody.backing.objects[0].mount ^= 1;
        r.runtime.custody.evidence.backing = r.runtime.custody.backing;
        assert_eq!(
            match role {
                Role::Candidate => client(&mut r, BIND, 7, false).map(|_| ()),
                Role::Service => service(&mut r),
            },
            Err(Stop::Missing)
        );
        assert!(r.runtime.kernel.limits.is_empty());
    }
    let (mut r, trace) = rig(Role::Service);
    trace.expires_after_tighten.set(true);
    assert_eq!(service(&mut r), Err(Stop::Missing));
    assert_eq!(trace.cutoff.get(), 100);
    assert_eq!(trace.watches_dropped.get(), 1);
    assert!(r.runtime.kernel.sent.is_empty());
    // Only open and the request read ran. Even entering the EOF read would
    // append a third limit (100) before the expired guard could stop it.
    assert_eq!(r.runtime.kernel.limits, [120, 120]);
    // A fresh time window must not make the consumed challenge usable again.
    trace.expire.set(false);
    trace.expires_after_tighten.set(false);
    assert_eq!(service(&mut r), Err(Stop::Replay));
}
