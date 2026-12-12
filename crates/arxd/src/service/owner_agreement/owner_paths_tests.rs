//! Exercise the actual config API with the existing guest custody fixtures.
//! Both sides retain their boot ledgers and process the real wire bytes.
//! Only the account files and workspace are local, private temporary fixtures.
use super::*;
use crate::service::{
    config::{
        Resolver as ConfigResolver, ServiceConfig,
        owner_linux::{LinuxOwnerRequest, preflight_paired_binding},
    },
    layout::Layout,
    preflight::ExecutionUnavailable,
};
use lookup::tests::{Call as LookupCall, LOGIN};
use native_transport::{Monotonic, Pidfd};
use owner_paths::OwnerResolver;
use sha2::{Digest as _, Sha256};
use std::cell::RefCell;
#[path = "guest_roles_tests.rs"]
mod guest;

fn bind(
    layout: &Layout,
    resolver: &OwnerResolver<'_>,
    workspace: &tempfile::TempDir,
) -> Result<ServiceConfig, Error> {
    ServiceConfig::from_linux_owner_request(
        &LinuxOwnerRequest {
            owner_account: LOGIN,
            client_account: LOGIN,
            workspace: workspace.path().to_str().unwrap(),
            environment: &[],
            agents: &[("proof".into(), "a".repeat(64))],
        },
        layout,
        resolver,
    )
}

// Feed each authenticated request to the other guest resolver, including
// the implicit second call made by from_linux_owner_request. Never supply a
// precomputed Agreement or an Account to the config API.
fn paired(change_from: usize) -> (OwnerResolver<'static>, Rc<Trace>, Rc<Trace>) {
    let (mut candidate, local) = rig(Role::Candidate);
    let (service, host) = rig(Role::Service);
    let service = Rc::new(RefCell::new(service));
    let mut count = 0;
    let resolver = OwnerResolver::for_fixture(move |site| {
        count += 1;
        let changed = count >= change_from;
        let other = service.clone();
        candidate.run(100, |rt| {
            rt.kernel.reset();
            rt.kernel.challenge = [u8::try_from(count).unwrap(); 32];
            rt.kernel.incoming.clear();
            let operation = site.parts().0;
            rt.kernel.responder = Some(Box::new(move |bytes| {
                let request = codec::decode_request(bytes, EPOCH, 5).unwrap();
                assert_eq!(request.operation, operation);
                assert!(request.login == LOGIN);
                assert_eq!((request.local_uid, request.local_gid), (1061, 1072));
                let mut server = other.borrow_mut();
                server
                    .run(120, |s| {
                        s.kernel.reset();
                        s.kernel.incoming = bytes.to_vec();
                        let mut host = provider(changed);
                        s.serve_inner(
                            120,
                            |call| guest::live(Role::Service, changed, call),
                            Some(&mut host),
                        )?;
                        let gid = if changed { 1073 } else { 1072 };
                        assert_eq!(host.calls[2], LookupCall::Primary(gid));
                        assert_eq!(
                            host.calls[3],
                            LookupCall::Membership(LOGIN.as_bytes().to_vec(), gid)
                        );
                        Ok(s.kernel.sent.clone())
                    })
                    .unwrap()
            }));
            rt.client_inner(
                site,
                100,
                |call| guest::live(Role::Candidate, changed, call),
                Some(&mut provider(false)),
            )
        })
    });
    (resolver, local, host)
}

fn disagreement(operation: Operation) -> (Operation, Checked<()>) {
    (operation, Err(Stop::Compare(Refusal::Disagreement)))
}

#[test]
fn actual_binding_revalidation_and_prior_preflight_require_live_agreement() {
    use Operation::{Bind, Preflight, Revalidate};
    let layout = Layout::system().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (control, candidate, service) = paired(usize::MAX);
    let config = bind(&layout, &control, &workspace).unwrap();
    config.revalidate(&layout, &control).unwrap();
    let credential = config.linux_owner_preflight(&layout, &control).unwrap();
    assert_eq!((credential.uid(), credential.primary_gid()), (1061, 1072));
    let bytes = config.serialized(false).unwrap();
    let pin: Digest = Sha256::digest(&bytes).into();
    preflight_paired_binding(&bytes, &pin, &layout, &control).unwrap();
    assert_eq!(
        control.take_decisions(),
        [Bind, Revalidate, Revalidate, Preflight, Preflight].map(|op| (op, Ok(())))
    );
    for trace in [candidate, service] {
        assert_eq!(trace.watches_dropped.get(), 5);
    }

    let (changed, candidate, service) = paired(1);
    assert_eq!(
        bind(&layout, &changed, &workspace).err(),
        Some(Error::Identity)
    );
    assert_eq!(changed.take_decisions(), [disagreement(Bind)]);
    assert_eq!(config.revalidate(&layout, &changed), Err(Error::Identity));
    assert_eq!(changed.take_decisions(), [disagreement(Revalidate)]);
    assert_eq!(
        ServiceConfig::parse_inventory(&bytes, &layout, &changed).err(),
        Some(Error::Identity)
    );
    assert_eq!(changed.take_decisions(), [disagreement(Revalidate)]);
    assert_eq!(
        preflight_paired_binding(&bytes, &pin, &layout, &changed),
        Err(ExecutionUnavailable::PreflightFailed)
    );
    assert_eq!(changed.take_decisions(), [disagreement(Preflight)]);
    assert!(config.serialized(false).unwrap() == bytes);
    for trace in [candidate, service] {
        assert_eq!(trace.watches_dropped.get(), 4);
    }
}

#[test]
fn bind_cannot_reuse_the_first_observation_during_parse() {
    let layout = Layout::system().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (resolver, local, remote) = paired(2);
    assert_eq!(
        bind(&layout, &resolver, &workspace).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        resolver.take_decisions(),
        [
            (Operation::Bind, Ok(())),
            disagreement(Operation::Revalidate)
        ]
    );
    assert_eq!(local.watches_dropped.get(), 2);
    assert_eq!(remote.watches_dropped.get(), 2);
}

#[test]
fn exact_bytes_and_stored_ids_are_separate_requirements() {
    let layout = Layout::system().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (resolver, _, _) = paired(usize::MAX);
    let config = bind(&layout, &resolver, &workspace).unwrap();
    let bytes = config.serialized(false).unwrap();
    let pin: Digest = Sha256::digest(&bytes).into();
    assert_eq!(resolver.take_decisions().len(), 2);
    let mut wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    wire["owner"]["linux_account"]["primary_gid"] = 1073.into();
    let altered = serde_json::to_vec(&wire).unwrap();
    assert_eq!(
        preflight_paired_binding(&altered, &pin, &layout, &resolver),
        Err(ExecutionUnavailable::PreflightFailed)
    );
    assert!(resolver.take_decisions().is_empty());
    assert_eq!(
        ServiceConfig::parse(&altered, &layout, &resolver).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        resolver.take_decisions(),
        [(
            Operation::Revalidate,
            Err(Stop::Compare(Refusal::StoredIdsChanged))
        )]
    );
    // Same primary, different stored UID. Keep a canonical encoding here so
    // the independent pin check is the only reason to reject a modified copy.
    let prior = String::from_utf8(bytes)
        .unwrap()
        .replace("\"1061\"", "\"1062\"");
    assert_eq!(
        preflight_paired_binding(prior.as_bytes(), &pin, &layout, &resolver),
        Err(ExecutionUnavailable::PreflightFailed)
    );
    assert!(resolver.take_decisions().is_empty());
    let other_pin = Sha256::digest(prior.as_bytes()).into();
    assert_eq!(
        preflight_paired_binding(prior.as_bytes(), &other_pin, &layout, &resolver),
        Err(ExecutionUnavailable::PreflightFailed)
    );
    assert_eq!(
        resolver.take_decisions(),
        [(
            Operation::Preflight,
            Err(Stop::Compare(Refusal::StoredIdsChanged))
        )]
    );
}

#[test]
fn final_evidence_loss_overrides_both_decisions_at_the_actual_call_sites() {
    let layout = Layout::system().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (control, trace, _) = paired(usize::MAX);
    let config = bind(&layout, &control, &workspace).unwrap();
    let before = trace.backing_calls.get();
    config.linux_owner_preflight(&layout, &control).unwrap();
    let final_check = trace.backing_calls.get() - before;
    assert!(final_check > 16);

    for change_from in [1, usize::MAX] {
        let (resolver, local, remote) = paired(change_from);
        for op in [Operation::Bind, Operation::Revalidate, Operation::Preflight] {
            local
                .stale_at
                .set(Some(local.backing_calls.get() + final_check));
            match op {
                Operation::Bind => {
                    assert_eq!(
                        bind(&layout, &resolver, &workspace).err(),
                        Some(Error::Identity)
                    )
                }
                Operation::Revalidate => {
                    assert_eq!(config.revalidate(&layout, &resolver), Err(Error::Identity))
                }
                Operation::Preflight => assert_eq!(
                    config.linux_owner_preflight(&layout, &resolver).err(),
                    Some(ExecutionUnavailable::PreflightFailed)
                ),
            }
            assert_eq!(resolver.take_decisions(), [(op, Err(Stop::Missing))]);
        }
        assert_eq!(remote.watches_dropped.get(), 3);
        assert_eq!(local.watches_dropped.get(), 3);
    }
}

// Native constructor, no manager or guest evidence. An unavailable external
// deadline guard must stop every call before touching accounts or the socket.
struct Unavailable;
impl Manager<Pidfd> for Unavailable {
    fn observe(&mut self, _: &Pidfd, _: Ns) -> Observation<Managed> {
        unreachable!()
    }
}
impl Evidence<Pidfd> for Unavailable {
    type Deadline = Timer;
    type Pin = ();
    fn enforce(&mut self, _: Role, _: Ns) -> Observation<Timer> {
        Err(Missing)
    }
    fn backing(&mut self, _: Role, _: Ns) -> Observation<Backing> {
        unreachable!()
    }
    fn launches(&mut self, _: Ns) -> Observation<Launches> {
        unreachable!()
    }
    fn pin(&mut self, _: &Pidfd, _: Ns) -> Observation<()> {
        unreachable!()
    }
    fn peer(&mut self, _: &(), _: Option<&Pidfd>, _: Ns) -> Observation<Peer> {
        unreachable!()
    }
}

#[test]
fn native_candidate_never_falls_back_when_external_proof_is_unavailable() {
    let layout = Layout::system().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (pins, _, _, source, _) = inputs(Role::Candidate);
    let resolver = OwnerResolver::candidate(
        LOGIN,
        pins,
        source.backing,
        Unavailable,
        Unavailable,
        |_| Ok(Monotonic.now()? + 1_000_000_000),
        |_| -> Observation<lookup::tests::Evidence> { unreachable!() },
    )
    .unwrap();
    assert_eq!(resolver.account(LOGIN).err(), Some(Error::Identity));
    assert_eq!(
        resolver.linux_owner_account(LOGIN).err(),
        Some(Error::Identity)
    );
    assert!(resolver.take_decisions().is_empty());
    assert_eq!(
        resolver.resolve_linux_owner(Site::Bind("other")).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        resolver.take_decisions(),
        [(Operation::Bind, Err(Stop::Enrollment))]
    );
    assert_eq!(
        bind(&layout, &resolver, &workspace).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        resolver.take_decisions(),
        [(Operation::Bind, Err(Stop::Missing))]
    );
}
