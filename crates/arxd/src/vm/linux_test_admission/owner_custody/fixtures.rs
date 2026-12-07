#![forbid(unsafe_code)]

use super::{
    super::{ChannelCustody, Rights},
    *,
};

struct ScopeFixture(ScopeIdentity, ScopeIdentity);

impl ScopeWitness for ScopeFixture {
    fn enrollment(&self) -> Result<ScopeIdentity> {
        Ok(self.0)
    }

    fn observe_invocations(&self) -> Result<ScopeIdentity> {
        Ok(self.1)
    }
}

pub(in crate::vm) fn attest_scope(
    enrolled: &ScopeIdentity,
    observed: &ScopeIdentity,
) -> Result<InstalledOwnerScope> {
    InstalledOwnerScope::attest(&ScopeFixture(*enrolled, *observed))
}

pub(in crate::vm::linux_test_admission) fn scope(
    owner: Owner,
    issuer_epoch: Id,
) -> InstalledOwnerScope {
    let invocation = |id| Invocation {
        id: [id; 16],
        process: [id + 1; 16],
        image: FileIdentity {
            volume: 1,
            file: [id + 2; 16],
        },
    };
    let identity = ScopeIdentity {
        enrollment: [100; 16],
        issuer_epoch,
        service: invocation(101),
        actor: invocation(104),
        boot: [28; 16],
        pid_namespace: [108; 16],
        user_namespace: [109; 16],
        cgroup_namespace: [29; 16],
        mount_namespace: [110; 16],
        policy_generation: 1,
        workload_policy: [111; 32],
        writer_epoch: [32; 16],
        owner,
    };
    InstalledOwnerScope::attest(&ScopeFixture(identity, identity)).unwrap()
}

struct ChildFixture(Id, ChildEvidence);

impl ChildCustody for ChildFixture {
    fn identity(&self) -> Id {
        self.0
    }
}

impl ChildWitness for ChildFixture {
    fn observe_owner_child(&self) -> Result<ChildEvidence> {
        let evidence = &self.1;
        Ok(ChildEvidence {
            scope: evidence.scope,
            subject: evidence.subject,
            identity: evidence.identity,
            leaf: evidence.leaf,
            credentials: evidence.credentials,
            workload_policy: evidence.workload_policy,
        })
    }
}

fn child_fixture(binding: &Binding, child: Id) -> ChildFixture {
    ChildFixture(
        child,
        ChildEvidence {
            scope: binding.owner_scope,
            subject: binding.subject,
            identity: child,
            leaf: binding.hierarchy.leaf().unwrap(),
            credentials: Credentials {
                uids: [binding.owner.uid; 4],
                gids: [binding.owner.primary_gid; 4],
                masks: [0; 5],
                no_new_privs: 1,
                groups: 0,
            },
            workload_policy: binding.owner_scope.identity().workload_policy,
        },
    )
}

pub(in crate::vm::linux_test_admission) fn child_rights(binding: &Binding, child: Id) -> Rights {
    Rights::InstallingOwner(Box::new(
        OwnerChildProof::observe(binding, &child_fixture(binding, child)).unwrap(),
    ))
}

struct EndpointsFixture<'a>(&'a Binding, EndpointBinding, Option<(Id, Id)>);

impl EndpointWitness for EndpointsFixture<'_> {
    fn observe_endpoints(&self) -> Result<EndpointEvidence> {
        Ok(EndpointEvidence {
            scope: self.0.owner_scope,
            subject: self.0.subject,
            endpoints: self.1,
            stage: self
                .2
                .map_or(EndpointStage::Private, |(monitor_peer, guest_peer)| {
                    EndpointStage::Connected {
                        monitor_peer,
                        guest_peer,
                    }
                }),
        })
    }
}

pub(in crate::vm::linux_test_admission) fn endpoints(
    binding: &Binding,
    ends: EndpointBinding,
    child: Option<Id>,
) -> ChannelCustody {
    let live = child.map(|id| child_fixture(binding, id));
    let proof = EndpointProof::observe(
        binding,
        ends,
        live.as_ref(),
        &EndpointsFixture(binding, ends, child.map(|id| (id, id))),
    )
    .unwrap();
    ChannelCustody::InstallingOwnerChannels(Box::new(proof))
}

#[test]
fn child_requires_all_credential_slots_and_the_exact_installed_policy() {
    let binding = super::super::tests::make_binding(std::time::Instant::now());
    let child = [80; 16];
    let check = |mutate: &dyn Fn(&mut ChildEvidence)| {
        let mut held = child_fixture(&binding, child);
        mutate(&mut held.1);
        assert_eq!(
            OwnerChildProof::observe(&binding, &held).err(),
            Some(Refusal::Child)
        );
    };
    assert!(OwnerChildProof::observe(&binding, &child_fixture(&binding, child)).is_ok());
    for index in 0..4 {
        check(&|evidence| evidence.credentials.uids[index] = 0);
        check(&|evidence| evidence.credentials.gids[index] = 0);
    }
    for index in 0..5 {
        check(&|evidence| evidence.credentials.masks[index] = 1);
    }
    check(&|evidence| evidence.credentials.groups = 1);
    check(&|evidence| evidence.credentials.no_new_privs = 0);
    check(&|evidence| evidence.workload_policy = [1; 32]);
    check(&|evidence| evidence.identity = [2; 16]);
    check(&|evidence| evidence.subject.boot_nonce = [2; 16]);
    check(&|evidence| evidence.leaf.file = [2; 16]);
}

#[test]
fn stale_invocation_owner_shell_and_missing_fences_refuse_scope() {
    let binding = super::super::tests::make_binding(std::time::Instant::now());
    let scope = binding.owner_scope.identity();
    for mutate in [
        |live: &mut ScopeIdentity| live.service.id = [1; 16],
        |live: &mut ScopeIdentity| live.actor.id = [1; 16],
        |live: &mut ScopeIdentity| live.actor.process = [1; 16],
        |live: &mut ScopeIdentity| live.actor.image.file = [1; 16],
        |live: &mut ScopeIdentity| live.boot = [1; 16],
        |live: &mut ScopeIdentity| live.pid_namespace = [1; 16],
        |live: &mut ScopeIdentity| live.policy_generation += 1,
        |live: &mut ScopeIdentity| live.writer_epoch = [1; 16],
    ] {
        let mut live = scope;
        mutate(&mut live);
        assert_eq!(
            InstalledOwnerScope::attest(&ScopeFixture(scope, live)),
            Err(Refusal::Binding)
        );
    }
    for absent in [
        ScopeIdentity {
            writer_epoch: [0; 16],
            ..scope
        },
        ScopeIdentity {
            workload_policy: [0; 32],
            ..scope
        },
    ] {
        assert_eq!(
            InstalledOwnerScope::attest(&ScopeFixture(absent, absent)),
            Err(Refusal::Binding)
        );
    }
}

#[test]
fn proofs_observed_under_a_retired_writer_epoch_cannot_attest_the_new_binding() {
    let original = super::super::tests::make_binding(std::time::Instant::now());
    let child = [80; 16];
    let endpoints = EndpointBinding {
        monitor: [81; 16],
        guest: [82; 16],
    };
    let held = child_fixture(&original, child);
    let stale_endpoints = EndpointsFixture(&original, endpoints, Some((child, child)));

    let mut binding = original.clone();
    let mut current = binding.owner_scope.identity();
    current.writer_epoch = [99; 16];
    binding.claim.writer_epoch = current.writer_epoch;
    binding.owner_scope = attest_scope(&current, &current).unwrap();
    assert_eq!(
        OwnerChildProof::observe(&binding, &held).err(),
        Some(Refusal::Child)
    );
    assert_eq!(
        EndpointProof::observe(&binding, endpoints, Some(&held), &stale_endpoints).err(),
        Some(Refusal::Network)
    );
}

#[test]
fn endpoint_proof_rejects_foreign_or_premature_connections() {
    let binding = super::super::tests::make_binding(std::time::Instant::now());
    let ends = EndpointBinding {
        monitor: [81; 16],
        guest: [82; 16],
    };
    let child = [80; 16];
    let foreign = [83; 16];
    let held = child_fixture(&binding, child);
    for peers in [(child, foreign), (foreign, child), (foreign, foreign)] {
        let endpoints = EndpointsFixture(&binding, ends, Some(peers));
        assert_eq!(
            EndpointProof::observe(&binding, ends, Some(&held), &endpoints).err(),
            Some(Refusal::Network)
        );
    }
    let connected = EndpointsFixture(&binding, ends, Some((child, child)));
    let private = EndpointsFixture(&binding, ends, None);
    assert!(EndpointProof::observe(&binding, ends, Some(&held), &connected).is_ok());
    assert!(EndpointProof::observe(&binding, ends, None::<&ChildFixture>, &private).is_ok());
    assert!(EndpointProof::observe(&binding, ends, None::<&ChildFixture>, &connected).is_err());
    assert!(EndpointProof::observe(&binding, ends, Some(&held), &private).is_err());
}
