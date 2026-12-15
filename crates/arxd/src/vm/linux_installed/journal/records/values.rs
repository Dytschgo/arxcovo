//! The complete list of plain record fields. In particular Binding has no Wire
//! implementation. Only the actor can supply its missing, locally attested scope.
#![forbid(unsafe_code)]

use super::codec::{BAD, Body, Wire, read, require};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OwnedTestVm},
    store::vm::linux_test::{BootEpoch, BootRequest},
    vm::{
        Action, VmPolicy,
        linux_test_admission::{
            Assets, Binding, BootSubject, Claim, Counts, Cpus, EndpointBinding, HeldImmutable,
            Hierarchy, HostSample, Idle, ImmutableAsset, Owner, Peak, Rate, RecipePin, Result,
            Scope, ScopeAccounting, ScopeRole, Sharing, Stamp, StorageGrowth, StorageSample,
            TimePair, Validity,
            native::{
                ReplayQuery, ReserveAttempt, ResourceCharge, StorageWriterGrant, decode_action,
                encode_action,
            },
            network::{Descriptor, GuestNetwork, Listener, NetworkReceipt, NetworkSubject, Plan},
            owner_custody::{InstalledOwnerScope, Invocation, ScopeIdentity},
        },
        paths::{ArtifactPin, FileIdentity},
    },
};
use sha2::{Digest, Sha256};

macro_rules! fields {
    ($($name:ident { $($field:ident),+ })+) => {$(
        impl Wire for $name {
            fn put(&self,out:&mut Body)->Result<()> {
                $(self.$field.put(out)?;)+
                Ok(())
            }
            fn get(input:&mut &[u8])->Result<Self> {
                Ok(Self { $($field:read(input)?),+ })
            }
        }
    )+};
}

fields! {
    OwnedTestVm {owner,vm_id,generation,claim}
    BootIdentity {vm,boot_id}
    Owner {uid,primary_gid,peer,session}
    BootSubject {store,operation,action,phase,vm,generation,boot_nonce}
    VmPolicy {disk_cap,free_floor,ram_reserve,max_guest_ram,max_vcpus}
    ReplayQuery {installation,principal,owner,boot,subject}
    BootEpoch {epoch,request}
    BootRequest {operation,activity,boot,worker,transport}
    ResourceCharge {vcpus,memory_bytes,tasks,disk_bytes,inodes}
    EndpointBinding {monitor,guest}
    ReserveAttempt {query,prep_operation,run_epoch,leaf,charge,endpoints}
    StorageWriterGrant {binding,epoch}
    FileIdentity {volume,file}
    ArtifactPin {size,sha256}
    RecipePin {digest,max_ram}
    ImmutableAsset {held,anchor,pin,verity}
    HeldImmutable {identity,anchor,readonly_regular,measured_verity}
    Assets {qemu,code,vars,disk,seed,golden,runtime_closure}
    Claim {id,writer_epoch,workspace_mount,outer_mount}
    Peak {vcpus,cpus,guest_bytes,leaf_overhead,external_overhead,tasks,disk_bytes,inodes}
    Scope {directory,parent,role,sharing}
    TimePair {monotonic,utc_ms}
    Validity {issued,operation,claim,phase,lease}
    NetworkSubject {host_boot,stack,recipe}
    Plan {code,vars,disk,seed,golden,qmp,guest,descriptors}
    Descriptor {number,object}
    Rate {quota,period}
    Counts {bytes,tasks}
    ScopeAccounting {directory,outstanding,bandwidth,materialized}
    HostSample {possible_cpus,online,owner_eligible,child_affinity,mem_available_kib,page_size,outstanding_host_bytes,materialized_host_bytes,accounting}
    Stamp {monotonic,utc_ms}
    Idle {owner,boot,source,continuous_from,source_capture}
    StorageGrowth {bytes,inodes}
    StorageSample {workspace,outer,pending}
    Listener {positive_control,tcp_accepts,udp_receipts,settled}
    NetworkReceipt {subject,issued,expires,challenge,completed_challenge,witnesses,guest}
    Invocation {id,process,image}
    ScopeIdentity {enrollment,issuer_epoch,service,actor,boot,pid_namespace,user_namespace,cgroup_namespace,mount_namespace,policy_generation,workload_policy,writer_epoch,owner}
}

macro_rules! tags {
    ($name:ident { $($variant:ident = $tag:literal),+ }) => {
        impl Wire for $name {
            fn put(&self,out:&mut Body)->Result<()> {
                let tag:u8=match self {$(Self::$variant=>$tag),+};
                tag.put(out)
            }
            fn get(input:&mut &[u8])->Result<Self> {
                match u8::get(input)? { $($tag=>Ok(Self::$variant),)+ _=>Err(BAD) }
            }
        }
    };
}
tags!(Sharing {Owner=0, VmOnly=1});
tags!(ScopeRole {HostRoot=0, Slice=1, InstalledUnit=2, Delegation=3, Leaf=4});
tags!(GuestNetwork {RestrictedDhcp=0, Incomplete=1});

impl Wire for Action {
    fn put(&self, out: &mut Body) -> Result<()> {
        encode_action(*self)?.put(out)
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        decode_action(read(input)?)
    }
}

impl Wire for [Listener; 4] {
    fn put(&self, out: &mut Body) -> Result<()> {
        for item in self {
            item.put(out)?;
        }
        Ok(())
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        Ok([read(input)?, read(input)?, read(input)?, read(input)?])
    }
}

impl Wire for Cpus {
    fn put(&self, out: &mut Body) -> Result<()> {
        self.control_value().put(out)
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        let text = String::get(input)?;
        let value = Self::parse(text.as_bytes())?;
        require(value.control_value() == text)?;
        Ok(value)
    }
}

impl Wire for Hierarchy {
    fn put(&self, out: &mut Body) -> Result<()> {
        self.boot.put(out)?;
        self.namespace.put(out)?;
        self.mount.put(out)?;
        self.scopes().to_vec().put(out)
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        Self::from_held_path(
            read(input)?,
            read(input)?,
            read(input)?,
            Vec::<Scope>::get(input)?,
        )
    }
}

/// Fixed-size lookup key. Preserve the exact principal bytes and their length,
/// including embedded zeros. The service compares its own canonical key.
pub(super) fn query_key(q: &ReplayQuery) -> Result<Vec<u8>> {
    q.validate()?;
    let mut out = Body::default();
    q.installation.put(&mut out)?;
    q.principal.put(&mut out)?;
    out.bytes(&[0; 256][q.principal.len()..])?;
    q.owner.put(&mut out)?;
    q.boot.put(&mut out)?;
    q.subject.put(&mut out)?;
    Ok(out.finish())
}

fn fields(b: &Binding, out: &mut Body) -> Result<()> {
    b.subject.put(out)?;
    b.recipe.put(out)?;
    b.assets.put(out)?;
    b.claim.put(out)?;
    b.peak.put(out)?;
    b.hierarchy.put(out)?;
    b.issuer_epoch.put(out)?;
    b.activity_source.put(out)?;
    b.validity.put(out)?;
    b.network.put(out)?;
    b.plan.put(out)
}

pub(super) fn digest(b: &Binding) -> Result<[u8; 32]> {
    let mut out = Body::default();
    b.owner.put(&mut out)?;
    b.owner_scope.identity().put(&mut out)?;
    fields(b, &mut out)?;
    Ok(Sha256::digest(out.finish()).into())
}

pub(super) fn binding_reply(b: &Binding, out: &mut Body) -> Result<()> {
    digest(b)?.put(out)?;
    b.owner.put(out)?;
    fields(b, out)
}

pub(super) fn binding(mut input: &[u8], owner_scope: &InstalledOwnerScope) -> Result<Binding> {
    let expected: [u8; 32] = read(&mut input)?;
    let b = Binding {
        owner: read(&mut input)?,
        owner_scope: *owner_scope,
        subject: read(&mut input)?,
        recipe: read(&mut input)?,
        assets: read(&mut input)?,
        claim: read(&mut input)?,
        peak: read(&mut input)?,
        hierarchy: read(&mut input)?,
        issuer_epoch: read(&mut input)?,
        activity_source: read(&mut input)?,
        validity: read(&mut input)?,
        network: read(&mut input)?,
        plan: read(&mut input)?,
    };
    require(input.is_empty() && digest(&b)? == expected)?;
    Ok(b)
}
