//! Actor dispatcher wire forms, nested-request eligibility, descriptor framing and the actor's
//! control lane (grants, revoke and guest-link polls).
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::{
    clock::KernelClock,
    peer::wire::PeerStream,
    protocol::{Binding, Role},
};
use crate::vm::linux_kvm_worker::{Error as WorkerError, JournalAuthority};
use lane::{control_reply, link_up};
use std::{io::Read, path::Path, sync::atomic::AtomicUsize};

#[test]
fn revoke_ack_wire_is_strict_little_endian() {
    let reports = [
        ([9; 16], EffectReport::Delivered),
        ([8; 16], EffectReport::Uncertain),
    ];
    let out = encode_ack(7, &reports).unwrap();
    assert_eq!(out.len(), 10 + 2 * 17);
    assert_eq!(out[..8], 7u64.to_le_bytes());
    assert_eq!(out[8..10], 2u16.to_le_bytes());
    assert_eq!((&out[10..26], out[26]), (&[9; 16][..], 1));
    assert_eq!((&out[27..43], out[43]), (&[8; 16][..], 2));
    assert_eq!(encode_ack(7, &[]).unwrap(), [7, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn only_start_and_stop_grant_kinds_map_to_actor_fences() {
    assert!(matches!(effect_kind(2), Ok(EffectKind::Start)));
    assert!(matches!(effect_kind(3), Ok(EffectKind::Stop)));
    for code in [0, 1, 4, u8::MAX] {
        assert!(effect_kind(code).is_err(), "{code}");
    }
}

#[test]
fn nested_journal_outside_a_served_request_refuses_without_io() {
    let (actor, mut service) = UnixStream::pair().unwrap();
    let binding = Binding {
        challenge: [1; 16],
        installation: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
    };
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let channel = ActorChannel::new(
        PeerStream::local(actor).unwrap(),
        Session::new(Role::Actor, binding).unwrap(),
        clock,
    )
    .unwrap();
    assert!(channel.journal(None, Vec::new(), &[]).is_err());
    service.set_nonblocking(true).unwrap();
    let mut byte = [0; 1];
    let err = service.read(&mut byte).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "nothing was written");
}

/// ADR 0101 A.5: a nested journal frame never outlives the operation entered on the actor's
/// thread; an expired operation sends nothing at all.
#[test]
fn a_nested_journal_never_outlives_the_operation_entered_on_its_thread() {
    use crate::service::linux_test_installed::peer::{Latch, OperationContext};
    let (actor, mut service) = UnixStream::pair().unwrap();
    let binding = Binding {
        challenge: [1; 16],
        installation: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
    };
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let channel = ActorChannel::new(
        PeerStream::local(actor).unwrap(),
        Session::new(Role::Actor, binding).unwrap(),
        Arc::clone(&clock),
    )
    .unwrap();
    let mut session = Session::new(Role::Service, binding).unwrap();
    let start = clock.sample().unwrap().release().monotonic_ms;
    let request = session
        .next(
            Verb::GuestDispose,
            Scope::default(),
            start + 60_000,
            Vec::new(),
        )
        .unwrap();
    write_frame(&mut service, &request).unwrap();
    assert!(channel.next_request().unwrap().is_some());
    let operation =
        |cutoff| OperationContext::enrollment_only([7; 16], 7, cutoff, Arc::new(Latch::default()));
    {
        let expired = operation(std::time::Instant::now());
        let _entered = expired.enter().unwrap();
        assert!(channel.journal(None, Vec::new(), &[]).is_err());
    }
    service.set_nonblocking(true).unwrap();
    let mut byte = [0; 1];
    let err = service.read(&mut byte).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "nothing was written");
    service.set_nonblocking(false).unwrap();
    // A live operation ending long before `NESTED` and the served request bounds the frame.
    let at = clock.sample().unwrap().release().monotonic_ms;
    let live = operation(std::time::Instant::now() + Duration::from_millis(600));
    let entered = live.enter().unwrap();
    assert!(
        channel.journal(None, b"{}".to_vec(), &[]).is_err(),
        "no reply"
    );
    drop(entered);
    let nested = read_frame(&mut service).unwrap();
    assert_eq!(nested.verb, Verb::Journal);
    assert!(
        nested.deadline_mono_ms <= at + 601,
        "{} > {}",
        nested.deadline_mono_ms,
        at + 601
    );
}

fn effects() -> PublicEffects {
    PublicEffects::new(5, || Ok(1_000)).unwrap()
}

fn boot() -> BootIdentity {
    BootIdentity {
        vm: crate::mcp::vm::linux_test_run::OwnedTestVm {
            owner: [1; 16],
            vm_id: [2; 16],
            generation: [3; 16],
            claim: [4; 16],
        },
        boot_id: [5; 16],
    }
}

fn control_frame(verb: Verb, body: Vec<u8>) -> Frame {
    let binding = Binding {
        challenge: [1; 16],
        installation: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
    };
    let mut session = Session::new(Role::Service, binding).unwrap();
    session.next(verb, Scope::default(), 9_999, body).unwrap()
}

#[test]
fn a_guest_link_reads_up_only_while_its_monitor_holds_the_sender() {
    let links = GuestLinks::default();
    let reconcile = control_frame(Verb::Reconcile, serde_json::to_vec(&boot()).unwrap());
    let observe = |links: &GuestLinks| control_reply(&effects(), links, &reconcile);
    assert_eq!(
        observe(&links),
        Some((Verb::Observation, vec![0])),
        "unknown boot"
    );
    let (tx, rx) = watch::channel(());
    links.lock().unwrap().insert(boot(), rx);
    assert_eq!(observe(&links), Some((Verb::Observation, vec![1])));
    assert!(link_up(&links, &boot()));
    // The guest disconnects (its monitor drops the sender) while the actor stays alive.
    drop(tx);
    assert_eq!(observe(&links), Some((Verb::Observation, vec![0])));
    assert!(
        links.lock().unwrap().is_empty(),
        "a closed link is forgotten"
    );
    let (tx, rx) = watch::channel(());
    links.lock().unwrap().insert(boot(), rx);
    assert!(!link_up(
        &links,
        &BootIdentity {
            boot_id: [6; 16],
            ..boot()
        }
    ));
    drop(tx);
    let garbage = control_frame(Verb::Reconcile, b"{".to_vec());
    assert_eq!(control_reply(&effects(), &links, &garbage), None);
}

#[test]
fn the_control_lane_carries_only_grant_revoke_and_reconcile() {
    let links = GuestLinks::default();
    let fx = effects();
    for verb in [
        Verb::GuestStart,
        Verb::GuestStop,
        Verb::QualifierStep,
        Verb::GuestDispose,
    ] {
        assert_eq!(
            control_reply(&fx, &links, &control_frame(verb, Vec::new())),
            None,
            "{verb:?}"
        );
    }
    let refused = control_reply(&fx, &links, &control_frame(Verb::Grant, vec![0; 101]));
    assert_eq!(refused, None, "a malformed grant is refused");
    let ack = control_reply(
        &fx,
        &links,
        &control_frame(Verb::Revoke, 5u64.to_le_bytes().to_vec()),
    );
    assert_eq!(ack, Some((Verb::RevokeAck, encode_ack(5, &[]).unwrap())));
    let wrong = control_reply(
        &fx,
        &links,
        &control_frame(Verb::Revoke, 4u64.to_le_bytes().to_vec()),
    );
    assert_eq!(wrong, None, "another epoch sends no ACK");
}

#[test]
fn frames_carry_at_most_their_attached_descriptors_and_never_unseen_ones() {
    let (a, b) = UnixStream::pair().unwrap();
    let (a, mut b) = (PeerStream::local(a).unwrap(), PeerStream::local(b).unwrap());
    let frame = control_frame(Verb::Grant, vec![7; 32]);
    let (x, _y) = UnixStream::pair().unwrap();
    lane::send_frame(&a, &frame, &[x.as_fd()]).unwrap();
    let (got, fds) = recv_frame(&mut b).unwrap();
    assert_eq!((got, fds.len()), (frame.clone(), 1));
    lane::send_frame(&a, &frame, &[]).unwrap();
    let (_, fds) = recv_frame(&mut b).unwrap();
    assert!(fds.is_empty());
    let excess = [x.as_fd(); lane::MAX_FDS + 1];
    assert!(
        lane::send_frame(&a, &frame, &excess).is_err(),
        "over the descriptor cap"
    );
    drop(a);
    let eof = recv_frame(&mut b).unwrap_err();
    assert!(is_eof(&eof));
}

/// A frame's tail is credential-checked too: a stream whose expected sender is another
/// task refuses the first span, and a frame cut off after its length prefix is EOF.
#[test]
fn frame_spans_must_carry_the_original_sender() {
    use crate::service::linux_test_installed::peer::Sender;
    let (a, b) = UnixStream::pair().unwrap();
    let me = crate::service::linux_test_installed::peer::wire::peer_credentials(&b).unwrap();
    let a = PeerStream::local(a).unwrap();
    let other = Sender {
        pid: me.pid.wrapping_add(1),
        ..me
    };
    crate::service::linux_test_installed::peer::wire::arm_credentials(&b).unwrap();
    let pidfd = rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    let mut b = PeerStream::adopt(b, other, pidfd).unwrap();
    lane::send_frame(&a, &control_frame(Verb::Grant, vec![7; 32]), &[]).unwrap();
    assert!(recv_frame(&mut b).is_err(), "another sender's span");

    let (a, b) = UnixStream::pair().unwrap();
    let mut b = PeerStream::local(b).unwrap();
    std::io::Write::write_all(&mut &a, &64u32.to_be_bytes()).unwrap();
    drop(a);
    assert!(recv_frame(&mut b).is_err(), "EOF inside the frame");
}

/// Descriptors ride only on a frame's very first byte: rights attached to the second byte
/// of the length prefix refuse the frame.
#[test]
fn rights_on_any_but_the_first_byte_refuse() {
    let (a, b) = UnixStream::pair().unwrap();
    let (x, _y) = UnixStream::pair().unwrap();
    let a = PeerStream::local(a).unwrap();
    let mut b = PeerStream::local(b).unwrap();
    let bytes = control_frame(Verb::Grant, vec![7; 32]).encode().unwrap();
    let mut frame = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&bytes);
    a.send_with(&frame[..1], &[]).unwrap();
    a.send_with(&frame[1..], &[x.as_fd()]).unwrap();
    assert!(recv_frame(&mut b).is_err(), "rights on byte 2");

    let (a, b) = UnixStream::pair().unwrap();
    let a = PeerStream::local(a).unwrap();
    let mut b = PeerStream::local(b).unwrap();
    a.send_with(&frame, &[x.as_fd()]).unwrap();
    let (_, fds) = recv_frame(&mut b).unwrap();
    assert_eq!(fds.len(), 1, "rights on byte 1");
}

/// A qualifier journal permit that always refuses.
struct RefusedPermit;

impl JournalAuthority for RefusedPermit {
    type Permit<'a> = ();
    fn journal_permit(&self, _: &Path) -> Result<(), WorkerError> {
        Err(WorkerError::Invalid)
    }
}

/// An actor session that answers nothing; a refused journal permit never reaches it.
struct SilentActor;

impl ActorRpc for SilentActor {
    fn call(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no actor")
    }
    fn control(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no actor")
    }
    fn alive(&self) -> bool {
        false
    }
}

#[test]
fn a_retried_qualification_opens_a_fresh_journal_permit_each_time() {
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    let inputs = QualifierInputs::new(
        move || {
            count.fetch_add(1, Ordering::SeqCst);
            RefusedPermit
        },
        || Err(WorkerError::Invalid),
    );
    let rpc: Arc<dyn ActorRpc> = Arc::new(SilentActor);
    let cutoff = tokio::time::Instant::now() + Duration::from_secs(1);
    for attempt in 1..=2 {
        let retry = Some(inputs.clone());
        let err = qualify_installed(&rpc, Scope::default(), Path::new("/"), cutoff, retry);
        let err = err.unwrap_err().to_string();
        assert_eq!(
            err, "installed qualification refused: Invalid",
            "attempt {attempt}"
        );
        assert_eq!(opened.load(Ordering::SeqCst), attempt);
    }
}

/// Producer custody whose permit opens (counted) and whose plan is malformed.
struct Custody(AtomicUsize, bool);

impl QualifierCustody for Custody {
    fn journal_permit(&self, _: &Path) -> anyhow::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        anyhow::ensure!(self.1, "writer lease lost");
        Ok(())
    }
    fn writer_permit(&self) -> anyhow::Result<()> {
        anyhow::bail!("unexpected writer permit")
    }
    fn plan(&self) -> anyhow::Result<Vec<u8>> {
        Ok(b"{\"not\":\"a plan\"}".to_vec())
    }
    fn held_seabios(&self) -> anyhow::Result<(std::fs::File, u64)> {
        anyhow::bail!("unexpected held SeaBIOS")
    }
}

#[test]
fn producer_custody_permit_is_consulted_per_attempt_and_bad_plans_refuse() {
    let rpc: Arc<dyn ActorRpc> = Arc::new(SilentActor);
    let cutoff = tokio::time::Instant::now() + Duration::from_secs(1);
    let dir = tempfile::tempdir().unwrap();
    for granted in [false, true] {
        let custody = Arc::new(Custody(AtomicUsize::new(0), granted));
        let inputs = QualifierInputs::from_custody(custody.clone());
        for attempt in 1..=2 {
            let run = Some(inputs.clone());
            let err = qualify_installed(&rpc, Scope::default(), dir.path(), cutoff, run)
                .unwrap_err()
                .to_string();
            // A lost lease refuses at the permit; a granted one still refuses the bad plan
            // (or the absent actor) without any effect.
            assert!(err.starts_with("installed qualification refused"), "{err}");
            if !granted {
                assert_eq!(err, "installed qualification refused: Invalid");
            }
            assert_eq!(
                custody.0.load(Ordering::SeqCst),
                attempt,
                "granted={granted}"
            );
        }
    }
}

#[test]
fn truncated_head_and_invalid_length_close_every_received_right() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::{io::IoSlice, mem::MaybeUninit};
    for count in [6, 7] {
        let (a, b) = UnixStream::pair().unwrap();
        let mut stream = PeerStream::local(b).unwrap();
        let (x, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(7))];
        let mut control = SendAncillaryBuffer::new(&mut storage);
        let fds = [x.as_fd(); 7];
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds[..count])));
        // Six fit but the length is invalid. Seven force truncation at recv_head.
        assert_eq!(
            sendmsg(
                &a,
                &[IoSlice::new(&[0; 4])],
                &mut control,
                SendFlags::NOSIGNAL
            )
            .unwrap(),
            4
        );
        drop(x);
        assert!(recv_frame(&mut stream).is_err());
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}

#[test]
fn the_service_profile_selects_only_an_exact_enrolled_arch_release() {
    use crate::vm::qemu_distribution::{
        ARCH_LINUX_X86_64_KVM, ARCH_LINUX_X86_64_KVM_11_1_2, EnrolledLinuxDistribution,
    };
    let select = |name: &str| {
        EnrolledLinuxDistribution::from_service_profile(&ServiceProfile(name.to_owned()))
            .map(EnrolledLinuxDistribution::pin)
    };
    for pin in [ARCH_LINUX_X86_64_KVM, ARCH_LINUX_X86_64_KVM_11_1_2] {
        assert_eq!(select(pin.distribution), Some(pin));
    }
    for name in [
        "qemu-11.1.2-2-arch-linux-x86_64",
        "qemu-11.1.3-1-arch-linux-x86_64",
        "qemu-11.1.4-2-arch-linux-x86_64",
        "11.1.2-1",
        "",
    ] {
        assert_eq!(select(name), None, "{name:?}");
    }
}
