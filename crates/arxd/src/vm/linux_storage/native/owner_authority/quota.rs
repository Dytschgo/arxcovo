//! A fixed authenticated quota exchange. Only the read-only observer owns
//! the ext4 descriptor or invokes quotactl. Channel issuance is private.
#![forbid(unsafe_code)]

use super::{LeasePin, UNCONFIRMED};
use crate::vm::{
    linux_storage::{
        UNKNOWN,
        clone::writer::{ClaimAllocation, Denied},
    },
    runtime::{FRESHNESS, fresh_observation},
};
use ring::{digest, hmac};
use std::{cell::Cell, time::Instant};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "quota/linux.rs"]
pub(in crate::vm::linux_storage) mod linux;

const TAG_BYTES: usize = 32;
const REQUEST_BYTES: usize = 16 + 8 + 32 + 16 + 16 + 16 + 4 + 32 + 8;
const RESPONSE_BYTES: usize = TAG_BYTES + 8 + 8;
pub(in crate::vm::linux_storage) type Request = [u8; REQUEST_BYTES + TAG_BYTES];
pub(in crate::vm::linux_storage) type Response = [u8; RESPONSE_BYTES + TAG_BYTES];

/// The installed channel performs exactly one fixed-size exchange before the
/// local monotonic deadline or fails. It rejects short, long or trailing
/// records and never interprets unauthenticated fields as an operation.
pub(in crate::vm::linux_storage) trait QuotaPort {
    fn exchange(&self, request: Request, deadline: Instant) -> Result<Response, Denied>;
}

pub(in crate::vm::linux_storage) struct QuotaClient<'a> {
    pin: LeasePin,
    key: hmac::Key,
    port: Box<dyn QuotaPort + 'a>,
    sequence: Cell<u64>,
}

impl<'a> QuotaClient<'a> {
    /// The installed supervisor provisions a fresh, private session key on the
    /// two enrolled endpoints only. The lease retains this client and sequence.
    pub(in crate::vm::linux_storage) fn new(
        pin: &LeasePin,
        key: &[u8; TAG_BYTES],
        port: Box<dyn QuotaPort + 'a>,
    ) -> Result<Self, Denied> {
        Ok(Self {
            pin: *pin,
            key: session_key(key)?,
            port,
            sequence: Cell::new(0),
        })
    }

    pub(super) fn check(&self, pin: &LeasePin) -> Result<(), Denied> {
        if pin != &self.pin {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }

    pub(super) fn observe(&self, pin: &LeasePin) -> Result<(ClaimAllocation, Instant), Denied> {
        self.check(pin)?;
        let started = Instant::now();
        let deadline = started.checked_add(FRESHNESS).ok_or(UNCONFIRMED)?;
        let sequence = self.sequence.get().checked_add(1).ok_or(UNCONFIRMED)?;
        self.sequence.set(sequence);

        let mut request = [0; REQUEST_BYTES + TAG_BYTES];
        let payload = request_payload(pin, sequence);
        request[..REQUEST_BYTES].copy_from_slice(&payload);
        request[REQUEST_BYTES..].copy_from_slice(tag(&self.key, b"request", &payload).as_ref());
        let reply = self.port.exchange(request, deadline)?;
        let (body, signature) = reply.split_at(RESPONSE_BYTES);
        check_tag(&self.key, b"reply", body, signature)?;
        if body[..TAG_BYTES] != request[REQUEST_BYTES..] {
            return Err(UNCONFIRMED);
        }
        let usage = ClaimAllocation {
            live_objects: u64_at(body, TAG_BYTES)?,
            charged_bytes: u64_at(body, TAG_BYTES + 8)?,
        };
        pin.assignment
            .limits
            .check_usage(pin.assignment.scope, usage)?;
        fresh_observation(started, Instant::now(), UNKNOWN).map_err(|_| UNCONFIRMED)?;
        Ok((usage, started))
    }
}

fn request_payload(pin: &LeasePin, sequence: u64) -> [u8; REQUEST_BYTES] {
    let assignment = pin.assignment;
    // Zero fields are reserved for workspace custody. An exact allocation
    // always has a positive activity and four nonzero IDs.
    let (activity, operation, generation, key, vars) =
        assignment
            .allocation
            .map_or((0, [0; 16], [0; 16], [0; 16], [0; 16]), |claim| {
                (
                    claim.activity,
                    claim.operation,
                    claim.generation,
                    claim.key,
                    claim.vars,
                )
            });
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(b"arxcovo.test-storage.group-quota.selection.v1");
    for field in [
        assignment.enrollment.issuer.as_slice(),
        &assignment.enrollment.invocation,
        &assignment.enrollment.ext4_uuid,
        &assignment.enrollment.workspace_incarnation,
        &activity.to_be_bytes(),
        &key,
        &vars,
        &assignment.scope.anchor,
        &assignment.scope.baseline_objects.to_be_bytes(),
        &assignment.scope.baseline_bytes.to_be_bytes(),
        &assignment.limits.objects.to_be_bytes(),
        &assignment.limits.bytes.to_be_bytes(),
    ] {
        context.update(field);
    }
    let context = context.finish();

    let mut payload = [0; REQUEST_BYTES];
    let mut tail = payload.as_mut_slice();
    for field in [
        pin.lease.as_slice(),
        &pin.generation.to_be_bytes(),
        &assignment.enrollment.binding,
        &operation,
        &generation,
        &assignment.scope.id,
        &assignment.scope.gid.to_be_bytes(),
        context.as_ref(),
        &sequence.to_be_bytes(),
    ] {
        let (dest, next) = tail.split_at_mut(field.len());
        dest.copy_from_slice(field);
        tail = next;
    }
    payload
}

fn authenticate_request(
    key: &hmac::Key,
    pin: &LeasePin,
    last: u64,
    request: &Request,
) -> Result<u64, Denied> {
    let (body, signature) = request.split_at(REQUEST_BYTES);
    check_tag(key, b"request", body, signature)?;
    let sequence = u64_at(body, REQUEST_BYTES - 8)?;
    if sequence <= last || body != request_payload(pin, sequence) {
        return Err(UNCONFIRMED);
    }
    Ok(sequence)
}

fn usage_reply(key: &hmac::Key, request: &Request, objects: u64, bytes: u64) -> Response {
    let mut response = [0; RESPONSE_BYTES + TAG_BYTES];
    response[..TAG_BYTES].copy_from_slice(&request[REQUEST_BYTES..]);
    response[TAG_BYTES..TAG_BYTES + 8].copy_from_slice(&objects.to_be_bytes());
    response[TAG_BYTES + 8..RESPONSE_BYTES].copy_from_slice(&bytes.to_be_bytes());
    let signature = tag(key, b"reply", &response[..RESPONSE_BYTES]);
    response[RESPONSE_BYTES..].copy_from_slice(signature.as_ref());
    response
}

fn session_key(key: &[u8; TAG_BYTES]) -> Result<hmac::Key, Denied> {
    if key == &[0; TAG_BYTES] {
        return Err(UNCONFIRMED);
    }
    Ok(hmac::Key::new(hmac::HMAC_SHA256, key))
}

fn tag(key: &hmac::Key, role: &[u8], payload: &[u8]) -> hmac::Tag {
    let mut context = hmac::Context::with_key(key);
    context.update(b"arxcovo.test-storage.group-quota.v1/");
    context.update(role);
    context.update(payload);
    context.sign()
}

fn check_tag(key: &hmac::Key, role: &[u8], body: &[u8], signature: &[u8]) -> Result<(), Denied> {
    // Keep verification in ring's constant-time API. Both messages have a
    // small fixed size, so constructing the domain-separated input is bounded.
    let message = [
        b"arxcovo.test-storage.group-quota.v1/".as_slice(),
        role,
        body,
    ]
    .concat();
    hmac::verify(key, &message, signature).map_err(|_| UNCONFIRMED)
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, Denied> {
    bytes
        .get(offset..offset + 8)
        .and_then(|field| field.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or(UNCONFIRMED)
}

#[cfg(test)]
pub(in crate::vm::linux_storage) fn fixture_client<'a>(
    pin: &LeasePin,
    usage: impl Fn() -> Result<ClaimAllocation, Denied> + 'a,
) -> QuotaClient<'a> {
    struct Port<F> {
        pin: LeasePin,
        key: hmac::Key,
        last: Cell<u64>,
        usage: F,
    }

    impl<F: Fn() -> Result<ClaimAllocation, Denied>> QuotaPort for Port<F> {
        fn exchange(&self, request: Request, _: Instant) -> Result<Response, Denied> {
            let sequence = authenticate_request(&self.key, &self.pin, self.last.get(), &request)?;
            self.last.set(sequence);
            let usage = (self.usage)()?;
            Ok(usage_reply(
                &self.key,
                &request,
                usage.live_objects,
                usage.charged_bytes,
            ))
        }
    }

    let key = [0xd1; TAG_BYTES];
    QuotaClient::new(
        pin,
        &key,
        Box::new(Port {
            pin: *pin,
            key: session_key(&key).unwrap(),
            last: Cell::new(0),
            usage,
        }),
    )
    .unwrap()
}

#[cfg(test)]
#[path = "quota/tests.rs"]
mod tests;
