//! Fixed-size bootstrap records. Descriptors are ordered by the enrolled manifest.
#![forbid(unsafe_code)]

use super::invalid;
use crate::vm::linux_kvm_seccomp::QUALIFIER_POLICY_SHA256;
use std::io;

pub(super) const FRAME_SIZE: usize = 112;
const _: () = assert!(FRAME_SIZE <= 4096);
const PREFIX: [u8; 6] = *b"ARXB\x01\x00";
const NO_POLICY: [u8; 32] = [0; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(in crate::vm) enum Role {
    Qualifier = 1,
    Guest = 2,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::vm) struct Binding {
    pub(in crate::vm) role: Role,
    pub(in crate::vm) attempt: [u8; 16],
    pub(in crate::vm) challenge: [u8; 16],
    pub(in crate::vm) generation: u64,
    pub(in crate::vm) plan_digest: [u8; 32],
}

impl Binding {
    pub(super) fn validate(self) -> io::Result<()> {
        if self.attempt == [0; 16]
            || self.challenge == [0; 16]
            || self.generation == 0
            || self.plan_digest == [0; 32]
        {
            return Err(invalid("invalid bootstrap binding"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum Record {
    Setup,
    Ready([u8; 32]),
    Go,
}

impl Record {
    pub(super) fn encode(self, binding: Binding) -> io::Result<[u8; FRAME_SIZE]> {
        binding.validate()?;
        let (stage, policy) = match self {
            Self::Setup => (1, NO_POLICY),
            Self::Ready(policy) if policy == ready_policy(binding.role) => (2, policy),
            Self::Ready(_) => return Err(invalid("unexpected bootstrap policy")),
            Self::Go => (3, NO_POLICY),
        };
        let mut frame = [0; FRAME_SIZE];
        frame[..6].copy_from_slice(&PREFIX);
        frame[6] = binding.role as u8;
        frame[7] = stage;
        frame[8..24].copy_from_slice(&binding.attempt);
        frame[24..32].copy_from_slice(&binding.generation.to_le_bytes());
        frame[32..48].copy_from_slice(&binding.challenge);
        frame[48..80].copy_from_slice(&binding.plan_digest);
        frame[80..].copy_from_slice(&policy);
        Ok(frame)
    }

    pub(super) fn verify(self, bytes: &[u8], binding: Binding) -> io::Result<()> {
        let malformed = || invalid("invalid bootstrap record");
        let frame: &[u8; FRAME_SIZE] = bytes.try_into().map_err(|_| malformed())?;
        let expected = self.encode(binding)?;
        let generation = u64::from_le_bytes(frame[24..32].try_into().map_err(|_| malformed())?);
        if generation != binding.generation
            || frame[..24] != expected[..24]
            || frame[32..] != expected[32..]
        {
            return Err(malformed());
        }
        Ok(())
    }
}

pub(super) fn ready_policy(role: Role) -> [u8; 32] {
    match role {
        Role::Qualifier => QUALIFIER_POLICY_SHA256,
        Role::Guest => NO_POLICY,
    }
}
