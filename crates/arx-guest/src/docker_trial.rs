//! The fixed bootstrap channel for a disposable Compose qualification boot.
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::compose::{
    COMPOSE_CAPABILITIES, COMPOSE_PROTOCOL_VERSION, ComposeRequest, ComposeResponse,
};
use crate::protocol::{Message, ProtocolError, private, read_frame, write_frame};

pub const FW_CFG: &str = "opt/arxcovo/compose-trial";
pub const DETACHED: &str = "detached-v1";
pub const ENDPOINT: &str = "endpoint-v2";
pub const MAX_ORIGIN_CERT: usize = 4096;
pub const ORIGIN_HEALTH_PATH: &str = "/arx-health";
pub const ORIGIN_PROFILE: &[u8] = b"arx-docker-trial-origin-v2\n";
/// The exact Compose recipe `/etc/docker/daemon.json` (ADR 0087 PR 3): only
/// slirp's host alias may use plain HTTP. The recipe installs these bytes
/// root-owned 0644, and the detached responder requires exactly that.
pub const DAEMON_JSON: &str = "{\"insecure-registries\":[\"10.0.2.2/32\"]}\n";
pub const PACKAGES: [&str; 4] = [
    "containerd.io",
    "docker-ce",
    "docker-ce-cli",
    "docker-compose-plugin",
];

/// Exact installed Debian versions, including epochs and packaging suffixes.
#[must_use]
pub fn package_digest(versions: [&str; 4]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"arx-compose-packages-v1\0");
    for (name, version) in PACKAGES.into_iter().zip(versions) {
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update(version.as_bytes());
        hash.update([0]);
    }
    hash.finalize().into()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMode {
    Detached,
    Endpoint,
}

impl BootMode {
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Detached => DETACHED,
            Self::Endpoint => ENDPOINT,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub generation: u64,
    pub nonce: [u8; 16],
}

impl Challenge {
    fn validate(self) -> Result<(), ProtocolError> {
        if self.generation == 0 || self.nonce == [0; 16] {
            return Err(ProtocolError::InvalidChallenge);
        }
        Ok(())
    }

    #[must_use]
    pub fn origin_name(self) -> String {
        format!("arx-{}.invalid", self.compose_nonce())
    }

    #[must_use]
    pub fn origin_health(self) -> String {
        format!("{}-{}\n", self.generation, self.compose_nonce())
    }

    #[must_use]
    pub fn compose_nonce(self) -> String {
        let mut out = String::with_capacity(self.nonce.len() * 2);
        for byte in self.nonce {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
        }
        out
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum TrialRequest {
    DockerTrialHealth { challenge: Challenge },
    DockerTrialProvision { challenge: Challenge },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum TrialResponse {
    DockerTrialHealthy {
        challenge: Challenge,
        packages: [u8; 32],
    },
    DockerTrialProvisioned {
        challenge: Challenge,
        certificate_der: Vec<u8>,
    },
}

impl private::Sealed for TrialRequest {}
impl private::Sealed for TrialResponse {}

impl Message for TrialRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        let (Self::DockerTrialHealth { challenge } | Self::DockerTrialProvision { challenge }) =
            self;
        challenge.validate()
    }
}

impl Message for TrialResponse {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::DockerTrialHealthy {
                challenge,
                packages,
            } if *packages != [0; 32] => challenge.validate(),
            Self::DockerTrialProvisioned {
                challenge,
                certificate_der,
            } if (1..=MAX_ORIGIN_CERT).contains(&certificate_der.len()) => challenge.validate(),
            Self::DockerTrialProvisioned { .. } | Self::DockerTrialHealthy { .. } => {
                Err(ProtocolError::InvalidComposeField)
            }
        }
    }
}

/// Pre-service observations from the finalized offline recipe.
pub struct Health {
    /// Root execution, the finalized marker, an empty backup staging root
    /// and the exact [`DAEMON_JSON`] on a held, no-follow descriptor.
    pub recipe_layout: bool,
    pub media_and_residue_absent: bool,
    pub units_masked: bool,
    pub units_inactive: bool,
    pub swap_disabled: bool,
    pub secret_tmpfs: bool,
}

impl Health {
    #[must_use]
    pub fn ready(&self) -> bool {
        self.recipe_layout
            && self.media_and_residue_absent
            && self.units_masked
            && self.units_inactive
            && self.swap_disabled
            && self.secret_tmpfs
    }
}

/// Prove the path is the root of a dedicated tmpfs and carries the reviewed
/// mount restrictions. The parent /run can itself be tmpfs.
#[must_use]
pub fn secret_mount_matches(mountinfo: &str) -> bool {
    let mut matched = false;
    for line in mountinfo.lines() {
        let Some((mount, filesystem)) = line.split_once(" - ") else {
            continue;
        };
        let mut fields = mount.split_whitespace().skip(3);
        let root = fields.next();
        if fields.next() != Some(crate::compose::SECRET_ROOT) {
            continue;
        }
        let Some(options) = fields.next() else {
            return false;
        };
        if matched
            || root != Some("/")
            || filesystem.split_whitespace().next() != Some("tmpfs")
            || !["rw", "nosuid", "nodev", "noexec"]
                .into_iter()
                .all(|required| options.split(',').any(|option| option == required))
        {
            return false;
        }
        matched = true;
    }
    matched
}

/// Local fixed actions. The wire cannot supply a command, image, path or secret.
pub trait Bootstrap {
    fn health(&mut self) -> Option<[u8; 32]>;
    fn provision(&mut self, challenge: Challenge) -> Option<Vec<u8>>;
}

/// The detached boot accepts health only. On the separate endpoint copy,
/// health precedes the one provisioning action and the exact Compose hello.
/// This session installs no production broker or script executor.
///
/// # Errors
///
/// Returns a [`ProtocolError`] for invalid or out-of-order frames, failed
/// health or provisioning checks, or transport errors.
pub fn serve(
    mode: BootMode,
    mut reader: impl Read,
    mut writer: impl Write,
    guest: &mut impl Bootstrap,
) -> Result<(), ProtocolError> {
    let Some(TrialRequest::DockerTrialHealth { challenge }) = read_frame(&mut reader)? else {
        return Err(ProtocolError::UnexpectedRequest);
    };
    let packages = guest.health().ok_or(ProtocolError::UnexpectedRequest)?;
    write_frame(
        &mut writer,
        &TrialResponse::DockerTrialHealthy {
            challenge,
            packages,
        },
    )?;
    if mode == BootMode::Detached {
        return Ok(());
    }
    if read_frame(&mut reader)? != Some(TrialRequest::DockerTrialProvision { challenge }) {
        return Err(ProtocolError::UnexpectedRequest);
    }
    let certificate_der = guest
        .provision(challenge)
        .ok_or(ProtocolError::UnexpectedRequest)?;
    write_frame(
        &mut writer,
        &TrialResponse::DockerTrialProvisioned {
            challenge,
            certificate_der,
        },
    )?;
    if read_frame(&mut reader)? != Some(compose_hello(challenge)) {
        return Err(ProtocolError::ExpectedComposeHello);
    }
    write_frame(&mut writer, &compose_ack(challenge))?;
    // Keep the guest service and its nginx child alive for HTTPS. The host
    // holds the verified pipe until shutdown and sends no more trial frames.
    if read_frame::<TrialRequest>(&mut reader)?.is_some() {
        return Err(ProtocolError::UnexpectedRequest);
    }
    Ok(())
}

#[must_use]
pub fn compose_hello(challenge: Challenge) -> ComposeRequest {
    ComposeRequest::ComposeHello {
        version: COMPOSE_PROTOCOL_VERSION,
        challenge: challenge.compose_nonce(),
        generation: challenge.generation,
        capabilities: capability_names(),
    }
}

#[must_use]
pub fn matches_compose_ack(challenge: Challenge, response: &ComposeResponse) -> bool {
    *response == compose_ack(challenge)
}

fn compose_ack(challenge: Challenge) -> ComposeResponse {
    ComposeResponse::ComposeHelloAck {
        version: COMPOSE_PROTOCOL_VERSION,
        challenge: challenge.compose_nonce(),
        generation: challenge.generation,
        capabilities: capability_names(),
        cleared_staging: 0,
        ambiguous_operations: 0,
    }
}

fn capability_names() -> Vec<String> {
    COMPOSE_CAPABILITIES.map(str::to_owned).into()
}

#[cfg(test)]
mod tests;
