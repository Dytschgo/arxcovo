//! Files directly inside the private host directory.
//!
//! - `host-ca.json`: this worker's CA and server name.
//! - `inbound-ALIAS.json`: one controller this worker admits, bound to one invitation.
//! - `grant-ID.json`: the certificate that invitation produced.
//! - `peer-ALIAS.json`: a worker this controller can call.
//!
//! Files are only created or removed, never changed. Creating the grant is the
//! single use of an invitation. A grant counts only while the inbound file still
//! names its invitation, so removing that one file revokes both, even if a
//! pairing is running at that moment. A new invitation has a new ID and can
//! never bring an old certificate back.
use super::super::{read_private, remove_private, valid_name, write_new};
use super::{
    pki::{self, Authority, Fingerprint},
    private_address,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const VERSION: u8 = 1;
pub(super) const INVITE_LIFETIME: i64 = 15 * 60;
const GRANT_LIFETIME: i64 = 365 * 86_400;

/// Binary fields are lowercase hex in the files and messages.
pub(super) mod hexed {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(crate) fn serialize<S: Serializer>(
        value: impl AsRef<[u8]>,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        to.serialize_str(&hex::encode(value))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, T: hex::FromHex>(
        from: D,
    ) -> Result<T, D::Error> {
        T::from_hex(String::deserialize(from)?).map_err(|_| D::Error::custom("invalid hex"))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HostCa {
    version: u8,
    name: String,
    #[serde(with = "hexed")]
    ca: Vec<u8>,
    #[serde(with = "hexed")]
    key: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Inbound {
    version: u8,
    #[serde(with = "hexed")]
    invitation: Fingerprint,
    issued: i64,
    expires: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    version: u8,
    alias: String,
    #[serde(with = "hexed")]
    certificate: Fingerprint,
}

/// How to reach one worker and prove who is calling. An invitation has the
/// same form, with a short-lived certificate that can only pair once.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Peer {
    pub(super) version: u8,
    pub(super) address: SocketAddr,
    pub(super) name: String,
    #[serde(with = "hexed")]
    pub(super) ca: Vec<u8>,
    #[serde(with = "hexed")]
    pub(super) certificate: Vec<u8>,
    #[serde(with = "hexed")]
    pub(super) key: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    Pair,
    Call,
}

pub(super) fn now() -> Result<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = zeroize::Zeroizing::new(read_private(path)?);
    // Parser errors can quote the file, which may hold a key.
    crate::local::check_json(&bytes)
        .ok()
        .filter(|value| value["version"] == VERSION)
        .and_then(|_| serde_json::from_slice(&bytes).ok())
        .context("invalid host link file")
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    write_new(path, &zeroize::Zeroizing::new(serde_json::to_vec(value)?))
}

fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn ca_path(root: &Path) -> PathBuf {
    root.join("host-ca.json")
}

fn named(root: &Path, kind: &str, alias: &str) -> Result<PathBuf> {
    ensure!(valid_name(alias), "invalid host name");
    Ok(root.join(format!("{kind}-{alias}.json")))
}

fn grant_path(root: &Path, invitation: Fingerprint) -> PathBuf {
    root.join(format!("grant-{}.json", hex::encode(invitation)))
}

/// Keeps an existing valid CA, so repeating an installation is harmless.
pub(super) fn init(root: &Path) -> Result<()> {
    let path = ca_path(root);
    if exists(&path)? {
        return authority(root).map(drop);
    }
    let (name, ca, key) = pki::create(now()?)?;
    save(
        &path,
        &HostCa {
            version: VERSION,
            name,
            ca,
            key,
        },
    )
}

pub(super) fn authority(root: &Path) -> Result<Authority> {
    let file: HostCa = load(&ca_path(root))?;
    Authority::load(file.name, file.ca, &file.key)
}

pub(super) fn invite(
    root: &Path,
    listen: SocketAddr,
    alias: &str,
    file: &Path,
    now: i64,
) -> Result<()> {
    private_address(listen)?;
    let inbound = named(root, "inbound", alias)?;
    ensure!(
        !exists(&inbound)?,
        "this controller name is already in use; revoke it first"
    );
    let authority = authority(root)?;
    let key = pki::new_key()?;
    let expires = now + INVITE_LIFETIME;
    let certificate = authority.client(alias, &key, now, expires)?;
    save(
        &inbound,
        &Inbound {
            version: VERSION,
            invitation: pki::fingerprint(&certificate),
            issued: now,
            expires,
        },
    )?;
    let written = save(
        file,
        &Peer {
            version: VERSION,
            address: listen,
            name: authority.name().to_owned(),
            ca: authority.der().to_vec(),
            certificate,
            key: key.serialize_der(),
        },
    );
    if written.is_err() {
        // This call created the inbound file, and nobody received the invitation.
        remove_private(&inbound)?;
    }
    written
}

/// What this exact certificate may do now. Any missing, damaged or unreadable
/// file refuses.
pub(super) fn access(
    root: &Path,
    alias: &str,
    certificate: Fingerprint,
    now: i64,
) -> Result<Access> {
    let inbound: Inbound = load(&named(root, "inbound", alias)?)?;
    let grant = grant_path(root, inbound.invitation);
    if inbound.invitation == certificate {
        ensure!(
            (inbound.issued..inbound.expires).contains(&now) && !exists(&grant)?,
            "invitation expired or already used"
        );
        return Ok(Access::Pair);
    }
    let grant: Grant = load(&grant)?;
    ensure!(
        grant.alias == alias && grant.certificate == certificate,
        "certificate revoked"
    );
    Ok(Access::Call)
}

/// Spends the invitation and returns the controller's certificate. If the
/// controller never receives it, the owner revokes the name and invites again.
pub(super) fn redeem(
    root: &Path,
    authority: &Authority,
    alias: &str,
    invitation: Fingerprint,
    request: &[u8],
    now: i64,
) -> Result<Vec<u8>> {
    let key = pki::proven(request)?;
    let certificate = authority.client(alias, &key, now, now + GRANT_LIFETIME)?;
    ensure!(
        access(root, alias, invitation, now)? == Access::Pair,
        "invitation required"
    );
    // Exclusive creation admits one winner, also between processes.
    save(
        &grant_path(root, invitation),
        &Grant {
            version: VERSION,
            alias: alias.to_owned(),
            certificate: pki::fingerprint(&certificate),
        },
    )?;
    Ok(certificate)
}

pub(super) fn revoke(root: &Path, alias: &str) -> Result<()> {
    let path = named(root, "inbound", alias)?;
    ensure!(exists(&path)?, "no controller has this name");
    let inbound = load::<Inbound>(&path);
    // From here on neither the invitation nor its certificate is admitted.
    remove_private(&path)?;
    if let Ok(inbound) = inbound {
        let grant = grant_path(root, inbound.invitation);
        if exists(&grant)? {
            // Only tidies up: nothing can refer to this grant any more.
            let _ = remove_private(&grant);
        }
    }
    Ok(())
}

/// Reads an invitation, unless this controller already uses the name.
pub(super) fn invitation(root: &Path, alias: &str, file: &Path) -> Result<Peer> {
    ensure!(
        !exists(&named(root, "peer", alias)?)?,
        "this host name is already in use"
    );
    load(file)
}

pub(super) fn peer(root: &Path, alias: &str) -> Result<Peer> {
    load(&named(root, "peer", alias)?)
}

pub(super) fn save_peer(root: &Path, alias: &str, peer: &Peer) -> Result<()> {
    save(&named(root, "peer", alias)?, peer)
}
