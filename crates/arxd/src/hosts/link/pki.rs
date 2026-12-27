//! Certificates from one worker's private CA. Both sides use the standard
//! rustls `WebPKI` verifiers, TLS 1.3 only, without resumption or early data.
use super::state::Peer;
use anyhow::{Context, Result, anyhow, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PublicKey, PublicKeyData, SanType, SerialNumber,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, ServerConnection,
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{NoServerSessionStorage, WebPkiClientVerifier},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};

pub(super) const PROTOCOL: &[u8] = b"arxcovo-hosts/1";
const DAY: i64 = 86_400;
const CA_LIFETIME: i64 = 3650 * DAY;
const MAX_REQUEST: usize = 2048;

pub(super) type Fingerprint = [u8; 32];

pub(super) fn fingerprint(der: &[u8]) -> Fingerprint {
    Sha256::digest(der).into()
}

pub(super) fn new_key() -> Result<KeyPair> {
    Ok(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?)
}

/// The worker's CA and the random server name that controllers verify. The
/// name is no address, so the listen address can change without new keys.
pub(super) struct Authority {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
    name: String,
    from: i64,
    until: i64,
}

/// The stored parts of a new authority: server name, CA certificate, CA key.
pub(super) fn create(now: i64) -> Result<(String, Vec<u8>, Vec<u8>)> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| anyhow!("randomness unavailable"))?;
    let name = format!("h{}.arxcovo.invalid", hex::encode(id));
    // A controller checks these dates with its own clock, so allow a day of skew.
    let mut params = params("Arxcovo connected host CA", now - DAY, now + CA_LIFETIME)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = new_key()?;
    let der = params.self_signed(&key)?.der().to_vec();
    Ok((name, der, key.serialize_der()))
}

fn params(subject: &str, from: i64, until: i64) -> Result<CertificateParams> {
    let mut serial = [0; 16];
    getrandom::fill(&mut serial).map_err(|_| anyhow!("randomness unavailable"))?;
    // A positive, nonzero serial of fixed length.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    let mut params = CertificateParams::default();
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.not_before = OffsetDateTime::from_unix_timestamp(from)?;
    params.not_after = OffsetDateTime::from_unix_timestamp(until)?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, subject);
    Ok(params)
}

impl Authority {
    pub(super) fn load(name: String, der: Vec<u8>, key: &[u8]) -> Result<Self> {
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&key.into(), &PKCS_ECDSA_P256_SHA256)?;
        let (from, until) = {
            let (rest, cert) = X509Certificate::from_der(&der).map_err(|_| anyhow!("host CA"))?;
            ensure!(
                rest.is_empty()
                    && cert.is_ca()
                    && cert.public_key().raw == key.subject_public_key_info(),
                "host CA does not match its key"
            );
            let validity = cert.validity();
            (
                validity.not_before.timestamp(),
                validity.not_after.timestamp(),
            )
        };
        let der = CertificateDer::from(der);
        Ok(Self {
            issuer: Issuer::from_ca_cert_der(&der, key)?,
            der,
            name,
            from,
            until,
        })
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn der(&self) -> &[u8] {
        &self.der
    }

    /// A certificate that only this worker accepts, for one controller alias.
    pub(super) fn client(
        &self,
        alias: &str,
        key: &impl PublicKeyData,
        from: i64,
        until: i64,
    ) -> Result<Vec<u8>> {
        let mut params = params(alias, from, until.min(self.until))?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        Ok(params.signed_by(key, &self.issuer)?.der().to_vec())
    }

    /// The server key lives only in this process. Every client needs a
    /// certificate from this CA before the worker reads any message.
    pub(super) fn server(&self) -> Result<Arc<ServerConfig>> {
        let key = new_key()?;
        let mut params = params("Arxcovo connected host", self.from, self.until)?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.subject_alt_names = vec![SanType::DnsName(self.name.as_str().try_into()?)];
        let leaf = CertificateDer::from(params.signed_by(&key, &self.issuer)?);
        let provider = Arc::new(default_provider());
        let clients =
            WebPkiClientVerifier::builder_with_provider(roots(&self.der)?, provider.clone())
                .build()?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(clients)
            .with_single_cert(vec![leaf], private(key.serialize_der()))?;
        config.alpn_protocols = vec![PROTOCOL.to_vec()];
        // A resumed session would skip the certificate checks.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(Arc::new(config))
    }
}

fn roots(ca: &[u8]) -> Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec()))?;
    Ok(Arc::new(roots))
}

fn private(pkcs8: Vec<u8>) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(pkcs8).into()
}

/// Trusts only this peer's CA. Fails if the certificate and key do not match.
pub(super) fn client(peer: &Peer) -> Result<Arc<ClientConfig>> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(&peer.ca)?)
        .with_client_auth_cert(
            vec![CertificateDer::from(peer.certificate.clone())],
            private(peer.key.clone()),
        )?;
    config.alpn_protocols = vec![PROTOCOL.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    // The name is checked, but there is no need to announce it in clear text.
    config.enable_sni = false;
    Ok(Arc::new(config))
}

/// The alias and exact certificate that the finished handshake verified.
pub(super) fn caller(tls: &ServerConnection) -> Result<(String, Fingerprint)> {
    ensure!(tls.alpn_protocol() == Some(PROTOCOL), "host protocol");
    let Some([leaf]) = tls.peer_certificates() else {
        anyhow::bail!("one client certificate required");
    };
    let (_, cert) = X509Certificate::from_der(leaf).map_err(|_| anyhow!("client certificate"))?;
    let mut names = cert.subject().iter_common_name();
    let alias = names
        .next()
        .and_then(|name| name.as_str().ok())
        .context("client name")?
        .to_owned();
    ensure!(
        names.next().is_none() && super::super::valid_name(&alias),
        "client name"
    );
    Ok((alias, fingerprint(leaf)))
}

pub(super) fn request(key: &KeyPair) -> Result<Vec<u8>> {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    Ok(params.serialize_request(key)?.der().to_vec())
}

/// The key whose possession the request proves. Its requested names and
/// extensions are ignored: the worker alone decides what it signs.
pub(super) fn proven(request: &[u8]) -> Result<PublicKey> {
    ensure!(request.len() <= MAX_REQUEST, "certificate request size");
    let key = CertificateSigningRequestParams::from_der(&request.into())?.public_key;
    ensure!(
        key.algorithm() == &PKCS_ECDSA_P256_SHA256 && key.der_bytes().len() == 65,
        "certificate request key"
    );
    Ok(key)
}
