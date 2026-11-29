//! Egress for an installed static boot (ADR 0064, design §2; ADR 0087).
//!
//! The patched QEMU/libslirp backend enforces the policy outside the guest.
//! This module owns the Rust side of that fence: the strict policy v1
//! artifact (the E1a backend contract, always public-only), the v2 artifact
//! that adds the per-VM [`EgressMode`] and at most one enrolled host port
//! (ADR 0087), its read-only custody, the reference
//! deny matcher that mirrors the backend's pre- and post-translation checks,
//! the enrolled-uplink route check, the separately pinned patched-binary
//! manifest and the admission gate. Admission success grants nothing by
//! itself: native launch of a public-egress plan stays refused with
//! `NetworkFenceUnverified`, and only the closed TEST issuer can mint a
//! `LaunchAuthority`. Real egress is **unverified on real hardware**.

use super::{
    paths::{Artifact, ArtifactPin, ArtifactRole, FileIdentity, LocalPath},
    qemu_args::{CommandPlan, PlanKind},
    runtime::NativeRefusal,
    static_web::OriginPortLease,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
};

/// The E1a policy version: public-only, no host port.
pub const POLICY_VERSION: u32 = 1;
/// The ADR 0087 policy version: an explicit [`EgressMode`] and an optional
/// enrolled host port. No reviewed backend implements it yet, so admission
/// and qualification refuse it with [`EgressRefusal::PolicyUnsupported`].
pub const POLICY_VERSION_MODES: u32 = 2;
/// Upper bound of the policy artifact, checked before parsing.
pub const MAX_POLICY_BYTES: u64 = 32 * 1024;
/// Upper bound of `deny=` lines in the policy.
pub const MAX_POLICY_DENY: usize = 512;
/// The manifest identifier of the patched build. It is distinct from the
/// stock `qemu-11.1.3-windows-x64` manifest.
pub const EGRESS_MANIFEST: &str = "qemu-11.1.3-arx-public-egress-windows-x64";

/// The reviewed stock 11.1.3 executable (ADR 0054, #284). A public-egress pin
/// may never name these bytes: stock QEMU does not express the policy.
pub const STOCK_QEMU_1113: ArtifactPin = ArtifactPin {
    size: 28_531_009,
    sha256: hex32("0eff2d9977e8c8a6963d099ec3d2ebdae999b351c55d59c5ed3abcf97b0535f5"),
};
/// The reviewed stock 11.1.3 `RECEIPT.txt` (ADR 0054, #284).
pub const STOCK_RECEIPT_1113_SHA256: [u8; 32] =
    hex32("e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e");

pub(super) const fn hex32(text: &str) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("lowercase hex"),
        }
    }
    let bytes = text.as_bytes();
    assert!(bytes.len() == 64);
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

/// A canonical IPv4 network: the host bits below the prefix are zero.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    const fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    const fn frozen(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Self {
        let network = u32::from_be_bytes([a, b, c, d]);
        assert!(prefix <= 32 && network & !Self::mask(prefix) == 0);
        Self { network, prefix }
    }

    /// Strict dotted-quad `a.b.c.d/p`: decimal octets without sign, space
    /// or leading zero, a prefix of 0 to 32, and zero host bits.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let address = parse_ipv4(address)?;
        let prefix = decimal(prefix, 32)? as u8;
        let network = u32::from(address);
        (network & !Self::mask(prefix) == 0).then_some(Self { network, prefix })
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & Self::mask(self.prefix) == self.network
    }

    pub fn network(self) -> Ipv4Addr {
        self.network.into()
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// The highest address inside the network.
    pub fn last(self) -> Ipv4Addr {
        (self.network | !Self::mask(self.prefix)).into()
    }
}

impl std::fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

fn decimal(text: &str, max: u32) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 3
        || (bytes.len() > 1 && bytes[0] == b'0')
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    text.parse().ok().filter(|value| *value <= max)
}

/// Strict dotted quad without leading zeros, sign or whitespace.
pub fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0; 4];
    let mut parts = text.split('.');
    for octet in &mut octets {
        *octet = decimal(parts.next()?, 255)? as u8;
    }
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

/// The slirp synthetic subnet. Guest-originated destinations inside it are
/// dropped before translation, including the 10.0.2.2 gateway and 10.0.2.3
/// DNS aliases that slirp would otherwise map to the Windows host.
pub const SYNTHETIC_SUBNET: Ipv4Cidr = Ipv4Cidr::frozen(10, 0, 2, 0, 24);
/// slirp's host alias. Without an enrolled host port every guest flow to it
/// is dropped before translation. With one, only TCP to that exact port is
/// admitted, and only when slirp translates it to host IPv4 loopback.
pub const HOST_ALIAS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// The lowest enrollable host port. Privileged ports are never enrolled.
pub const HOST_PORT_FIRST: u16 = 1024;

/// The fixed guest origin that the single loopback forward targets.
pub const GUEST_ORIGIN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 15), 443);

/// The frozen reviewed IPv4 special-purpose deny table (design §2 step 2,
/// IANA IPv4 special-purpose registry, non-global entries). It is compiled
/// in, as in the backend, so policy files need not repeat it.
pub const FROZEN_DENY: [Ipv4Cidr; 16] = [
    Ipv4Cidr::frozen(0, 0, 0, 0, 8),          // "this network"
    Ipv4Cidr::frozen(10, 0, 0, 0, 8),         // private
    Ipv4Cidr::frozen(100, 64, 0, 0, 10),      // CGNAT shared space
    Ipv4Cidr::frozen(127, 0, 0, 0, 8),        // loopback
    Ipv4Cidr::frozen(169, 254, 0, 0, 16),     // link-local
    Ipv4Cidr::frozen(172, 16, 0, 0, 12),      // private
    Ipv4Cidr::frozen(192, 0, 0, 0, 24),       // IETF protocol assignments
    Ipv4Cidr::frozen(192, 0, 2, 0, 24),       // TEST-NET-1 documentation
    Ipv4Cidr::frozen(192, 88, 99, 0, 24),     // deprecated 6to4 relay anycast
    Ipv4Cidr::frozen(192, 168, 0, 0, 16),     // private
    Ipv4Cidr::frozen(198, 18, 0, 0, 15),      // benchmarking
    Ipv4Cidr::frozen(198, 51, 100, 0, 24),    // TEST-NET-2 documentation
    Ipv4Cidr::frozen(203, 0, 113, 0, 24),     // TEST-NET-3 documentation
    Ipv4Cidr::frozen(224, 0, 0, 0, 4),        // multicast
    Ipv4Cidr::frozen(240, 0, 0, 0, 4),        // reserved
    Ipv4Cidr::frozen(255, 255, 255, 255, 32), // limited broadcast
];

/// The host-only special-purpose deny table of an [`EgressMode::Open`]
/// policy (ADR 0087). Private, CGNAT and other site ranges are reachable, so
/// the host's own addresses must come from the enrolled `deny=` inventory and
/// the backend's runtime interface capture. Loopback, "this network",
/// link-local (host-internal adapters), multicast, reserved and broadcast stay
/// denied.
pub const OPEN_FROZEN_DENY: [Ipv4Cidr; 6] = [
    Ipv4Cidr::frozen(0, 0, 0, 0, 8),          // "this network"
    Ipv4Cidr::frozen(127, 0, 0, 0, 8),        // loopback
    Ipv4Cidr::frozen(169, 254, 0, 0, 16),     // link-local
    Ipv4Cidr::frozen(224, 0, 0, 0, 4),        // multicast
    Ipv4Cidr::frozen(240, 0, 0, 0, 4),        // reserved
    Ipv4Cidr::frozen(255, 255, 255, 255, 32), // limited broadcast
];

/// The per-VM egress selection (ADR 0087). The owner's static VMs default to
/// [`EgressMode::Open`]; lockdown is an explicit per-VM opt-in. TEST VMs never
/// use this module: they keep the restricted stock network.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Public internet and the site LAN. The Windows host stays denied:
    /// loopback, the slirp aliases and every host address, except the one
    /// enrolled host port through [`HOST_ALIAS`].
    #[default]
    Open,
    /// ADR 0064: the public internet only.
    PublicOnly,
}

impl EgressMode {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "open" => Some(Self::Open),
            "public_only" => Some(Self::PublicOnly),
            _ => None,
        }
    }

    /// The compiled table that applies before the enrolled inventory.
    pub fn frozen_deny(self) -> &'static [Ipv4Cidr] {
        match self {
            Self::Open => &OPEN_FROZEN_DENY,
            Self::PublicOnly => &FROZEN_DENY,
        }
    }
}

/// The enrolled stable IPv4 uplink (design §2 step 3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Uplink {
    pub interface_index: u32,
    /// The stable adapter identity; the backend compares it with the index's
    /// Windows LUID.
    pub interface_luid: u64,
    pub source: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

/// A read-only route sample for one new flow or admission: the best route to
/// a public destination and the interface and source it would use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteObservation {
    pub interface_index: u32,
    pub interface_luid: u64,
    pub source: Ipv4Addr,
    pub gateway: Ipv4Addr,
    /// The best route is the qualified default route, not a more specific one.
    pub default_route: bool,
}

/// Typed reasons an admission or policy load refuses. Each maps to the
/// existing `NativeRefusal::NetworkFenceUnverified` at the native boundary,
/// so the MCP refusal vocabulary is unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EgressRefusal {
    /// The plan is not a sealed public-egress boot or its lease is not held.
    PlanMismatch,
    PolicyMissing,
    /// No validated profile, or the profile enrolls no public-egress build
    /// and policy.
    Unenrolled,
    /// The anchored path, privacy, link or identity checks failed.
    PolicyCustody,
    /// A first line other than `version=1`.
    PolicyVersion,
    /// Not the exact v1 line grammar: encoding, order, field, CIDR, address,
    /// duplicate, bounds or final LF.
    PolicyMalformed,
    /// The enrolled uplink source or gateway is outside the deny union.
    PolicyIncomplete,
    /// The in-file digest does not match the preceding bytes.
    PolicyFingerprint,
    /// The held policy differs from the profile's enrolled pin or mode, or
    /// from the exact path, identity or pin the plan names.
    PolicyMismatch,
    /// The qualified build does not implement the held policy's version
    /// (ADR 0087: no reviewed build implements v2 yet).
    PolicyUnsupported,
    RouteUnknown,
    RouteMismatch,
    BinaryMissing,
    /// A patched-binary pin names the reviewed stock bytes.
    BinaryStock,
    /// No reviewed receipt qualifies the configured patched build.
    BinaryUnqualified,
    /// The held executable differs from the qualified pin or from the exact
    /// path, identity or pin the plan names.
    BinaryMismatch,
    /// The executable's path, link or identity checks failed.
    BinaryCustody,
}

impl From<EgressRefusal> for NativeRefusal {
    fn from(_: EgressRefusal) -> Self {
        NativeRefusal::NetworkFenceUnverified
    }
}

/// Typed reasons the reference matcher refuses one flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowRefusal {
    /// Only TCP and UDP are proxied; ICMP, raw and other protocols are not.
    Transport,
    Port,
    /// Pre-translation destination inside the slirp synthetic subnet.
    Synthetic,
    /// Pre-translation destination in the deny union.
    Denied,
    /// The backend has no translation for this destination.
    Untranslatable,
    /// Final socket destination in the deny union.
    DeniedAfterTranslation,
    RouteUnknown,
    RouteMismatch,
    /// A host-initiated forward that is not the leased loopback listener to
    /// the guest origin.
    Forward,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

/// One guest-originated flow before translation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuestFlow {
    pub transport: Transport,
    pub destination: SocketAddrV4,
}

/// A parsed, validated, fingerprint-checked policy. A v1 artifact is always
/// [`EgressMode::PublicOnly`] without a host port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicEgressPolicy {
    version: u32,
    mode: EgressMode,
    host_port: Option<u16>,
    uplink: Uplink,
    deny: Vec<Ipv4Cidr>,
    fingerprint: [u8; 32],
}

/// Canonical nonzero decimal without sign or leading zero; overflow refuses.
fn nonzero_decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    let bytes = text.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 20
        || bytes[0] == b'0'
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    text.parse().ok()
}

/// An enrollable host port: unprivileged and never one of the static origin
/// forward listeners, which would loop a guest back into a forward.
pub fn host_port_enrollable(port: u16) -> bool {
    use super::static_web::{ORIGIN_PORT_FIRST, ORIGIN_PORT_LAST};
    port >= HOST_PORT_FIRST && !(ORIGIN_PORT_FIRST..=ORIGIN_PORT_LAST).contains(&port)
}

const FINGERPRINT_LINE: usize = "fingerprint=".len() + 64 + 1;

impl PublicEgressPolicy {
    /// Parse a policy artifact: ASCII, LF line endings and a final LF, at
    /// most 32 KiB, no spaces or blank lines, and the fields in this order.
    /// Version 1 is the E1a backend contract:
    ///
    /// ```text
    /// version=1
    /// interface_index=<nonzero canonical u32 decimal>
    /// interface_luid=<nonzero canonical u64 decimal>
    /// source=<canonical nonzero IPv4>
    /// gateway=<canonical nonzero IPv4, distinct from source>
    /// deny=<canonical CIDR, prefix 1..=32, host bits clear>   0 to 512, distinct
    /// fingerprint=<lowercase SHA-256 of every preceding byte>
    /// ```
    ///
    /// Version 2 (ADR 0087) adds a `mode=open|public_only` line after the
    /// version and an optional `host_port=<canonical decimal>` line after the
    /// gateway. The port is at least 1024 and outside the static origin
    /// forward range.
    ///
    /// The mode's compiled special-purpose table and the synthetic subnet
    /// apply in addition to the `deny=` lines. The in-file digest checks
    /// integrity only; the supervisor authenticates the whole file by its pin.
    pub fn parse(bytes: &[u8]) -> Result<Self, EgressRefusal> {
        use EgressRefusal::{PolicyFingerprint, PolicyMalformed, PolicyVersion};
        if bytes.is_empty() || bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(PolicyMalformed);
        }
        // Printable ASCII and LF only: no CR, NUL, tab or space anywhere.
        if !bytes.iter().all(|b| *b == b'\n' || b.is_ascii_graphic()) {
            return Err(PolicyMalformed);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| PolicyMalformed)?;
        let body = text.strip_suffix('\n').ok_or(PolicyMalformed)?;
        let mut lines = body.split('\n');
        let mut field = |name: &str| {
            lines
                .next()
                .and_then(|line| line.strip_prefix(name)?.strip_prefix('='))
        };
        let version = match field("version") {
            Some("1") => POLICY_VERSION,
            Some("2") => POLICY_VERSION_MODES,
            _ => return Err(PolicyVersion),
        };
        let mode = if version == POLICY_VERSION {
            EgressMode::PublicOnly
        } else {
            field("mode")
                .and_then(EgressMode::parse)
                .ok_or(PolicyMalformed)?
        };
        let uplink = Uplink {
            interface_index: field("interface_index")
                .and_then(nonzero_decimal)
                .ok_or(PolicyMalformed)?,
            interface_luid: field("interface_luid")
                .and_then(nonzero_decimal)
                .ok_or(PolicyMalformed)?,
            source: field("source")
                .and_then(parse_ipv4)
                .filter(|address| !address.is_unspecified())
                .ok_or(PolicyMalformed)?,
            gateway: field("gateway")
                .and_then(parse_ipv4)
                .filter(|address| !address.is_unspecified())
                .ok_or(PolicyMalformed)?,
        };
        let mut line = lines.next().ok_or(PolicyMalformed)?;
        let mut host_port = None;
        if version == POLICY_VERSION_MODES
            && let Some(value) = line.strip_prefix("host_port=")
        {
            host_port = Some(
                nonzero_decimal::<u16>(value)
                    .filter(|port| host_port_enrollable(*port))
                    .ok_or(PolicyMalformed)?,
            );
            line = lines.next().ok_or(PolicyMalformed)?;
        }
        let mut deny = Vec::new();
        let digest = loop {
            let Some(value) = line.strip_prefix("deny=") else {
                break line.strip_prefix("fingerprint=").ok_or(PolicyMalformed)?;
            };
            let entry = Ipv4Cidr::parse(value)
                .filter(|entry| entry.prefix >= 1)
                .ok_or(PolicyMalformed)?;
            if deny.len() == MAX_POLICY_DENY || deny.contains(&entry) {
                return Err(PolicyMalformed);
            }
            deny.push(entry);
            line = lines.next().ok_or(PolicyMalformed)?;
        };
        if lines.next().is_some()
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PolicyMalformed);
        }
        let mut fingerprint = [0; 32];
        hex::decode_to_slice(digest, &mut fingerprint).map_err(|_| PolicyMalformed)?;
        // Every byte before the fingerprint line, including the LF before it.
        let covered = &bytes[..bytes.len() - FINGERPRINT_LINE];
        if <[u8; 32]>::from(Sha256::digest(covered)) != fingerprint {
            return Err(PolicyFingerprint);
        }
        let policy = Self {
            version,
            mode,
            host_port,
            uplink,
            deny,
            fingerprint,
        };
        policy.check_complete()?;
        Ok(policy)
    }

    /// Admission is stricter than the backend, which also captures interface
    /// addresses at runtime: the enrolled source must already be in the deny
    /// union, so the uplink's own host is refused. A public-only policy also
    /// denies the router; an open policy leaves the site LAN, router
    /// included, reachable (ADR 0087).
    fn check_complete(&self) -> Result<(), EgressRefusal> {
        let uplink = self.uplink;
        if uplink.source == uplink.gateway
            || !self.denies(uplink.source)
            || (self.mode == EgressMode::PublicOnly && !self.denies(uplink.gateway))
        {
            return Err(EgressRefusal::PolicyIncomplete);
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The artifact version: [`POLICY_VERSION`] or [`POLICY_VERSION_MODES`].
    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn mode(&self) -> EgressMode {
        self.mode
    }

    /// The one enrolled host TCP port reachable through [`HOST_ALIAS`].
    pub fn host_port(&self) -> Option<u16> {
        self.host_port
    }

    pub fn uplink(&self) -> Uplink {
        self.uplink
    }

    /// The enrolled host, LAN, VPN, router and hairpin inventory.
    pub fn deny(&self) -> &[Ipv4Cidr] {
        &self.deny
    }

    /// The deny union for the boot: the mode's compiled frozen table, the
    /// synthetic subnet and the enrolled `deny=` inventory.
    pub fn denies(&self, address: Ipv4Addr) -> bool {
        self.mode
            .frozen_deny()
            .iter()
            .chain([&SYNTHETIC_SUBNET])
            .chain(&self.deny)
            .any(|entry| entry.contains(address))
    }

    /// The best route must be the qualified default via the enrolled uplink,
    /// interface and source.
    pub fn verify_route(&self, route: Option<&RouteObservation>) -> Result<(), EgressRefusal> {
        let route = route.ok_or(EgressRefusal::RouteUnknown)?;
        let uplink = self.uplink;
        if !route.default_route
            || route.interface_index != uplink.interface_index
            || route.interface_luid != uplink.interface_luid
            || route.source != uplink.source
            || route.gateway != uplink.gateway
        {
            return Err(EgressRefusal::RouteMismatch);
        }
        Ok(())
    }

    /// The per-flow route check of an open policy: the flow still leaves
    /// through the enrolled uplink interface and source, but an on-link LAN
    /// destination need not use the default route or the router.
    fn verify_uplink(&self, route: Option<&RouteObservation>) -> Result<(), EgressRefusal> {
        let route = route.ok_or(EgressRefusal::RouteUnknown)?;
        let uplink = self.uplink;
        if route.interface_index != uplink.interface_index
            || route.interface_luid != uplink.interface_luid
            || route.source != uplink.source
        {
            return Err(EgressRefusal::RouteMismatch);
        }
        Ok(())
    }

    /// The reference matcher for one guest-initiated flow, mirroring the
    /// backend: transport, the enrolled host port, synthetic subnet and deny
    /// union before translation, the deny union again on the final socket
    /// destination, then the route. `translate` is slirp's address
    /// translation. The enrolled host port is the only flow that may reach
    /// the host: TCP to [`HOST_ALIAS`] at exactly that port, translated to
    /// host IPv4 loopback at the same port, with no route involved.
    pub fn admit_flow(
        &self,
        flow: GuestFlow,
        translate: impl FnOnce(Ipv4Addr) -> Option<Ipv4Addr>,
        route: Option<&RouteObservation>,
    ) -> Result<SocketAddrV4, FlowRefusal> {
        if !matches!(flow.transport, Transport::Tcp | Transport::Udp) {
            return Err(FlowRefusal::Transport);
        }
        if flow.destination.port() == 0 {
            return Err(FlowRefusal::Port);
        }
        let before = *flow.destination.ip();
        if before == HOST_ALIAS
            && flow.transport == Transport::Tcp
            && self.host_port == Some(flow.destination.port())
        {
            let after = translate(before).ok_or(FlowRefusal::Untranslatable)?;
            if after != Ipv4Addr::LOCALHOST {
                return Err(FlowRefusal::DeniedAfterTranslation);
            }
            return Ok(SocketAddrV4::new(after, flow.destination.port()));
        }
        if SYNTHETIC_SUBNET.contains(before) {
            return Err(FlowRefusal::Synthetic);
        }
        if self.denies(before) {
            return Err(FlowRefusal::Denied);
        }
        let after = translate(before).ok_or(FlowRefusal::Untranslatable)?;
        if self.denies(after) {
            return Err(FlowRefusal::DeniedAfterTranslation);
        }
        let route = match self.mode {
            EgressMode::PublicOnly => self.verify_route(route),
            EgressMode::Open => self.verify_uplink(route),
        };
        route.map_err(|refusal| match refusal {
            EgressRefusal::RouteUnknown => FlowRefusal::RouteUnknown,
            _ => FlowRefusal::RouteMismatch,
        })?;
        Ok(SocketAddrV4::new(after, flow.destination.port()))
    }
}

/// The single inbound forward. It is host-initiated only: the leased IPv4
/// loopback listener to the fixed guest origin. A guest-initiated flow to the
/// synthetic forward peer is refused by [`PublicEgressPolicy::admit_flow`]
/// before translation, so the forward grants no guest egress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalForward {
    port: u16,
}

impl LocalForward {
    /// Reuses the A2 supervisor lease; refuses a lease no longer held.
    pub fn from_lease(lease: &OriginPortLease) -> Option<Self> {
        lease.verify().then(|| Self { port: lease.port() })
    }

    pub fn port(self) -> u16 {
        self.port
    }

    pub fn admit_inbound(
        self,
        listener: SocketAddrV4,
        guest: SocketAddrV4,
    ) -> Result<(), FlowRefusal> {
        if listener != SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port) || guest != GUEST_ORIGIN {
            return Err(FlowRefusal::Forward);
        }
        Ok(())
    }
}

/// The configured pin set of a patched build: the console executable, which
/// statically links the patched libslirp 4.9.7 (there is no libslirp DLL
/// slot in this build), and the build/native receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressBinaryPin {
    pub qemu: ArtifactPin,
    pub receipt: ArtifactPin,
}

/// One reviewed patched build: the receipt and the exact executable bytes it
/// vouches for. A receipt never qualifies any other executable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewedEgressBuild {
    pub qemu: ArtifactPin,
    pub receipt: ArtifactPin,
    pub manifest: ArtifactPin,
    pub payload_count: usize,
    pub qemu_img: ArtifactPin,
    pub firmware_code: ArtifactPin,
    pub firmware_vars: ArtifactPin,
    /// The highest policy artifact version the reviewed backend implements.
    /// It is a reviewed property of the pinned bytes, not an input, so it is
    /// not part of the held dependency inventory.
    pub max_policy_version: u32,
}

impl ReviewedEgressBuild {
    pub(crate) fn dependency_inventory(self) -> [u8; 32] {
        use crate::vm::qualification_record::digest;

        // The manifest closes the complete payload, including the non-system
        // DLLs and share tree. The receipt binds the native import review and
        // static libslirp linkage. These roles cover the explicit plan inputs.
        let pin = |pin: ArtifactPin| (pin.size, pin.sha256);
        digest(
            &serde_json::to_vec(&(
                "arx-egress-held-inventory-v1",
                EGRESS_MANIFEST,
                pin(self.manifest),
                pin(self.receipt),
                self.payload_count,
                self.execution_roles()
                    .map(|(name, artifact)| (name, pin(artifact))),
            ))
            .expect("fixed reviewed inventory"),
        )
    }

    pub(crate) fn execution_roles(self) -> [(&'static str, ArtifactPin); 4] {
        [
            ("qemu-system-x86_64.exe", self.qemu),
            ("qemu-img.exe", self.qemu_img),
            ("share/edk2-x86_64-code.fd", self.firmware_code),
            ("share/edk2-i386-vars.fd", self.firmware_vars),
        ]
    }
}

/// Independently reviewed patched builds. Each entry pairs the exact executable
/// with its native receipt, which covers the full payload and loaded dependencies.
pub const REVIEWED_EGRESS_BUILDS: &[ReviewedEgressBuild] = &[ReviewedEgressBuild {
    // E1a (#292), security re-review 94835d03. Receipt SHA-256 is pinned below.
    qemu: ArtifactPin {
        size: 28_692_871,
        sha256: hex32("8a9ba75905f7026003a4c4bf87cfb70a5099f18500969f185590e742b367b0ee"),
    },
    receipt: ArtifactPin {
        size: 5_192,
        sha256: hex32("68cbd5c35db0f270b82808ed7167920823e7d678667cefe9357191f0eded5402"),
    },
    manifest: ArtifactPin {
        size: 11_917,
        sha256: hex32("932738b2b45bc2da88c3785210465f9d23c228c686101b06d52e988cd9597773"),
    },
    payload_count: 136,
    qemu_img: ArtifactPin {
        size: 2_520_350,
        sha256: hex32("ceb9e343d074204675830ff23ea5752b7a8032f258160f4f8442ebd49226cb15"),
    },
    firmware_code: ArtifactPin {
        size: 3_653_632,
        sha256: hex32("33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a"),
    },
    firmware_vars: ArtifactPin {
        size: 540_672,
        sha256: hex32("5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"),
    },
    // The E1a patch parses only `version=1`: public-only, no host port.
    max_policy_version: POLICY_VERSION,
}];

/// Proof that a configured pin is a reviewed, qualified patched build.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QualifiedEgressBinary {
    pin: EgressBinaryPin,
    max_policy_version: u32,
}

impl QualifiedEgressBinary {
    pub fn pin(self) -> EgressBinaryPin {
        self.pin
    }

    /// Refuses a policy whose artifact version the reviewed backend does not
    /// implement. A v2 policy (ADR 0087) needs a reviewed v2 backend.
    pub fn supports(self, policy: &PublicEgressPolicy) -> Result<(), EgressRefusal> {
        if policy.version() > self.max_policy_version {
            return Err(EgressRefusal::PolicyUnsupported);
        }
        Ok(())
    }
}

impl EgressBinaryPin {
    /// Refuses the stock bytes and any pair that is not a reviewed build.
    pub fn qualify(self) -> Result<QualifiedEgressBinary, EgressRefusal> {
        self.qualify_against(REVIEWED_EGRESS_BUILDS)
    }

    fn qualify_against(
        self,
        reviewed: &[ReviewedEgressBuild],
    ) -> Result<QualifiedEgressBinary, EgressRefusal> {
        let pins = [self.qemu, self.receipt];
        if pins.iter().any(|pin| pin.size == 0) {
            return Err(EgressRefusal::BinaryMissing);
        }
        if pins.iter().any(|pin| {
            pin.sha256 == STOCK_QEMU_1113.sha256 || pin.sha256 == STOCK_RECEIPT_1113_SHA256
        }) {
            return Err(EgressRefusal::BinaryStock);
        }
        let build = reviewed
            .iter()
            .find(|build| build.receipt == self.receipt && build.qemu == self.qemu)
            .ok_or(EgressRefusal::BinaryUnqualified)?;
        Ok(QualifiedEgressBinary {
            pin: self,
            max_policy_version: build.max_policy_version,
        })
    }
}

/// The input gate of the ADR 0064 Docker qualifier (ADR 0087). The profile's
/// selected mode must be the held policy's, and the qualified build must
/// implement the policy version. The qualifier proves only the public-only
/// matrix, so it also refuses an open or host-port policy even when a v2
/// build is pinned; the open-mode matrix lands with the reviewed v2 backend.
pub fn public_only_qualification(
    selected: Option<EgressMode>,
    policy: &PublicEgressPolicy,
    binary: QualifiedEgressBinary,
) -> Result<(), EgressRefusal> {
    if selected != Some(policy.mode()) {
        return Err(EgressRefusal::PolicyMismatch);
    }
    binary.supports(policy)?;
    if policy.mode() != EgressMode::PublicOnly || policy.host_port().is_some() {
        return Err(EgressRefusal::PolicyUnsupported);
    }
    Ok(())
}

/// Evidence presented to admission. Every member is required.
#[derive(Clone, Copy, Default)]
pub struct EgressEvidence<'a> {
    /// The policy object held read-only by the supervisor.
    pub policy: Option<&'a CustodiedPolicy>,
    /// The validated runtime profile. Admission reads the enrolled policy
    /// pin and the patched-binary pin from it, never from loose values. A
    /// `VmRuntimeProfile` exists only through `VmRuntimeProfile::parse`.
    pub profile: Option<&'a crate::config::VmRuntimeProfile>,
    pub route: Option<&'a RouteObservation>,
    /// The patched executable object held read-only by the supervisor.
    pub executable: Option<&'a HeldExecutable>,
}

/// Admission of a sealed public-egress plan. Success is a portable check
/// only: native launch independently refuses `PublicEgressBoot`.
pub fn admit(
    plan: &CommandPlan<'_>,
    evidence: EgressEvidence<'_>,
) -> Result<QualifiedEgressBinary, EgressRefusal> {
    admit_against(plan, evidence, REVIEWED_EGRESS_BUILDS)
}

/// The held objects must be the exact objects the plan's argv names: same
/// path, file identity and content pin, for the policy and the executable.
fn admit_against(
    plan: &CommandPlan<'_>,
    evidence: EgressEvidence<'_>,
    reviewed: &[ReviewedEgressBuild],
) -> Result<QualifiedEgressBinary, EgressRefusal> {
    let (planned_policy, planned_image) = plan
        .public_egress_policy()
        .zip(plan.public_egress_image())
        .filter(|_| plan.kind() == PlanKind::PublicEgressBoot)
        .filter(|_| {
            plan.static_origin_lease()
                .is_some_and(OriginPortLease::verify)
        })
        .ok_or(EgressRefusal::PlanMismatch)?;
    // Enrollment first: without it no held evidence matters. The profile can
    // only have been built by `VmRuntimeProfile::parse`.
    let profile = evidence.profile.ok_or(EgressRefusal::Unenrolled)?;
    let (enrolled, binary) = profile
        .public_egress_policy_pin()
        .zip(profile.public_egress_binary())
        .ok_or(EgressRefusal::Unenrolled)?;
    let policy = evidence.policy.ok_or(EgressRefusal::PolicyMissing)?;
    // Re-verifies the leaf and the anchor directory through their held
    // handles, so the exact held spelling still resolves to the held object.
    policy.verify()?;
    if enrolled != policy.pin()
        || profile.public_egress_mode() != Some(policy.policy().mode())
        || !policy
            .held
            .names(planned_policy, ArtifactRole::PublicEgressPolicy)
    {
        return Err(EgressRefusal::PolicyMismatch);
    }
    policy.policy().verify_route(evidence.route)?;
    let qualified = binary.qualify_against(reviewed)?;
    qualified.supports(policy.policy())?;
    let executable = evidence.executable.ok_or(EgressRefusal::BinaryMissing)?;
    executable.verify()?;
    if executable.held.pin != qualified.pin().qemu
        || !executable
            .held
            .names(planned_image, ArtifactRole::PublicEgressQemu)
    {
        return Err(EgressRefusal::BinaryMismatch);
    }
    Ok(qualified)
}

/// One object held through a read-only handle, with the identity and
/// content pin measured through that handle.
struct Held {
    file: File,
    identity: FileIdentity,
    path: PathBuf,
    pin: ArtifactPin,
}

impl Held {
    /// Opens the leaf without following links, then verifies `expected`
    /// over exactly the bytes read through the held handle.
    fn open(
        path: PathBuf,
        expected: ArtifactPin,
        limit: u64,
        private: bool,
    ) -> Result<(Self, Vec<u8>), HeldError> {
        if !(1..=limit).contains(&expected.size) {
            return Err(HeldError::Custody);
        }
        custody::check_leaf(&path).map_err(|_| HeldError::Custody)?;
        let mut file = custody::read_only(&path).map_err(|_| HeldError::Custody)?;
        if private {
            custody::private(&file).map_err(|_| HeldError::Custody)?;
        }
        let identity = custody::identity(&file).map_err(|_| HeldError::Custody)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(expected.size.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| HeldError::Custody)?;
        if !matches!(expected.verify(bytes.as_slice(), limit), Ok(true)) {
            return Err(HeldError::Content);
        }
        let held = Self {
            file,
            identity,
            path,
            pin: expected,
        };
        held.verify(private)?;
        Ok((held, bytes))
    }

    /// The name still denotes the held object, which keeps its privacy.
    fn verify(&self, private: bool) -> Result<(), HeldError> {
        let held = custody::identity(&self.file);
        let named = custody::check_leaf(&self.path)
            .and_then(|()| custody::read_only(&self.path))
            .and_then(|file| custody::identity(&file));
        let private = !private || custody::private(&self.file).is_ok();
        match (held, named) {
            (Ok(held), Ok(named)) if private && held == self.identity && named == self.identity => {
                Ok(())
            }
            _ => Err(HeldError::Custody),
        }
    }

    /// The local spelling the plan would carry. Only a Windows drive path
    /// has one, so POSIX custody can never bind to a plan.
    fn local_path(&self) -> Option<LocalPath> {
        let text = self.path.to_str()?;
        LocalPath::parse(text.strip_prefix(r"\\?\").unwrap_or(text)).ok()
    }

    fn artifact(&self, role: ArtifactRole) -> Option<Artifact> {
        Some(
            Artifact::new(role, self.local_path()?)
                .ok()?
                .with_identity(self.identity)
                .with_pin(self.pin),
        )
    }

    /// Exact, case-preserving path equality plus identity and pin equality
    /// with a planned artifact. NTFS directories can be case-sensitive, so
    /// another case may name another object. `verify` proves that this exact
    /// spelling still resolves to the held identity.
    fn names(&self, planned: &Artifact, role: ArtifactRole) -> bool {
        self.local_path().is_some_and(|local| {
            planned
                .path_for(role)
                .is_ok_and(|path| path.as_str() == local.as_str())
        }) && planned.identity() == Some(self.identity)
            && planned.pin() == Some(self.pin)
    }
}

enum HeldError {
    Custody,
    Content,
}

/// A policy read through a held, read-only handle under an anchored private
/// directory. Both held handles must be private to the current user: on
/// POSIX, owned by the effective UID with no group or other bits; on
/// Windows, owned by TokenUser with a protected DACL holding exactly one
/// explicit, non-inheritable TokenUser FullControl entry (the ADR 0054
/// `vm_acl::exact` rule). Windows holds the file without write or delete
/// sharing and the directory without delete sharing, so neither can be
/// replaced while custody lives. POSIX re-verifies the identity: the
/// owner-only mode leaves the same effective UID as the only principal that
/// could rename, the stated POSIX trust boundary.
pub struct CustodiedPolicy {
    directory: File,
    directory_path: PathBuf,
    directory_identity: FileIdentity,
    held: Held,
    policy: PublicEgressPolicy,
}

impl std::fmt::Debug for CustodiedPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodiedPolicy")
            .field("pin", &self.held.pin)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

fn leaf_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl CustodiedPolicy {
    /// Open `directory/name` read-only, verify the expected pin over the
    /// exact bytes read through the held handle, then parse.
    pub fn open(
        directory: &Path,
        name: &str,
        expected: ArtifactPin,
    ) -> Result<Self, EgressRefusal> {
        let custody = |_| EgressRefusal::PolicyCustody;
        if !leaf_name(name) {
            return Err(EgressRefusal::PolicyCustody);
        }
        crate::config::checked_path(directory).map_err(custody)?;
        let held_directory = custody::directory(directory).map_err(custody)?;
        custody::private(&held_directory).map_err(custody)?;
        let directory_identity = custody::directory_identity(&held_directory).map_err(custody)?;
        let (held, bytes) = Held::open(directory.join(name), expected, MAX_POLICY_BYTES, true)
            .map_err(|error| match error {
                HeldError::Custody => EgressRefusal::PolicyCustody,
                HeldError::Content => EgressRefusal::PolicyMismatch,
            })?;
        let policy = PublicEgressPolicy::parse(&bytes)?;
        let custodied = Self {
            directory: held_directory,
            directory_path: directory.to_owned(),
            directory_identity,
            held,
            policy,
        };
        custodied.verify()?;
        Ok(custodied)
    }

    /// Both names still denote the held objects, and both held handles are
    /// still private: the leaf and the anchor directory, rechecked now.
    pub fn verify(&self) -> Result<(), EgressRefusal> {
        let anchor = custody::private(&self.directory).is_ok()
            && custody::directory_identity(&self.directory)
                .is_ok_and(|identity| identity == self.directory_identity)
            && custody::directory(&self.directory_path)
                .and_then(|named| custody::directory_identity(&named))
                .is_ok_and(|identity| identity == self.directory_identity);
        if !anchor {
            return Err(EgressRefusal::PolicyCustody);
        }
        self.held
            .verify(true)
            .map_err(|_| EgressRefusal::PolicyCustody)
    }

    pub fn pin(&self) -> ArtifactPin {
        self.held.pin
    }

    pub fn identity(&self) -> FileIdentity {
        self.held.identity
    }

    pub fn policy(&self) -> &PublicEgressPolicy {
        &self.policy
    }

    /// The plan input for exactly this held object: its local path,
    /// identity and pin. Refuses a path a plan cannot name.
    pub fn artifact(&self) -> Result<Artifact, EgressRefusal> {
        self.held
            .artifact(ArtifactRole::PublicEgressPolicy)
            .ok_or(EgressRefusal::PolicyCustody)
    }
}

/// Upper bound of the patched executable.
pub const MAX_EXECUTABLE_BYTES: u64 = 512 * 1024 * 1024;

/// The patched executable, held read-only and measured through that handle.
/// Windows holds it without write or delete sharing. It is a bundle input,
/// not a private file, so no owner-only rule applies; the pin and the held
/// identity bind it.
pub struct HeldExecutable {
    held: Held,
}

impl std::fmt::Debug for HeldExecutable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldExecutable")
            .field("pin", &self.held.pin)
            .field("identity", &self.held.identity)
            .finish_non_exhaustive()
    }
}

impl HeldExecutable {
    pub fn open(path: &Path, expected: ArtifactPin) -> Result<Self, EgressRefusal> {
        let (held, _) = Held::open(path.to_owned(), expected, MAX_EXECUTABLE_BYTES, false)
            .map_err(|error| match error {
                HeldError::Custody => EgressRefusal::BinaryCustody,
                HeldError::Content => EgressRefusal::BinaryMismatch,
            })?;
        Ok(Self { held })
    }

    pub fn verify(&self) -> Result<(), EgressRefusal> {
        self.held
            .verify(false)
            .map_err(|_| EgressRefusal::BinaryCustody)
    }

    pub fn pin(&self) -> ArtifactPin {
        self.held.pin
    }

    pub fn identity(&self) -> FileIdentity {
        self.held.identity
    }

    /// The `PublicEgressQemu` plan input for exactly this held object.
    pub fn artifact(&self) -> Result<Artifact, EgressRefusal> {
        self.held
            .artifact(ArtifactRole::PublicEgressQemu)
            .ok_or(EgressRefusal::BinaryCustody)
    }
}

mod custody {
    use super::FileIdentity;
    use anyhow::{Result, ensure};
    use std::{fs, path::Path};

    pub(super) fn check_leaf(path: &Path) -> Result<()> {
        crate::config::checked_path(path)?;
        ensure!(
            fs::symlink_metadata(path)?.is_file(),
            "regular file required"
        );
        Ok(())
    }

    pub(super) fn read_only(path: &Path) -> Result<fs::File> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            // No write or delete sharing: the bytes cannot change and the
            // name cannot be renamed or deleted while this handle lives.
            options
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        Ok(options.open(path)?)
    }

    pub(super) fn directory(path: &Path) -> Result<fs::File> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
                FILE_SHARE_WRITE,
            };
            // No delete sharing: the anchor cannot be renamed while held.
            options
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let directory = options.open(path)?;
        let metadata = directory.metadata()?;
        ensure!(metadata.is_dir(), "directory required");
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                metadata.file_attributes() & 0x400 == 0,
                "reparse point forbidden"
            );
        }
        Ok(directory)
    }

    /// Owner-only through the held descriptor: the effective UID owns it and
    /// no group or other permission bit is set.
    #[cfg(unix)]
    pub(super) fn private(file: &fs::File) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        ensure!(
            metadata.uid() == euid && metadata.mode() & 0o077 == 0,
            "owner-only permissions required"
        );
        Ok(())
    }

    /// Through the held handle: TokenUser owns it, the DACL is protected and
    /// is exactly one explicit, non-inheritable TokenUser FullControl entry,
    /// matched with the ADR 0054 `vm_acl::exact` helper.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn private(file: &fs::File) -> Result<()> {
        use crate::security::vm_acl;
        use std::{os::windows::io::AsRawHandle, ptr};
        use windows_sys::Win32::{
            Foundation::{CloseHandle, LocalFree},
            Security::{Authorization::*, *},
            Storage::FileSystem::FILE_ALL_ACCESS,
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        // Every Win32 output below is checked and released before return;
        // the TokenUser buffer outlives every use of its SID.
        unsafe {
            let mut token = ptr::null_mut();
            ensure!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0,
                "token unavailable"
            );
            let mut size = 0;
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut size);
            let mut user = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
            let queried = size != 0
                && size <= 4096
                && GetTokenInformation(token, TokenUser, user.as_mut_ptr().cast(), size, &mut size)
                    != 0;
            CloseHandle(token);
            ensure!(queried, "TokenUser unavailable");
            let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let mut dacl = ptr::null_mut();
            let mut descriptor = ptr::null_mut();
            ensure!(
                GetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut dacl,
                    ptr::null_mut(),
                    &mut descriptor,
                ) == 0,
                "security descriptor unavailable"
            );
            let (mut control, mut revision) = (0, 0);
            let protected = GetSecurityDescriptorControl(descriptor, &mut control, &mut revision)
                != 0
                && control & SE_DACL_PROTECTED != 0;
            LocalFree(descriptor);
            let only_user = [vm_acl::Entry {
                deny: false,
                sid,
                mask: FILE_ALL_ACCESS,
            }];
            ensure!(
                protected && vm_acl::exact(file, sid, &only_user),
                "TokenUser-owned protected owner-only DACL required"
            );
        }
        Ok(())
    }

    #[cfg(all(windows, not(target_arch = "x86_64")))]
    pub(super) fn private(_: &fs::File) -> Result<()> {
        anyhow::bail!("unsupported platform")
    }

    #[cfg(unix)]
    pub(super) fn directory_identity(directory: &fs::File) -> Result<FileIdentity> {
        use std::os::unix::fs::MetadataExt;
        let meta = directory.metadata()?;
        ensure!(meta.is_dir(), "directory required");
        Ok(FileIdentity {
            volume: meta.dev(),
            file: u128::from(meta.ino()).to_be_bytes(),
        })
    }

    #[cfg(windows)]
    pub(super) fn directory_identity(directory: &fs::File) -> Result<FileIdentity> {
        use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
        };
        let metadata = directory.metadata()?;
        ensure!(
            metadata.is_dir() && metadata.file_attributes() & 0x400 == 0,
            "ordinary directory required"
        );
        let mut id = FILE_ID_INFO::default();
        // `directory` owns the handle; the query writes its fixed-size output.
        ensure!(
            unsafe {
                GetFileInformationByHandleEx(
                    directory.as_raw_handle(),
                    FileIdInfo,
                    std::ptr::from_mut(&mut id).cast(),
                    size_of::<FILE_ID_INFO>() as u32,
                ) != 0
            },
            "directory identity unavailable"
        );
        Ok(FileIdentity {
            volume: id.VolumeSerialNumber,
            file: id.FileId.Identifier,
        })
    }

    #[cfg(unix)]
    pub(super) fn identity(file: &fs::File) -> Result<FileIdentity> {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1,
            "single-link file required"
        );
        Ok(FileIdentity {
            volume: meta.dev(),
            file: u128::from(meta.ino()).to_be_bytes(),
        })
    }

    /// The same volume serial and 128-bit file ID as the native launcher.
    #[cfg(windows)]
    pub(super) fn identity(file: &fs::File) -> Result<FileIdentity> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ID_INFO, FILE_TYPE_DISK, FileIdInfo, GetFileInformationByHandle,
            GetFileInformationByHandleEx, GetFileType,
        };
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let mut id = FILE_ID_INFO::default();
        // `file` owns the handle for every query; each writes its own
        // fixed-size output structure.
        ensure!(
            unsafe {
                GetFileType(handle) == FILE_TYPE_DISK
                    && GetFileInformationByHandle(handle, &mut info) != 0
                    && GetFileInformationByHandleEx(
                        handle,
                        FileIdInfo,
                        std::ptr::from_mut(&mut id).cast(),
                        size_of::<FILE_ID_INFO>() as u32,
                    ) != 0
            } && info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                == 0
                && info.nNumberOfLinks == 1,
            "single-link file required"
        );
        Ok(FileIdentity {
            volume: id.VolumeSerialNumber,
            file: id.FileId.Identifier,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(byte: u8) -> ArtifactPin {
        ArtifactPin {
            size: 1000 + u64::from(byte),
            sha256: [byte; 32],
        }
    }

    fn binary() -> EgressBinaryPin {
        EgressBinaryPin {
            qemu: pin(1),
            receipt: pin(3),
        }
    }

    fn review(binary: EgressBinaryPin) -> [ReviewedEgressBuild; 1] {
        [ReviewedEgressBuild {
            qemu: binary.qemu,
            receipt: binary.receipt,
            ..REVIEWED_EGRESS_BUILDS[0]
        }]
    }

    #[test]
    fn frozen_table_is_canonical_and_the_stock_constants_decode() {
        assert!(
            FROZEN_DENY
                .iter()
                .all(|entry| Ipv4Cidr::parse(&entry.to_string()) == Some(*entry))
        );
        assert_eq!(STOCK_QEMU_1113.sha256[..2], [0x0e, 0xff]);
        assert_eq!(STOCK_RECEIPT_1113_SHA256[31], 0x2e);
    }

    #[test]
    fn reviewed_e1a_build_requires_the_exact_executable_and_receipt_pins() {
        let reviewed = EgressBinaryPin {
            qemu: ArtifactPin {
                size: 28_692_871,
                sha256: hex32("8a9ba75905f7026003a4c4bf87cfb70a5099f18500969f185590e742b367b0ee"),
            },
            receipt: ArtifactPin {
                size: 5_192,
                sha256: hex32("68cbd5c35db0f270b82808ed7167920823e7d678667cefe9357191f0eded5402"),
            },
        };
        assert_eq!(REVIEWED_EGRESS_BUILDS.len(), 1);
        assert_eq!(
            reviewed.qualify().map(QualifiedEgressBinary::pin),
            Ok(reviewed)
        );

        for (change_executable, expected) in [(true, reviewed.qemu), (false, reviewed.receipt)] {
            for other in [
                ArtifactPin {
                    sha256: [0x42; 32],
                    ..expected
                },
                ArtifactPin {
                    size: expected.size + 1,
                    ..expected
                },
            ] {
                let mut configured = reviewed;
                if change_executable {
                    configured.qemu = other;
                } else {
                    configured.receipt = other;
                }
                assert_eq!(configured.qualify(), Err(EgressRefusal::BinaryUnqualified));
            }
        }

        let stock_executable = EgressBinaryPin {
            qemu: STOCK_QEMU_1113,
            ..reviewed
        };
        assert_eq!(stock_executable.qualify(), Err(EgressRefusal::BinaryStock));
        let stock_receipt = EgressBinaryPin {
            receipt: ArtifactPin {
                sha256: STOCK_RECEIPT_1113_SHA256,
                ..reviewed.receipt
            },
            ..reviewed
        };
        assert_eq!(stock_receipt.qualify(), Err(EgressRefusal::BinaryStock));
    }

    /// A reviewed receipt vouches only for its own executable bytes.
    #[test]
    fn only_a_reviewed_executable_and_receipt_pair_qualifies() {
        let reviewed = review(binary());
        assert_eq!(binary().qualify(), Err(EgressRefusal::BinaryUnqualified));
        assert_eq!(
            binary()
                .qualify_against(&reviewed)
                .map(QualifiedEgressBinary::pin),
            Ok(binary())
        );
        for other in [
            EgressBinaryPin {
                qemu: pin(9),
                ..binary()
            },
            EgressBinaryPin {
                qemu: ArtifactPin { size: 7, ..pin(1) },
                ..binary()
            },
            EgressBinaryPin {
                receipt: pin(8),
                ..binary()
            },
        ] {
            assert_eq!(
                other.qualify_against(&reviewed),
                Err(EgressRefusal::BinaryUnqualified)
            );
        }
        let mut stock = binary();
        stock.qemu = STOCK_QEMU_1113;
        assert_eq!(
            stock.qualify_against(&review(stock)),
            Err(EgressRefusal::BinaryStock)
        );
        let mut stock = binary();
        stock.receipt.sha256 = STOCK_RECEIPT_1113_SHA256;
        assert_eq!(
            stock.qualify_against(&review(stock)),
            Err(EgressRefusal::BinaryStock)
        );
        let mut empty = binary();
        empty.qemu.size = 0;
        assert_eq!(
            empty.qualify_against(&review(empty)),
            Err(EgressRefusal::BinaryMissing)
        );
    }

    /// POSIX custody has no drive path, so it can never seal or bind a plan.
    #[cfg(unix)]
    #[test]
    fn posix_custody_cannot_name_a_plan_input() {
        let dir = fixtures::private_dir();
        let body = fixtures::policy_text();
        let expected = fixtures::write_private(dir.path(), "policy.txt", body.as_bytes());
        let custodied = CustodiedPolicy::open(dir.path(), "policy.txt", expected).unwrap();
        assert_eq!(
            custodied.artifact().unwrap_err(),
            EgressRefusal::PolicyCustody
        );
        let exe = fixtures::write_executable(dir.path(), "qemu", b"patched");
        let held = HeldExecutable::open(&dir.path().join("qemu"), exe).unwrap();
        assert_eq!(held.artifact().unwrap_err(), EgressRefusal::BinaryCustody);
    }

    /// The positive path uses a fixture build pinned through the private seam.
    /// Every mismatch keeps the same digest, bytes, identity or pin where it
    /// can, so only the binding under test refuses it.
    #[cfg(windows)]
    #[test]
    fn admission_binds_the_held_objects_to_the_exact_plan_inputs() {
        use crate::vm::qemu_args::{BootPurpose, BootRecipe, SerialName, StaticNetwork};
        let dir = fixtures::private_dir();
        let twin = fixtures::private_dir();
        let body = fixtures::policy_text();
        let policy_pin = fixtures::write_private(dir.path(), "policy.txt", body.as_bytes());
        fixtures::write_private(twin.path(), "policy.txt", body.as_bytes());
        let custodied = CustodiedPolicy::open(dir.path(), "policy.txt", policy_pin).unwrap();
        let same_digest = CustodiedPolicy::open(twin.path(), "policy.txt", policy_pin).unwrap();
        let exe_pin = fixtures::write_executable(dir.path(), "qemu.exe", b"patched qemu");
        fixtures::write_executable(twin.path(), "qemu.exe", b"patched qemu");
        let other_pin = fixtures::write_executable(dir.path(), "other.exe", b"other qemu");
        let executable = HeldExecutable::open(&dir.path().join("qemu.exe"), exe_pin).unwrap();
        let copy = HeldExecutable::open(&twin.path().join("qemu.exe"), exe_pin).unwrap();
        let other = HeldExecutable::open(&dir.path().join("other.exe"), other_pin).unwrap();

        let lease = OriginPortLease::acquire().unwrap();
        let artifact =
            |role, path: &str| Artifact::new(role, LocalPath::parse(path).unwrap()).unwrap();
        let policy = custodied.artifact().unwrap();
        let image = executable.artifact().unwrap();
        let data = artifact(ArtifactRole::Data, "D:/egress/share");
        let firmware = artifact(ArtifactRole::FirmwareCode, "D:/firmware/code.fd");
        let vars = artifact(ArtifactRole::StaticVars, "D:/vm/vars.fd");
        let disk = artifact(ArtifactRole::StaticDisk, "D:/vm/disk.qcow2");
        let header = fixtures::qcow2_header();
        let serial = SerialName::generate().unwrap();
        let recipe = |image, policy| BootRecipe {
            image,
            data: &data,
            firmware: &firmware,
            vars: &vars,
            disk: &disk,
            disk_header: &header,
            backing: None,
            backing_header: None,
            serial: &serial,
            boot: BootPurpose::InstalledStaticWeb(&lease, StaticNetwork::PublicEgress(policy)),
            ram_mib: 4096,
            vcpus: 2,
        };
        let sealed = recipe(&image, &policy);
        let plan = sealed.plan().unwrap();
        let route = fixtures::route();
        let configured = EgressBinaryPin {
            qemu: exe_pin,
            receipt: pin(3),
        };
        let reviewed = review(configured);
        let enrolled = fixtures::profile(Some((policy_pin, configured)));
        let evidence = EgressEvidence {
            policy: Some(&custodied),
            profile: Some(&enrolled),
            route: Some(&route),
            executable: Some(&executable),
        };
        assert_eq!(
            admit_against(&plan, evidence, &reviewed).map(QualifiedEgressBinary::pin),
            Ok(configured)
        );
        assert_eq!(
            admit(&plan, evidence),
            Err(EgressRefusal::BinaryUnqualified)
        );
        // Real validated profiles that enroll something else.
        let unenrolled = fixtures::profile(None);
        let other_policy = fixtures::profile(Some((pin(4), configured)));
        let unrelated = fixtures::profile(Some((
            policy_pin,
            EgressBinaryPin {
                qemu: other_pin,
                ..configured
            },
        )));
        use EgressRefusal::*;
        for (case, refusal, label) in [
            (
                EgressEvidence {
                    profile: None,
                    ..evidence
                },
                Unenrolled,
                "no profile",
            ),
            (
                EgressEvidence {
                    profile: Some(&unenrolled),
                    ..evidence
                },
                Unenrolled,
                "profile without a public-egress enrollment",
            ),
            (
                EgressEvidence {
                    profile: Some(&other_policy),
                    ..evidence
                },
                PolicyMismatch,
                "profile enrolls another policy pin",
            ),
            (
                EgressEvidence {
                    profile: Some(&unrelated),
                    ..evidence
                },
                BinaryUnqualified,
                "receipt reused for another executable",
            ),
            (
                EgressEvidence {
                    policy: Some(&same_digest),
                    ..evidence
                },
                PolicyMismatch,
                "same-digest policy at another path",
            ),
            (
                EgressEvidence {
                    executable: Some(&copy),
                    ..evidence
                },
                BinaryMismatch,
                "same-bytes executable at another path",
            ),
            (
                EgressEvidence {
                    executable: Some(&other),
                    ..evidence
                },
                BinaryMismatch,
                "different executable bytes",
            ),
            (
                EgressEvidence {
                    executable: None,
                    ..evidence
                },
                BinaryMissing,
                "no held executable",
            ),
        ] {
            assert_eq!(
                admit_against(&plan, case, &reviewed),
                Err(refusal),
                "{label}"
            );
        }
        // Plans whose spelling differs from the held path while they advertise
        // the held identity and pin, or whose identity is forged.
        let held_policy_path = policy
            .path_for(ArtifactRole::PublicEgressPolicy)
            .unwrap()
            .as_str()
            .to_owned();
        let held_image_path = image
            .path_for(ArtifactRole::PublicEgressQemu)
            .unwrap()
            .as_str()
            .to_owned();
        let advertise = |role, path: &str, identity, pin| {
            Artifact::new(role, LocalPath::parse(path).unwrap())
                .unwrap()
                .with_identity(identity)
                .with_pin(pin)
        };
        let fake = FileIdentity {
            volume: 1,
            file: [7; 16],
        };
        let twin_policy_path = same_digest.artifact().unwrap();
        let twin_policy_path = twin_policy_path
            .path_for(ArtifactRole::PublicEgressPolicy)
            .unwrap()
            .as_str();
        let copy_image_path = copy.artifact().unwrap();
        let copy_image_path = copy_image_path
            .path_for(ArtifactRole::PublicEgressQemu)
            .unwrap()
            .as_str();
        let policy_role = ArtifactRole::PublicEgressPolicy;
        let image_role = ArtifactRole::PublicEgressQemu;
        let case_policy = advertise(
            policy_role,
            &held_policy_path.replace("policy.txt", "POLICY.TXT"),
            custodied.identity(),
            policy_pin,
        );
        let moved_policy = advertise(
            policy_role,
            twin_policy_path,
            custodied.identity(),
            policy_pin,
        );
        let forged_policy = advertise(policy_role, &held_policy_path, fake, policy_pin);
        let case_image = advertise(
            image_role,
            &held_image_path.replace("qemu.exe", "QEMU.EXE"),
            executable.identity(),
            exe_pin,
        );
        let moved_image = advertise(image_role, copy_image_path, executable.identity(), exe_pin);
        let forged_image = advertise(image_role, &held_image_path, fake, exe_pin);
        for (image, policy, refusal, label) in [
            (
                &image,
                &case_policy,
                PolicyMismatch,
                "policy path in another case",
            ),
            (
                &image,
                &moved_policy,
                PolicyMismatch,
                "policy path of the twin",
            ),
            (
                &image,
                &forged_policy,
                PolicyMismatch,
                "forged policy identity",
            ),
            (
                &case_image,
                &policy,
                BinaryMismatch,
                "image path in another case",
            ),
            (
                &moved_image,
                &policy,
                BinaryMismatch,
                "image path of the copy",
            ),
            (
                &forged_image,
                &policy,
                BinaryMismatch,
                "forged image identity",
            ),
        ] {
            let sealed = recipe(image, policy);
            let plan = sealed.plan().unwrap();
            assert_eq!(
                admit_against(&plan, evidence, &reviewed),
                Err(refusal),
                "{label}"
            );
        }
        // A plan that faithfully names and holds other executable bytes is
        // still refused: the held bytes must be the qualified build.
        let other_image = other.artifact().unwrap();
        let sealed = recipe(&other_image, &policy);
        let other_plan = sealed.plan().unwrap();
        let faithful = EgressEvidence {
            executable: Some(&other),
            ..evidence
        };
        assert_eq!(
            admit_against(&other_plan, faithful, &reviewed),
            Err(BinaryMismatch)
        );
        // Anchor drift after custody opened: admission re-verifies the held
        // directory handle, not just the leaf.
        fixtures::set_dacl(dir.path(), "(A;;FA;;;{u})(A;;FA;;;SY)");
        assert_eq!(
            admit_against(&plan, evidence, &reviewed),
            Err(PolicyCustody),
            "anchor gained a second entry"
        );
        fixtures::set_dacl(dir.path(), "(A;;FA;;;{u})");
        assert!(admit_against(&plan, evidence, &reviewed).is_ok());
    }

    /// ADR 0087: the profile's mode must be the held policy's, and the
    /// reviewed build must implement the policy version. The E1a build
    /// implements only v1, so an open policy is refused until a reviewed v2
    /// backend is pinned.
    #[cfg(windows)]
    #[test]
    fn admission_binds_the_selected_mode_and_the_build_policy_version() {
        use crate::vm::qemu_args::{BootPurpose, BootRecipe, SerialName, StaticNetwork};
        let dir = fixtures::private_dir();
        let lease = OriginPortLease::acquire().unwrap();
        let exe_pin = fixtures::write_executable(dir.path(), "qemu.exe", b"patched qemu");
        let executable = HeldExecutable::open(&dir.path().join("qemu.exe"), exe_pin).unwrap();
        let configured = EgressBinaryPin {
            qemu: exe_pin,
            receipt: pin(3),
        };
        let v1_build = review(configured);
        let v2_build = [ReviewedEgressBuild {
            max_policy_version: POLICY_VERSION_MODES,
            ..v1_build[0]
        }];
        let artifact =
            |role, path: &str| Artifact::new(role, LocalPath::parse(path).unwrap()).unwrap();
        let data = artifact(ArtifactRole::Data, "D:/egress/share");
        let firmware = artifact(ArtifactRole::FirmwareCode, "D:/firmware/code.fd");
        let vars = artifact(ArtifactRole::StaticVars, "D:/vm/vars.fd");
        let disk = artifact(ArtifactRole::StaticDisk, "D:/vm/disk.qcow2");
        let header = fixtures::qcow2_header();
        let serial = SerialName::generate().unwrap();
        let image = executable.artifact().unwrap();
        let route = fixtures::route();
        use EgressRefusal::*;
        for (body, name, mode, build, expected, label) in [
            (
                fixtures::policy_text(),
                "v1.txt",
                None,
                &v1_build,
                Err(PolicyMismatch),
                "v1 policy under the open default",
            ),
            (
                fixtures::policy_text(),
                "v1.txt",
                Some("open"),
                &v1_build,
                Err(PolicyMismatch),
                "v1 policy under explicit open",
            ),
            (
                fixtures::policy_text(),
                "v1.txt",
                Some("public_only"),
                &v1_build,
                Ok(configured),
                "v1 policy under public_only",
            ),
            (
                fixtures::open_policy_text(),
                "v2.txt",
                None,
                &v1_build,
                Err(PolicyUnsupported),
                "open policy on a v1-only build",
            ),
            (
                fixtures::open_policy_text(),
                "v2.txt",
                Some("public_only"),
                &v2_build,
                Err(PolicyMismatch),
                "open policy under public_only",
            ),
            (
                fixtures::open_policy_text(),
                "v2.txt",
                None,
                &v2_build,
                Ok(configured),
                "open policy on a v2 build",
            ),
        ] {
            let policy_pin = fixtures::write_private(dir.path(), name, body.as_bytes());
            let custodied = CustodiedPolicy::open(dir.path(), name, policy_pin).unwrap();
            let policy = custodied.artifact().unwrap();
            let recipe = BootRecipe {
                image: &image,
                data: &data,
                firmware: &firmware,
                vars: &vars,
                disk: &disk,
                disk_header: &header,
                backing: None,
                backing_header: None,
                serial: &serial,
                boot: BootPurpose::InstalledStaticWeb(&lease, StaticNetwork::PublicEgress(&policy)),
                ram_mib: 4096,
                vcpus: 2,
            };
            let plan = recipe.plan().unwrap();
            let profile = fixtures::profile_mode(Some((policy_pin, configured)), mode);
            let evidence = EgressEvidence {
                policy: Some(&custodied),
                profile: Some(&profile),
                route: Some(&route),
                executable: Some(&executable),
            };
            assert_eq!(
                admit_against(&plan, evidence, build).map(QualifiedEgressBinary::pin),
                expected,
                "{label}"
            );
            // The checked-in reviewed list has no v2 build.
            assert!(admit(&plan, evidence).is_err(), "{label}");
        }
    }

    #[test]
    fn only_a_v2_build_supports_a_v2_policy() {
        let v1 = PublicEgressPolicy::parse(fixtures::policy_text().as_bytes()).unwrap();
        let v2 = PublicEgressPolicy::parse(fixtures::open_policy_text().as_bytes()).unwrap();
        let e1a = QualifiedEgressBinary {
            pin: binary(),
            max_policy_version: POLICY_VERSION,
        };
        let modes = QualifiedEgressBinary {
            max_policy_version: POLICY_VERSION_MODES,
            ..e1a
        };
        assert_eq!(e1a.supports(&v1), Ok(()));
        assert_eq!(e1a.supports(&v2), Err(EgressRefusal::PolicyUnsupported));
        assert_eq!(modes.supports(&v1), Ok(()));
        assert_eq!(modes.supports(&v2), Ok(()));
        assert!(
            REVIEWED_EGRESS_BUILDS
                .iter()
                .all(|build| build.max_policy_version == POLICY_VERSION),
            "no reviewed backend implements policy v2 yet"
        );
    }

    #[test]
    fn the_public_only_qualifier_refuses_open_and_host_port_policies() {
        let v1 = PublicEgressPolicy::parse(fixtures::policy_text().as_bytes()).unwrap();
        let open = PublicEgressPolicy::parse(fixtures::open_policy_text().as_bytes()).unwrap();
        let locked_port =
            PublicEgressPolicy::parse(fixtures::locked_policy_text().as_bytes()).unwrap();
        let e1a = QualifiedEgressBinary {
            pin: binary(),
            max_policy_version: POLICY_VERSION,
        };
        let modes = QualifiedEgressBinary {
            max_policy_version: POLICY_VERSION_MODES,
            ..e1a
        };
        use EgressMode::{Open, PublicOnly};
        use EgressRefusal::*;
        for (selected, policy, binary, expected, label) in [
            (
                Some(PublicOnly),
                &v1,
                e1a,
                Ok(()),
                "explicit public-only v1",
            ),
            (Some(PublicOnly), &v1, modes, Ok(()), "v1 on a v2 build"),
            (
                Some(Open),
                &v1,
                e1a,
                Err(PolicyMismatch),
                "open default over a v1 policy",
            ),
            (
                None,
                &v1,
                e1a,
                Err(PolicyMismatch),
                "no public-egress enrollment",
            ),
            (
                Some(Open),
                &open,
                e1a,
                Err(PolicyUnsupported),
                "open on the E1a build",
            ),
            (
                Some(Open),
                &open,
                modes,
                Err(PolicyUnsupported),
                "open matrix not yet qualified",
            ),
            (
                Some(PublicOnly),
                &open,
                modes,
                Err(PolicyMismatch),
                "lockdown over an open policy",
            ),
            (
                Some(PublicOnly),
                &locked_port,
                e1a,
                Err(PolicyUnsupported),
                "v2 on the E1a build",
            ),
            (
                Some(PublicOnly),
                &locked_port,
                modes,
                Err(PolicyUnsupported),
                "host port not yet qualified",
            ),
        ] {
            assert_eq!(
                public_only_qualification(selected, policy, binary),
                expected,
                "{label}"
            );
        }
    }

    mod fixtures {
        use super::*;

        #[cfg(windows)]
        pub(super) fn route() -> RouteObservation {
            RouteObservation {
                interface_index: 12,
                interface_luid: 1_689_399_632_478_208,
                source: Ipv4Addr::new(192, 168, 1, 20),
                gateway: Ipv4Addr::new(192, 168, 1, 1),
                default_route: true,
            }
        }

        pub(super) fn policy_text() -> String {
            seal(
                "version=1\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\ndeny=45.12.8.0/24\n",
            )
        }

        /// An ADR 0087 open policy with one enrolled host port. The host's
        /// own uplink address is enrolled; the router is not.
        pub(super) fn open_policy_text() -> String {
            seal(
                "version=2\nmode=open\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\nhost_port=5000\ndeny=192.168.1.20/32\n",
            )
        }

        /// A v2 public-only policy that still enrolls the host port.
        pub(super) fn locked_policy_text() -> String {
            seal(
                "version=2\nmode=public_only\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\nhost_port=5000\n",
            )
        }

        fn seal(body: &str) -> String {
            let digest = hex::encode(Sha256::digest(body.as_bytes()));
            format!("{body}fingerprint={digest}\n")
        }

        pub(super) struct PrivateDir(tempfile::TempDir);

        impl PrivateDir {
            pub(super) fn path(&self) -> &Path {
                self.0.path()
            }
        }

        /// 0700, or TokenUser owner with a protected TokenUser-only DACL.
        pub(super) fn private_dir() -> PrivateDir {
            let root = std::env::temp_dir().canonicalize().unwrap();
            #[cfg(windows)]
            let root = PathBuf::from(
                root.to_str()
                    .and_then(|path| path.strip_prefix(r"\\?\"))
                    .unwrap(),
            );
            let dir = tempfile::tempdir_in(root).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            #[cfg(windows)]
            protect(dir.path());
            PrivateDir(dir)
        }

        fn digest(body: &[u8]) -> ArtifactPin {
            ArtifactPin {
                size: body.len() as u64,
                sha256: Sha256::digest(body).into(),
            }
        }

        pub(super) fn write_private(dir: &Path, name: &str, body: &[u8]) -> ArtifactPin {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            #[cfg(windows)]
            protect(&path);
            digest(body)
        }

        pub(super) fn write_executable(dir: &Path, name: &str, body: &[u8]) -> ArtifactPin {
            std::fs::write(dir.join(name), body).unwrap();
            digest(body)
        }

        /// TokenUser owner and a protected DACL with one explicit,
        /// non-inheritable TokenUser FullControl entry.
        #[cfg(windows)]
        fn protect(path: &Path) {
            set_dacl(path, "(A;;FA;;;{u})");
        }

        /// A validated profile, optionally enrolling a policy pin and a
        /// patched-binary pin, selecting the public-only mode of the v1
        /// fixture policy.
        #[cfg(windows)]
        pub(super) fn profile(
            enrollment: Option<(ArtifactPin, EgressBinaryPin)>,
        ) -> crate::config::VmRuntimeProfile {
            profile_mode(enrollment, Some("public_only"))
        }

        /// As [`profile`], with an explicit `mode` or none (the `open`
        /// default).
        #[cfg(windows)]
        pub(super) fn profile_mode(
            enrollment: Option<(ArtifactPin, EgressBinaryPin)>,
            mode: Option<&str>,
        ) -> crate::config::VmRuntimeProfile {
            let pin = |pin: ArtifactPin| serde_json::json!({"length": pin.size, "sha256": hex::encode(pin.sha256)});
            let mut value = serde_json::json!({
                "enabled": true, "owner_sid": "S-1-5-21-1-2-3-1001",
                "supervisor_sid": "S-1-5-21-1-2-3-1002", "bundle": "E:/pinned bundle",
                "volume": "D:/", "state": "D:/test_vms/state",
                "disk_ceiling_bytes": 10_737_418_240_u64, "manifest": "qemu-11.1.3-windows-x64",
            });
            if let Some((policy, binary)) = enrollment {
                value["public_egress"] = serde_json::json!({
                    "manifest": EGRESS_MANIFEST,
                    "qemu": pin(binary.qemu),
                    "receipt": pin(binary.receipt),
                    "policy": pin(policy),
                });
                if let Some(mode) = mode {
                    value["public_egress"]["mode"] = serde_json::json!(mode);
                }
            }
            crate::config::VmRuntimeProfile::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
        }

        /// TokenUser owner and a protected DACL `aces`, where `{u}` names
        /// TokenUser.
        #[cfg(windows)]
        pub(super) fn set_dacl(path: &Path, aces: &str) {
            use std::{os::windows::ffi::OsStrExt, ptr};
            use windows_sys::Win32::{
                Foundation::{CloseHandle, LocalFree},
                Security::{Authorization::*, *},
                System::Threading::{GetCurrentProcess, OpenProcessToken},
            };
            // Test-only Win32 calls on owned buffers that outlive each use.
            unsafe {
                let mut token = ptr::null_mut();
                assert_ne!(
                    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
                    0
                );
                let mut len = 0;
                GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut len);
                let mut user = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
                let ok =
                    GetTokenInformation(token, TokenUser, user.as_mut_ptr().cast(), len, &mut len);
                CloseHandle(token);
                assert_ne!(ok, 0);
                let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
                let mut text = ptr::null_mut();
                assert_ne!(ConvertSidToStringSidW(sid, &mut text), 0);
                let n = (0..184).find(|i| *text.add(*i) == 0).unwrap();
                let sid_text = String::from_utf16(std::slice::from_raw_parts(text, n)).unwrap();
                LocalFree(text.cast());
                let sddl: Vec<u16> = format!("D:P{}", aces.replace("{u}", &sid_text))
                    .encode_utf16()
                    .chain(Some(0))
                    .collect();
                let mut descriptor = ptr::null_mut();
                assert_ne!(
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        1,
                        &mut descriptor,
                        ptr::null_mut()
                    ),
                    0
                );
                let (mut present, mut defaulted, mut acl) = (0, 0, ptr::null_mut());
                assert_ne!(
                    GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted),
                    0
                );
                let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
                let dacl = SetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    acl,
                    ptr::null_mut(),
                );
                LocalFree(descriptor);
                assert_eq!(dacl, 0);
                let owner = SetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    sid,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
                assert_eq!(owner, 0);
            }
        }

        /// An unbacked 11.1.x qcow2 v3 header: magic, version 3, cluster bits
        /// 16, 1 MiB size, refcount order 4 and a 112-byte header length.
        #[cfg(windows)]
        pub(super) fn qcow2_header() -> Vec<u8> {
            let mut header = vec![0; crate::vm::qemu_img::CLUSTER];
            header[..4].copy_from_slice(&[b'Q', b'F', b'I', 0xfb]);
            for (at, val) in [(4, 3u32), (20, 16), (96, 4), (100, 112)] {
                header[at..at + 4].copy_from_slice(&val.to_be_bytes());
            }
            header[24..32].copy_from_slice(&(32_u64 << 30).to_be_bytes());
            header
        }
    }
}
