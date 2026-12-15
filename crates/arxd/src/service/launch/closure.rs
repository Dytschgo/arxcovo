//! The canonical M1 launch closure (ADR 0101 "Private stage and verified actor role", D2-2
//! PR C1 contract).
//!
//! ```text
//! flag = ASCII("--unit-abi=d2-2")
//! arg(x) = u16be(byte_length(x)) || x
//! role(r,h,v) = u8(r) || h[32] || u8(count(v)) || concat(arg(x) for x in v) || 0x00
//! preimage = ASCII("arxcovo/launch-closure/v3") || 0x00
//!         || role(3, manifest.b1,   ["arxcovo-b1", flag])
//!         || role(4, manifest.arxd, ["arxd", "b1-actor", flag])
//! launch_closure = lowercase_hex(SHA256(preimage))
//! ```
//!
//! Each role hashes the raw full-image SHA-256 of its static PIE, its fixed argv (ASCII, no
//! NUL) in fixed order, and one terminal zero byte: the empty-only environment policy. There
//! is no padding or newline. The stage pins the value and the release derives it again, so
//! neither side trusts the other's copy. Roles 1 and 2, the unit and drop-ins, environment
//! profiles and lookup stay separately bound. Dormant: nothing launches yet.
#![forbid(unsafe_code)]

use crate::service::release_manifest::{Digest, Manifest};
use sha2::{Digest as _, Sha256};

const DOMAIN: &[u8] = b"arxcovo/launch-closure/v3\0";
/// Proof 3 role tokens of the fixed child launch.
const ROLE_ATTESTOR: u8 = 3;
const ROLE_ACTOR: u8 = 4;
/// The exact Role 3 argv B1 receives from the supervisor's held-fd exec.
pub(crate) const ATTESTOR_ARGV: [&[u8]; 2] = [b"arxcovo-b1", arx_entry::pins::UNIT_ABI_FLAG];
/// The exact Role 4 argv B1 passes to the final held-fd exec of `arxd`.
pub(crate) const ACTOR_ARGV: [&[u8]; 3] = [b"arxd", b"b1-actor", arx_entry::pins::UNIT_ABI_FLAG];

/// Appends one role record. Every argument is a short fixed ASCII word, so both length
/// prefixes always fit; a longer one would be a compile-time contract change.
fn role(out: &mut Vec<u8>, token: u8, image: &Digest, argv: &[&[u8]]) {
    out.push(token);
    out.extend_from_slice(image);
    out.push(u8::try_from(argv.len()).expect("fixed role argv count"));
    for arg in argv {
        let len = u16::try_from(arg.len()).expect("fixed role argument length");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(arg);
    }
    // Empty-only envp.
    out.push(0);
}

/// The exact preimage over the B1 and `arxd` image digests.
pub(crate) fn preimage(b1: &Digest, arxd: &Digest) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(DOMAIN);
    role(&mut out, ROLE_ATTESTOR, b1, &ATTESTOR_ARGV);
    role(&mut out, ROLE_ACTOR, arxd, &ACTOR_ARGV);
    out
}

/// SHA-256 of [`preimage`]; the stage carries its lowercase hex.
pub(crate) fn launch_closure(b1: &Digest, arxd: &Digest) -> Digest {
    Sha256::digest(preimage(b1, arxd)).into()
}

/// The closure derived independently from a verified release manifest: what C2 compares at
/// startup without a stage and again with the staged pin at use.
pub(crate) fn from_release(manifest: &Manifest) -> Digest {
    launch_closure(&manifest.b1, &manifest.arxd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascending(start: u8) -> Digest {
        std::array::from_fn(|i| start + u8::try_from(i).unwrap())
    }

    #[test]
    fn launch_closure_matches_the_reviewed_golden_vector() {
        let (b1, arxd) = (ascending(0x00), ascending(0x20));
        let bytes = preimage(&b1, &arxd);
        assert_eq!(bytes.len(), 158);
        assert_eq!(&bytes[..26], b"arxcovo/launch-closure/v3\0");
        // Role 3: token, digest, argc, two length-prefixed words, terminal envp byte.
        assert_eq!((bytes[26], &bytes[27..59], bytes[59]), (3, &b1[..], 2));
        assert_eq!(&bytes[60..72], b"\x00\x0aarxcovo-b1");
        assert_eq!(&bytes[72..89], b"\x00\x0f--unit-abi=d2-2");
        assert_eq!(bytes[89], 0);
        assert_eq!((bytes[90], &bytes[91..123], bytes[123]), (4, &arxd[..], 3));
        assert_eq!(&bytes[124..140], b"\x00\x04arxd\x00\x08b1-actor");
        assert_eq!(&bytes[140..157], b"\x00\x0f--unit-abi=d2-2");
        assert_eq!(bytes[157], 0);
        assert_eq!(
            hex::encode(launch_closure(&b1, &arxd)),
            "5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5"
        );
    }

    #[test]
    fn launch_closure_binds_each_image_and_role_order() {
        let (b1, arxd) = (ascending(0x00), ascending(0x20));
        let good = launch_closure(&b1, &arxd);
        assert_ne!(launch_closure(&arxd, &b1), good, "swapped roles");
        let mut flipped = b1;
        flipped[31] ^= 1;
        assert_ne!(launch_closure(&flipped, &arxd), good, "other B1");
        let mut flipped = arxd;
        flipped[0] ^= 1;
        assert_ne!(launch_closure(&b1, &flipped), good, "other arxd");
    }

    #[test]
    fn release_derivation_uses_only_the_b1_and_arxd_digests() {
        let manifest = Manifest {
            b1: ascending(0x00),
            lookup: [0x77; 32],
            arxd: ascending(0x20),
        };
        let other_lookup = Manifest {
            lookup: [0x78; 32],
            ..manifest
        };
        assert_eq!(
            from_release(&manifest),
            launch_closure(&manifest.b1, &manifest.arxd)
        );
        assert_eq!(from_release(&other_lookup), from_release(&manifest));
    }

    #[test]
    fn role_argv_is_the_compiled_entry_vector() {
        // The ABI flag is the release's unit ABI, shared with the service router and entry.
        #[cfg(target_os = "linux")]
        assert_eq!(
            crate::service::owner_cli::UNIT_ABI.map(str::as_bytes),
            Some(arx_entry::pins::UNIT_ABI_FLAG)
        );
        assert_eq!(ATTESTOR_ARGV[1], ACTOR_ARGV[2]);
        assert!(
            ATTESTOR_ARGV
                .iter()
                .chain(&ACTOR_ARGV)
                .all(|a| !a.is_empty() && a.is_ascii() && !a.contains(&0))
        );
    }

    #[test]
    fn b1_shares_the_same_closure_and_role_vectors() {
        let (b1, arxd) = ([0x11; 32], [0x22; 32]);
        assert_eq!(
            super::launch_closure(&b1, &arxd),
            arxcovo_b1::protocol::launch_closure(&b1, &arxd)
        );
        assert_eq!(super::ATTESTOR_ARGV, arxcovo_b1::protocol::ATTESTOR_ARGV);
        assert_eq!(super::ACTOR_ARGV, arxcovo_b1::protocol::ACTOR_ARGV);
    }
}
