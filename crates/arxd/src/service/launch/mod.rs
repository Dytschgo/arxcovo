//! ADR 0101 M1 fixed child launch: dormant D2-2 PR C1 packaging.
//!
//! This module holds only the parts that need no launch authority: the canonical launch
//! closure, the typed deployment tuple the private stage carries, and the M1 cgroup
//! custody. Nothing here spawns, registers, binds a listener or opens TEST. The production
//! launch gate (`unix::bootstrap::require_actor_launch`) stays closed and the stock P0
//! refusal stays ahead of both listeners. The controller, B1 and Role 4 bodies, registration
//! and exec monitors belong to C2.
#![forbid(unsafe_code)]

pub(crate) mod actor_leaf;
pub(crate) mod closure;
pub(crate) mod controller;
pub(crate) mod eligibility;
pub(crate) mod issuer_ready;
pub(crate) mod reap;
pub(crate) mod registration;
pub(crate) mod role4;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
// Only the static musl image's role gate calls Role 4's kernel.
#[cfg_attr(any(test, not(target_env = "musl")), allow(dead_code))]
pub(crate) mod role4_kernel;

pub(crate) use actor_leaf::ActorLeaf;

/// One pinned protected asset image: exact length, full SHA-256 and fs-verity digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ImagePin {
    pub(crate) length: u64,
    pub(crate) sha256: [u8; 32],
    pub(crate) verity_sha256: [u8; 32],
}

/// The stage v3 launch tuple, typed end to end (stage → witness → deployment → compose).
///
/// `actor_leaf` is the fixed relative leaf beneath the manager's unit cgroup. It is never
/// joined into a path or compared as a prefix: C2 resolves the unit's manager `ControlGroup`,
/// pins the root-only leaf through [`actor_leaf::prepare`] and hands over the workload branch
/// only after final authentication, and peer checks bind that held leaf, the spawn pidfd,
/// birth and registration, not this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LaunchPins {
    pub(crate) actor_leaf: ActorLeaf,
    /// The full `arxcovo-b1` asset pin. The closure binds its SHA-256.
    pub(crate) b1_attestor: ImagePin,
    /// The release's actual `arxd` ELF digest (`expected_elf`).
    pub(crate) arxd: [u8; 32],
    /// The staged closure, already checked against `b1_attestor` and `arxd`.
    pub(crate) launch_closure: [u8; 32],
}

impl LaunchPins {
    /// The tuple is internally consistent: the staged closure is the canonical closure of
    /// these two images. C2 also compares it with the release-derived closure
    /// ([`closure::from_release`]) at startup and at staged use.
    pub(crate) fn coherent(&self) -> bool {
        self.b1_attestor.length > 0
            && self.b1_attestor.sha256 != self.arxd
            && self.launch_closure == closure::launch_closure(&self.b1_attestor.sha256, &self.arxd)
    }

    /// The staged closure equals the one derived from a verified release manifest, and the
    /// release pins the same two images.
    pub(crate) fn matches_release(
        &self,
        manifest: &crate::service::release_manifest::Manifest,
    ) -> bool {
        self.coherent()
            && (manifest.b1, manifest.arxd) == (self.b1_attestor.sha256, self.arxd)
            && closure::from_release(manifest) == self.launch_closure
    }
}

#[cfg(test)]
mod tests {
    use super::{ActorLeaf, ImagePin, LaunchPins, closure};
    use crate::service::release_manifest::Manifest;

    fn pins() -> LaunchPins {
        let (b1, arxd) = ([0xb1; 32], [0xa7; 32]);
        LaunchPins {
            actor_leaf: ActorLeaf::FIXED,
            b1_attestor: ImagePin {
                length: 4096,
                sha256: b1,
                verity_sha256: [0xb2; 32],
            },
            arxd,
            launch_closure: closure::launch_closure(&b1, &arxd),
        }
    }

    #[test]
    fn launch_pins_require_the_canonical_closure_of_both_images() {
        assert!(pins().coherent());
        let mut p = pins();
        p.launch_closure[0] ^= 1;
        assert!(!p.coherent(), "wrong closure");
        let mut p = pins();
        p.launch_closure = closure::launch_closure(&p.arxd, &p.b1_attestor.sha256);
        assert!(!p.coherent(), "swapped roles");
        let mut p = pins();
        p.b1_attestor.length = 0;
        assert!(!p.coherent(), "empty B1");
        let mut p = pins();
        p.arxd = p.b1_attestor.sha256;
        p.launch_closure = closure::launch_closure(&p.arxd, &p.arxd);
        assert!(!p.coherent(), "one image for both roles");
    }

    #[test]
    fn launch_pins_match_only_the_same_release() {
        let p = pins();
        let release = Manifest {
            b1: p.b1_attestor.sha256,
            lookup: [0x10; 32],
            arxd: p.arxd,
        };
        assert!(p.matches_release(&release));
        for other in [
            Manifest {
                b1: [0xb0; 32],
                ..release
            },
            Manifest {
                arxd: [0xa6; 32],
                ..release
            },
        ] {
            assert!(!p.matches_release(&other));
        }
    }
}
