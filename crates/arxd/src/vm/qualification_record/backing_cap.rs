use super::{COLLECTOR, CONTRACT, GIB, Hash, digest, stock_manifest};
use serde::{Deserialize, Serialize};

/// Owner-approved aggregate backing limits. The per-volume ceiling is separate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct AggregateBackingCap(u64);

impl AggregateBackingCap {
    pub const M4: Self = Self(200 * GIB);
    pub const G3: Self = Self(270 * GIB);

    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::M4
    }

    #[must_use]
    pub fn contract(self) -> u16 {
        if self.is_default() { CONTRACT } else { 5 }
    }

    #[must_use]
    pub fn fits(self, allocations: impl IntoIterator<Item = u64>) -> bool {
        allocations
            .into_iter()
            .try_fold(0u64, u64::checked_add)
            .is_some_and(|sum| sum <= self.0)
    }
}

impl Default for AggregateBackingCap {
    fn default() -> Self {
        Self::M4
    }
}

impl TryFrom<u64> for AggregateBackingCap {
    type Error = &'static str;

    fn try_from(bytes: u64) -> Result<Self, Self::Error> {
        let cap = Self(bytes);
        if matches!(cap, Self::M4 | Self::G3) {
            Ok(cap)
        } else {
            Err("unapproved aggregate backing cap")
        }
    }
}

impl From<AggregateBackingCap> for u64 {
    fn from(cap: AggregateBackingCap) -> Self {
        cap.0
    }
}

#[must_use]
pub fn release_for(cap: AggregateBackingCap) -> Hash {
    digest(
        &serde_json::to_vec(&(
            "arx-vm-qualify",
            cap.contract(),
            COLLECTOR,
            env!("CARGO_PKG_VERSION"),
            crate::vm::public_egress::STOCK_RECEIPT_1113_SHA256,
            stock_manifest(),
        ))
        .expect("fixed tuple"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_backing_byte_boundaries_and_overflow() {
        for cap in [AggregateBackingCap::M4, AggregateBackingCap::G3] {
            let ceiling = u64::from(cap);
            assert!(cap.fits([ceiling - 1]));
            assert!(cap.fits([ceiling]));
            assert!(!cap.fits([ceiling + 1]));
            assert!(cap.fits([GIB, 99 * GIB, 99 * GIB, ceiling - 199 * GIB]));
            assert!(!cap.fits([GIB, 99 * GIB, 99 * GIB, ceiling - 199 * GIB + 1]));
            assert!(!cap.fits([u64::MAX, 1]));
        }
        assert!(!AggregateBackingCap::M4.fits([GIB, 134 * GIB, 134 * GIB]));
        assert!(AggregateBackingCap::G3.fits([GIB, 134 * GIB, 134 * GIB]));
    }
}
