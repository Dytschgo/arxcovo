use super::{
    AggregateBackingCap, CLAIM, CLAIM_BYTES, Cell, EvidenceDir, NativeRefusal, PSID, PathPin, boot,
    clear_debris, empty, held_private, ram_policy, records,
};

impl EvidenceDir {
    #[cfg(test)]
    pub(in crate::vm::windows::qualification) fn claim(
        pin: PathPin,
        owner: PSID,
        private_values: &[&str],
        boot: records::BootAnchor,
    ) -> Result<Self, NativeRefusal> {
        Self::claim_with_ram_policy(pin, owner, private_values, boot, None)
    }

    /// Hold the directory, require private ownership and emptiness through
    /// the held object, draw the run's opaque identifiers, then claim the
    /// directory with an exclusive commit. A concurrent runner loses the
    /// claim and writes nothing; an interrupted claim leaves no claim entry.
    pub(in crate::vm::windows::qualification) fn claim_with_ram_policy(
        pin: PathPin,
        owner: PSID,
        private_values: &[&str],
        boot: records::BootAnchor,
        policy: Option<ram_policy::RamPolicy>,
    ) -> Result<Self, NativeRefusal> {
        let reason = NativeRefusal::PathCustodyUnverified;
        if !pin.mutable || !held_private(&pin.leaf, owner) {
            return Err(reason);
        }
        clear_debris(&pin.leaf).map_err(|_| reason)?;
        if !empty(&pin.leaf)? {
            return Err(reason);
        }
        let (mut scope, mut run) = ([0; 32], [0; 16]);
        getrandom::fill(&mut scope).map_err(|_| reason)?;
        getrandom::fill(&mut run).map_err(|_| reason)?;
        let dir = Self {
            pin,
            canaries: private_values
                .iter()
                .filter(|value| value.len() >= 3)
                .flat_map(|value| {
                    let lower = value.to_ascii_lowercase();
                    [
                        lower.clone().into_bytes(),
                        lower.replace('\\', "\\\\").into_bytes(),
                        lower.replace('\\', "/").into_bytes(),
                    ]
                })
                .collect(),
            scope,
            run,
            boot,
            ram_policy: policy.unwrap_or_default(),
            aggregate_backing_cap_bytes: AggregateBackingCap::M4,
            closed: Cell::new(false),
        };
        let receipt = if let Some(policy) = policy {
            policy.validate_current(boot::now().utc)?;
            Some(policy.claim_json().map_err(|_| reason)?)
        } else {
            None
        };
        dir.commit(CLAIM, receipt.as_deref().unwrap_or(CLAIM_BYTES))
            .map_err(|_| reason)?;
        Ok(dir)
    }
}
