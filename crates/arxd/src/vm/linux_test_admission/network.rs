//! Closed boot plan and restricted networking evidence for Linux TEST.

use super::{Assets, Binding, Peak, Refusal, Result, TimePair, before, valid_utc};
use crate::vm::{
    ClockReading, Id,
    paths::FileIdentity,
    qemu_args::{GUEST_PORT, GUEST_PORT_ID, MACHINE, NETWORK},
    qualification_record::Hash,
};

const MIB: u64 = 1 << 20;

/// Protected runtime and network stack enrollment, including the selected
/// restricted-user network class. Diskless qualification has its own type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct NetworkSubject {
    pub(in crate::vm) host_boot: Id,
    pub(in crate::vm) stack: Hash,
    pub(in crate::vm) recipe: Hash,
}

#[derive(Clone, Copy)]
pub(in crate::vm) struct Listener {
    pub(in crate::vm) positive_control: bool,
    pub(in crate::vm) tcp_accepts: u32,
    pub(in crate::vm) udp_receipts: u32,
    pub(in crate::vm) settled: bool,
}

#[derive(Clone, Copy)]
pub(in crate::vm) struct NetworkReceipt {
    pub(in crate::vm) subject: NetworkSubject,
    pub(in crate::vm) issued: TimePair,
    pub(in crate::vm) expires: TimePair,
    pub(in crate::vm) challenge: Id,
    pub(in crate::vm) completed_challenge: Id,
    /// Host management, loopback alias, LAN, resolver, in that order.
    pub(in crate::vm) witnesses: [Listener; 4],
    pub(in crate::vm) guest: GuestNetwork,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::vm) enum GuestNetwork {
    /// NIC operational, expected DHCP lease and on-link route, matching
    /// nonce-bound attempts completed, and IPv6 proved unavailable.
    RestrictedDhcp,
    Incomplete,
}

impl NetworkReceipt {
    pub(in crate::vm) fn check(self, binding: &Binding, now: ClockReading) -> Result<()> {
        if self.subject != binding.network
            || !valid_utc(self.issued.utc_ms)
            || !valid_utc(self.expires.utc_ms)
            || self.issued.monotonic > now.monotonic
            || self.issued.utc_ms > now.utc_ms
            || before(now, self.expires).is_err()
            || self.challenge != self.completed_challenge
            || self.guest != GuestNetwork::RestrictedDhcp
            || self.witnesses.iter().any(|w| {
                !w.positive_control || w.tcp_accepts != 0 || w.udp_receipts != 0 || !w.settled
            })
        {
            return Err(Refusal::Network);
        }
        Ok(())
    }
}

/// Dynamic values of the closed Linux boot plan. Media filenames are supplied
/// by the held-object adapter and must resolve to the original role handles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct Plan {
    pub(in crate::vm) code: String,
    pub(in crate::vm) vars: String,
    pub(in crate::vm) disk: String,
    pub(in crate::vm) seed: String,
    pub(in crate::vm) golden: Option<String>,
    pub(in crate::vm) qmp: String,
    pub(in crate::vm) guest: String,
    pub(in crate::vm) descriptors: Vec<Descriptor>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct Descriptor {
    pub(in crate::vm) number: u32,
    pub(in crate::vm) object: FileIdentity,
}

impl Plan {
    fn check_slots(&self, peak: &Peak, assets: &Assets) -> Result<()> {
        let paths = [
            Some(&self.code),
            Some(&self.vars),
            Some(&self.disk),
            Some(&self.seed),
            self.golden.as_ref(),
            Some(&self.qmp),
            Some(&self.guest),
        ];
        for (index, path) in paths.iter().copied().enumerate() {
            if let Some(path) = path
                && (!absolute_slot(path) || paths[..index].contains(&Some(path)))
            {
                return Err(Refusal::Network);
            }
        }
        if self.qmp.len().max(self.guest.len()) > 107
            || self.descriptors.len() > 32
            || self.golden.is_some() != assets.golden.is_some()
            || !peak.guest_bytes.is_multiple_of(MIB)
        {
            return Err(Refusal::Binding);
        }
        let media = [
            Some(assets.code.held),
            Some(assets.vars),
            Some(assets.disk),
            Some(assets.seed.held),
            assets.golden.map(|golden| golden.held),
        ];
        for (index, desc) in self.descriptors.iter().enumerate() {
            if desc.number < 3
                || !media.contains(&Some(desc.object))
                || self.descriptors[..index]
                    .iter()
                    .any(|entry| entry.number == desc.number || entry.object == desc.object)
            {
                return Err(Refusal::Assets);
            }
        }
        Ok(())
    }

    pub(in crate::vm) fn arguments(&self, peak: &Peak, assets: &Assets) -> Result<Vec<String>> {
        self.check_slots(peak, assets)?;
        let mut args = [
            "-no-user-config",
            "-nodefaults",
            "-display",
            "none",
            "-serial",
            "none",
            "-parallel",
            "none",
            "-monitor",
            "none",
            "-accel",
            "kvm",
            "-S",
            "-netdev",
            NETWORK,
            "-device",
            "virtio-net-pci,netdev=arxnet0",
            "-device",
            "virtio-serial-pci,id=arxserial",
        ]
        .map(str::to_owned)
        .to_vec();
        args.extend([
            "-machine".into(), format!("{MACHINE},pflash0=code,pflash1=vars"),
            "-smp".into(), peak.vcpus.to_string(), "-m".into(), format!("{}M", peak.guest_bytes / MIB),
            "-qmp".into(), format!("unix:{},server=on,wait=off", self.qmp),
            "-chardev".into(), format!("socket,id=arxguest,path={},server=on,wait=off", self.guest),
            "-device".into(), format!("virtserialport,bus=arxserial.0,chardev=arxguest,id={GUEST_PORT_ID},name={GUEST_PORT}"),
        ]);
        block(&mut args, "raw", "code", &self.code, true, None);
        block(&mut args, "raw", "vars", &self.vars, false, None);
        if let Some(golden) = &self.golden {
            block(
                &mut args,
                "qcow2",
                "golden",
                golden,
                true,
                Some(serde_json::Value::Null),
            );
        }
        let backing = self
            .golden
            .as_ref()
            .map_or(serde_json::Value::Null, |_| serde_json::json!("golden"));
        block(
            &mut args,
            "qcow2",
            "guestdisk",
            &self.disk,
            false,
            Some(backing),
        );
        block(&mut args, "raw", "seed", &self.seed, true, None);
        args.extend(
            [
                "-device",
                "virtio-blk-pci,drive=guestdisk,bootindex=1",
                "-device",
                "ide-cd,drive=seed,bus=ide.0",
            ]
            .map(str::to_owned),
        );
        Ok(args)
    }
}

fn absolute_slot(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|components| {
        path.len() <= 4095
            && !path.contains([',', ':', '\\'])
            && !path.chars().any(char::is_control)
            && components
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}

fn block(
    args: &mut Vec<String>,
    driver: &str,
    node: &str,
    path: &str,
    read_only: bool,
    backing: Option<serde_json::Value>,
) {
    let mut spec = serde_json::json!({
        "driver": driver, "node-name": node, "read-only": read_only,
        "file": { "driver": "file", "filename": path, "read-only": read_only },
    });
    if let Some(backing) = backing {
        spec["backing"] = backing;
    }
    args.extend(["-blockdev".into(), spec.to_string()]);
}
