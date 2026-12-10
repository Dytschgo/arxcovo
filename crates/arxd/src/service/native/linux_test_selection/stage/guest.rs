//! Required v2 guest asset, launcher and network pins.
#![forbid(unsafe_code)]

use super::{custody::PinnedDirectory, profile::component};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Guest {
    asset_anchor: PinnedDirectory,
    leaves: Leaves,
    launcher_argv: Vec<String>,
    network_namespace: NetworkNamespace,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Leaves {
    qemu: String,
    seabios: String,
    ovmf_code: String,
    bootstrap: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct NetworkNamespace {
    path: String,
    inode: u64,
    device_major: u32,
    device_minor: u32,
}

impl Guest {
    pub(super) fn coherent(&self) -> bool {
        self.asset_anchor.coherent()
            && [
                &self.leaves.qemu,
                &self.leaves.seabios,
                &self.leaves.ovmf_code,
                &self.leaves.bootstrap,
            ]
            .into_iter()
            .all(|name| component(name))
            && self.launcher_argv.len() <= 16
            && self.launcher_argv.iter().all(|arg| {
                (1..=256).contains(&arg.len()) && arg.bytes().all(|b| (b' '..=b'~').contains(&b))
            })
            && self.network_namespace.inode != 0
            && self
                .network_namespace
                .path
                .strip_prefix("/run/netns/")
                .is_some_and(component)
    }
}
