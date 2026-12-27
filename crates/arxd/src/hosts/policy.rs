//! Only the installing user can define what may run. A connected controller
//! can use a subset of the same catalog and cannot forward to a third host.
use super::{Request, runtime::Recipe, storage, valid_name};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    #[serde(default)]
    pub builds: BTreeSet<String>,
    #[serde(default)]
    pub services: BTreeSet<String>,
}

impl Grant {
    pub(super) fn permits(&self, request: &Request) -> bool {
        match request {
            Request::Inventory => true,
            Request::Build { name, .. } => self.builds.contains(name),
            Request::Service { name, .. } => self.services.contains(name),
        }
    }
}

/// The name is a public label, never the path, VM identifier or guest name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StaticService {
    pub name: String,
    pub client_config: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub version: u8,
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub builds: BTreeMap<String, Recipe>,
    #[serde(default)]
    pub services: BTreeMap<String, Recipe>,
    #[serde(default)]
    pub start_on_launch: BTreeSet<String>,
    pub static_vm: Option<StaticService>,
    #[serde(default)]
    pub share: BTreeMap<String, Grant>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inventory {
    pub os: String,
    pub arch: String,
    pub logical_cpus: usize,
    pub builds: Vec<String>,
    pub services: Vec<String>,
    pub static_vm: Option<String>,
}

impl Inventory {
    pub(super) fn valid(&self) -> bool {
        matches!(self.os.as_str(), "windows" | "linux" | "macos")
            && valid_name(&self.arch)
            && self.logical_cpus > 0
            && self.builds.len() <= 32
            && self.services.len() <= 32
            && self
                .builds
                .iter()
                .chain(&self.services)
                .all(|s| valid_name(s))
            && self
                .static_vm
                .as_ref()
                .is_none_or(|s| self.services.contains(s))
    }
}

impl Settings {
    pub(super) fn load(root: &Path) -> Result<Self> {
        let settings: Self = storage::parse(&root.join("host.json"))?;
        settings.check()?;
        Ok(settings)
    }

    fn check(&self) -> Result<()> {
        if let Some(address) = self.listen {
            super::link::private_address(address)?;
        }
        ensure!(
            self.version == 1 && self.share.len() <= 16,
            "invalid host settings"
        );
        let catalog = self.catalog();
        ensure!(
            catalog.builds.len() <= 32
                && catalog.services.len() <= 32
                && catalog
                    .builds
                    .iter()
                    .chain(&catalog.services)
                    .all(|s| valid_name(s)),
            "invalid catalog"
        );
        ensure!(
            self.start_on_launch
                .iter()
                .all(|name| self.services.contains_key(name)),
            "unknown startup service"
        );
        if let Some(vm) = &self.static_vm {
            ensure!(
                !self.services.contains_key(&vm.name) && vm.client_config.is_absolute(),
                "invalid static service"
            );
        }
        for (name, grant) in &self.share {
            ensure!(
                valid_name(name)
                    && name != "local"
                    && grant.builds.is_subset(&catalog.builds)
                    && grant.services.is_subset(&catalog.services),
                "unknown grant"
            );
        }
        Ok(())
    }

    pub(super) fn catalog(&self) -> Grant {
        let mut services: BTreeSet<_> = self.services.keys().cloned().collect();
        if let Some(vm) = &self.static_vm {
            services.insert(vm.name.clone());
        }
        Grant {
            services,
            builds: self.builds.keys().cloned().collect(),
        }
    }
}
