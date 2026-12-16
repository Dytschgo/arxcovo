//! Only the two enrolled claim scopes can produce unit names or substitutions.
#![forbid(unsafe_code)]

use super::{
    super::{Pin, Stage},
    Dir, Error, Result, UNIT,
};
use std::ffi::CString;

macro_rules! packaged {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/linux/",
            $name
        ))
    };
}

const OBSERVER: &str = packaged!("arxcovo-linux-test-quota-observer.service");
const WRITER: &str = packaged!("arxcovo-linux-test-writer@.service");

pub(super) struct Units(Vec<(CString, String)>);

impl Units {
    pub(super) fn render(stage: &Stage) -> Result<Self> {
        let host = &stage.host_pins;
        let ids = &host.identities;
        let mut files = Vec::new();
        macro_rules! fixed {
            ($name:literal) => {
                files.push((
                    CString::new($name).map_err(|_| Error::Config)?,
                    packaged!($name).to_owned(),
                ))
            };
        }
        fixed!("arxcovo.slice");
        fixed!("arxcovo-writer-provision.socket");
        fixed!("arxcovo-writer-provision@.service");
        fixed!("arxcovo-p0-manager.service");
        fixed!("arxcovo-writer-manager.service");
        for scope in [host.profile.scope, host.custody.designated_probe.scope] {
            let (id, gid, ..) = scope.values();
            let scope = hex::encode(id);
            for (prefix, template) in [
                ("quota-observer", OBSERVER),
                ("quota-observer-bound", OBSERVER),
                ("writer", WRITER),
            ] {
                let name = CString::new(format!("arxcovo-linux-test-{prefix}-{scope}.service"))
                    .map_err(|_| Error::Config)?;
                let body = template
                    .replace("@OWNER_UID@", &ids.owner_uid.to_string())
                    .replace("@OWNER_GID@", &ids.owner_gid.to_string())
                    .replace("@CLAIM_GID@", &gid.to_string())
                    .replace("@SCOPE@", &scope);
                if body.contains('@') || !body.lines().any(|line| line == "Slice=arxcovo.slice") {
                    return Err(Error::Config);
                }
                files.push((name, body));
            }
        }
        Ok(Self(files))
    }

    pub(super) fn preflight(&self, dir: Dir<'_>) -> Result<()> {
        for (name, _) in &self.0 {
            dir.read(name, UNIT)?;
        }
        Ok(())
    }

    pub(super) fn install(&self, dir: Dir<'_>) -> Result<()> {
        for (name, body) in &self.0 {
            if dir.read(name, UNIT)?.as_deref() != Some(body.as_bytes()) {
                dir.replace(name, UNIT, body.as_bytes())?;
            }
        }
        self.verify(dir)
    }

    pub(super) fn verify(&self, dir: Dir<'_>) -> Result<()> {
        for (name, body) in &self.0 {
            let installed = dir.read(name, UNIT)?.ok_or(Error::Layout)?;
            if Pin::of(&installed) != Pin::of(body.as_bytes()) {
                return Err(Error::Config);
            }
        }
        Ok(())
    }
}
