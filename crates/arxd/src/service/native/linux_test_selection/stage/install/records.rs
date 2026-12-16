//! Fill only installer-owned fields. Preserve nested raw JSON until the strict
//! stage parser has seen it, so duplicate keys never disappear into a Value.
#![forbid(unsafe_code)]

use super::{
    super::{Pin, strict},
    Error, Result,
};
use crate::service::{
    config::MAX_CONFIG_BYTES, launch::closure::launch_closure, release_manifest::Manifest,
};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::{
    json,
    value::{RawValue, to_raw_value},
};
use std::{collections::BTreeMap, fmt};

#[derive(serde::Serialize)]
#[serde(transparent)]
struct Object(BTreeMap<String, Box<RawValue>>);

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Object;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("unique object fields")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Object, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, Box<RawValue>>()? {
                    if fields.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate field"));
                    }
                }
                Ok(Object(fields))
            }
        }
        d.deserialize_map(Fields)
    }
}

impl Object {
    fn remove(&mut self, key: &str) -> Result<Self> {
        let raw = self.0.remove(key).ok_or(Error::Config)?;
        strict(raw.get().as_bytes())
    }
    fn put(&mut self, key: &str, value: impl serde::Serialize) -> Result<()> {
        let raw = to_raw_value(&value).map_err(|_| Error::Config)?;
        if self.0.insert(key.to_owned(), raw).is_some() {
            return Err(Error::Config);
        }
        Ok(())
    }
    fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Config)?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config);
        }
        Ok(bytes)
    }
}

fn pin(bytes: &[u8]) -> serde_json::Value {
    let p = Pin::of(bytes);
    json!({"length":p.length,"sha256":hex::encode(p.sha256.0)})
}

pub(super) struct Records {
    first: [Vec<u8>; 4],
    preparation: Object,
}

impl Records {
    pub(super) fn build(
        [candidate, distribution, host, release, prep]: [Vec<u8>; 5],
        public: Option<&[u8]>,
        manifest: &Manifest,
        recovery: [u8; 32],
        boot: [u8; 16],
    ) -> Result<Self> {
        let elf = hex::encode(manifest.arxd);
        let mut host: Object = strict(&host)?;
        host.put("distribution", pin(&distribution))?;
        let mut assets = host.remove("assets")?;
        let mut guest = host.remove("guest")?;
        let publisher = assets.0.get("publisher").ok_or(Error::Config)?;
        guest.put("publisher", publisher)?;
        host.put("guest", guest)?;
        assets.put(
            "launch_closure",
            hex::encode(launch_closure(&manifest.b1, &manifest.arxd)),
        )?;
        // Only P0 needs CAP_CHOWN to assign the observer handoff group.
        for (manager, mask) in [("p0_manager", 0x80005_u64), ("writer_manager", 0x80004)] {
            assets.put(
                manager,
                json!({"sha256": elf, "capability_bounding_set": mask}),
            )?;
        }
        host.put("assets", assets)?;
        let host = host.encode()?;
        let preimage = public.map_or_else(|| json!("absent"), |b| json!({"disabled":pin(b)}));
        let mut release: Object = strict(&release)?;
        release.put("candidate", pin(&candidate))?;
        release.put("host", pin(&host))?;
        release.put("expected_elf", elf)?;
        release.put("recovery_key", hex::encode(recovery))?;
        release.put("public_preimage", &preimage)?;
        let release = release.encode()?;
        let mut preparation: Object = strict(&prep)?;
        preparation.put("release", pin(&release))?;
        preparation.put(
            "candidate_sha256",
            hex::encode(Pin::of(&candidate).sha256.0),
        )?;
        preparation.put("public_preimage", preimage)?;
        preparation.put("boot", hex::encode(boot))?;
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| Error::Config)?;
        preparation.put("nonce", hex::encode(nonce))?;
        Ok(Self {
            first: [candidate, distribution, host, release],
            preparation,
        })
    }

    pub(super) fn bind(&mut self, invocation: [u8; 16]) -> Result<Vec<u8>> {
        self.preparation
            .put("invocation", hex::encode(invocation))?;
        let result = self.preparation.encode();
        self.preparation.0.remove("invocation");
        result
    }

    pub(super) fn files<'a>(&'a self, prep: &'a [u8]) -> [&'a [u8]; 5] {
        let [candidate, distribution, host, release] = &self.first;
        [candidate, distribution, host, release, prep]
    }
}
