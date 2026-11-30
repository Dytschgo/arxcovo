//! The deterministic Calm Life image assembler (ADR 0087 PR 4b).
//!
//! It builds the Calm Life runtime image without Docker and writes it as an
//! OCI image layout that `arxd registry-import` accepts. The image is the one
//! the Calm Life `Dockerfile` describes:
//!
//! - the pinned `node:24-alpine` base, by manifest digest. Its config and
//!   layers are verified against that manifest, and every layer's `DiffID` is
//!   verified over its uncompressed bytes;
//! - one uncompressed layer holding `/app` (`package.json`,
//!   `src/telemetry-catalog.ts`, `server/` without `*.test.*` names, and the
//!   prebuilt `dist/`), owned by root, and `/data` owned by `node`
//!   (1000:1000);
//! - the base config with the Dockerfile's `ENV`, `WORKDIR`, `USER`,
//!   `VOLUME`, `EXPOSE`, `HEALTHCHECK` and `CMD` applied.
//!
//! **Determinism.** The output is a pure function of the pinned inputs:
//! the base manifest digest, the context inventory digest and the epoch.
//! Entries are sorted by path components. Every entry has mode 0644 (files)
//! or 0755 (directories), the fixed owner, empty user and group names and
//! the pinned epoch as its mtime. The layer is plain ustar without
//! compression, and JSON is written with sorted keys and no whitespace. No
//! host path, host mtime, host user or build time enters the image.
//!
//! **Pins.** The base is read only by its pinned manifest digest. The
//! context is pinned by the SHA-256 of its inventory: one
//! `<sha256 hex>  <path>\n` line per selected regular file, sorted by path
//! bytes, as `sha256sum` prints it. Each file is hashed in the same pass
//! that writes it into the layer, so the bytes in the image are exactly the
//! bytes the pin covers. The manifest records the inventory digest.
//!
//! **Epoch.** Calm Life's static server derives `ETag` and `Last-Modified`
//! from file size and mtime. The epoch is checked against the Calm Life
//! history in the registry store: a build already imported keeps its
//! recorded epoch, and a new build needs an epoch later than every imported
//! one, so a changed file never keeps an earlier validator.
//!
//! **Custody.** Inputs are read and the output is written through held
//! directories ([`held`]). A refused assembly disposes of exactly the files
//! it created, through their own handles, and deletes nothing else.
//!
//! **Bounds.** The exact image size, including the generated config and
//! manifest, is checked against the #474 store limits before the output
//! exists.

mod held;
mod tar_check;

use super::super::{
    compose_registry,
    public_egress::{HOST_ALIAS, host_port_enrollable},
};
use super::store::{
    self, CONFIG_MEDIA, Digest, Inventory, LAYER_MEDIA, Limits, MANIFEST_MEDIA, MAX_BLOB,
    MAX_IMAGE, MAX_LAYERS, MAX_LAYOUT_FILE, MAX_MANIFEST, StoreRefusal,
};
use held::{Created, HeldDir, Kind};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::File,
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

/// The repository the image is imported and referenced under.
pub(crate) const REPOSITORY: &str = "calm-life";
/// The uncompressed OCI layer: byte-for-byte reproducible without a
/// compressor, and the transfer is host loopback only.
const APP_LAYER_MEDIA: &str = LAYER_MEDIA[0];
/// The manifest annotation that records the context inventory digest.
pub(super) const INVENTORY_ANNOTATION: &str = "org.arxcovo.calm-life.context-inventory";
const CREATED_ANNOTATION: &str = "org.opencontainers.image.created";
const BASE_ANNOTATION: &str = "org.opencontainers.image.base.digest";

/// The Dockerfile's single-file `COPY` sources, relative to the context.
const FILES: [&str; 2] = ["package.json", "src/telemetry-catalog.ts"];
/// The Dockerfile's directory `COPY` sources.
const TREES: [&str; 2] = ["server", "dist"];
/// The `.dockerignore` exclusion `server/**/*.test.*` applies under this tree.
const TEST_EXCLUDED_TREE: &str = "server";
/// Inputs a complete self-host build must contain (build plan step 2).
const REQUIRED: [&str; 4] = [
    "server/index.mjs",
    "dist/index.html",
    "dist/sw.js",
    "dist/cinematics/intro.mp4",
];
/// The OCI whiteout prefix: layer application treats such names as
/// deletion markers, so a context file may not carry it.
const WHITEOUT: &str = ".wh.";

/// `ENV` from the Dockerfile, applied in order over the base environment.
const ENV: [(&str, &str); 6] = [
    ("NODE_ENV", "production"),
    ("PORT", "8080"),
    ("HOST", "0.0.0.0"),
    ("DIST_DIR", "/app/dist"),
    ("DATA_DIR", "/data"),
    ("RETENTION_DAYS", "365"),
];
const HEALTHCHECK: &str = r#"wget -qO- "http://127.0.0.1:${PORT}/api/health" >/dev/null || exit 1"#;
const SECOND_NS: u64 = 1_000_000_000;
const HISTORY: &str = "arxd calm-life-image assemble (ADR 0087 PR 4b)";
/// The `node` user and group of the base image, owner of `/data`.
const NODE_ID: u32 = 1000;

/// At most this many selected files.
const MAX_FILES: usize = 65_536;
/// At most this many entries in one context directory.
const MAX_ENTRIES: usize = 65_536;
/// At most this many path components below the context root.
const MAX_DEPTH: usize = 32;
/// The largest mtime the 11 octal digits of a ustar header encode.
const MAX_EPOCH: u64 = 0o77_777_777_777;
/// At most this many uncompressed bytes per base layer.
const MAX_UNCOMPRESSED: u64 = MAX_IMAGE;

/// A typed refusal. A refused assembly leaves none of its files behind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AssembleRefusal {
    /// The pinned base manifest is missing or does not hash to its pin.
    BasePin,
    /// The base is not one `linux/amd64` OCI image manifest with an OCI
    /// config and plain or gzip OCI layers that decode to its `DiffID`s'
    /// format.
    BaseImage,
    /// A base config or layer does not match its descriptor or `DiffID`.
    Digest,
    /// The context inventory does not hash to its pin.
    ContextPin,
    /// A required Calm Life input is missing.
    Context,
    /// A link, reparse point or special file, a name that is unsafe, a
    /// whiteout or does not fit a ustar header, or a relative or linked
    /// path.
    Path,
    /// A context file changed while it was read.
    Changed,
    /// A count, depth or size bound, including the #474 store limits.
    Bounds,
    /// The epoch or the host port is outside its range.
    Argument,
    /// The epoch does not follow the store's Calm Life history.
    Epoch,
    /// The registry store's Calm Life history is unreadable, malformed or
    /// inconsistent.
    Store,
    /// The output directory exists or cannot be created.
    Output,
    /// The commands run only on the Windows VM host.
    Unsupported,
    /// The filesystem refused an operation.
    Io,
}

impl From<io::Error> for AssembleRefusal {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

impl From<StoreRefusal> for AssembleRefusal {
    fn from(refusal: StoreRefusal) -> Self {
        match refusal {
            StoreRefusal::Digest => Self::Digest,
            StoreRefusal::Bounds => Self::Bounds,
            StoreRefusal::Manifest | StoreRefusal::Layout => Self::BaseImage,
            StoreRefusal::Custody | StoreRefusal::Repository => Self::Path,
            StoreRefusal::History => Self::Epoch,
            StoreRefusal::Busy | StoreRefusal::Unsupported => Self::Io,
        }
    }
}

/// The size bounds an assembly enforces.
#[derive(Clone, Copy, Debug)]
pub(super) struct Caps {
    pub(super) blob: u64,
    pub(super) image: u64,
    pub(super) files: usize,
}

impl Caps {
    /// The #474 store's per-blob and per-image limits.
    pub(super) const STORE: Self = Self {
        blob: MAX_BLOB,
        image: MAX_IMAGE,
        files: MAX_FILES,
    };
}

/// The pinned inputs of one assembly.
#[derive(Clone, Debug)]
pub(super) struct Inputs {
    /// A directory whose `blobs/sha256/<hex>` holds the base manifest, its
    /// config and its layers.
    pub(super) base: PathBuf,
    pub(super) base_manifest: Digest,
    /// The Calm Life checkout with its built `dist/`.
    pub(super) context: PathBuf,
    pub(super) context_inventory: Digest,
    /// Seconds since the Unix epoch: every entry's mtime and the config's
    /// `created`.
    pub(super) epoch: u64,
    /// The enrolled host registry port. It enters only the reference, never
    /// the image bytes.
    pub(super) port: u16,
    /// The registry's content store, whose Calm Life history the epoch must
    /// follow. It is only read.
    pub(super) store: PathBuf,
}

/// One assembled image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Assembled {
    pub(super) manifest: Digest,
    pub(super) layer: Digest,
    /// `10.0.2.2:<port>/calm-life@sha256:<manifest>`.
    pub(super) reference: String,
    /// Manifest, config and layer bytes.
    pub(super) bytes: u64,
}

/// The inventory of a build context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ContextInventory {
    pub(super) digest: Digest,
    pub(super) files: usize,
    pub(super) bytes: u64,
    /// The newest selected file's mtime in whole seconds.
    pub(super) newest_mtime: u64,
    /// The epoch this build must use: its recorded epoch when the store
    /// already holds it, otherwise the later of `newest_mtime` and one past
    /// the newest imported epoch.
    pub(super) epoch: u64,
}

/// A point at which the tests observe an assembly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Stage {
    /// Every input is held and the context has been listed.
    Scanned,
    /// The base and app layers are written, before the pins are compared.
    Written,
}

/// `arxd calm-life-image inventory --context DIR --store DIR` and
/// `arxd calm-life-image assemble --base DIR --base-manifest sha256:HEX
/// --context DIR --context-inventory sha256:HEX --epoch SECONDS --port PORT
/// --store DIR --out DIR`. Each prints one JSON line.
#[must_use]
pub fn calm_life_image_cli(args: &[OsString]) -> i32 {
    let result = match args.split_first() {
        Some((command, rest)) if command == "inventory" => inventory_cli(rest),
        Some((command, rest)) if command == "assemble" => assemble_cli(rest),
        _ => None,
    };
    match result {
        None => {
            eprintln!(
                "usage: arxd calm-life-image inventory --context DIR --store DIR\n       \
                 arxd calm-life-image assemble --base DIR --base-manifest sha256:HEX \
                 --context DIR --context-inventory sha256:HEX --epoch SECONDS --port PORT \
                 --store DIR --out DIR"
            );
            2
        }
        Some(Ok(line)) => {
            println!("{line}");
            0
        }
        Some(Err(refusal)) => {
            eprintln!("arxd: calm-life image refused: {refusal:?}");
            1
        }
    }
}

/// The values of `names`, each given exactly once in any order, or `None`.
fn flags<'a, const N: usize>(args: &'a [OsString], names: [&str; N]) -> Option<[&'a OsString; N]> {
    if args.len() != 2 * N {
        return None;
    }
    let mut values = [None; N];
    for pair in args.chunks_exact(2) {
        let slot = names.iter().position(|name| pair[0] == *name)?;
        if values[slot].replace(&pair[1]).is_some() {
            return None;
        }
    }
    let mut out = [&args[0]; N];
    for (slot, value) in out.iter_mut().zip(values) {
        *slot = value?;
    }
    Some(out)
}

/// The commands write only on the Windows VM host.
fn supported() -> Result<(), AssembleRefusal> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Ok(())
    } else {
        Err(AssembleRefusal::Unsupported)
    }
}

fn inventory_cli(args: &[OsString]) -> Option<Result<Value, AssembleRefusal>> {
    let [context, store] = flags(args, ["--context", "--store"])?;
    Some(
        supported()
            .and_then(|()| inventory(Path::new(context), Path::new(store)))
            .map(|inventory| {
                json!({
                    "context_inventory": inventory.digest.to_string(),
                    "files": inventory.files,
                    "bytes": inventory.bytes,
                    "newest_mtime": inventory.newest_mtime,
                    "epoch": inventory.epoch,
                })
            }),
    )
}

/// A canonical decimal: digits only, without a leading zero.
fn decimal<T: std::str::FromStr>(value: &OsString) -> Option<T> {
    value
        .to_str()
        .filter(|text| !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()
}

fn assemble_cli(args: &[OsString]) -> Option<Result<Value, AssembleRefusal>> {
    let [
        base,
        base_manifest,
        context,
        context_inventory,
        epoch,
        port,
        store,
        out,
    ] = flags(
        args,
        [
            "--base",
            "--base-manifest",
            "--context",
            "--context-inventory",
            "--epoch",
            "--port",
            "--store",
            "--out",
        ],
    )?;
    let inputs = Inputs {
        base: PathBuf::from(base),
        base_manifest: base_manifest.to_str().and_then(Digest::parse)?,
        context: PathBuf::from(context),
        context_inventory: context_inventory.to_str().and_then(Digest::parse)?,
        epoch: decimal(epoch)?,
        port: decimal(port)?,
        store: PathBuf::from(store),
    };
    let out = Path::new(out);
    Some(
        supported()
            .and_then(|()| assemble(&inputs, out))
            .map(|image| {
                json!({
                    "layout": out.display().to_string(),
                    "repository": REPOSITORY,
                    "manifest": image.manifest.to_string(),
                    "layer": image.layer.to_string(),
                    "reference": image.reference,
                    "context_inventory": inputs.context_inventory.to_string(),
                    "epoch": inputs.epoch,
                    "bytes": image.bytes,
                })
            }),
    )
}

/// The inventory of the Calm Life inputs under `context`, and the epoch the
/// store's history requires for it.
pub(super) fn inventory(context: &Path, store: &Path) -> Result<ContextInventory, AssembleRefusal> {
    let history = History::read(store)?;
    let context = Context::scan(context, Caps::STORE)?;
    let mut lines = Vec::new();
    let mut bytes = 0_u64;
    for file in &context.files {
        let mut hasher = Sha256::new();
        context.copy(file, &mut io::sink(), &mut hasher)?;
        line(&mut lines, &hex::encode(hasher.finalize()), &file.relative);
        bytes = bytes
            .checked_add(file.size)
            .ok_or(AssembleRefusal::Bounds)?;
    }
    let digest = Digest::of(&lines);
    let newest_mtime = context
        .files
        .iter()
        .map(|file| file.mtime)
        .max()
        .unwrap_or(0);
    Ok(ContextInventory {
        digest,
        files: context.files.len(),
        bytes,
        newest_mtime,
        epoch: history.epoch_for(digest, newest_mtime),
    })
}

/// Assembles the image into the new directory `out`.
pub(super) fn assemble(inputs: &Inputs, out: &Path) -> Result<Assembled, AssembleRefusal> {
    assemble_with(inputs, out, Caps::STORE, &mut |_, _| {})
}

fn created_text(epoch: u64) -> Result<String, AssembleRefusal> {
    i64::try_from(epoch)
        .ok()
        .and_then(|epoch| time::OffsetDateTime::from_unix_timestamp(epoch).ok())
        .and_then(|time| {
            time.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .ok_or(AssembleRefusal::Argument)
}

pub(super) fn assemble_with(
    inputs: &Inputs,
    out: &Path,
    caps: Caps,
    probe: &mut dyn FnMut(Stage, &Path),
) -> Result<Assembled, AssembleRefusal> {
    if !host_port_enrollable(inputs.port) || !(1..=MAX_EPOCH).contains(&inputs.epoch) {
        return Err(AssembleRefusal::Argument);
    }
    let created = created_text(inputs.epoch)?;
    let history = History::read(&inputs.store)?;
    history.admit(inputs.context_inventory, inputs.epoch)?;
    let base = Base::read(&inputs.base, inputs.base_manifest)?;
    let context = Context::scan(&inputs.context, caps)?;
    probe(Stage::Scanned, &inputs.context);
    let entries = entries(&context.files);
    let layer_size = layer_size(&entries, &context.files)?;

    // The exact image size before anything is written: digests have a fixed
    // length, so placeholders give the generated JSON its final size.
    let placeholder = Digest::of(b"");
    let plan = Image {
        base: &base,
        base_manifest: inputs.base_manifest,
        inventory: inputs.context_inventory,
        created: &created,
    };
    let config_size = plan.config(placeholder)?.len() as u64;
    let manifest_size = plan
        .manifest(placeholder, config_size, placeholder, layer_size)?
        .len() as u64;
    let base_bytes = base
        .layers
        .iter()
        .try_fold(0_u64, |total, layer| total.checked_add(layer.size))
        .ok_or(AssembleRefusal::Bounds)?;
    let bytes = [base_bytes, layer_size, config_size, manifest_size]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or(AssembleRefusal::Bounds)?;
    if base.layers.len() + 1 > MAX_LAYERS
        || layer_size > caps.blob
        || config_size > caps.blob
        || manifest_size > MAX_MANIFEST
        || bytes > caps.image
    {
        return Err(AssembleRefusal::Bounds);
    }

    let mut output = Output::create(out, &[&history.root, &base.root, &context.dirs[0]])?;
    for (layer, diff_id) in base.layers.iter().zip(&base.diff_ids) {
        let created = output.blobs.create_file(&layer.digest.hex())?;
        base.copy_layer(layer, *diff_id, created.file())?;
        output.created.push(created);
    }
    let (layer, inventory) =
        write_layer(&mut output, &context, &entries, inputs.epoch, layer_size)?;
    probe(Stage::Written, out);
    if inventory != inputs.context_inventory {
        return Err(AssembleRefusal::ContextPin);
    }
    let config = plan.config(layer)?;
    let config_digest = Digest::of(&config);
    let manifest = plan.manifest(config_digest, config_size, layer, layer_size)?;
    if config.len() as u64 != config_size || manifest.len() as u64 != manifest_size {
        return Err(AssembleRefusal::Io);
    }
    // The manifest passes the import's own validation and limits.
    store::manifest_blobs(&manifest)?;
    let manifest_digest = Digest::of(&manifest);
    let index = canonical(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [descriptor(MANIFEST_MEDIA, manifest_digest, manifest_size)],
    }))?;
    output.write(true, &config_digest.hex(), &config)?;
    output.write(true, &manifest_digest.hex(), &manifest)?;
    output.write(false, "index.json", &index)?;
    output.write(false, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)?;

    let reference = format!(
        "{HOST_ALIAS}:{}/{REPOSITORY}@{manifest_digest}",
        inputs.port
    );
    compose_registry::admit(&reference, Some(inputs.port))
        .map_err(|_| AssembleRefusal::Argument)?;
    output.keep();
    Ok(Assembled {
        manifest: manifest_digest,
        layer,
        reference,
        bytes,
    })
}

fn descriptor(media: &str, digest: Digest, size: u64) -> Value {
    json!({"mediaType": media, "digest": digest.to_string(), "size": size})
}

/// One inventory line, as `sha256sum` prints it.
fn line(lines: &mut Vec<u8>, hex: &str, relative: &str) {
    lines.extend_from_slice(hex.as_bytes());
    lines.extend_from_slice(b"  ");
    lines.extend_from_slice(relative.as_bytes());
    lines.push(b'\n');
}

/// Reads at most `limit` bytes of a held file, requiring exactly `size`
/// when given.
fn read_held(mut file: File, limit: u64, size: Option<u64>) -> Result<Vec<u8>, AssembleRefusal> {
    let mut bytes = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(AssembleRefusal::Bounds);
    }
    if size.is_some_and(|size| size != bytes.len() as u64) {
        return Err(AssembleRefusal::Digest);
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Store history
// ---------------------------------------------------------------------------

/// One Calm Life image in the store: its manifest, the context inventory
/// it records and its epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record {
    manifest: Digest,
    inventory: Digest,
    epoch: u64,
}

/// The Calm Life history of the registry store.
///
/// It is derived from every Calm Life manifest in the store's add-only blob
/// tree, not only from the `calm-life` markers, so losing the membership
/// tree cannot reset it. Every marker must be an empty, digest-named file
/// whose manifest is one of those records, as the registry's hold requires.
/// The history must be consistent: one epoch per inventory and one
/// inventory per epoch. A store with no Calm Life manifest is the first
/// build. Anything unreadable, malformed or inconsistent refuses (`Store`).
pub(super) struct History {
    records: Vec<Record>,
    /// The store root, held while the history is used.
    root: HeldDir,
}

impl History {
    /// Reads the store's Calm Life history through held directories.
    pub(super) fn read(store: &Path) -> Result<Self, AssembleRefusal> {
        let refused = |_| AssembleRefusal::Store;
        let root = HeldDir::open(store).map_err(refused)?;
        let blobs = match root.child("blobs").map_err(refused)? {
            Some(blobs) => blobs.child("sha256").map_err(refused)?,
            None => None,
        };
        let mut records = BTreeMap::new();
        if let Some(blobs) = &blobs {
            let limit = Limits::STORE.store_files.saturating_add(1);
            for (name, kind) in blobs.entries(limit).map_err(refused)? {
                if Inventory::staging(&name) {
                    continue;
                }
                let digest = Digest::from_hex(&name)
                    .filter(|_| kind == Kind::File)
                    .ok_or(AssembleRefusal::Store)?;
                let file = blobs
                    .file(&name)
                    .map_err(refused)?
                    .ok_or(AssembleRefusal::Store)?;
                if file.metadata()?.len() > MAX_MANIFEST {
                    continue;
                }
                let bytes = read_held(file, MAX_MANIFEST, None).map_err(refused)?;
                if Digest::of(&bytes) != digest {
                    return Err(AssembleRefusal::Store);
                }
                if let Some(record) = Self::record(digest, &bytes)? {
                    records.insert(digest, record);
                }
            }
        }
        let images = match root.child("repositories").map_err(refused)? {
            Some(repositories) => repositories.child(REPOSITORY).map_err(refused)?,
            None => None,
        };
        if let Some(images) = images {
            for (name, kind) in images.entries(Limits::STORE.images).map_err(refused)? {
                let manifest = Digest::from_hex(&name)
                    .filter(|_| kind == Kind::File)
                    .ok_or(AssembleRefusal::Store)?;
                let marker = images
                    .file(&name)
                    .map_err(refused)?
                    .ok_or(AssembleRefusal::Store)?;
                if marker.metadata()?.len() != 0 || !records.contains_key(&manifest) {
                    return Err(AssembleRefusal::Store);
                }
            }
        }
        let history = Self {
            records: records.into_values().collect(),
            root,
        };
        history.consistent()?;
        Ok(history)
    }

    /// The record of a Calm Life manifest, or `None` for any other blob. A
    /// blob that records a context inventory must be a valid OCI image
    /// manifest with a readable epoch.
    fn record(digest: Digest, bytes: &[u8]) -> Result<Option<Record>, AssembleRefusal> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Probe {
            #[serde(default)]
            media_type: Option<String>,
            #[serde(default)]
            annotations: Option<BTreeMap<String, String>>,
        }
        let Ok(Probe {
            media_type,
            annotations: Some(annotations),
        }) = serde_json::from_slice::<Probe>(bytes)
        else {
            return Ok(None);
        };
        let Some(inventory) = annotations.get(INVENTORY_ANNOTATION) else {
            return Ok(None);
        };
        if media_type.as_deref() != Some(MANIFEST_MEDIA) || store::manifest_blobs(bytes).is_err() {
            return Err(AssembleRefusal::Store);
        }
        let inventory = Digest::parse(inventory).ok_or(AssembleRefusal::Store)?;
        let epoch = annotations
            .get(CREATED_ANNOTATION)
            .and_then(|text| {
                time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .and_then(|time| u64::try_from(time.unix_timestamp()).ok())
            .ok_or(AssembleRefusal::Store)?;
        Ok(Some(Record {
            manifest: digest,
            inventory,
            epoch,
        }))
    }

    /// One epoch per inventory and one inventory per epoch.
    fn consistent(&self) -> Result<(), AssembleRefusal> {
        for (index, one) in self.records.iter().enumerate() {
            for other in &self.records[index + 1..] {
                if (one.inventory == other.inventory) != (one.epoch == other.epoch) {
                    return Err(AssembleRefusal::Store);
                }
            }
        }
        Ok(())
    }

    fn newest(&self) -> u64 {
        self.records
            .iter()
            .map(|record| record.epoch)
            .max()
            .unwrap_or(0)
    }

    fn recorded_epoch(&self, inventory: Digest) -> Option<u64> {
        self.records
            .iter()
            .find(|record| record.inventory == inventory)
            .map(|record| record.epoch)
    }

    /// The epoch a build with `inventory` must use.
    fn epoch_for(&self, inventory: Digest, newest_mtime: u64) -> u64 {
        self.recorded_epoch(inventory)
            .unwrap_or_else(|| newest_mtime.max(self.newest().saturating_add(1)))
    }

    /// A build already in the store keeps its recorded epoch; a new build's
    /// epoch must be later than every recorded one.
    pub(super) fn admit(&self, inventory: Digest, epoch: u64) -> Result<(), AssembleRefusal> {
        let valid = match self.recorded_epoch(inventory) {
            Some(recorded) => recorded == epoch,
            None => epoch > self.newest(),
        };
        if valid {
            Ok(())
        } else {
            Err(AssembleRefusal::Epoch)
        }
    }

    /// Admits a manifest about to be enrolled under `calm-life`: it must
    /// record an inventory and an epoch that follow the history, unless the
    /// store already holds this very manifest.
    #[cfg_attr(
        not(all(windows, target_arch = "x86_64")),
        allow(
            dead_code,
            reason = "only registry-import, on the Windows VM host, enrolls images"
        )
    )]
    fn admit_manifest(&self, bytes: &[u8]) -> Result<(), AssembleRefusal> {
        let record = Self::record(Digest::of(bytes), bytes)?.ok_or(AssembleRefusal::Epoch)?;
        if self.records.contains(&record) {
            return Ok(());
        }
        self.admit(record.inventory, record.epoch)
    }
}

/// The import's check of the Calm Life epoch invariant. `registry-import`
/// runs it under the store's import lock, immediately before it writes, so
/// two prepared layouts can never both publish the same epoch.
#[cfg_attr(
    not(all(windows, target_arch = "x86_64")),
    allow(
        dead_code,
        reason = "only registry-import, on the Windows VM host, enrolls images"
    )
)]
pub(super) fn admit_import(store: &Path, manifest: &[u8]) -> Result<(), StoreRefusal> {
    History::read(store)
        .and_then(|history| history.admit_manifest(manifest))
        .map_err(|_| StoreRefusal::History)
}

// ---------------------------------------------------------------------------
// Base image
// ---------------------------------------------------------------------------

struct BaseLayer {
    media: &'static str,
    digest: Digest,
    size: u64,
}

struct Base {
    /// The base directory, held while the base is used.
    root: HeldDir,
    blobs: HeldDir,
    config: Map<String, Value>,
    diff_ids: Vec<Digest>,
    layers: Vec<BaseLayer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MediaOnly {
    media_type: String,
}

#[derive(Deserialize)]
struct LayerMedia {
    layers: Vec<MediaOnly>,
}

/// A reader that copies, hashes and counts every byte it passes on, and
/// refuses to read past `limit`.
struct Tee<'a> {
    source: File,
    sink: BufWriter<&'a File>,
    hasher: Sha256,
    read: u64,
    limit: u64,
    overrun: bool,
}

impl Read for Tee<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.source.read(buffer)?;
        self.read += read as u64;
        if self.read > self.limit {
            self.overrun = true;
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.hasher.update(&buffer[..read]);
        self.sink.write_all(&buffer[..read])?;
        Ok(read)
    }
}

impl Base {
    /// Reads the base manifest by its pin and its config through the held
    /// base directory, and checks that every layer is present at its
    /// descriptor size. Layer bytes and `DiffID`s are verified while they are
    /// copied.
    fn read(base: &Path, pin: Digest) -> Result<Self, AssembleRefusal> {
        let root = HeldDir::open(base)?;
        let blobs = root
            .child("blobs")?
            .ok_or(AssembleRefusal::BasePin)?
            .child("sha256")?
            .ok_or(AssembleRefusal::BasePin)?;
        let manifest = blobs.file(&pin.hex())?.ok_or(AssembleRefusal::BasePin)?;
        let manifest = read_held(manifest, MAX_MANIFEST, None)?;
        if Digest::of(&manifest) != pin {
            return Err(AssembleRefusal::BasePin);
        }
        let contents = store::manifest_blobs(&manifest)?;
        let media: LayerMedia =
            serde_json::from_slice(&manifest).map_err(|_| AssembleRefusal::BaseImage)?;
        let (config_digest, config_size) = contents[0];
        if config_size > MAX_LAYOUT_FILE {
            return Err(AssembleRefusal::Bounds);
        }
        let config = blobs
            .file(&config_digest.hex())?
            .ok_or(AssembleRefusal::Digest)?;
        let config = read_held(config, MAX_LAYOUT_FILE, Some(config_size))?;
        if Digest::of(&config) != config_digest {
            return Err(AssembleRefusal::Digest);
        }
        let mut layers = Vec::with_capacity(media.layers.len());
        for (&(digest, size), layer) in contents[1..].iter().zip(&media.layers) {
            // Plain and gzip layers are verified against their DiffIDs here.
            // A zstd layer cannot be, so it is refused.
            let media = LAYER_MEDIA[..2]
                .iter()
                .copied()
                .find(|known| *known == layer.media_type)
                .ok_or(AssembleRefusal::BaseImage)?;
            let present = blobs.file(&digest.hex())?.ok_or(AssembleRefusal::Digest)?;
            if present.metadata()?.len() != size {
                return Err(AssembleRefusal::Digest);
            }
            layers.push(BaseLayer {
                media,
                digest,
                size,
            });
        }
        let (config, diff_ids) = base_config(&config, layers.len())?;
        Ok(Self {
            root,
            blobs,
            config,
            diff_ids,
            layers,
        })
    }

    /// Copies one base layer into `sink`, verifying its digest and size and
    /// the SHA-256 of its uncompressed bytes against its `DiffID`.
    fn copy_layer(
        &self,
        layer: &BaseLayer,
        diff_id: Digest,
        sink: &File,
    ) -> Result<(), AssembleRefusal> {
        let source = self
            .blobs
            .file(&layer.digest.hex())?
            .ok_or(AssembleRefusal::Digest)?;
        let mut tee = Tee {
            source,
            sink: BufWriter::new(sink),
            hasher: Sha256::new(),
            read: 0,
            limit: layer.size,
            overrun: false,
        };
        // The whole compressed stream is always copied and hashed, so a
        // layer that does not match its descriptor is a digest refusal even
        // when it also fails to decode.
        let mut tar = tar_check::TarCheck::new();
        let decoded = if layer.media == LAYER_MEDIA[0] {
            Ok(None)
        } else {
            let mut hasher = Sha256::new();
            let mut decoder = flate2::read::MultiGzDecoder::new(&mut tee);
            let mut buffer = vec![0_u8; 256 << 10];
            let mut total = 0_u64;
            let stream = loop {
                match decoder.read(&mut buffer) {
                    Ok(0) => break Ok(Some(Digest::of_hasher(hasher))),
                    Ok(read) => {
                        total += read as u64;
                        if total > MAX_UNCOMPRESSED {
                            break Err(AssembleRefusal::Bounds);
                        }
                        hasher.update(&buffer[..read]);
                        tar.write_all(&buffer[..read])?;
                    }
                    Err(_) => break Err(AssembleRefusal::BaseImage),
                }
            };
            drop(decoder);
            stream
        };
        // Bytes after the stream belong to no stream. A plain layer is all
        // stream, and its bytes are the tar archive.
        let trailing = if layer.media == LAYER_MEDIA[0] {
            io::copy(&mut tee, &mut tar)
        } else {
            io::copy(&mut tee, &mut io::sink())
        }
        .map_err(|_| AssembleRefusal::Digest)?;
        if tee.overrun {
            return Err(AssembleRefusal::Digest);
        }
        let Tee {
            sink, hasher, read, ..
        } = tee;
        sink.into_inner()
            .map_err(|_| AssembleRefusal::Io)?
            .sync_all()?;
        let digest = Digest::of_hasher(hasher);
        if read != layer.size || digest != layer.digest {
            return Err(AssembleRefusal::Digest);
        }
        let uncompressed = decoded?;
        if uncompressed.is_some() && trailing != 0 {
            return Err(AssembleRefusal::BaseImage);
        }
        tar.finish()?;
        if uncompressed.unwrap_or(digest) != diff_id {
            return Err(AssembleRefusal::Digest);
        }
        Ok(())
    }
}

/// The base config must be a `linux/amd64` image config with one `DiffID` per
/// layer.
fn base_config(
    bytes: &[u8],
    layers: usize,
) -> Result<(Map<String, Value>, Vec<Digest>), AssembleRefusal> {
    let Ok(Value::Object(config)) = serde_json::from_slice(bytes) else {
        return Err(AssembleRefusal::BaseImage);
    };
    let text = |key: &str| config.get(key).and_then(Value::as_str);
    let diff_ids = config
        .get("rootfs")
        .filter(|rootfs| rootfs.get("type").and_then(Value::as_str) == Some("layers"))
        .and_then(|rootfs| rootfs.get("diff_ids"))
        .and_then(Value::as_array)
        .and_then(|ids| {
            ids.iter()
                .map(|id| id.as_str().and_then(Digest::parse))
                .collect::<Option<Vec<_>>>()
        })
        .filter(|ids| ids.len() == layers);
    match diff_ids {
        Some(diff_ids)
            if text("architecture") == Some("amd64")
                && text("os") == Some("linux")
                && config.get("variant").is_none() =>
        {
            Ok((config, diff_ids))
        }
        _ => Err(AssembleRefusal::BaseImage),
    }
}

/// The generated config and manifest of one image.
struct Image<'a> {
    base: &'a Base,
    base_manifest: Digest,
    inventory: Digest,
    created: &'a str,
}

impl Image<'_> {
    /// The base config with the Dockerfile applied and the app layer
    /// appended.
    fn config(&self, layer: Digest) -> Result<Vec<u8>, AssembleRefusal> {
        let created = self.created;
        let mut config = self.base.config.clone();
        config.insert("created".into(), created.into());
        let runtime = config
            .entry("config")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or(AssembleRefusal::BaseImage)?;
        let mut env = match runtime.get("Env") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or(AssembleRefusal::BaseImage)?,
            Some(_) => return Err(AssembleRefusal::BaseImage),
        };
        for (name, value) in ENV {
            let entry = format!("{name}={value}");
            match env
                .iter_mut()
                .find(|item| item.split_once('=').is_some_and(|(key, _)| key == name))
            {
                Some(slot) => *slot = entry,
                None => env.push(entry),
            }
        }
        runtime.insert("Env".into(), env.into());
        runtime.insert("WorkingDir".into(), "/app".into());
        runtime.insert("User".into(), "node".into());
        for (key, item) in [("ExposedPorts", "8080/tcp"), ("Volumes", "/data")] {
            let set = runtime
                .entry(key)
                .or_insert_with(|| Value::Object(Map::new()));
            if set.is_null() {
                *set = Value::Object(Map::new());
            }
            set.as_object_mut()
                .ok_or(AssembleRefusal::BaseImage)?
                .insert(item.into(), json!({}));
        }
        runtime.insert(
            "Healthcheck".into(),
            json!({
                "Test": ["CMD-SHELL", HEALTHCHECK],
                "Interval": 30 * SECOND_NS,
                "Timeout": 5 * SECOND_NS,
                "StartPeriod": 10 * SECOND_NS,
                "Retries": 3,
            }),
        );
        runtime.insert("Cmd".into(), json!(["node", "server/index.mjs"]));
        config
            .get_mut("rootfs")
            .and_then(|rootfs| rootfs.get_mut("diff_ids"))
            .and_then(Value::as_array_mut)
            .ok_or(AssembleRefusal::BaseImage)?
            .push(layer.to_string().into());
        match config.get_mut("history") {
            None => {}
            Some(Value::Array(history)) => history.push(json!({
                "created": created,
                "created_by": HISTORY,
            })),
            Some(_) => return Err(AssembleRefusal::BaseImage),
        }
        canonical(&Value::Object(config))
    }

    fn manifest(
        &self,
        config: Digest,
        config_size: u64,
        layer: Digest,
        layer_size: u64,
    ) -> Result<Vec<u8>, AssembleRefusal> {
        let mut layers: Vec<Value> = self
            .base
            .layers
            .iter()
            .map(|layer| descriptor(layer.media, layer.digest, layer.size))
            .collect();
        layers.push(descriptor(APP_LAYER_MEDIA, layer, layer_size));
        canonical(&json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST_MEDIA,
            "config": descriptor(CONFIG_MEDIA, config, config_size),
            "layers": layers,
            "annotations": {
                BASE_ANNOTATION: self.base_manifest.to_string(),
                CREATED_ANNOTATION: self.created,
                INVENTORY_ANNOTATION: self.inventory.to_string(),
            },
        }))
    }
}

/// JSON with object keys sorted by bytes and no whitespace, independent of
/// how `serde_json` orders maps in this build.
pub(super) fn canonical(value: &Value) -> Result<Vec<u8>, AssembleRefusal> {
    fn write(value: &Value, out: &mut Vec<u8>) -> serde_json::Result<()> {
        match value {
            Value::Object(map) => {
                out.push(b'{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort_unstable();
                for (position, key) in keys.into_iter().enumerate() {
                    if position > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, key)?;
                    out.push(b':');
                    write(&map[key], out)?;
                }
                out.push(b'}');
            }
            Value::Array(items) => {
                out.push(b'[');
                for (position, item) in items.iter().enumerate() {
                    if position > 0 {
                        out.push(b',');
                    }
                    write(item, out)?;
                }
                out.push(b']');
            }
            scalar => serde_json::to_writer(&mut *out, scalar)?,
        }
        Ok(())
    }
    let mut out = Vec::new();
    write(value, &mut out).map_err(|_| AssembleRefusal::BaseImage)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Build context
// ---------------------------------------------------------------------------

/// One path component that is safe to name in a layer: not empty, `.` or
/// `..`, without separators or control characters, and not an OCI whiteout.
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with(WHITEOUT)
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
}

/// The `.dockerignore` pattern `*.test.*`.
fn test_name(name: &str) -> bool {
    name.contains(".test.")
}

fn mtime(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_secs())
}

/// One selected regular file of the context.
struct ContextFile {
    /// Context-relative, `/`-separated.
    relative: String,
    /// Its held parent directory, an index into [`Context::dirs`].
    dir: usize,
    name: String,
    size: u64,
    mtime: u64,
}

/// The held context: every directory on the way to a selected file, and
/// the selected files sorted by path bytes.
struct Context {
    dirs: Vec<HeldDir>,
    files: Vec<ContextFile>,
}

impl Context {
    fn scan(context: &Path, caps: Caps) -> Result<Self, AssembleRefusal> {
        let mut scan = Self {
            dirs: vec![HeldDir::open(context)?],
            files: Vec::new(),
        };
        for relative in FILES {
            let (parents, name) = relative.rsplit_once('/').unwrap_or(("", relative));
            let mut dir = 0;
            for part in parents.split('/').filter(|part| !part.is_empty()) {
                let child = scan.dirs[dir]
                    .child(part)?
                    .ok_or(AssembleRefusal::Context)?;
                scan.dirs.push(child);
                dir = scan.dirs.len() - 1;
            }
            let file = scan.dirs[dir].file(name)?.ok_or(AssembleRefusal::Context)?;
            scan.push(dir, name, relative.to_owned(), &file.metadata()?, caps)?;
        }
        for tree in TREES {
            let child = scan.dirs[0].child(tree)?.ok_or(AssembleRefusal::Context)?;
            scan.dirs.push(child);
            scan.walk(
                scan.dirs.len() - 1,
                tree,
                tree == TEST_EXCLUDED_TREE,
                1,
                caps,
            )?;
        }
        if REQUIRED
            .iter()
            .any(|required| !scan.files.iter().any(|file| file.relative == *required))
        {
            return Err(AssembleRefusal::Context);
        }
        scan.files
            .sort_unstable_by(|a, b| a.relative.cmp(&b.relative));
        Ok(scan)
    }

    fn push(
        &mut self,
        dir: usize,
        name: &str,
        relative: String,
        metadata: &std::fs::Metadata,
        caps: Caps,
    ) -> Result<(), AssembleRefusal> {
        if self.files.len() >= caps.files {
            return Err(AssembleRefusal::Bounds);
        }
        self.files.push(ContextFile {
            relative,
            dir,
            name: name.to_owned(),
            size: metadata.len(),
            mtime: mtime(metadata),
        });
        Ok(())
    }

    fn walk(
        &mut self,
        dir: usize,
        relative: &str,
        exclude_tests: bool,
        depth: usize,
        caps: Caps,
    ) -> Result<(), AssembleRefusal> {
        if depth > MAX_DEPTH {
            return Err(AssembleRefusal::Bounds);
        }
        for (name, kind) in self.dirs[dir].entries(MAX_ENTRIES)? {
            if !safe_name(&name) {
                return Err(AssembleRefusal::Path);
            }
            if exclude_tests && test_name(&name) {
                continue;
            }
            let child = format!("{relative}/{name}");
            match kind {
                Kind::Directory => {
                    let held = self.dirs[dir]
                        .child(&name)?
                        .ok_or(AssembleRefusal::Changed)?;
                    self.dirs.push(held);
                    self.walk(self.dirs.len() - 1, &child, exclude_tests, depth + 1, caps)?;
                }
                Kind::File => {
                    let file = self.dirs[dir]
                        .file(&name)?
                        .ok_or(AssembleRefusal::Changed)?;
                    self.push(dir, &name, child, &file.metadata()?, caps)?;
                }
                Kind::Other => return Err(AssembleRefusal::Path),
            }
        }
        Ok(())
    }

    /// Streams exactly `file.size` bytes of a context file, opened relative
    /// to its held parent, into `sink` and `hasher`. A file that grew or
    /// shrank is refused.
    fn copy(
        &self,
        file: &ContextFile,
        sink: &mut impl Write,
        hasher: &mut Sha256,
    ) -> Result<(), AssembleRefusal> {
        let mut source = self.dirs[file.dir]
            .file(&file.name)?
            .ok_or(AssembleRefusal::Changed)?;
        if source.metadata()?.len() != file.size {
            return Err(AssembleRefusal::Changed);
        }
        let mut buffer = vec![0_u8; 256 << 10];
        let mut copied = 0_u64;
        loop {
            let read = source.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            copied += read as u64;
            if copied > file.size {
                return Err(AssembleRefusal::Changed);
            }
            hasher.update(&buffer[..read]);
            sink.write_all(&buffer[..read])?;
        }
        if copied != file.size {
            return Err(AssembleRefusal::Changed);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Layer
// ---------------------------------------------------------------------------

/// One layer entry: a directory with its owner, or a context file by index.
#[derive(Clone, Copy)]
enum Entry {
    Directory(u32),
    File(usize),
}

/// Every layer entry by path components, so a parent sorts before its
/// children: `/app` and its tree owned by root, and `/data` owned by `node`.
fn entries(files: &[ContextFile]) -> BTreeMap<Vec<String>, Entry> {
    let mut entries = BTreeMap::new();
    entries.insert(vec!["app".to_owned()], Entry::Directory(0));
    entries.insert(vec!["data".to_owned()], Entry::Directory(NODE_ID));
    for (index, file) in files.iter().enumerate() {
        let mut components = vec!["app".to_owned()];
        components.extend(file.relative.split('/').map(str::to_owned));
        for depth in 2..components.len() {
            entries
                .entry(components[..depth].to_vec())
                .or_insert(Entry::Directory(0));
        }
        entries.insert(components, Entry::File(index));
    }
    entries
}

const BLOCK: u64 = 512;

fn padded(size: u64) -> Option<u64> {
    size.checked_next_multiple_of(BLOCK)
}

/// The exact layer size: one header per entry, padded file data and the
/// two-block end marker. Every name must also fit a ustar header.
fn layer_size(
    entries: &BTreeMap<Vec<String>, Entry>,
    files: &[ContextFile],
) -> Result<u64, AssembleRefusal> {
    let mut total = 2 * BLOCK;
    for (components, entry) in entries {
        let data = match entry {
            Entry::Directory(_) => {
                split_name(&tar_name(components, true))?;
                0
            }
            Entry::File(index) => {
                split_name(&tar_name(components, false))?;
                padded(files[*index].size).ok_or(AssembleRefusal::Bounds)?
            }
        };
        total = total
            .checked_add(BLOCK)
            .and_then(|total| total.checked_add(data))
            .ok_or(AssembleRefusal::Bounds)?;
    }
    Ok(total)
}

/// The tar name of an entry: `/`-joined components, with a trailing `/`
/// for a directory.
fn tar_name(components: &[String], directory: bool) -> String {
    let mut name = components.join("/");
    if directory {
        name.push('/');
    }
    name
}

/// Splits a name into the ustar `prefix` (at most 155 bytes) and `name`
/// (at most 100 bytes, nonempty) at a `/`. Longer names are refused.
fn split_name(name: &str) -> Result<(&str, &str), AssembleRefusal> {
    if name.len() <= 100 {
        return Ok(("", name));
    }
    let body = name.strip_suffix('/').unwrap_or(name);
    body.match_indices('/')
        .map(|(index, _)| index)
        .find(|index| *index <= 155 && name.len() - index - 1 <= 100)
        .map(|index| (&name[..index], &name[index + 1..]))
        .ok_or(AssembleRefusal::Path)
}

/// Writes `value` as zero-padded octal digits and a NUL into `field`.
fn octal(field: &mut [u8], value: u64) -> Result<(), AssembleRefusal> {
    let digits = field.len() - 1;
    let text = format!("{value:0digits$o}");
    if text.len() != digits {
        return Err(AssembleRefusal::Bounds);
    }
    field[..digits].copy_from_slice(text.as_bytes());
    field[digits] = 0;
    Ok(())
}

/// One ustar header with fixed mode, owner, mtime and empty user names.
pub(super) fn header(
    name: &str,
    directory: bool,
    size: u64,
    owner: u32,
    mtime: u64,
) -> Result<[u8; 512], AssembleRefusal> {
    let (prefix, base) = split_name(name)?;
    let mut block = [0_u8; 512];
    block[..base.len()].copy_from_slice(base.as_bytes());
    octal(&mut block[100..108], if directory { 0o755 } else { 0o644 })?;
    octal(&mut block[108..116], u64::from(owner))?;
    octal(&mut block[116..124], u64::from(owner))?;
    octal(&mut block[124..136], size)?;
    octal(&mut block[136..148], mtime)?;
    block[148..156].fill(b' ');
    block[156] = if directory { b'5' } else { b'0' };
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    octal(&mut block[329..337], 0)?;
    octal(&mut block[337..345], 0)?;
    block[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
    octal(&mut block[148..155], sum)?;
    block[155] = b' ';
    Ok(block)
}

/// A writer that hashes and counts everything it passes on.
struct Hashing<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.hasher.update(&bytes[..written]);
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Writes the app layer and returns its digest and the context inventory
/// digest of the bytes it wrote.
fn write_layer(
    output: &mut Output,
    context: &Context,
    entries: &BTreeMap<Vec<String>, Entry>,
    epoch: u64,
    size: u64,
) -> Result<(Digest, Digest), AssembleRefusal> {
    let mut staging = output.blobs.create_file(".layer")?;
    let mut inventory = Vec::with_capacity(context.files.len());
    let (digest, written) = {
        let mut layer = Hashing {
            inner: BufWriter::new(staging.file()),
            hasher: Sha256::new(),
            written: 0,
        };
        let zeros = [0_u8; 512];
        for (components, entry) in entries {
            match *entry {
                Entry::Directory(owner) => {
                    let block = header(&tar_name(components, true), true, 0, owner, epoch)?;
                    layer.write_all(&block)?;
                }
                Entry::File(index) => {
                    let file = &context.files[index];
                    let block = header(&tar_name(components, false), false, file.size, 0, epoch)?;
                    layer.write_all(&block)?;
                    let mut hasher = Sha256::new();
                    context.copy(file, &mut layer, &mut hasher)?;
                    let pad = padded(file.size).ok_or(AssembleRefusal::Bounds)? - file.size;
                    let pad = usize::try_from(pad).map_err(|_| AssembleRefusal::Bounds)?;
                    layer.write_all(&zeros[..pad])?;
                    inventory.push((file.relative.as_str(), hex::encode(hasher.finalize())));
                }
            }
        }
        layer.write_all(&zeros)?;
        layer.write_all(&zeros)?;
        let Hashing {
            inner,
            hasher,
            written,
        } = layer;
        inner
            .into_inner()
            .map_err(|_| AssembleRefusal::Io)?
            .sync_all()?;
        (Digest::of_hasher(hasher), written)
    };
    if written != size {
        return Err(AssembleRefusal::Changed);
    }
    output.blobs.publish(&mut staging, &digest.hex())?;
    output.created.push(staging);
    inventory.sort_unstable();
    let mut lines = Vec::new();
    for (relative, hex) in &inventory {
        line(&mut lines, hex, relative);
    }
    Ok((digest, Digest::of(&lines)))
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// The new output directory, held with its parent chain. Every file it
/// creates is disposed of through its own handle unless the assembly
/// succeeds; its directories are never deleted.
struct Output {
    root: HeldDir,
    _blobs_parent: HeldDir,
    blobs: HeldDir,
    created: Vec<Created>,
}

impl Output {
    /// Creates the new output under its held parent. The output may not lie
    /// inside any of `inputs`: the registry store, the base or the context.
    fn create(out: &Path, inputs: &[&HeldDir]) -> Result<Self, AssembleRefusal> {
        let parent = out
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or(AssembleRefusal::Output)?;
        let name = out
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| safe_name(name) && !name.ends_with(['.', ' ']))
            .ok_or(AssembleRefusal::Output)?;
        let parent = HeldDir::open(parent)?;
        for input in inputs {
            if parent.within(input)? {
                return Err(AssembleRefusal::Output);
            }
        }
        let root = parent.create_child(name)?;
        let blobs_parent = root.create_child("blobs")?;
        let blobs = blobs_parent.create_child("sha256")?;
        Ok(Self {
            root,
            _blobs_parent: blobs_parent,
            blobs,
            created: Vec::new(),
        })
    }

    /// Writes the new file `name` in `blobs/sha256` or the layout root.
    fn write(&mut self, in_blobs: bool, name: &str, bytes: &[u8]) -> Result<(), AssembleRefusal> {
        let dir = if in_blobs { &self.blobs } else { &self.root };
        let created = dir.create_file(name)?;
        let mut file = created.file();
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        self.created.push(created);
        Ok(written?)
    }

    fn keep(self) {
        for created in self.created {
            created.keep();
        }
    }
}

#[cfg(test)]
mod tests;
