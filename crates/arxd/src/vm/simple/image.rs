//! The base images a VM can start from: the pinned Ubuntu release and those
//! that the owner has pinned by name in the configuration. Every one is checked
//! when `arxd` starts, before any VM does, and is attached read-only.
//!
//! The errors go to `arxd`'s terminal, except for those of [`Image::fits`] and
//! [`Images::named`], which a tool may return. No error here has a path in it.
use super::{
    IMAGE_SHA256,
    config::{PinnedImage, Settings},
    host::GIB,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek},
    path::PathBuf,
    sync::Arc,
};

/// No VM of this mode has a larger disk.
const MAX_VIRTUAL_BYTES: u64 = 100 * GIB;
/// The part of a qcow2 v3 header up to its incompatible features.
const HEADER: usize = 80;
/// Compressed with zstd, and extended L2 entries. The others mean that the
/// image is damaged, that its data is in another file, or nothing known.
const HARMLESS_FEATURES: u64 = 1 << 3 | 1 << 4;

#[derive(Debug)]
pub(super) struct Image {
    /// `None` for the pinned Ubuntu release.
    pub name: Option<String>,
    pub path: PathBuf,
    pub sha256: String,
    /// The size of the disk in it. `None` for the pinned Ubuntu release, which
    /// is known to be smaller than every disk of this mode.
    virtual_bytes: Option<u64>,
    /// What the owner has declared for exactly these bytes. `None` if nothing
    /// was, as for the pinned Ubuntu release.
    pub tools: Option<Vec<String>>,
}

impl Image {
    fn verified(name: &str, pinned: &PinnedImage) -> Result<Self> {
        let mut file = File::open(&pinned.path)?;
        let length = file.metadata()?.len();
        let mut header = [0; HEADER];
        file.read_exact(&mut header)
            .context("it is not a qcow2 image")?;
        let virtual_bytes = virtual_bytes(&header)?;
        // The same open file, so what was looked at is what is hashed.
        file.rewind()?;
        ensure!(
            is_pinned(file, length, &pinned.sha256)?,
            "it does not have the configured sha256"
        );
        Ok(Self {
            name: Some(name.into()),
            path: pinned.path.clone(),
            sha256: pinned.sha256.clone(),
            virtual_bytes: Some(virtual_bytes),
            tools: pinned.tools.clone(),
        })
    }

    /// The smallest disk, in whole GiB, that [`Self::fits`] accepts. `None` for
    /// the pinned Ubuntu release, which fits every disk of this mode.
    pub fn needs_gib(&self) -> Option<u64> {
        self.virtual_bytes.map(|needed| needed.div_ceil(GIB))
    }

    /// A smaller disk would cut the end of the image off.
    pub fn fits(&self, disk_bytes: u64) -> Result<()> {
        let (Some(name), Some(needed)) = (&self.name, self.virtual_bytes) else {
            return Ok(());
        };
        ensure!(
            needed <= disk_bytes,
            "image {name} needs a disk of {} GiB, and this VM's has {} GiB",
            needed.div_ceil(GIB),
            disk_bytes / GIB
        );
        Ok(())
    }
}

/// The disk size in a qcow2 v3 header, if all of the disk is in that file.
pub(super) fn virtual_bytes(header: &[u8; HEADER]) -> Result<u64> {
    let word = |at: usize| {
        header[at..at + 4]
            .iter()
            .fold(0, |n, b| n << 8 | u64::from(*b))
    };
    let long = |at: usize| word(at) << 32 | word(at + 4);
    ensure!(&header[..4] == b"QFI\xfb", "it is not a qcow2 image");
    ensure!(word(4) == 3, "it is not a version 3 qcow2 image");
    // QEMU would open such a file too, and nothing has pinned that one.
    ensure!(long(8) == 0, "it has a backing file of its own");
    ensure!(word(32) == 0, "it is encrypted");
    ensure!(
        long(72) & !HARMLESS_FEATURES == 0,
        "it is damaged, has its data in another file or needs an unknown feature"
    );
    let size = long(24);
    ensure!(
        (1..=MAX_VIRTUAL_BYTES).contains(&size),
        "its virtual disk is empty or larger than {} GiB",
        MAX_VIRTUAL_BYTES / GIB
    );
    Ok(size)
}

fn is_pinned(mut image: impl Read, length: u64, sha256: &str) -> Result<bool> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    let mut total = 0;
    loop {
        let count = image.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > length {
            return Ok(false);
        }
        hash.update(&buffer[..count]);
    }
    Ok(total == length && hex::encode(hash.finalize()) == sha256)
}

/// For the default image, which is pinned in this program.
pub(super) fn verify_image(image: impl Read, length: u64, sha256: &str) -> Result<()> {
    ensure!(
        is_pinned(image, length, sha256)?,
        "the image is not the pinned Ubuntu image"
    );
    Ok(())
}

pub(super) struct Images {
    default: Arc<Image>,
    named: BTreeMap<String, Arc<Image>>,
}

impl Images {
    /// Reads every named image once in full. The default one is checked by
    /// [`verify_image`].
    pub fn open(settings: &Settings) -> Result<Self> {
        let named = settings
            .images
            .iter()
            .map(|(name, image)| {
                let image = Image::verified(name, image)
                    .with_context(|| format!("simple_vm_mode.images: {name} refused"))?;
                Ok((name.clone(), Arc::new(image)))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            default: Arc::new(Image {
                name: None,
                path: settings.image.clone(),
                sha256: IMAGE_SHA256.into(),
                virtual_bytes: None,
                tools: None,
            }),
            named,
        })
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.named.keys().map(String::as_str)
    }

    /// The default image, then the named ones.
    pub fn all(&self) -> impl Iterator<Item = &Image> {
        std::iter::once(&self.default)
            .chain(self.named.values())
            .map(Arc::as_ref)
    }

    /// The default image without a name.
    pub fn named(&self, name: Option<&str>) -> Result<&Arc<Image>> {
        let Some(name) = name else {
            return Ok(&self.default);
        };
        self.named.get(name).with_context(|| {
            let names: Vec<_> = self.names().collect();
            if names.is_empty() {
                "no such image; none is configured, so leave image out for Ubuntu 24.04".into()
            } else {
                format!(
                    "no such image; configured are {}, or leave image out for Ubuntu 24.04",
                    names.join(", ")
                )
            }
        })
    }
}
