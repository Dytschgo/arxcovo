//! The optional official Linux x64 runner archive is never unpacked or run on
//! the host. Verify a single open handle, use the existing bounded transfers,
//! then make the guest check the reassembled bytes before unpacking.
use super::{Control, Host, Id};
use crate::vm::simple::{dir::Dir, image::verify_image};
use arx_guest::simple::MAX_TRANSFER_BYTES;
use std::{
    ffi::OsStr,
    fs::File,
    io::{Read, Seek},
    path::Path,
};

const NAME: &str = "actions-runner-linux-x64.tar.gz";
const MAX_BYTES: u64 = 4 * MAX_TRANSFER_BYTES;
pub(super) const ENTER: &str = "cd /tmp/arxcovo-actions\n";

pub(super) fn pin(option: &OsStr, value: &OsStr) -> Option<[u8; 32]> {
    let text = value.to_str()?;
    if option != "--archive-sha256"
        || text.len() != 64
        || text.bytes().any(|c| c.is_ascii_uppercase())
    {
        return None;
    }
    let mut digest = [0; 32];
    hex::decode_to_slice(text, &mut digest).ok()?;
    Some(digest)
}

pub(super) struct Archive {
    file: File,
    size: u64,
    sha256: [u8; 32],
}

impl Archive {
    pub(super) fn open(config: &Path, sha256: [u8; 32]) -> Result<Self, ()> {
        let dir = Dir::open(config.parent().ok_or(())?).map_err(|_| ())?;
        let mut file = dir.read(NAME).map_err(|_| ())?;
        let metadata = file.metadata().map_err(|_| ())?;
        let size = metadata.len();
        if !metadata.is_file() || !(1..=MAX_BYTES).contains(&size) {
            return Err(());
        }
        verify_image(&mut file, size, &hex::encode(sha256)).map_err(|_| ())?;
        file.rewind().map_err(|_| ())?;
        Ok(Self { file, size, sha256 })
    }

    pub(super) fn stage(&self, host: &Host, id: Id, control: &Control) -> Result<String, ()> {
        let mut paths = Vec::new();
        // try_clone shares the original offset. Each synchronous transfer consumes
        // one limited reader before the next one is made.
        for (index, size) in chunks(self.size).enumerate() {
            control.active()?;
            let source = self.file.try_clone().map_err(|_| ())?.take(size);
            let path = format!("/tmp/arxcovo-part-{index}");
            host.put_runner_part(id, path.clone(), source)
                .map_err(|_| ())?;
            paths.push(path);
        }
        Ok(unpack(&self.sha256, &paths))
    }
}

fn chunks(size: u64) -> impl Iterator<Item = u64> {
    (0..size.div_ceil(MAX_TRANSFER_BYTES))
        .map(move |n| (size - n * MAX_TRANSFER_BYTES).min(MAX_TRANSFER_BYTES))
}

fn unpack(sha256: &[u8; 32], paths: &[String]) -> String {
    let files = paths.join(" ");
    let pin = hex::encode(sha256);
    // All words here are constants, a digest encoded here, or small indexes.
    format!(
        r#"umask 077
mkdir -m 700 /tmp/arxcovo-actions
cat {files} > /tmp/arxcovo-actions.tar.gz
echo '{pin}  /tmp/arxcovo-actions.tar.gz' | sha256sum -c - >/dev/null
tar -xzf /tmp/arxcovo-actions.tar.gz --no-same-owner -C /tmp/arxcovo-actions
rm -- {files} /tmp/arxcovo-actions.tar.gz
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::simple::tests::{private_dir, real};
    use sha2::{Digest, Sha256};

    #[test]
    fn opens_only_a_bounded_archive_with_the_exact_digest() {
        let dir = private_dir();
        let config = real(dir.path()).join("server.json");
        let path = config.with_file_name(NAME);
        let pin = Sha256::digest(b"fixture").into();
        assert!(Archive::open(&config, pin).is_err());
        std::fs::write(&path, b"fixture").unwrap();
        assert!(Archive::open(&config, [0; 32]).is_err());
        let mut archive = Archive::open(&config, pin).unwrap();
        let mut bytes = Vec::new();
        archive.file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"fixture");
        drop(archive);
        std::fs::write(path, b"").unwrap();
        assert!(Archive::open(&config, Sha256::digest(b"").into()).is_err());
    }

    #[test]
    fn archive_is_split_at_the_normal_limit_and_checked_before_extraction() {
        let limit = MAX_TRANSFER_BYTES;
        assert_eq!(chunks(limit).collect::<Vec<_>>(), [limit]);
        assert_eq!(chunks(limit * 2 + 1).collect::<Vec<_>>(), [limit, limit, 1]);
        assert_eq!(chunks(MAX_BYTES).collect::<Vec<_>>(), [limit; 4]);
        let paths = (0..4)
            .map(|n| format!("/tmp/arxcovo-part-{n}"))
            .collect::<Vec<_>>();
        let setup = unpack(&[42; 32], &paths);
        assert!(setup.contains(&"2a".repeat(32)));
        assert!(setup.find("sha256sum").unwrap() < setup.find("tar -x").unwrap());
        let script = [
            super::super::CHECK,
            super::super::REQUIRE_PROXY,
            &setup,
            ENTER,
            super::super::RUNNER_CHECK,
        ]
        .concat();
        assert!(arx_guest::simple::valid_script(&script, 90).is_ok());
    }
}
