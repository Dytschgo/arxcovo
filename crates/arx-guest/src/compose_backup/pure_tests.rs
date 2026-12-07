//! Behavioral tests for the pure name, chunk-math and path-guard helpers
//! measured by the `guest-compose-backup-pure` mutation scope.

use super::*;
use std::sync::atomic::{AtomicU32, Ordering};

/// Task-local scratch directory under the process temp root, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "arx-guest-backup-pure-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // std's remove_dir_all removes junctions and symlinks without following them.
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Creates an unprivileged directory alias: an NTFS junction on Windows,
/// a symlink on Unix.
#[cfg(windows)]
fn dir_alias(target: &Path, link: &Path) {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let status = std::process::Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "junction creation failed: {status}");
    let attributes = fs::symlink_metadata(link).unwrap().file_attributes();
    assert_ne!(attributes & FILE_ATTRIBUTE_REPARSE_POINT, 0);
}

#[cfg(unix)]
fn dir_alias(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
    assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
}

fn padded_name(len: usize, suffix: &str) -> String {
    let mut name = "a".repeat(len - suffix.len());
    name.push_str(suffix);
    assert_eq!(name.len(), len);
    name
}

#[test]
fn db_basename_accepts_every_suffix_after_a_lowercase_or_digit_lead() {
    for name in [
        "a.db",
        "a.sqlite",
        "a.sqlite3",
        "z.db",
        "0.db",
        "9state.sqlite3",
        "app_data-v2.1.db",
        "a-b_c.d.sqlite",
    ] {
        assert!(is_db_basename(name), "expected valid: {name:?}");
    }
}

#[test]
fn db_basename_is_bounded_at_exactly_64_bytes() {
    assert_eq!(MAX_DB_BASENAME, 64);
    for suffix in [".db", ".sqlite", ".sqlite3"] {
        assert!(is_db_basename(&padded_name(64, suffix)), "{suffix}");
        assert!(is_db_basename(&padded_name(63, suffix)), "{suffix}");
        assert!(!is_db_basename(&padded_name(65, suffix)), "{suffix}");
        assert!(!is_db_basename(&padded_name(200, suffix)), "{suffix}");
    }
    assert!(!is_db_basename(""));
}

#[test]
fn db_basename_rejects_hidden_uppercase_and_punctuation_leads() {
    for name in [
        ".a.db", ".db", "-a.db", "_a.db", "A.db", "Z.sqlite", "@a.db", " a.db",
    ] {
        assert!(!is_db_basename(name), "expected invalid: {name:?}");
    }
}

#[test]
fn db_basename_rejects_traversal_separators_and_foreign_bytes() {
    for name in [
        "a..b.db",
        "a..db",
        "a/b.db",
        "a\\b.db",
        "a@b.db",
        "a b.db",
        "aB.db",
        "a\0b.db",
        "a+b.db",
        "a:b.db",
        "a\u{e9}.db",
    ] {
        assert!(!is_db_basename(name), "expected invalid: {name:?}");
    }
}

#[test]
fn db_basename_requires_an_exact_lowercase_suffix() {
    for name in [
        "a",
        "adb",
        "a.sql",
        "a.db2",
        "a.DB",
        "a.dbx",
        "a.sqlite4",
        "a.sqlite3x",
        "a.SQLITE",
    ] {
        assert!(!is_db_basename(name), "expected invalid: {name:?}");
    }
}

#[test]
fn volume_slot_accepts_lowercase_leads_with_digits_and_interior_hyphens() {
    assert_eq!(MAX_VOLUME_SLOT, 16);
    for name in [
        "a",
        "data",
        "db-1",
        "data1",
        "a-b-c",
        "abcdefghijklmnop",
        "a0123456789-xyz9",
    ] {
        assert!(is_volume_slot(name), "expected valid: {name:?}");
    }
}

#[test]
fn volume_slot_rejects_empty_overlong_and_bad_leads() {
    for name in ["", "abcdefghijklmnopq", "1data", "-data", "Data", "_data"] {
        assert!(!is_volume_slot(name), "expected invalid: {name:?}");
    }
}

#[test]
fn volume_slot_rejects_trailing_hyphens_and_foreign_bytes() {
    for name in [
        "data-", "a-", "a_b", "a.b", "aB", "a b", "a\0", "a/b", "da\u{e9}",
    ] {
        assert!(!is_volume_slot(name), "expected invalid: {name:?}");
    }
}

#[test]
fn chunk_count_rounds_up_within_the_size_cap() {
    let chunk = BACKUP_CHUNK_BYTES as u64;
    assert_eq!(chunk_count(0), None);
    assert_eq!(chunk_count(1), Some(1));
    assert_eq!(chunk_count(chunk - 1), Some(1));
    assert_eq!(chunk_count(chunk), Some(1));
    assert_eq!(chunk_count(chunk + 1), Some(2));
    assert_eq!(chunk_count(2 * chunk), Some(2));
    assert_eq!(chunk_count(2 * chunk + 1), Some(3));
    assert_eq!(chunk_count(MAX_BACKUP_BYTES - 1), Some(MAX_BACKUP_CHUNKS));
    assert_eq!(chunk_count(MAX_BACKUP_BYTES), Some(MAX_BACKUP_CHUNKS));
    assert_eq!(chunk_count(MAX_BACKUP_BYTES + 1), None);
    assert_eq!(chunk_count(u64::MAX), None);
}

#[test]
fn expected_chunk_len_rejects_empty_backups_and_out_of_range_indexes() {
    let chunk = BACKUP_CHUNK_BYTES as u64;
    assert_eq!(expected_chunk_len(0, 0), None);
    assert_eq!(expected_chunk_len(1, 1), None);
    assert_eq!(expected_chunk_len(1, 2), None);
    assert_eq!(expected_chunk_len(chunk, 1), None);
    assert_eq!(expected_chunk_len(chunk + 1, 2), None);
    assert_eq!(
        expected_chunk_len(MAX_BACKUP_BYTES, MAX_BACKUP_CHUNKS),
        None
    );
    assert_eq!(expected_chunk_len(MAX_BACKUP_BYTES + 1, 0), None);
    assert_eq!(expected_chunk_len(u64::MAX, u32::MAX), None);
}

#[test]
fn expected_chunk_len_gives_full_chunks_and_an_exact_tail() {
    let chunk = BACKUP_CHUNK_BYTES as u64;
    assert_eq!(expected_chunk_len(1, 0), Some(1));
    assert_eq!(expected_chunk_len(100, 0), Some(100));
    assert_eq!(expected_chunk_len(chunk, 0), Some(16_384));
    assert_eq!(expected_chunk_len(chunk + 1, 0), Some(16_384));
    assert_eq!(expected_chunk_len(chunk + 1, 1), Some(1));
    assert_eq!(expected_chunk_len(3 * chunk + 7, 2), Some(16_384));
    assert_eq!(expected_chunk_len(3 * chunk + 7, 3), Some(7));
    assert_eq!(
        expected_chunk_len(MAX_BACKUP_BYTES, MAX_BACKUP_CHUNKS - 1),
        Some(16_384)
    );
    assert_eq!(expected_chunk_len(MAX_BACKUP_BYTES, 0), Some(16_384));
}

#[test]
fn expected_chunk_lens_sum_to_the_backup_size() {
    let chunk = BACKUP_CHUNK_BYTES as u64;
    for total in [1, 2, chunk - 1, chunk, chunk + 1, 5 * chunk - 3, 5 * chunk] {
        let chunks = chunk_count(total).unwrap();
        let sum: u64 = (0..chunks)
            .map(|index| u64::try_from(expected_chunk_len(total, index).unwrap()).unwrap())
            .sum();
        assert_eq!(sum, total, "total {total}");
        assert_eq!(expected_chunk_len(total, chunks), None, "total {total}");
    }
}

#[test]
fn real_dir_accepts_only_an_existing_plain_directory() {
    let scratch = Scratch::new("real-dir");
    let root = scratch.dir("root");
    assert_eq!(verify_real_dir(&root), Ok(()));
    assert_eq!(
        verify_real_dir(&root.join("absent")),
        Err(BackupHelperError::NotFound)
    );
    assert_eq!(
        verify_real_dir(&root.join("absent").join("deeper")),
        Err(BackupHelperError::NotFound)
    );
    let file = root.join("app.db");
    fs::write(&file, b"x").unwrap();
    assert_eq!(
        verify_real_dir(&file),
        Err(BackupHelperError::PathViolation)
    );
    assert_eq!(
        verify_real_dir(Path::new("bad\0dir")),
        Err(BackupHelperError::PathViolation)
    );
}

#[test]
fn real_dir_rejects_a_directory_alias_to_a_real_directory() {
    let scratch = Scratch::new("real-dir-alias");
    let target = scratch.dir("target");
    let alias = scratch.0.join("alias");
    dir_alias(&target, &alias);
    assert_eq!(verify_real_dir(&target), Ok(()));
    assert_eq!(
        verify_real_dir(&alias),
        Err(BackupHelperError::PathViolation)
    );
}

#[test]
fn regular_no_follow_reports_the_exact_length_of_a_regular_file() {
    let scratch = Scratch::new("regular");
    let root = scratch.dir("root");
    let file = root.join("app.db");
    fs::write(&file, [7_u8; 5]).unwrap();
    let empty = root.join("empty.db");
    fs::write(&empty, []).unwrap();
    for required in [true, false] {
        assert_eq!(verify_regular_no_follow(&file, required), Ok(Some(5)));
        assert_eq!(verify_regular_no_follow(&empty, required), Ok(Some(0)));
    }
}

#[test]
fn regular_no_follow_distinguishes_optional_and_required_missing_files() {
    let scratch = Scratch::new("regular-missing");
    let missing = scratch.dir("root").join("app.db-wal");
    assert_eq!(verify_regular_no_follow(&missing, false), Ok(None));
    assert_eq!(
        verify_regular_no_follow(&missing, true),
        Err(BackupHelperError::NotFound)
    );
}

#[test]
fn regular_no_follow_rejects_directories_aliases_and_unusable_paths() {
    let scratch = Scratch::new("regular-reject");
    let root = scratch.dir("root");
    let alias = scratch.0.join("alias");
    dir_alias(&root, &alias);
    let unusable = Path::new("bad\0app.db");
    for required in [true, false] {
        for path in [root.as_path(), alias.as_path(), unusable] {
            assert_eq!(
                verify_regular_no_follow(path, required),
                Err(BackupHelperError::PathViolation),
                "{path:?} required={required}"
            );
        }
    }
}

#[test]
fn disjoint_dirs_accepts_siblings_including_shared_name_prefixes() {
    let scratch = Scratch::new("disjoint");
    let data = scratch.dir("data");
    let staging = scratch.dir("staging");
    let data2 = scratch.dir("data2");
    for (a, b) in [
        (&data, &staging),
        (&staging, &data),
        (&data, &data2),
        (&data2, &data),
    ] {
        assert_eq!(verify_disjoint_dirs(a, b), Ok(()), "{a:?} {b:?}");
    }
}

#[test]
fn disjoint_dirs_rejects_identical_and_nested_directories() {
    let scratch = Scratch::new("disjoint-nested");
    let outer = scratch.dir("outer");
    let inner = outer.join("inner");
    fs::create_dir(&inner).unwrap();
    for (a, b) in [(&outer, &outer), (&outer, &inner), (&inner, &outer)] {
        assert_eq!(
            verify_disjoint_dirs(a, b),
            Err(BackupHelperError::PathViolation),
            "{a:?} {b:?}"
        );
    }
}

#[test]
fn disjoint_dirs_rejects_missing_directories_on_either_side() {
    let scratch = Scratch::new("disjoint-missing");
    let present = scratch.dir("present");
    let missing = scratch.0.join("missing");
    assert_eq!(
        verify_disjoint_dirs(&present, &missing),
        Err(BackupHelperError::PathViolation)
    );
    assert_eq!(
        verify_disjoint_dirs(&missing, &present),
        Err(BackupHelperError::PathViolation)
    );
}

#[test]
fn disjoint_dirs_resolves_directory_aliases_before_comparing() {
    let scratch = Scratch::new("disjoint-alias");
    let data = scratch.dir("data");
    let staging = scratch.dir("staging");
    let alias = scratch.0.join("alias");
    dir_alias(&data, &alias);
    assert_eq!(
        verify_disjoint_dirs(&alias, &data),
        Err(BackupHelperError::PathViolation)
    );
    assert_eq!(
        verify_disjoint_dirs(&staging, &alias.join("nested-missing")),
        Err(BackupHelperError::PathViolation)
    );
    assert_eq!(verify_disjoint_dirs(&alias, &staging), Ok(()));
    assert_eq!(verify_disjoint_dirs(&staging, &alias), Ok(()));
}
