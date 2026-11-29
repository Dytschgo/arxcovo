use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};

const NONCE: &str = "0102030405060708090a0b0c0d0e0f10";

struct Fixture {
    plan: Plan,
    plan_path: PathBuf,
    source: PathBuf,
    _temp: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self::with_db(
            Check::RecentEventNonce {
                nonce: NONCE.into(),
            },
            |db| {
                db.execute_batch(
                    "CREATE TABLE events (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);",
                )
                .unwrap();
                db.execute(
                    "INSERT INTO events (payload) VALUES (?1)",
                    [format!(r#"{{"message":"restore {NONCE}"}}"#)],
                )
                .unwrap();
            },
        )
    }

    fn calm_life(nonce: &str, update: impl FnOnce(&Connection)) -> Self {
        Self::with_db(
            Check::CalmLifeRecentConsentNonce {
                nonce: nonce.into(),
            },
            |db| {
                db.execute_batch(include_str!("compose_backup_restore_calmlife_schema.sql"))
                    .unwrap();
                db.execute(
                    "INSERT INTO players (id, first_seen, last_seen, consented_at)
                     VALUES (?1, 1, 1, 1)",
                    [NONCE],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO events (player, session, t, at, received, data)
                     VALUES (?1, ?2, 'consent', 1, 1, '{\"granted\":true}')",
                    [NONCE, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                )
                .unwrap();
                update(db);
            },
        )
    }

    fn with_db(check: Check, initialize: impl FnOnce(&Connection)) -> Self {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        #[cfg(windows)]
        let base = PathBuf::from(temp.path().to_str().unwrap().trim_start_matches(r"\\?\"));
        #[cfg(unix)]
        let base = temp.path().to_owned();
        let owner = base.join("owner");
        create_private_dir(&owner).unwrap();
        let backup = owner.join("backup");
        let settled = backup.join("settled");
        let state = owner.join("state");
        for dir in [&backup, &settled, &state] {
            create_private_dir(dir).unwrap();
        }
        let backup_id = "a1".repeat(16);
        let source = settled.join(format!("{backup_id}.sqlite3"));
        private_write(&source, &[]);
        let db = Connection::open(&source).unwrap();
        initialize(&db);
        drop(db);
        let bytes = fs::read(&source).unwrap();
        Self {
            plan: Plan {
                version: 1,
                backup: pinned_root(backup),
                receipt: Receipt {
                    backup_id,
                    size_bytes: bytes.len() as u64,
                    sha256: hex::encode(Sha256::digest(&bytes)),
                },
                protected_roots: vec![pinned_root(state)],
                destination: owner.join("restore"),
                check,
            },
            plan_path: owner.join("plan.json"),
            source,
            _temp: temp,
        }
    }

    fn run(&self) -> Code {
        private_write(&self.plan_path, &serde_json::to_vec(&self.plan).unwrap());
        match verify_plan(&self.plan_path) {
            Ok(receipt) => {
                assert_eq!(receipt.backup_id, self.plan.receipt.backup_id);
                assert_eq!(receipt.sha256, self.plan.receipt.sha256);
                assert_eq!(receipt.size_bytes, self.plan.receipt.size_bytes);
                Code::Verified
            }
            Err(code) => code,
        }
    }
}

fn private_write(path: &Path, contents: &[u8]) {
    let mut file = match create_private_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .unwrap(),
        Err(error) => panic!("cannot create private fixture: {error}"),
    };
    file.write_all(contents).unwrap();
}

fn pinned_root(root: PathBuf) -> PinnedRoot {
    let dir = HeldDir::private(&root).unwrap();
    #[cfg(windows)]
    let expected_root = crate::config::fixture_directory_pin(dir.pin.directory());
    #[cfg(unix)]
    let expected_root = {
        use std::os::unix::fs::MetadataExt;
        let meta = dir.pin.directory().metadata().unwrap();
        ExpectedRoot {
            device: meta.dev(),
            inode: meta.ino(),
        }
    };
    PinnedRoot {
        root,
        expected_root,
    }
}

#[test]
fn restores_the_known_event_and_keeps_the_exact_source_unchanged() {
    let fixture = Fixture::new();
    let before = fs::read(&fixture.source).unwrap();
    let identity = |path| file_identity(&File::open(path).unwrap()).unwrap();
    let source_id = identity(fixture.source.as_path());
    let modified = fs::metadata(&fixture.source).unwrap().modified().unwrap();
    assert_eq!(fixture.run(), Code::Verified);
    let copy = fixture.plan.destination.join(OUTPUT);
    assert_eq!(fs::read(&copy).unwrap(), before);
    assert_eq!(fs::read(&fixture.source).unwrap(), before);
    assert_eq!(identity(&fixture.source), source_id);
    assert_ne!(identity(&copy), source_id);
    assert_eq!(
        fs::metadata(&fixture.source).unwrap().modified().unwrap(),
        modified
    );
    crate::security::private(&fixture.plan.destination).unwrap();
    crate::security::private(&copy).unwrap();
    assert_eq!(fs::read_dir(&fixture.plan.destination).unwrap().count(), 1);
    assert_eq!(
        fs::read_dir(fixture.source.parent().unwrap())
            .unwrap()
            .count(),
        1
    );
    assert_eq!(
        fs::read_dir(&fixture.plan.protected_roots[0].root)
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn rejects_corrupt_or_wal_format_bytes_even_with_a_matching_receipt() {
    // The final case keeps the portable header but damages the events b-tree.
    for (offset, replacement) in [(0, 0), (18, 2), (19, 2), (4096, 0)] {
        let mut fixture = Fixture::new();
        let mut corrupt = fs::read(&fixture.source).unwrap();
        corrupt[offset] = replacement;
        private_write(&fixture.source, &corrupt);
        fixture.plan.receipt.sha256 = hex::encode(Sha256::digest(&corrupt));
        assert_eq!(fixture.run(), Code::InvalidSqlite);
        assert!(!fixture.plan.destination.join(OUTPUT).exists());
        assert_eq!(fs::read(&fixture.source).unwrap(), corrupt);
    }
}

#[test]
fn refuses_a_source_with_a_journal_sidecar() {
    let fixture = Fixture::new();
    let sidecar = fixture.source.with_extension("sqlite3-journal");
    private_write(&sidecar, b"fixture sentinel");
    assert_eq!(fixture.run(), Code::InvalidSqlite);
    assert!(!fixture.plan.destination.join(OUTPUT).exists());
    assert_eq!(fs::read(sidecar).unwrap(), b"fixture sentinel");
}

#[test]
fn rejects_digest_and_both_directions_of_size_mismatch_before_creating_output() {
    for delta in [-1, 0, 1] {
        let mut fixture = Fixture::new();
        if delta == 0 {
            fixture.plan.receipt.sha256 = "ff".repeat(32);
        } else {
            fixture.plan.receipt.size_bytes = fixture
                .plan
                .receipt
                .size_bytes
                .checked_add_signed(delta)
                .unwrap();
        }
        assert_eq!(fixture.run(), Code::ReceiptMismatch);
        assert!(!fixture.plan.destination.exists());
    }
}

#[test]
fn rejects_a_hard_link_even_when_receipt_bytes_are_exact() {
    let fixture = Fixture::new();
    let alias = fixture.source.with_extension("alias");
    fs::hard_link(&fixture.source, &alias).unwrap();
    assert_eq!(fixture.run(), Code::SourceRefused);
    assert!(!fixture.plan.destination.exists());
    assert_eq!(fs::read(&fixture.source).unwrap(), fs::read(alias).unwrap());
}

#[test]
fn refuses_a_link_or_reparse_point_in_the_settled_source_path() {
    let fixture = Fixture::new();
    let settled = fixture.source.parent().unwrap();
    let moved = settled.with_file_name("moved");
    fs::rename(settled, &moved).unwrap();
    directory_alias(settled, &moved);
    assert_eq!(fixture.run(), Code::SourceRefused);
    assert!(!fixture.plan.destination.exists());
    assert!(moved.join(fixture.source.file_name().unwrap()).is_file());
}

fn directory_alias(alias: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, alias).unwrap();
    #[cfg(windows)]
    {
        // A disposable junction needs no symlink privilege or machine change.
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(alias)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success());
    }
}

#[cfg(unix)]
#[test]
fn refuses_a_symlink_at_the_exact_settled_leaf() {
    let fixture = Fixture::new();
    let moved = fixture.source.with_extension("moved");
    fs::rename(&fixture.source, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &fixture.source).unwrap();
    assert_eq!(fixture.run(), Code::SourceRefused);
    assert!(!fixture.plan.destination.exists());
}

#[test]
fn refuses_existing_destination_and_preserves_its_content() {
    let fixture = Fixture::new();
    create_private_dir(&fixture.plan.destination).unwrap();
    let sentinel = fixture.plan.destination.join(OUTPUT);
    private_write(&sentinel, b"fixture sentinel");
    assert_eq!(fixture.run(), Code::DestinationExists);
    assert_eq!(fs::read(sentinel).unwrap(), b"fixture sentinel");
}

#[test]
fn refuses_destination_inside_the_backup_or_a_protected_root() {
    let mut fixture = Fixture::new();
    for root in [
        &fixture.plan.backup.root,
        &fixture.plan.protected_roots[0].root,
    ] {
        fixture.plan.destination = root.join("would-write");
        assert_eq!(fixture.run(), Code::DestinationRefused);
        assert!(!fixture.plan.destination.exists());
    }
}

#[test]
fn refuses_an_aliased_destination_parent() {
    let mut fixture = Fixture::new();
    let alias = fixture.plan.destination.with_file_name("alias");
    let protected = &fixture.plan.protected_roots[0].root;
    directory_alias(&alias, protected);
    fixture.plan.destination = alias.join("would-write");
    assert_eq!(fixture.run(), Code::DestinationRefused);
    assert!(!protected.join("would-write").exists());
}

#[test]
fn refuses_a_root_pin_for_a_different_directory() {
    let mut fixture = Fixture::new();
    fixture.plan.backup.expected_root =
        pinned_root(fixture.plan.protected_roots[0].root.clone()).expected_root;
    assert_eq!(fixture.run(), Code::RootRefused);
    assert!(!fixture.plan.destination.exists());
}

#[test]
fn detects_a_missing_workload_event() {
    let mut fixture = Fixture::new();
    fixture.plan.check = Check::RecentEventNonce {
        nonce: "55".repeat(16),
    };
    assert_eq!(fixture.run(), Code::RowMissing);
    assert!(!fixture.plan.destination.join(OUTPUT).exists());
}

#[test]
fn restores_the_calm_life_consent_marker_without_changing_source_bytes() {
    let fixture = Fixture::calm_life(NONCE, |_| {});
    let before = fs::read(&fixture.source).unwrap();
    assert_eq!(fixture.run(), Code::Verified);
    assert_eq!(
        fs::read(fixture.plan.destination.join(OUTPUT)).unwrap(),
        before
    );
    assert_eq!(fs::read(&fixture.source).unwrap(), before);
}

#[test]
fn calm_life_reports_a_missing_nonce_or_nonexact_match() {
    let wrong_nonce = Fixture::calm_life("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", |_| {});
    for fixture in [
        wrong_nonce,
        Fixture::calm_life(NONCE, |db| {
            db.execute("UPDATE events SET t = 'start'", []).unwrap();
        }),
        Fixture::calm_life(NONCE, |db| {
            db.execute("UPDATE events SET t = ?1", ["consent\0extra"])
                .unwrap();
        }),
        Fixture::calm_life(NONCE, |db| {
            db.execute_batch(
                "INSERT INTO players (id, first_seen, last_seen, consented_at)
                 SELECT id || char(0), first_seen, last_seen, consented_at FROM players;
                 UPDATE events SET player = player || char(0);",
            )
            .unwrap();
        }),
    ] {
        assert_eq!(fixture.run(), Code::RowMissing);
        assert!(!fixture.plan.destination.join(OUTPUT).exists());
    }
}

#[test]
fn calm_life_checks_only_the_latest_64_events() {
    for (newer, expected) in [(63, Code::Verified), (64, Code::RowMissing)] {
        let fixture = Fixture::calm_life(NONCE, |db| {
            for _ in 0..newer {
                db.execute(
                    "INSERT INTO events (player, session, t, at, received)
                     SELECT player, session, 'start', at, received FROM events WHERE id = 1",
                    [],
                )
                .unwrap();
            }
        });
        assert_eq!(fixture.run(), expected);
        assert_eq!(
            fixture.plan.destination.join(OUTPUT).exists(),
            expected == Code::Verified
        );
    }
}

#[test]
fn calm_life_refuses_a_missing_table_or_incompatible_layout() {
    for schema in [
        "CREATE TABLE other (id INTEGER PRIMARY KEY)",
        "CREATE VIEW events AS SELECT 1 AS id, 'player' AS player, 'consent' AS t",
        "CREATE TABLE events (id INTEGER PRIMARY KEY DESC, player TEXT, t TEXT)",
        "CREATE TABLE events (id INTEGER PRIMARY KEY, player BLOB, t TEXT)",
        "CREATE TABLE events (id INTEGER PRIMARY KEY, player TEXT, t TEXT AS ('consent'))",
    ] {
        let fixture = Fixture::with_db(
            Check::CalmLifeRecentConsentNonce {
                nonce: NONCE.into(),
            },
            |db| db.execute_batch(schema).unwrap(),
        );
        assert_eq!(fixture.run(), Code::RowCheckFailed);
        assert!(!fixture.plan.destination.join(OUTPUT).exists());
    }
}

#[test]
fn calm_life_rejects_sql_and_invalid_marker_values_in_the_plan() {
    let fixture = Fixture::calm_life(NONCE, |_| {});
    for check in [
        json!({"kind": "sql", "query": "SELECT 1"}),
        json!({"kind": "calm_life_recent_consent_nonce", "nonce": NONCE, "query": "SELECT 1"}),
        json!({"kind": "calm_life_recent_consent_nonce", "nonce": "' OR 1=1 --"}),
        json!({"kind": "calm_life_recent_consent_nonce", "nonce": "0".repeat(32)}),
        json!({"kind": "calm_life_recent_consent_nonce", "nonce": NONCE.to_uppercase()}),
    ] {
        let mut raw = serde_json::to_value(&fixture.plan).unwrap();
        raw["check"] = check;
        private_write(&fixture.plan_path, &serde_json::to_vec(&raw).unwrap());
        assert!(matches!(
            verify_plan(&fixture.plan_path),
            Err(Code::InvalidPlan)
        ));
        assert!(!fixture.plan.destination.exists());
    }
}

#[test]
fn rejects_sql_in_the_plan_and_redacts_failure_evidence() {
    let fixture = Fixture::new();
    let mut raw = serde_json::to_value(&fixture.plan).unwrap();
    raw["check"]["query"] = json!("SELECT payload FROM events");
    private_write(&fixture.plan_path, &serde_json::to_vec(&raw).unwrap());
    assert!(matches!(
        verify_plan(&fixture.plan_path),
        Err(Code::InvalidPlan)
    ));
    assert!(!fixture.plan.destination.exists());
    let evidence = Evidence {
        version: 1,
        code: Code::InvalidPlan,
        receipt: None,
    };
    assert_eq!(
        serde_json::to_value(evidence).unwrap(),
        json!({"version": 1, "code": "invalid_plan"})
    );
}

#[test]
fn refuses_a_backup_root_inside_a_protected_root() {
    let mut fixture = Fixture::new();
    let parent = fixture.plan.backup.root.parent().unwrap().to_owned();
    fixture.plan.protected_roots = vec![pinned_root(parent)];
    assert_eq!(fixture.run(), Code::RootRefused);
    assert!(!fixture.plan.destination.exists());
}

#[test]
fn rejects_a_plan_file_with_nonprivate_permissions() {
    let fixture = Fixture::new();
    private_write(
        &fixture.plan_path,
        &serde_json::to_vec(&fixture.plan).unwrap(),
    );
    #[cfg(windows)]
    assert!(
        std::process::Command::new("icacls")
            .arg(&fixture.plan_path)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .unwrap()
            .status
            .success()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fixture.plan_path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(matches!(
        verify_plan(&fixture.plan_path),
        Err(Code::InvalidPlan)
    ));
    assert!(!fixture.plan.destination.exists());
}

#[test]
fn rejects_an_oversize_plan_with_valid_json() {
    let fixture = Fixture::new();
    let mut bytes = serde_json::to_vec(&fixture.plan).unwrap();
    bytes.resize(16 * 1024 + 1, b' ');
    private_write(&fixture.plan_path, &bytes);
    assert!(matches!(
        verify_plan(&fixture.plan_path),
        Err(Code::InvalidPlan)
    ));
    assert!(!fixture.plan.destination.exists());
}

#[test]
fn cli_declines_elevated_owner_before_creating_a_destination() {
    let fixture = Fixture::new();
    private_write(
        &fixture.plan_path,
        &serde_json::to_vec(&fixture.plan).unwrap(),
    );
    let args = [
        OsString::from("--plan"),
        fixture.plan_path.clone().into_os_string(),
    ];
    let mut output = Vec::new();
    assert_eq!(write_cli_evidence(&args, &mut output, || true), 1);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output).unwrap(),
        json!({"version": 1, "code": "owner_required"})
    );
    assert!(!fixture.plan.destination.exists());
}

#[test]
fn publish_refuses_to_replace_an_existing_final_name() {
    let fixture = Fixture::new();
    let destination = &fixture.plan.destination;
    create_private_dir(destination).unwrap();
    let staging = destination.join(STAGING);
    let bytes = fs::read(&fixture.source).unwrap();
    private_write(&staging, &bytes);
    let identity = file_identity(&File::open(&staging).unwrap()).unwrap();
    let output = destination.join(OUTPUT);
    private_write(&output, b"fixture sentinel");

    // Hold the directory as the verifier does, so the rename itself is what
    // refuses, not a sharing conflict on the directory pin.
    let held = HeldDir::private_with(destination, true).unwrap();
    assert_eq!(
        held.publish(identity, fixture.plan.validate().unwrap()),
        Err(Code::DestinationExists)
    );
    assert_eq!(fs::read(&output).unwrap(), b"fixture sentinel");
    assert_eq!(fs::read(&staging).unwrap(), bytes);
}
