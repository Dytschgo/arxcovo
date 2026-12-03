mod compose_tests {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
    use std::sync::atomic::{AtomicU32, Ordering};

    use arx_guest::compose::{ComposeStore, SecretMatch, StoreError};
    use arx_guest::compose_backup::{
        self, BackupHelperError, MAX_BACKUP_BYTES, verify_dir_file_no_follow_fstatat,
    };

    use super::compose_runtime::{LinuxComposeStore, SystemClock, finalized_marker};
    use super::*;

    fn run(program: &'static str, argv: &[&str], timeout: Duration) -> RunResult {
        DockerRunner { program, cwd: "/" }.run(&Invocation {
            argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
            timeout,
            capture: true,
        })
    }

    #[test]
    fn docker_runner_starts_with_only_the_fixed_environment() {
        let result = run("/usr/bin/env", &[], TEST_HANG_GUARD);
        let RunResult::Exited { code: 0, stdout } = result else {
            panic!("{result:?}");
        };
        let mut lines: Vec<String> = String::from_utf8(stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        lines.sort();
        let mut expected: Vec<String> = compose::ENGINE_ENV
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        expected.sort();
        assert_eq!(lines, expected);
    }

    #[test]
    fn docker_runner_bounds_output_and_classifies_ends() {
        let exact_cmd = format!("yes | head -c {}", compose::MAX_CAPTURE);
        let exact = run("/bin/sh", &["-c", &exact_cmd], TEST_HANG_GUARD);
        let RunResult::Exited { code: 0, stdout } = exact else {
            panic!("{exact:?}");
        };
        assert_eq!(stdout.len(), compose::MAX_CAPTURE);

        // Output exceeding MAX_CAPTURE is explicitly reported as incomplete so
        // a truncated prefix can never be mistaken for a complete inventory.
        assert_eq!(
            run("/bin/sh", &["-c", "yes | head -c 40000"], TEST_HANG_GUARD),
            RunResult::OutputIncomplete { code: 0 }
        );

        let started = Instant::now();
        assert_eq!(
            run("/bin/sh", &["-c", "sleep 30"], Duration::from_millis(100)),
            RunResult::TimedOut
        );
        assert!(started.elapsed() < TEST_HANG_GUARD, "deadline kill hung");
        assert_eq!(
            run("/bin/sh", &["-c", "kill -TERM $$"], TEST_HANG_GUARD),
            RunResult::Signaled
        );
        assert_eq!(
            run("/nonexistent/arx-docker", &[], TEST_HANG_GUARD),
            RunResult::LaunchFailed
        );
    }

    #[test]
    fn static_origin_requires_all_docker_boot_conditions_before_admission() -> io::Result<()> {
        let scratch = Scratch::new();
        let units = scratch.0.join("units");
        let run = scratch.0.join("run");
        fs::create_dir(&units)?;
        fs::create_dir(&run)?;
        let units_handle = File::open(&units)?;
        let run_handle = File::open(&run)?;
        let blocked = units.join("docker.socket.d");
        fs::write(&blocked, b"not a directory")?;

        let admit = || {
            static_origin::install_docker_boot_gate(
                &units_handle,
                run_handle.as_fd(),
                effective_uid(),
            )
        };
        assert!(admit().is_err());
        assert!(!run.join("docker-admitted").exists());
        assert_eq!(fs::read(&blocked)?, b"not a directory");

        fs::remove_file(&blocked)?;
        admit()?;
        for unit in ["containerd.service", "docker.socket", "docker.service"] {
            let config = units.join(format!("{unit}.d/90-arx-static-origin.conf"));
            assert_eq!(
                fs::read(config)?,
                b"[Unit]\nConditionPathExists=/run/arx-static-origin/docker-admitted\n"
            );
        }
        assert_eq!(fs::read(run.join("docker-admitted"))?, b"admitted\n");
        Ok(())
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let raw = std::env::temp_dir().join(format!(
                "arx-compose-store-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&raw).unwrap();
            let path = fs::canonicalize(&raw).unwrap();
            for dir in [
                path.join("state"),
                path.join("secrets"),
                path.join("volumes"),
            ] {
                fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
            }
            Self(path)
        }

        fn store(&self) -> LinuxComposeStore {
            LinuxComposeStore {
                state: File::open(self.0.join("state")).unwrap().into(),
                state_path: self.0.join("state"),
                secrets: File::open(self.0.join("secrets")).unwrap().into(),
                volume_root: self.0.join("volumes").to_string_lossy().into_owned(),
                volume_root_fd: Some(File::open(self.0.join("volumes")).unwrap().into()),
                owner: effective_uid(),
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn static_compose_marker_refuses_replaced_or_untrusted_files() {
        use std::os::unix::fs::symlink;
        let scratch = Scratch::new();
        let dir = File::open(&scratch.0).unwrap();
        let marker = scratch.0.join("compose-finalized");
        let check = || finalized_marker(dir.as_fd(), effective_uid());
        assert!(!check().unwrap());
        symlink("missing", &marker).unwrap();
        assert!(check().is_err());
        fs::remove_file(&marker).unwrap();
        fs::write(&marker, "ubuntu-noble-amd64-compose-v1\n").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check().unwrap());
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(check().is_err());
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&marker, "ubuntu-noble-amd64-compose-v1\ntrailing").unwrap();
        assert!(check().is_err());
    }

    #[test]
    fn store_replaces_files_fd_relative_and_never_follows_links() {
        let scratch = Scratch::new();
        let mut store = scratch.store();
        // SAFETY: getegid has no arguments and no failure mode.
        let owner = (effective_uid(), unsafe { libc::getegid() });

        assert_eq!(store.load_state(), Ok(None));
        store.save_state(b"{\"saved\":1}").unwrap();
        assert_eq!(store.load_state(), Ok(Some(b"{\"saved\":1}".to_vec())));

        store.write_revision("calm-life", 1, "name: x\n").unwrap();
        let yaml = scratch
            .0
            .join("state/v1/projects/calm-life/r1/compose.yaml");
        assert_eq!(fs::read(&yaml).unwrap(), b"name: x\n");
        assert_eq!(fs::metadata(&yaml).unwrap().mode() & 0o777, 0o600);

        assert!(
            store
                .stat_secret("calm-life", "admin_password", owner)
                .is_none()
        );
        assert_eq!(
            store.compare_secret("calm-life", "admin_password", owner, b"first"),
            SecretMatch::Missing
        );
        let first_witness = store
            .write_secret("calm-life", "admin_password", owner, b"first")
            .unwrap();
        let secret = scratch.0.join("secrets/calm-life/admin_password");
        assert_eq!(fs::metadata(&secret).unwrap().mode() & 0o7777, 0o400);
        assert_eq!(
            store.stat_secret("calm-life", "admin_password", owner),
            Some(first_witness)
        );
        assert_eq!(
            store.compare_secret("calm-life", "admin_password", owner, b"first"),
            SecretMatch::Match(first_witness)
        );
        assert_eq!(
            store.compare_secret("calm-life", "admin_password", owner, b"other"),
            SecretMatch::Mismatch
        );
        assert!(
            store
                .stat_secret("calm-life", "admin_password", (owner.0 + 1, owner.1))
                .is_none()
        );

        // Immutable publication refuses both an existing inode and a planted link.
        assert_eq!(
            store.write_secret("calm-life", "admin_password", owner, b"second"),
            Err(StoreError)
        );
        assert_eq!(
            store.stat_secret("calm-life", "admin_password", owner),
            Some(first_witness)
        );
        let outside = scratch.0.join("outside");
        fs::write(&outside, b"untouched").unwrap();
        fs::remove_file(&secret).unwrap();
        symlink(&outside, &secret).unwrap();
        assert!(
            store
                .stat_secret("calm-life", "admin_password", owner)
                .is_none()
        );
        assert_eq!(
            store.compare_secret("calm-life", "admin_password", owner, b"untouched"),
            SecretMatch::Error
        );
        symlink(
            &outside,
            scratch.0.join("secrets/calm-life/.admin_password.tmp"),
        )
        .unwrap();
        assert_eq!(
            store.write_secret("calm-life", "admin_password", owner, b"second"),
            Err(StoreError)
        );
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
        assert!(fs::symlink_metadata(&secret).unwrap().is_symlink());

        // A linked project directory is refused.
        let elsewhere = scratch.0.join("elsewhere");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&elsewhere)
            .unwrap();
        symlink(&elsewhere, scratch.0.join("secrets/evil")).unwrap();
        assert_eq!(
            store.write_secret("evil", "admin_password", owner, b"value"),
            Err(StoreError)
        );
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());

        assert!(walk_owned_dirs("relative/path", owner.0).is_err());
        assert!(
            walk_owned_dirs("/proc/self", owner.0).is_err(),
            "followed a link"
        );
    }

    #[test]
    fn docker_runner_discards_stderr_and_non_capturing_stdout_canary() {
        let canary = format!("arx-proc-canary-{:016x}", 0x1234_5678_9abc_def0_u64);
        let script = format!("printf '%s\\n' '{canary}'; printf '%s\\n' '{canary}' >&2; exit 1");
        let non_capturing = DockerRunner {
            program: "/bin/sh",
            cwd: "/",
        }
        .run(&Invocation {
            argv: vec!["-c".to_owned(), script],
            timeout: TEST_HANG_GUARD,
            capture: false,
        });
        assert_eq!(
            non_capturing,
            RunResult::Exited {
                code: 1,
                stdout: Vec::new(),
            },
            "non-capturing invocation leaked subprocess output"
        );

        let stderr_script = format!("printf 'ok\\n'; printf '%s\\n' '{canary}' >&2");
        let capturing = run("/bin/sh", &["-c", &stderr_script], TEST_HANG_GUARD);
        let RunResult::Exited { code: 0, stdout } = capturing else {
            panic!("{capturing:?}");
        };
        assert_eq!(stdout, b"ok\n");
        assert!(
            !String::from_utf8_lossy(&stdout).contains(&canary),
            "stderr canary reached captured stdout"
        );
    }

    #[test]
    fn compose_qualified_guest_disables_legacy_scripts() {
        use arx_guest::{Request, Response, ScriptStatus, read_frame, write_frame};

        let scratch = Scratch::new();
        let compose = ComposeService::new(
            Box::new(DockerRunner {
                program: "/bin/false",
                cwd: "/",
            }),
            Box::new(scratch.store()),
            Box::new(SystemClock),
        )
        .unwrap();
        let mut requests = Vec::new();
        write_frame(
            &mut requests,
            &Request::Hello {
                version: 1,
                challenge: "0123456789abcdef0123456789abcdef".to_owned(),
            },
        )
        .unwrap();
        write_frame(
            &mut requests,
            &Request::RunScript {
                id: 1,
                script: "exit 7".to_owned(),
                timeout_s: 5,
            },
        )
        .unwrap();
        let mut responses = Vec::new();
        let root = CgroupRoot {
            path: PathBuf::from("/proc/self/cgroup"),
            owner: effective_uid(),
        };
        let runner = ScriptRunner::new(root, None, ReapOwner::verify().unwrap());
        assert_eq!(
            serve_connection_with(
                requests.as_slice(),
                &mut responses,
                Some(runner),
                Some(&compose),
            ),
            Ok(())
        );
        let mut reader = responses.as_slice();
        assert!(matches!(
            read_frame::<Response>(&mut reader).unwrap(),
            Some(Response::HelloAck {
                script_execution: ScriptExecution::Unavailable,
                ..
            })
        ));
        assert!(matches!(
            read_frame::<Response>(&mut reader).unwrap(),
            Some(Response::ScriptResult {
                id: 1,
                status: ScriptStatus::Unavailable,
                exit_code: None,
            })
        ));
        assert!(reader.is_empty());
    }

    #[test]
    fn backup_sqlite_helper_test_trampoline() {
        if std::env::var_os("ARX_TEST_BACKUP_HELPER").is_some() {
            let code = compose_backup::run_linux_backup_helper_main();
            std::process::exit(if code == std::process::ExitCode::SUCCESS {
                0
            } else {
                1
            });
        }
    }

    #[test]
    fn linux_compose_store_runs_sqlite_backup_and_refuses_symlinks_fifos_and_foreign_owners() {
        let scratch = Scratch::new();
        let mut store = scratch.store();
        let uid = effective_uid();
        // SAFETY: getegid is always safe and side-effect-free.
        let gid = unsafe { libc::getegid() };
        let owner = (uid, gid);

        let vol_name = "arx-calm-life-data";
        let vol_dir = scratch.0.join("volumes").join(vol_name);
        let vol_data = vol_dir.join("_data");
        fs::DirBuilder::new().mode(0o700).create(&vol_dir).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&vol_data).unwrap();

        let db_path = vol_data.join("calm-life.sqlite3");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE events(id INTEGER PRIMARY KEY, label TEXT NOT NULL, val INTEGER NOT NULL);
             INSERT INTO events(label, val) VALUES ('boot', 1), ('wal_uncheckpointed', 42);",
        )
        .unwrap();
        assert!(vol_data.join("calm-life.sqlite3-wal").exists());

        // 1. End-to-end WAL backup via isolated helper subprocess.
        let op1 = "11111111111111111111111111111111";
        let meta = store
            .run_sqlite_backup(
                op1,
                vol_name,
                owner,
                "calm-life.sqlite3",
                MAX_BACKUP_BYTES,
                Duration::from_secs(15),
            )
            .unwrap();
        assert!(meta.total_bytes >= 4096);
        assert_eq!(meta.digest.len(), 64);

        let staging_dir = scratch.0.join("state/backup-staging");
        let staged_leaf = staging_dir.join(format!("{op1}.sqlite3"));
        let staged_meta = fs::symlink_metadata(&staged_leaf).unwrap();
        assert_eq!(staged_meta.mode() & 0o7777, 0o600);
        assert_eq!(staged_meta.nlink(), 1);
        let staged_bytes = fs::read(&staged_leaf).unwrap();
        assert_eq!(&staged_bytes[18..20], &[1, 1]);
        for suffix in ["-wal", "-shm", "-journal"] {
            assert!(!staging_dir.join(format!("{op1}.sqlite3{suffix}")).exists());
        }
        // Only the staged leaf exists in backup-staging (no .work-* leftovers).
        let entries: Vec<_> = fs::read_dir(&staging_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);

        // Verify staging check, exact chunk read, and offline restore of WAL rows.
        assert!(store.verify_backup_staging(op1, meta.total_bytes, &meta.digest));
        assert!(!store.verify_backup_staging(op1, meta.total_bytes + 1, &meta.digest));
        let first_len = (meta.total_bytes as usize).min(compose_backup::BACKUP_CHUNK_BYTES);
        let chunk0 = store.read_backup_chunk(op1, 0, first_len).unwrap();
        assert_eq!(chunk0, &staged_bytes[..first_len]);

        let restore_dir = scratch.0.join("restore");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&restore_dir)
            .unwrap();
        let report = compose_backup::restore_sqlite_offline(
            &staged_leaf,
            &restore_dir,
            "restored.sqlite3",
            &meta.digest,
            MAX_BACKUP_BYTES,
        )
        .unwrap();
        let restored = rusqlite::Connection::open(&report.path).unwrap();
        let rows: Vec<(String, i64)> = restored
            .prepare("SELECT label, val FROM events ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                ("boot".to_owned(), 1),
                ("wal_uncheckpointed".to_owned(), 42)
            ]
        );
        drop(restored);

        // Release removes staged leaf cleanly.
        assert_eq!(store.remove_backup_staging(op1), Ok(true));
        assert!(!staged_leaf.exists());
        assert_eq!(store.remove_backup_staging(op1), Ok(false));

        // 2. Foreign-owned file / volume owner mismatch is refused.
        let wrong_owner = (uid.saturating_add(1), gid);
        assert_eq!(
            store.run_sqlite_backup(
                "22222222222222222222222222222222",
                vol_name,
                wrong_owner,
                "calm-life.sqlite3",
                MAX_BACKUP_BYTES,
                Duration::from_secs(10),
            ),
            Err(BackupHelperError::PathViolation)
        );
        let vol_fd = open_at(
            File::open(&vol_dir).unwrap().as_fd(),
            "_data",
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )
        .unwrap();
        assert_eq!(
            verify_dir_file_no_follow_fstatat(
                vol_fd.as_fd(),
                "calm-life.sqlite3",
                wrong_owner,
                true,
            ),
            Err(BackupHelperError::PathViolation)
        );
        drop(vol_fd);
        drop(conn);

        // 3. FIFO companion (<db>-journal) returns PathViolation quickly without hanging.
        let fifo_path = vol_data.join("calm-life.sqlite3-journal");
        let fifo_cstr = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        // SAFETY: fifo_cstr is NUL-terminated and 0o600 is a valid FIFO mode.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) }, 0);
        let fifo_start = Instant::now();
        assert_eq!(
            store.run_sqlite_backup(
                "33333333333333333333333333333333",
                vol_name,
                owner,
                "calm-life.sqlite3",
                MAX_BACKUP_BYTES,
                Duration::from_secs(10),
            ),
            Err(BackupHelperError::PathViolation)
        );
        assert!(
            fifo_start.elapsed() < Duration::from_secs(2),
            "FIFO companion check blocked"
        );
        fs::remove_file(&fifo_path).unwrap();

        // 4. Symlinked db, -wal, -shm, and -journal are all refused.
        let outside = scratch.0.join("outside.sqlite3");
        fs::write(&outside, &staged_bytes).unwrap();
        symlink(&outside, vol_data.join("linked.sqlite3")).unwrap();
        assert_eq!(
            store.run_sqlite_backup(
                "44444444444444444444444444444444",
                vol_name,
                owner,
                "linked.sqlite3",
                MAX_BACKUP_BYTES,
                Duration::from_secs(10),
            ),
            Err(BackupHelperError::PathViolation)
        );
        for (idx, suffix) in ["-wal", "-shm", "-journal"].iter().enumerate() {
            let link = vol_data.join(format!("calm-life.sqlite3{suffix}"));
            let _ = fs::remove_file(&link);
            symlink(&outside, &link).unwrap();
            let op_id = format!("{:032x}", 0x50 + idx);
            assert_eq!(
                store.run_sqlite_backup(
                    &op_id,
                    vol_name,
                    owner,
                    "calm-life.sqlite3",
                    MAX_BACKUP_BYTES,
                    Duration::from_secs(10),
                ),
                Err(BackupHelperError::PathViolation),
                "symlinked {suffix} was not refused"
            );
            fs::remove_file(&link).unwrap();
        }

        // 5. Oversized DB is refused and staging leaf is removed.
        let op_big = "66666666666666666666666666666666";
        assert_eq!(
            store.run_sqlite_backup(
                op_big,
                vol_name,
                owner,
                "calm-life.sqlite3",
                4096,
                Duration::from_secs(10),
            ),
            Err(BackupHelperError::TooLarge)
        );
        assert!(!staging_dir.join(format!("{op_big}.sqlite3")).exists());
    }
}
