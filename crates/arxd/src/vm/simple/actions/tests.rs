use super::*;
use crate::vm::simple::tests::Setup;
use serde_json::json;
use std::io::{BufReader, Cursor};

fn args(parts: &[&str]) -> Vec<OsString> {
    parts.iter().map(OsString::from).collect()
}

#[test]
fn only_the_exact_run_form_enables_egress_and_a_pinned_image() {
    let path = if cfg!(windows) {
        r"D:\private\server.json"
    } else {
        "/private/server.json"
    };
    let (mode, _) = Mode::parse(&args(&["probe", "--config", path])).unwrap();
    assert_eq!(mode, Mode::Probe);
    assert_eq!(mode.image(), None);
    assert!(!mode.caps().internet);
    let (mode, _) = Mode::parse(&args(&["probe-image", "--config", path])).unwrap();
    assert_eq!(mode, Mode::ProbeImage);
    assert_eq!(mode.image(), Some("actions-runner"));
    assert!(!mode.caps().internet);
    let (mode, _) = Mode::parse(&args(&["run", "--config", path, "--github-egress"])).unwrap();
    assert_eq!(mode, Mode::Run);
    assert_eq!(mode.image(), Some("actions-runner"));
    assert!(mode.caps().internet);
    for mode in [Mode::Run, Mode::Probe, Mode::ProbeImage] {
        let caps = mode.caps();
        assert!(caps.valid() && !caps.ingress && !caps.kept);
    }
    for rejected in [
        args(&[]),
        args(&["run", "--config", path]),
        args(&["probe", "--config", path, "--github-egress"]),
        args(&["probe-image", "--config", path, "--github-egress"]),
        args(&["probe", "--config", "relative"]),
        args(&["run", "--config", "relative", "--github-egress"]),
        args(&["run", "--config", path, "--github-egress", "--command"]),
        args(&["run", "--config", path, "--internet"]),
        args(&["run", "--config", path, "--github-egress=1"]),
    ] {
        assert!(Mode::parse(&rejected).is_none());
    }
}

#[test]
fn staging_an_archive_requires_a_pin_and_a_separate_egress_flag_to_run() {
    let path = if cfg!(windows) {
        r"D:\private\server.json"
    } else {
        "/private/server.json"
    };
    let pin = "a5".repeat(32);
    let parse = |verb: &str, digest: &str, egress: bool| {
        let mut argv = args(&[verb, "--config", path, "--archive-sha256", digest]);
        if egress {
            argv.push("--github-egress".into());
        }
        Mode::parse(&argv).map(|(mode, _)| mode)
    };
    let probe = parse("probe-archive", &pin, false).unwrap();
    assert_eq!(probe, Mode::ProbeArchive([0xa5; 32]));
    assert!(!probe.caps().internet);
    assert_eq!(probe.image(), None);
    let run = parse("run", &pin, true).unwrap();
    assert_eq!(run, Mode::RunArchive([0xa5; 32]));
    assert!(run.caps().internet && run.caps().valid());
    assert_eq!(run.image(), None);
    assert!(parse("probe-archive", &pin, true).is_none());
    assert!(parse("run", &pin, false).is_none());
    assert!(parse("probe", &pin, false).is_none());
    for bad in ["", "a5", &"x".repeat(64), &pin.to_ascii_uppercase()] {
        assert!(parse("probe-archive", bad, false).is_none());
        assert!(parse("run", bad, true).is_none());
    }
}

#[test]
fn refuses_shared_state_transfers_dashboard_and_static_disks() {
    let setup = Setup::new();
    let mut settings = setup.settings();
    let dir = setup.state().with_file_name("actions-vms");
    assert!(dedicated(&dir, &settings, Mode::Probe));
    assert!(!dedicated(&dir, &settings, Mode::ProbeImage));
    assert!(!dedicated(&dir, &settings, Mode::Run));
    settings.images.insert(
        IMAGE.into(),
        config::PinnedImage {
            path: setup.state().join("runner.qcow2"),
            sha256: "a".repeat(64),
            tools: None,
        },
    );
    for mode in [
        Mode::Probe,
        Mode::ProbeImage,
        Mode::Run,
        Mode::ProbeArchive([1; 32]),
        Mode::RunArchive([1; 32]),
    ] {
        assert!(dedicated(&dir, &settings, mode));
        assert!(!dedicated(&setup.state(), &settings, mode));
        let mut other = settings.clone();
        other.dashboard_status = Some("invalid".into());
        assert!(!dedicated(&dir, &other, mode));
        let mut other = settings.clone();
        other.transfer_dir = Some(setup.files());
        assert!(!dedicated(&dir, &other, mode));
        let mut other = settings.clone();
        other.static_vm = Some(serde_json::from_value(json!({"name":"kept"})).unwrap());
        assert!(!dedicated(&dir, &other, mode));
        let mut other = settings.clone();
        other.enabled = false;
        assert!(!dedicated(&dir, &other, mode));
    }
}

#[test]
fn one_bounded_line_never_includes_the_delimiter() {
    struct Tiny(Cursor<Vec<u8>>);
    impl Read for Tiny {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.0.read(&mut out[..1])
        }
    }

    for valid in ["QQ==", "QUI=", "QUJD", "a+b/"] {
        let mut input = Cursor::new(format!("{valid}\n"));
        assert_eq!(&**read_config(&mut input).unwrap(), valid.as_bytes());
    }
    for bad in [
        "",
        "\n",
        "QQ==",
        "A\n",
        "QQ\n",
        "====\n",
        "A===\n",
        "Q=Q=\n",
        "QUJD\nQUJD\n",
        "QQ==\r\n",
        "abc!\n",
        "abc \n",
        "ab\0c\n",
        "XX_X\n",
    ] {
        assert!(read_config(&mut bad.as_bytes()).is_none());
    }
    let max = format!("{}\n", "a".repeat(MAX_CONFIG));
    assert_eq!(read_config(&mut max.as_bytes()).unwrap().len(), MAX_CONFIG);
    let large = format!("{}\n", "a".repeat(MAX_CONFIG + 4));
    assert!(read_config(&mut large.as_bytes()).is_none());
    // Read the line even when the operating system splits the frame.
    assert_eq!(
        read_config(&mut Tiny(Cursor::new(b"QQ==\n".to_vec())))
            .unwrap()
            .len(),
        4
    );
}

#[test]
fn the_pipe_is_single_use_and_eof_or_extra_input_cancels_the_worker() {
    for extra in [true, false] {
        let (reader, mut writer) = io::pipe().unwrap();
        let (read_ready, mut write_ready) = io::pipe().unwrap();
        let control = Control {
            stop: Shutdown::default(),
            pipe: controller(reader),
        };
        assert!(control.pipe.is_some());
        let send = std::thread::spawn(move || {
            let mut reply = [0_u8; 6];
            BufReader::new(read_ready).read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"ready\n");
            writer.write_all(b"QUJD\n").unwrap();
            writer
        });
        let value = control.registration(&mut write_ready).unwrap();
        assert_eq!(&**value, b"QUJD");
        let mut writer = send.join().unwrap();
        assert!(control.active().is_ok());
        if extra {
            writer.write_all(b"x").unwrap();
        } else {
            drop(writer);
        }
        let result = control
            .pipe
            .as_ref()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
        assert!(matches!(result, Err(RecvTimeoutError::Disconnected)));
        assert!(control.active().is_err());
    }
}

#[test]
fn an_offline_probe_reads_no_input_and_aborts_before_ready_when_cancelled() {
    let control = Control {
        stop: Shutdown::default(),
        pipe: None,
    };
    let mut out = Vec::new();
    let value = control.registration(&mut out).unwrap();
    assert_eq!(&**value, MARKER);
    assert!(out.is_empty());
    control.stop.cancel();
    assert!(control.registration(&mut out).is_err());
    assert!(out.is_empty());

    let (tx, rx) = mpsc::sync_channel(1);
    tx.send(Zeroizing::new(MARKER.to_vec())).unwrap();
    let early = Control {
        stop: Shutdown::default(),
        pipe: Some(rx),
    };
    assert!(early.registration(&mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn each_guest_command_fits_the_unprivileged_simple_mode_protocol() {
    for (script, seconds) in [
        (CHECK.to_owned(), 45),
        ([CHECK, RUNNER_CHECK].concat(), 45),
        ([CHECK, REQUIRE_PROXY, RUNNER_CHECK].concat(), 45),
        ([CONSUME, PROBE].concat(), 30),
        ([CONSUME, archive::ENTER, LISTEN].concat(), 1800),
    ] {
        assert!(arx_guest::simple::valid_script(&script, seconds).is_ok());
        assert!(!script.contains("--jitconfig"));
    }
}

#[test]
fn confirmed_removal_is_distinct_from_a_successful_run() {
    assert_eq!(after_shutdown(Ok(()), Ok(())), Ok(End::Done));
    assert_eq!(after_shutdown(Err(()), Ok(())), Ok(End::Removed));
    assert!(after_shutdown(Ok(()), Err(())).is_err());
    assert!(after_shutdown(Err(()), Err(())).is_err());
}

#[tokio::test]
async fn a_regular_simple_mode_config_is_refused_before_vm_start() {
    let setup = Setup::new();
    let path = setup.file();
    assert!(worker(&path, Mode::Probe, Shutdown::default()).is_err());
    assert!(worker(&path, Mode::Run, Shutdown::default()).is_err());
    assert!(!setup.state().join("lock").exists());
}
