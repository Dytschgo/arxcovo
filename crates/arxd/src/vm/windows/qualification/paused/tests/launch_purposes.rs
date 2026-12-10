use super::*;

#[tokio::test]
async fn exact_firmware_marker_is_bounded_and_typed() {
    assert_eq!(
        firmware_sec(&b"startup\r\nSecCoreStartupWithStack(0xFF, 0x40100)\r\n"[..]).await,
        Ok(())
    );
    for invalid in [
        b"SecCoreStartupWithStack(0xFF, 0xGG)\n".as_slice(),
        b"fake SecCoreStartupWithStack(0xFF, 0x100)\n".as_slice(),
        b"SecCoreStartupWithStack(0xFF, 0x100)".as_slice(),
    ] {
        assert_eq!(
            firmware_sec(invalid).await,
            Err(Failure::Qmp(ChannelError::Eof))
        );
    }
    assert_eq!(
        firmware_sec(&vec![b'x'; 257][..]).await,
        Err(Failure::Qmp(ChannelError::Oversize))
    );
}

async fn assert_early_frame_and_missing_pipe_refusals(
    code: &LocalPath,
    vars: &LocalPath,
    console: &SerialName,
) {
    use tokio::io::AsyncWriteExt;

    // Delayed early frame inside the prelaunch quiet window MUST refuse.
    let (early_read, mut early_write) = tokio::io::duplex(64);
    let mut early_host = Fake {
        replies: Some(format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n")),
        channel_override: RefCell::new(Some(Box::new(early_read))),
        ..Fake::default()
    };
    let (early_result, ()) = tokio::join!(
        early_host.run_purpose(
            LaunchPurpose::Firmware(Firmware {
                code,
                vars,
                console,
            }),
            BUDGET,
        ),
        async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = early_write.write_all(b"early").await;
        }
    );
    assert_eq!(
        early_result.paused,
        Err(Failure::Refused(NativeRefusal::GuestEndpointUnverified))
    );
    assert!(
        !String::from_utf8_lossy(&early_host.written.borrow()).contains("\"execute\":\"cont\"")
    );

    // Wrong PID / missing pipe failure at open_channel stops and settles without QMP.
    let mut missing_pipe = Fake {
        channel_fail: Some(NativeRefusal::GuestEndpointUnverified),
        ..Fake::default()
    };
    let pipe_res = Box::pin(missing_pipe.run_purpose(
        LaunchPurpose::Firmware(Firmware {
            code,
            vars,
            console,
        }),
        BUDGET,
    ))
    .await;
    assert_eq!(
        pipe_res.paused,
        Err(Failure::Refused(NativeRefusal::GuestEndpointUnverified))
    );
    assert!(missing_pipe.written.borrow().is_empty());
}

#[tokio::test(start_paused = true)]
async fn launch_purpose_derives_exact_channel_prelaunch_quiet_and_stop_verb() {
    use tokio::io::AsyncWriteExt;

    let lat = |text| LocalPath::parse(text).unwrap();
    let code = lat(r"X:\fixture\share\edk2-x86_64-code.fd");
    let vars = lat(r"X:\fixture\share\edk2-i386-vars.fd");
    let console = SerialName::generate().unwrap();

    // Full Firmware path: opens exact generated console, waits quiet window,
    // releases -S, receives SEC marker, issues QMP quit, and gets CleanRelease.
    let (ch_read, mut ch_write) = tokio::io::duplex(256);
    let qmp_replies = format!(
        "{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n\
         {{\"return\":{{\"running\":false,\"status\":\"prelaunch\"}},\"id\":3}}\n\
         {{\"return\":{{}},\"id\":4}}\n\
         {{\"return\":{{\"running\":true,\"status\":\"running\"}},\"id\":5}}\n\
         {{\"return\":{{}},\"id\":6}}\n"
    );
    let mut host = Fake {
        replies: Some(qmp_replies.clone()),
        channel_override: RefCell::new(Some(Box::new(ch_read))),
        clean_exit: true,
        ..Fake::default()
    };
    let (result, ()) = tokio::join!(
        host.run_purpose(
            LaunchPurpose::Firmware(Firmware {
                code: &code,
                vars: &vars,
                console: &console,
            }),
            BUDGET,
        ),
        async {
            // Stay silent across the prelaunch quiet window, then emit SEC marker.
            tokio::time::sleep(PRELAUNCH_QUIET_WINDOW + Duration::from_millis(10)).await;
            let _ = ch_write
                .write_all(b"SecCoreStartupWithStack(0xFF, 0x40100)\r\n")
                .await;
        }
    );
    assert_eq!(
        result,
        TrialResult {
            paused: Ok(()),
            release: StopDisposition::CleanRelease,
            snapshot: None,
        }
    );
    assert_eq!(
        host.opened_channels.borrow().as_slice(),
        [console.basename()]
    );
    assert!(String::from_utf8_lossy(&host.written.borrow()).contains("\"execute\":\"quit\""));

    assert_early_frame_and_missing_pipe_refusals(&code, &vars, &console).await;

    // Even when QMP quit succeeded cleanly, a failed exclusive reopen MUST
    // quarantine and retain the charge rather than returning CleanRelease.
    let (q_read, mut q_write) = tokio::io::duplex(256);
    let mut bad_reopen_fw = Fake {
        replies: Some(qmp_replies),
        channel_override: RefCell::new(Some(Box::new(q_read))),
        clean_exit: true,
        release: FakeRelease {
            reopen: false,
            ..FakeRelease::default()
        },
        ..Fake::default()
    };
    let (q_res, ()) = tokio::join!(
        bad_reopen_fw.run_purpose(
            LaunchPurpose::Firmware(Firmware {
                code: &code,
                vars: &vars,
                console: &console,
            }),
            BUDGET,
        ),
        async {
            tokio::time::sleep(PRELAUNCH_QUIET_WINDOW + Duration::from_millis(10)).await;
            let _ = q_write
                .write_all(b"SecCoreStartupWithStack(0xFF, 0x40100)\r\n")
                .await;
        }
    );
    assert_eq!(q_res.paused, Ok(()));
    assert_eq!(q_res.release, StopDisposition::ChargedQuarantine);
    assert!(bad_reopen_fw.release.charge_retained);
}

#[tokio::test(start_paused = true)]
async fn controlled_faults_traverse_live_poll_refusal_to_stop_and_quarantine_on_bad_reopen() {
    for (fault, expected) in [
        (
            ControlledFault::WtsAmbiguity,
            NativeRefusal::OwnerActivityUnverified,
        ),
        (
            ControlledFault::CpuReserve,
            NativeRefusal::ReservesUnverified,
        ),
        (
            ControlledFault::RamReserve,
            NativeRefusal::ReservesUnverified,
        ),
        (
            ControlledFault::DiskReserve,
            NativeRefusal::DiskCeilingUnverified,
        ),
    ] {
        let mut host = Fake::default();
        let result =
            Box::pin(host.run_purpose(LaunchPurpose::ControlledFault(fault), BUDGET)).await;
        assert_eq!(
            result.paused.err().and_then(Failure::native_refusal),
            Some(expected),
            "{fault:?}"
        );
        assert_eq!(result.release, StopDisposition::DirtyRelease, "{fault:?}");
        assert!(host.opened_channels.borrow().is_empty());
        assert!(host.steps().ends_with(&[
            Step::VerifyOpens,
            Step::Stop,
            Step::Reopen,
            Step::Settle
        ]));
    }

    // If a fault fails to trigger denial, the active LivePoll wait times out (fails!).
    let mut no_denial = Fake {
        suppress_fault_denial: true,
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(no_denial.run_purpose(
            LaunchPurpose::ControlledFault(ControlledFault::CpuReserve),
            BUDGET,
        ))
        .await
        .paused,
        Err(Failure::Timeout)
    );

    // An uncertain reopen after fault refusal MUST retain the charge (ChargedQuarantine).
    let mut bad_reopen = Fake {
        release: FakeRelease {
            reopen: false,
            ..FakeRelease::default()
        },
        ..Fake::default()
    };
    let q = Box::pin(bad_reopen.run_purpose(
        LaunchPurpose::ControlledFault(ControlledFault::RamReserve),
        BUDGET,
    ))
    .await;
    assert_eq!(
        q,
        TrialResult {
            paused: Err(ram_refusal(ReserveStep::Monitoring, RAM_RESERVE)),
            release: StopDisposition::ChargedQuarantine,
            snapshot: None,
        }
    );
    assert!(bad_reopen.release.charge_retained);
}
