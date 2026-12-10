use super::*;

#[tokio::test]
async fn greeting_reply_correlation_and_paused_state_fail_closed() {
    let stream = format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n");
    let channel = |step, error| PausedCheck::QmpChannel { step, error };
    let cases = [
        (
            String::new(),
            channel(PausedQmpStep::Greeting, ChannelError::Eof),
        ),
        (
            stream.replace("\"micro\":3", "\"micro\":2"),
            PausedCheck::QmpGreetingVersion {
                measured: [11, 1, 2],
                required: [11, 1, 3],
            },
        ),
        (
            stream.replace(
                "\"package\":\"\"",
                &format!(r#""package":"{}""#, "x".repeat(257)),
            ),
            PausedCheck::QmpGreetingPackageBytes {
                measured_bytes: 257,
                maximum_bytes: 256,
            },
        ),
        (
            stream.replace(
                "\"capabilities\":[]",
                &format!(r#""capabilities":[{}]"#, vec![r#""x""#; 17].join(",")),
            ),
            PausedCheck::QmpGreetingCapabilityCount {
                measured_count: 17,
                maximum_count: 16,
            },
        ),
        (
            stream.replace("\"capabilities\":[]", r#""capabilities":[""]"#),
            PausedCheck::QmpGreetingCapabilityBytes {
                measured_bytes: 0,
                minimum_bytes: 1,
                maximum_bytes: 64,
            },
        ),
        (
            format!(
                "{GREETING}\n{{\"error\":{{\"class\":\"GenericError\",\"desc\":\"private synthetic detail\"}},\"id\":1}}\n"
            ),
            channel(PausedQmpStep::Capabilities, ChannelError::Remote),
        ),
        (
            format!("{GREETING}\n{{wrong}}\n"),
            channel(PausedQmpStep::Capabilities, ChannelError::Invalid),
        ),
        (
            stream.replace("\"id\":1", "\"id\":0"),
            channel(PausedQmpStep::Capabilities, ChannelError::Unexpected),
        ),
        (
            stream.replace("\"id\":2", "\"id\":1"),
            channel(PausedQmpStep::QueryStatus, ChannelError::Unexpected),
        ),
        (
            stream.replace("prelaunch", "paused"),
            PausedCheck::QmpStatus {
                measured: RunStatus::Paused,
                required: RunStatus::Prelaunch,
            },
        ),
        (
            stream.replace("\"running\":false", "\"running\":true"),
            channel(PausedQmpStep::QueryStatus, ChannelError::Invalid),
        ),
        (
            format!("{}\n", "x".repeat(65_537)),
            channel(PausedQmpStep::Greeting, ChannelError::Oversize),
        ),
    ];
    greeting_reply_correlation_and_paused_state_fail_closed_checks(cases).await;
}
async fn greeting_reply_correlation_and_paused_state_fail_closed_checks(
    cases: [(String, PausedCheck); 12],
) {
    for (replies, reason) in cases {
        let (client, mut peer) = tokio::io::duplex(70_000);
        peer.write_all(replies.as_bytes()).await.unwrap();
        drop(peer);
        let mut host = Fake {
            reader_override: RefCell::new(Some(Box::new(client))),
            ..Fake::default()
        };
        assert_eq!(
            Box::pin(host.run()).await.paused,
            Err(Failure::Paused(reason))
        );
        assert_eq!(
            host.steps()
                .iter()
                .filter(|&&step| step == Step::Create)
                .count(),
            1
        );
        assert_eq!(
            host.steps()
                .iter()
                .filter(|&&step| step == Step::Resume)
                .count(),
            1
        );
        assert!(
            !host
                .written
                .borrow()
                .windows(4)
                .any(|window| window == b"cont")
        );
        assert!(
            host.steps()
                .ends_with(&[Step::Stop, Step::Reopen, Step::Settle])
        );
        assert!(!host.steps().contains(&Step::VerifyOpens));
    }
}

#[tokio::test]
async fn acknowledgement_cannot_cure_late_stdio_write() {
    for (write, step) in [
        (1, PausedQmpStep::Capabilities),
        (2, PausedQmpStep::QueryStatus),
        (3, PausedQmpStep::QueryAccelerators),
    ] {
        let (client, mut peer) = tokio::io::duplex(4096);
        peer.write_all(
            format!(
                "{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n{}\n",
                r#"{"return":{"enabled":"whpx","present":["whpx"]},"id":3}"#,
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        drop(peer);
        let mut host = Fake {
            reader_override: RefCell::new(Some(Box::new(client))),
            late_write_at: Some(write),
            qmp: FakeQmp {
                query_accelerator: true,
                capture_refusal: true,
                ..FakeQmp::default()
            },
            pre_stop_exit: (write == 3).then_some(42),
            ..Fake::default()
        };
        let result = Box::pin(host.run()).await;
        assert_eq!(
            result.paused,
            Err(Failure::Paused(PausedCheck::DispatchUnconfirmed {
                step,
                state: PausedDispatchState::Ambiguous,
                wait_limit_ms: 100,
                wait_finished: true,
            }))
        );
        let child = if write == 3 {
            PausedChildState::Exited { status: Some(42) }
        } else {
            PausedChildState::Live
        };
        assert_eq!(
            result.snapshot,
            Some(PausedSnapshot {
                child,
                dispatch: Some(PausedDispatchState::Ambiguous)
            })
        );
        assert_eq!(result.release, StopDisposition::DirtyRelease);
        assert!(!host.child_live.get());
        assert_eq!(
            host.written
                .borrow()
                .iter()
                .fold(0usize, |count, &c| count + usize::from(c == b'\n')),
            write
        );
        assert!(!host.steps().contains(&Step::VerifyOpens));
    }
}

#[tokio::test]
async fn child_exit_at_either_accelerator_liveness_gate_names_the_gate_and_snapshots() {
    const ACCELERATORS: &str = r#"{"return":{"enabled":"whpx","present":["whpx"]},"id":3}"#;
    for (gate, commands) in [
        (PausedLivenessGate::BeforeAcceleratorQuery, 2),
        (PausedLivenessGate::AfterAcceleratorConfirmation, 3),
    ] {
        let (client, mut peer) = tokio::io::duplex(4096);
        peer.write_all(
            format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n{ACCELERATORS}\n").as_bytes(),
        )
        .await
        .unwrap();
        drop(peer);
        let mut host = Fake {
            reader_override: RefCell::new(Some(Box::new(client))),
            qmp: FakeQmp {
                query_accelerator: true,
                capture_refusal: true,
                ..FakeQmp::default()
            },
            pre_stop_exit: Some(3_221_225_477),
            child_exit_at: Some(gate),
            ..Fake::default()
        };
        let result = Box::pin(host.run()).await;
        let detail = PausedCheck::AcceleratorChildLiveness { gate };
        assert_eq!(result.paused, Err(Failure::Paused(detail)));
        // Both gates keep their Job refusal class for other launch purposes.
        assert_eq!(
            Failure::Paused(detail).native_refusal(),
            Some(NativeRefusal::JobUnverified)
        );
        assert!(matches!(
            native::paused_verdict(result.paused),
            PausedVerdict::PausedRefused(verdict) if verdict == detail
        ));
        // The snapshot is taken before the stop request.
        assert_eq!(
            result.snapshot,
            Some(PausedSnapshot {
                child: PausedChildState::Exited {
                    status: Some(3_221_225_477)
                },
                dispatch: Some(PausedDispatchState::Idle),
            })
        );
        assert_eq!(result.release, StopDisposition::DirtyRelease);
        assert_eq!(
            host.written
                .borrow()
                .iter()
                .fold(0usize, |count, &c| count + usize::from(c == b'\n')),
            commands
        );
        assert!(!host.completed_phases.get().prelaunch);
        assert!(!host.steps().contains(&Step::VerifyOpens));
        assert!(
            host.steps()
                .ends_with(&[Step::Stop, Step::Reopen, Step::Settle])
        );
    }
}

#[tokio::test]
async fn paused_accelerator_report_preserves_schema_and_payload_refusals() {
    for (response, detail) in [
        (
            r#"{"enabled":false,"present":["whpx"]}"#,
            PausedCheck::WhpxChannel {
                error: ChannelError::Invalid,
            },
        ),
        (
            r#"{"enabled":"tcg","present":["whpx","tcg"]}"#,
            PausedCheck::WhpxNotEnabled,
        ),
        (
            r#"{"enabled":"whpx","present":["tcg"]}"#,
            PausedCheck::WhpxPresenceCount {
                measured_count: 0,
                required_count: 1,
            },
        ),
        (
            r#"{"enabled":"whpx","present":["whpx","private-unknown"]}"#,
            PausedCheck::WhpxUnknownAccelerator,
        ),
    ] {
        let (client, mut peer) = tokio::io::duplex(4096);
        peer.write_all(
            format!(
                "{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n{{\"return\":{response},\"id\":3}}\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        drop(peer);
        let mut host = Fake {
            reader_override: RefCell::new(Some(Box::new(client))),
            qmp: FakeQmp {
                query_accelerator: true,
                ..FakeQmp::default()
            },
            ..Fake::default()
        };
        let result = Box::pin(host.run()).await;
        assert_eq!(result.paused, Err(Failure::Paused(detail)));
        assert_eq!(result.release, StopDisposition::DirtyRelease);
        assert!(!host.completed_phases.get().prelaunch);
        assert!(!host.steps().contains(&Step::VerifyOpens));
    }
}
