use super::*;
use tokio::io::AsyncBufReadExt;

const HANDSHAKE: &str = concat!(
    "{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},",
    "\"package\":\"\"},\"capabilities\":[]}}\r\n",
    "{\"return\":{},\"id\":1}\r\n",
);
const CAPABILITIES: &str = "{\"execute\":\"qmp_capabilities\",\"id\":1}\r\n";
const ACCELERATORS: &str = "{\"execute\":\"query-accelerators\",\"id\":2}\r\n";
const STATUS: &str = "{\"execute\":\"query-status\",\"id\":3}\r\n";
const KVM: &str = "{\"return\":{\"enabled\":\"kvm\",\"present\":[\"kvm\",\"tcg\"]},\"id\":2}\r\n";
const PRELAUNCH: &str = "{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":3}\r\n";
const PORT_CLOSED: &str = concat!(
    r#"{"event":"VSERPORT_CHANGE","data":{"id":"arxguestport","open":false},"#,
    r#""timestamp":{"seconds":1,"microseconds":0}}"#,
    "\r\n",
);

async fn transcript(replies: &str, commands: &str, expected: Result<(), ChannelError>) {
    let input = format!("{HANDSHAKE}{replies}");
    let mut output = Vec::new();
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(input.as_bytes(), &mut output, &cancel)
        .await
        .unwrap();
    assert_eq!(
        qmp.observe_kvm_prelaunch(&cancel, Instant::now() + SETUP)
            .await,
        expected,
        "{replies:?}"
    );
    assert!(!qmp.started);
    if expected.is_err() {
        assert_eq!(qmp.status(&cancel).await, Err(ChannelError::Closed));
    } else {
        assert!(qmp.stream.is_some());
    }
    drop(qmp);
    assert_eq!(output, format!("{CAPABILITIES}{commands}").as_bytes());
}

#[tokio::test]
async fn observes_active_kvm_at_prelaunch_without_starting_the_guest() {
    transcript(
        &format!("{PORT_CLOSED}{KVM}{PRELAUNCH}"),
        &format!("{ACCELERATORS}{STATUS}"),
        Ok(()),
    )
    .await;
}

#[tokio::test]
async fn rejects_missing_inactive_or_ambiguous_kvm() {
    for payload in [
        r#"{"enabled":"tcg","present":["kvm","tcg"]}"#,
        r#"{"enabled":"kvm","present":["tcg"]}"#,
        r#"{"enabled":"kvm","present":["kvm","kvm"]}"#,
        r#"{"enabled":"kvm","present":["kvm","tcg","tcg"]}"#,
    ] {
        transcript(
            &format!("{{\"return\":{payload},\"id\":2}}\r\n"),
            ACCELERATORS,
            Err(ChannelError::Unexpected),
        )
        .await;
    }
}

#[tokio::test]
async fn rejects_malformed_missing_or_uncorrelated_accelerator_replies() {
    for payload in [
        r#"{"present":["kvm"]}"#,
        r#"{"enabled":"kvm"}"#,
        r#"{"enabled":true,"present":true}"#,
        r#"{"enabled":"KVM","present":["kvm"]}"#,
        r#"{"enabled":"kvm","present":["kvm","other"]}"#,
        r#"{"enabled":"kvm","present":["kvm"],"extra":false}"#,
        r#"{"enabled":"tcg","enabled":"kvm","present":["kvm"]}"#,
        r#"["kvm",["kvm"]]"#,
    ] {
        transcript(
            &format!("{{\"return\":{payload},\"id\":2}}\r\n"),
            ACCELERATORS,
            Err(ChannelError::Invalid),
        )
        .await;
    }
    for (reply, expected) in [
        ("", ChannelError::Eof),
        (KVM.trim_end(), ChannelError::Eof),
        ("{\"id\":2}\r\n", ChannelError::Invalid),
        (
            "[2,{\"enabled\":\"kvm\",\"present\":[\"kvm\"]}]\r\n",
            ChannelError::Invalid,
        ),
        (
            "{\"return\":{\"enabled\":\"kvm\",\"present\":[\"kvm\"]},\"id\":3}\r\n",
            ChannelError::Unexpected,
        ),
        (
            "{\"error\":{\"class\":\"CommandNotFound\",\"desc\":\"missing\"},\"id\":2}\r\n",
            ChannelError::Remote,
        ),
    ] {
        transcript(reply, ACCELERATORS, Err(expected)).await;
    }
}

#[tokio::test]
async fn requires_correlated_nonrunning_prelaunch() {
    let commands = format!("{ACCELERATORS}{STATUS}");
    for (reply, expected) in [
        ("", ChannelError::Eof),
        (
            "{\"return\":{\"running\":true,\"status\":\"running\"},\"id\":3}\r\n",
            ChannelError::Unexpected,
        ),
        (
            "{\"return\":{\"running\":true,\"status\":\"prelaunch\"},\"id\":3}\r\n",
            ChannelError::Unexpected,
        ),
        (
            "{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":3}\r\n",
            ChannelError::Unexpected,
        ),
        (
            "{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":2}\r\n",
            ChannelError::Unexpected,
        ),
        (
            "{\"return\":{\"status\":\"prelaunch\"},\"id\":3}\r\n",
            ChannelError::Invalid,
        ),
        (
            "{\"return\":{\"running\":true,\"running\":false,\"status\":\"prelaunch\"},\"id\":3}\r\n",
            ChannelError::Invalid,
        ),
        (
            "{\"return\":[false,\"prelaunch\"],\"id\":3}\r\n",
            ChannelError::Invalid,
        ),
    ] {
        transcript(&format!("{KVM}{reply}"), &commands, Err(expected)).await;
    }
    let shutdown =
        "{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n";
    transcript(
        &format!("{KVM}{shutdown}{PRELAUNCH}"),
        &commands,
        Err(ChannelError::Unexpected),
    )
    .await;
    transcript(
        &format!("{KVM}{{\"event\":\"RESUME\"}}\r\n{PRELAUNCH}"),
        &commands,
        Err(ChannelError::Unexpected),
    )
    .await;
}

#[tokio::test]
async fn observation_keeps_record_and_event_bounds() {
    transcript(
        &" ".repeat(MAX_RECORD + 1),
        ACCELERATORS,
        Err(ChannelError::Oversize),
    )
    .await;
    let events = PORT_CLOSED.repeat(usize::from(MAX_EVENTS));
    transcript(
        &format!("{events}{KVM}{PORT_CLOSED}{PRELAUNCH}"),
        &format!("{ACCELERATORS}{STATUS}"),
        Err(ChannelError::Oversize),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn both_queries_share_cancellation_and_the_earlier_cutoff() {
    for stall_status in [false, true] {
        for interrupt in [false, true] {
            let (host, simulated) = tokio::io::duplex(1024);
            let (reader, writer) = tokio::io::split(host);
            let mut peer = BufReader::new(simulated);
            peer.write_all(HANDSHAKE.as_bytes()).await.unwrap();
            let cancel = Shutdown::default();
            let mut qmp = Qmp::handshake(reader, writer, &cancel).await.unwrap();
            read_command(&mut peer, CAPABILITIES).await;
            let start = Instant::now();
            let caller_budget = if stall_status { SETUP / 2 } else { SETUP * 2 };
            let (result, ()) = tokio::join!(
                qmp.observe_kvm_prelaunch(&cancel, start + caller_budget),
                async {
                    read_command(&mut peer, ACCELERATORS).await;
                    if stall_status {
                        tokio::time::sleep(caller_budget / 2).await;
                        peer.write_all(KVM.as_bytes()).await.unwrap();
                        read_command(&mut peer, STATUS).await;
                    }
                    if interrupt {
                        cancel.cancel();
                    }
                }
            );
            if interrupt {
                assert_eq!(result, Err(ChannelError::Cancelled));
            } else {
                assert_eq!(result, Err(ChannelError::Timeout));
                let budget = caller_budget.min(SETUP);
                let elapsed = Instant::now() - start;
                assert!((budget..=budget + Duration::from_millis(1)).contains(&elapsed));
            }
            let mut extra = String::new();
            assert_eq!(peer.read_line(&mut extra).await.unwrap(), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn closed_cutoff_cancelled_or_started_session_sends_no_query() {
    for (cancelled, started, expected) in [
        (false, false, ChannelError::Timeout),
        (true, false, ChannelError::Cancelled),
        (false, true, ChannelError::Unexpected),
    ] {
        let input = format!("{HANDSHAKE}{KVM}{PRELAUNCH}");
        let mut output = Vec::new();
        let cancel = Shutdown::default();
        let mut qmp = Qmp::handshake(input.as_bytes(), &mut output, &cancel)
            .await
            .unwrap();
        qmp.started = started;
        if cancelled {
            cancel.cancel();
        }
        let cutoff = if cancelled || started {
            Instant::now() + SETUP
        } else {
            Instant::now()
        };
        assert_eq!(
            qmp.observe_kvm_prelaunch(&cancel, cutoff).await,
            Err(expected)
        );
        assert!(qmp.stream.is_none());
        assert_eq!(output, CAPABILITIES.as_bytes());
    }
}

async fn read_command(peer: &mut BufReader<tokio::io::DuplexStream>, expected: &str) {
    let mut line = String::new();
    peer.read_line(&mut line).await.unwrap();
    assert_eq!(line, expected);
}
