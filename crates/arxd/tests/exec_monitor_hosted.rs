//! Real-kernel proofs for the ADR 0101 per-task exec monitor.
//!
//! This binary has no libtest harness, so `main` runs on the only thread.
//! No process here forks directly: every child is a fresh image started with
//! `std::process::Command`, and the monitored children check that they are
//! single-threaded before they arm. Each child receives one end of a Unix
//! socket pair as its stdin and passes its monitor and process pidfd back
//! with `SCM_RIGHTS`.
//!
//! The top-level process speaks just enough of the libtest list/exact
//! protocol for cargo-nextest to see one test named `exec_monitor_hosted`.
//! It runs a driver and accepts only the exact pass line with exit 0, or the
//! exact perf-denied skip line with exit 77.

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
)))]
fn main() {}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn main() {
    hosted::main();
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod hosted {
    use arxd::service::exec_monitor_for_hosted_test::{
        ExecMonitor, ExecMonitorError, GenerationMonitor, InvalidationReason, MonitorState,
    };
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        net::{
            RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
            SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
        },
        process::{PidfdFlags, getpid, pidfd_open},
    };
    use std::{
        env, fs,
        io::{self, IoSlice, IoSliceMut, Read, Write},
        mem::MaybeUninit,
        os::{
            fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
            unix::{net::UnixStream, process::CommandExt},
        },
        process::{self, Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const TEST_NAME: &str = "exec_monitor_hosted";
    const MODE_ENV: &str = "ARX_EXEC_MONITOR_HOSTED_MODE";
    /// The only exit status that means "verified perf denial".
    const SKIP_EXIT: i32 = 77;
    const MARKER: &str = "exec_monitor_perf=";
    const PASS_PREFIX: &str = "exec_monitor_perf=pass ";
    const SKIP_PREFIX: &str = "exec_monitor_perf=skipped ";
    const PARANOID_PATH: &str = "/proc/sys/kernel/perf_event_paranoid";
    /// Errnos a host uses to refuse unprivileged perf events.
    const DENIED: [i32; 2] = [libc::EPERM, libc::EACCES];
    /// Bound on every wait for a child step or a kernel transition.
    const STEP: Duration = Duration::from_secs(30);

    const LIVE_ACK: u8 = b'L';
    const GRANDCHILD_DONE: u8 = b'G';
    const HELD: u8 = b'H';

    fn assert_single_threaded() {
        let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        let threads = status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))
            .map(str::trim);
        assert_eq!(threads, Some("1"), "the mode must run single-threaded");
    }

    fn current_exe() -> std::path::PathBuf {
        env::current_exe().expect("current_exe")
    }

    fn paranoid() -> String {
        fs::read_to_string(PARANOID_PATH)
            .map_or_else(|_| "unreadable".to_owned(), |value| value.trim().to_owned())
    }

    /// The child's end of the channel, duplicated from stdin.
    fn channel_from_stdin() -> UnixStream {
        let fd = io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .expect("duplicate the channel on stdin");
        UnixStream::from(fd)
    }

    fn own_pidfd() -> OwnedFd {
        pidfd_open(getpid(), PidfdFlags::empty()).expect("pidfd_open(self)")
    }

    fn send_fds(channel: &UnixStream, tag: u8, fds: &[BorrowedFd<'_>]) {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut controls = SendAncillaryBuffer::new(&mut space);
        assert!(controls.push(SendAncillaryMessage::ScmRights(fds)));
        let sent = sendmsg(
            channel,
            &[IoSlice::new(&[tag])],
            &mut controls,
            SendFlags::NOSIGNAL,
        )
        .expect("sendmsg");
        assert_eq!(sent, 1);
    }

    fn recv_fds(channel: &UnixStream) -> (u8, Vec<OwnedFd>) {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut controls = RecvAncillaryBuffer::new(&mut space);
        let mut tag = [0_u8; 1];
        let msg = recvmsg(
            channel,
            &mut [IoSliceMut::new(&mut tag)],
            &mut controls,
            RecvFlags::CMSG_CLOEXEC,
        )
        .expect("recvmsg");
        assert_eq!(msg.bytes, 1, "one tag byte");
        assert!(
            !msg.flags
                .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC),
            "truncated message"
        );
        let mut fds = Vec::new();
        for control in controls.drain() {
            let RecvAncillaryMessage::ScmRights(rights) = control else {
                panic!("unexpected control message");
            };
            fds.extend(rights);
        }
        (tag[0], fds)
    }

    fn send_byte(mut channel: &UnixStream, byte: u8) {
        channel.write_all(&[byte]).expect("write channel byte");
    }

    fn expect_byte(mut channel: &UnixStream, expected: u8) {
        let mut byte = [0_u8; 1];
        channel.read_exact(&mut byte).expect("read channel byte");
        assert_eq!(byte[0], expected, "channel byte");
    }

    /// Whether a process pidfd still refers to a running process.
    fn pidfd_live(pidfd: &OwnedFd) -> bool {
        let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
        poll(&mut fds, Some(&Timespec::default())).expect("poll pidfd");
        fds[0].revents().is_empty()
    }

    fn pidfd_pid(pidfd: &OwnedFd) -> Option<u32> {
        let path = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
        let info = fs::read_to_string(path).ok()?;
        info.lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse().ok())
    }

    // ---- monitored children ------------------------------------------------

    /// Arms on the main thread and hands the monitor and pidfd to the driver.
    fn arm_and_hand_over(tag: u8) -> (ExecMonitor, UnixStream) {
        assert_single_threaded();
        // Armed before this entry reads any input or starts any child.
        let monitor = ExecMonitor::arm_current_thread().expect("arm the exec monitor");
        let channel = channel_from_stdin();
        let pidfd = own_pidfd();
        send_fds(&channel, tag, &[monitor.as_fd(), pidfd.as_fd()]);
        expect_byte(&channel, LIVE_ACK);
        (monitor, channel)
    }

    fn permitted_child_exec() {
        let (monitor, channel) = arm_and_hand_over(b'A');
        let status = Command::new(current_exe())
            .env(MODE_ENV, "noop")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .expect("spawn the grandchild");
        assert!(status.success(), "grandchild: {status:?}");
        assert_eq!(monitor.poll_state(), MonitorState::Live);
        send_byte(&channel, GRANDCHILD_DONE);
        expect_byte(&channel, LIVE_ACK);
        // Returning ends the monitored thread with the process.
    }

    fn hold_command() -> Command {
        let mut command = Command::new(current_exe());
        command.env(MODE_ENV, "hold-until-eof");
        command
    }

    fn same_image_exec() {
        let (_monitor, _channel) = arm_and_hand_over(b'B');
        let error = hold_command().exec();
        panic!("same-image exec: {error}");
    }

    fn secondary_thread_exec() {
        let (_monitor, _channel) = arm_and_hand_over(b'C');
        // A successful exec on the secondary thread kills this monitored
        // thread; join returns only when the exec failed.
        let error = thread::spawn(|| hold_command().exec())
            .join()
            .expect("exec thread");
        panic!("secondary-thread exec: {error}");
    }

    /// The new image after exec: one thread, report, then wait for EOF.
    fn hold_until_eof() {
        assert_single_threaded();
        let channel = channel_from_stdin();
        send_byte(&channel, HELD);
        let mut rest = Vec::new();
        (&channel).read_to_end(&mut rest).expect("read to EOF");
        assert!(rest.is_empty(), "no bytes after the hold");
    }

    // ---- driver -------------------------------------------------------------

    struct Case {
        child: Child,
        channel: UnixStream,
        generation: GenerationMonitor<ExecMonitor>,
        spare: OwnedFd,
        pidfd: OwnedFd,
    }

    fn start_case(mode: &str, tag: u8) -> Case {
        let (channel, theirs) = UnixStream::pair().expect("socketpair");
        channel.set_read_timeout(Some(STEP)).expect("read timeout");
        let child = Command::new(current_exe())
            .env(MODE_ENV, mode)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {mode}: {error}"));
        let (got, mut fds) = recv_fds(&channel);
        assert_eq!(got, tag, "{mode} tag");
        assert_eq!(fds.len(), 2, "{mode} passes its monitor and pidfd");
        let pidfd = fds.pop().expect("pidfd");
        let event = fds.pop().expect("monitor");
        assert_eq!(pidfd_pid(&pidfd), Some(child.id()), "{mode} pidfd");
        assert!(pidfd_live(&pidfd), "{mode} is running");
        let spare = event.try_clone().expect("duplicate the monitor");
        let monitor = ExecMonitor::from_received_fd(event).expect("accept the monitor");
        assert_eq!(monitor.poll_state(), MonitorState::Live, "{mode} armed");
        let generation = GenerationMonitor::new(monitor);
        assert_eq!(generation.verify_before_use(), Ok(()), "{mode} live");
        Case {
            child,
            channel,
            generation,
            spare,
            pidfd,
        }
    }

    /// Waits for the hangup, then checks that it never recovers.
    fn await_hangup(mode: &str, generation: &GenerationMonitor<ExecMonitor>) {
        let deadline = Instant::now() + STEP;
        loop {
            match generation.verify_before_use() {
                Err(InvalidationReason::Hangup) => break,
                Ok(()) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                other => panic!("{mode}: expected a hangup, got {other:?}"),
            }
        }
        for _ in 0..3 {
            assert_eq!(
                generation.verify_before_use(),
                Err(InvalidationReason::Hangup),
                "{mode}: invalidation is permanent"
            );
        }
        assert!(generation.is_invalidated());
    }

    /// A duplicate of the dead event is refused as a new monitor.
    fn assert_refused_after_hangup(mode: &str, spare: OwnedFd) {
        let refused = ExecMonitor::from_received_fd(spare).expect_err("dead monitor accepted");
        assert_eq!(
            refused,
            ExecMonitorError::NotLive(InvalidationReason::Hangup),
            "{mode}"
        );
    }

    /// Case 1 (permitted child exec) and case 4 (task exit).
    fn permitted_child_exec_case() {
        let mode = "permitted-child-exec";
        let mut case = start_case(mode, b'A');
        send_byte(&case.channel, LIVE_ACK);
        expect_byte(&case.channel, GRANDCHILD_DONE);
        assert_eq!(
            case.generation.verify_before_use(),
            Ok(()),
            "a permitted child exec leaves the parent's monitor live"
        );
        assert!(pidfd_live(&case.pidfd));
        send_byte(&case.channel, LIVE_ACK);
        let status = case.child.wait().expect("wait for child A");
        assert!(status.success(), "{mode}: {status:?}");
        assert!(!pidfd_live(&case.pidfd), "{mode} exited");
        await_hangup("task exit", &case.generation);
        assert_refused_after_hangup("task exit", case.spare);
        println!("exec_monitor_hosted case=permitted-child-exec ok");
        println!("exec_monitor_hosted case=task-exit ok");
    }

    /// Case 2 (same-image exec) and case 3 (secondary-thread exec).
    fn exec_case(mode: &str, tag: u8) {
        let mut case = start_case(mode, tag);
        send_byte(&case.channel, LIVE_ACK);
        // The new single-threaded image is running, so exec has completed.
        expect_byte(&case.channel, HELD);
        await_hangup(mode, &case.generation);
        assert!(pidfd_live(&case.pidfd), "{mode}: the process survives exec");
        let running = case.child.try_wait().expect("try_wait");
        assert!(running.is_none(), "{mode}: still running");
        assert_refused_after_hangup(mode, case.spare);
        drop(case.channel);
        let status = case.child.wait().expect("wait for the held image");
        assert!(status.success(), "{mode}: {status:?}");
        assert!(!pidfd_live(&case.pidfd), "{mode} exited");
        assert_eq!(
            case.generation.verify_before_use(),
            Err(InvalidationReason::Hangup)
        );
        println!("exec_monitor_hosted case={mode} ok");
    }

    fn driver() -> i32 {
        assert_single_threaded();
        let paranoid = paranoid();
        let armed = ExecMonitor::arm_current_thread();
        let denied = match &armed {
            Ok(_) => None,
            Err(ExecMonitorError::Denied(errno)) => Some(*errno),
            Err(error) => panic!("arming failed without a perf denial: {error}"),
        };
        let generation = GenerationMonitor::from_arming(armed);
        if let Some(errno) = denied {
            assert!(DENIED.contains(&errno), "denial errno {errno}");
            assert!(
                generation.is_invalidated(),
                "a denial closes the generation"
            );
            for _ in 0..3 {
                assert_eq!(
                    generation.verify_before_use(),
                    Err(InvalidationReason::ArmingRefused)
                );
            }
            println!("{SKIP_PREFIX}paranoid={paranoid} errno={errno}");
            return SKIP_EXIT;
        }
        assert_eq!(generation.verify_before_use(), Ok(()));

        // A regular file would poll as readable; it is never a monitor.
        let file = OwnedFd::from(fs::File::open("/proc/self/exe").expect("open self"));
        let refused = ExecMonitor::from_received_fd(file).expect_err("file accepted");
        assert_eq!(refused, ExecMonitorError::NotPerfEvent);

        permitted_child_exec_case();
        exec_case("same-image-exec", b'B');
        exec_case("secondary-thread-exec", b'C');
        assert_eq!(generation.verify_before_use(), Ok(()), "driver monitor");
        println!("{PASS_PREFIX}paranoid={paranoid}");
        0
    }

    // ---- top level ----------------------------------------------------------

    fn render(output: &process::Output) -> String {
        format!(
            "{:?}\n--- stdout\n{}--- stderr\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// The exact outcome line, valid only with its own exit status and the
    /// `perf_event_paranoid` value this process reads itself.
    fn outcome(output: &process::Output, paranoid: &str) -> Result<String, String> {
        if paranoid != "unreadable" && paranoid.parse::<i64>().is_err() {
            return Err(format!("unexpected perf_event_paranoid {paranoid:?}"));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut markers = stdout.lines().filter(|line| line.starts_with(MARKER));
        let (Some(line), None) = (markers.next(), markers.next()) else {
            return Err("expected exactly one exec monitor outcome line".to_owned());
        };
        let code = output.status.code();
        if line == format!("{PASS_PREFIX}paranoid={paranoid}") {
            return if code == Some(0) {
                Ok(line.to_owned())
            } else {
                Err(format!("pass marker with exit {code:?}"))
            };
        }
        let Some(rest) = line.strip_prefix(SKIP_PREFIX) else {
            return Err(format!("unrecognized outcome {line:?}"));
        };
        let errno = rest
            .strip_prefix(&format!("paranoid={paranoid} errno="))
            .and_then(|errno| errno.parse::<i32>().ok());
        match errno {
            Some(errno)
                if DENIED.contains(&errno)
                    && rest == format!("paranoid={paranoid} errno={errno}") =>
            {
                if code == Some(SKIP_EXIT) {
                    Ok(line.to_owned())
                } else {
                    Err(format!("skip marker with exit {code:?}"))
                }
            }
            _ => Err(format!("malformed skip line {line:?}")),
        }
    }

    fn parent() {
        let output = Command::new(current_exe())
            .env(MODE_ENV, "driver")
            .stdin(Stdio::null())
            .output()
            .expect("spawn the driver");
        match outcome(&output, &paranoid()) {
            Ok(line) => {
                for case in String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter(|line| line.starts_with("exec_monitor_hosted case="))
                {
                    println!("{case}");
                }
                println!("{line}");
            }
            Err(problem) => panic!("exec monitor driver: {problem}: {}", render(&output)),
        }
    }

    /// Whether the libtest-style arguments select the single test.
    fn selected(args: &[String]) -> bool {
        let exact = args.iter().any(|arg| arg == "--exact");
        let matches = |pattern: &str| {
            if exact {
                pattern == TEST_NAME
            } else {
                TEST_NAME.contains(pattern)
            }
        };
        let mut filters = Vec::new();
        let mut skips = Vec::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if arg == "--skip" {
                skips.extend(iter.next().map(String::as_str));
            } else if matches!(
                arg.as_str(),
                "--test-threads" | "--format" | "--color" | "-Z" | "--logfile"
            ) {
                iter.next();
            } else if !arg.starts_with('-') {
                filters.push(arg.as_str());
            }
        }
        !skips.iter().any(|skip| matches(skip))
            && (filters.is_empty() || filters.iter().any(|filter| matches(filter)))
    }

    pub(super) fn main() {
        let code = match env::var(MODE_ENV).as_deref() {
            Ok("driver") => driver(),
            Ok("permitted-child-exec") => {
                permitted_child_exec();
                0
            }
            Ok("same-image-exec") => {
                same_image_exec();
                0
            }
            Ok("secondary-thread-exec") => {
                secondary_thread_exec();
                0
            }
            Ok("hold-until-eof") => {
                hold_until_eof();
                0
            }
            Ok("noop") => 0,
            Ok(mode) => panic!("unknown mode {mode}"),
            Err(_) => {
                let args: Vec<String> = env::args().skip(1).collect();
                let ignored = args.iter().any(|arg| arg == "--ignored");
                if args.iter().any(|arg| arg == "--list") {
                    if !ignored {
                        println!("{TEST_NAME}: test");
                    }
                } else if !ignored && selected(&args) {
                    parent();
                    println!("test {TEST_NAME} ... ok");
                }
                0
            }
        };
        process::exit(code);
    }
}
