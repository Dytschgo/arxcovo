//! `arx-lookup`: the ADR 0101 account lookup service.
//!
//! PID 1 starts it from `arx-lookup.service` as the static `arx-lookup`
//! identity. Before anything else it seals itself against exec (ADR 0101
//! decision 1A), then checks its own credentials, verifies the root-owned
//! release against its own image and enrolls; every refusal comes before it
//! binds its endpoint or signals readiness. Once enrolled it serves until
//! stopped: a refused connection never ends it, and `SIGTERM` keeps its
//! default action.
//! Diagnostics are fixed labels without IDs, paths or account values.
#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn run() -> u8 {
    use arxd::service::account_lookup;
    if cfg!(target_feature = "crt-static") {
        return refuse(arx_lookup::Refusal::Libc);
    }
    // Sealed before the credential reads, any bind or READY=1: nothing after
    // this point can exec.
    if let Err(refusal) = account_lookup::seal() {
        let stopped = account_lookup::Stopped::Refused(refusal);
        eprintln!("arx-lookup: stopped service={}", stopped.label());
        return linux::status_of(stopped);
    }
    let uid = match linux::credentials() {
        Ok(uid) => uid,
        Err(refusal) => return refuse(refusal),
    };
    let stopped = account_lookup::run(&mut linux::Process { uid });
    eprintln!("arx-lookup: stopped service={}", stopped.label());
    linux::status_of(stopped)
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn run() -> u8 {
    refuse(arx_lookup::Refusal::Platform)
}

fn refuse(refusal: arx_lookup::Refusal) -> u8 {
    eprintln!("arx-lookup: refused entry={}", refusal.label());
    refusal.status()
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod linux {
    use arx_lookup::{Facts, READY, Readiness, Refusal, STATUS_LIMIT, parse};
    use arxd::service::account_lookup::{Host, LookupRefusal, Stopped};
    use rustix::{
        fs::fstatfs,
        net::{self, AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType},
        process,
    };
    use std::{
        fs::File,
        io::Read,
        os::unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    };

    const PROC_SUPER_MAGIC: rustix::fs::FsWord = 0x9fa0;

    /// Read this process's status from procfs, bounded.
    pub(super) fn status() -> Result<Facts, Refusal> {
        let file = File::open("/proc/self/status").map_err(|_| Refusal::Status)?;
        let magic = fstatfs(&file).map_err(|_| Refusal::Status)?.f_type;
        if magic != PROC_SUPER_MAGIC {
            return Err(Refusal::Status);
        }
        let mut bytes = Vec::with_capacity(4096);
        file.take(STATUS_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Refusal::Status)?;
        parse(&bytes)
    }

    /// The kernel's own credential calls must report the same identity.
    pub(super) fn kernel_agrees(uid: u32) -> Result<u32, Refusal> {
        let ids = [
            process::getuid().as_raw(),
            process::geteuid().as_raw(),
            process::getgid().as_raw(),
            process::getegid().as_raw(),
        ];
        if ids == [uid; 4] {
            Ok(uid)
        } else {
            Err(Refusal::Status)
        }
    }

    /// Every entry check, in order. The same checks rerun after each
    /// connection.
    pub(super) fn credentials() -> Result<u32, Refusal> {
        status()
            .and_then(|facts| arx_lookup::check(&facts))
            .and_then(kernel_agrees)
    }

    /// Send one `READY=1` datagram without blocking, so a stalled
    /// notification socket cannot hang startup. Any short, refused or
    /// would-block send refuses; only an interrupted send is retried.
    pub(super) fn send_ready(address: &SocketAddrUnix) -> bool {
        let Ok(fd) = net::socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        ) else {
            return false;
        };
        loop {
            match net::sendto(&fd, READY, SendFlags::NOSIGNAL, address) {
                Err(rustix::io::Errno::INTR) => {}
                Ok(sent) => return sent == READY.len(),
                Err(_) => return false,
            }
        }
    }

    /// Unset `NOTIFY_SOCKET` sends nothing. Otherwise it must name the fixed
    /// system notification socket, a root-owned socket node, and the send
    /// must complete.
    pub(super) fn ready(value: Option<&[u8]>) -> bool {
        match arx_lookup::readiness(value) {
            Some(Readiness::Unmanaged) => true,
            Some(Readiness::Notify) => {
                let path = arx_lookup::NOTIFY_PATH;
                let Ok(node) = std::fs::symlink_metadata(path) else {
                    return false;
                };
                if !node.file_type().is_socket() || node.uid() != 0 || node.gid() != 0 {
                    return false;
                }
                SocketAddrUnix::new(path).is_ok_and(|address| send_ready(&address))
            }
            None => false,
        }
    }

    /// The service's process hooks. `uid` is the identity admitted at entry.
    pub(super) struct Process {
        pub(super) uid: u32,
    }

    impl Host for Process {
        fn ready(&mut self) -> bool {
            let value = std::env::var_os("NOTIFY_SOCKET");
            ready(value.as_deref().map(OsStrExt::as_bytes))
        }

        fn healthy(&mut self) -> bool {
            credentials() == Ok(self.uid)
        }
    }

    /// A distinct status per stop class: 80..=89 for refusals (exhaustive
    /// on purpose), then 90..=92.
    pub(super) fn status_of(stopped: Stopped) -> u8 {
        match stopped {
            Stopped::Refused(refusal) => {
                80 + match refusal {
                    LookupRefusal::NotEnrolled => 0,
                    LookupRefusal::Unavailable => 1,
                    LookupRefusal::Expired => 2,
                    LookupRefusal::Peer => 3,
                    LookupRefusal::Malformed => 4,
                    LookupRefusal::Stale => 5,
                    LookupRefusal::Custody => 6,
                    LookupRefusal::Unverified => 7,
                    LookupRefusal::Disagreement => 8,
                    LookupRefusal::Ineligible => 9,
                }
            }
            Stopped::Listener => 90,
            Stopped::Readiness => 91,
            Stopped::Credentials => 92,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::collections::BTreeSet;

        fn scratch() -> std::path::PathBuf {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos();
            let dir = std::env::temp_dir().join(format!(
                "arx-lookup-notify-{}-{}-{nanos}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            dir
        }

        #[test]
        fn ready_datagram_reaches_a_listening_notify_socket() {
            let dir = scratch();
            let path = dir.join("notify");
            let listener = net::socket_with(
                AddressFamily::UNIX,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let address = SocketAddrUnix::new(path.as_os_str().as_bytes()).unwrap();
            net::bind(&listener, &address).unwrap();
            assert!(send_ready(&address));
            let mut buffer = [0u8; 64];
            let (read, _) =
                net::recv(&listener, &mut buffer[..], net::RecvFlags::DONTWAIT).unwrap();
            assert_eq!(&buffer[..read], READY);
            drop(listener);
            // Nothing listens any more: the send must refuse.
            assert!(!send_ready(&address));
            std::fs::remove_dir_all(dir).unwrap();
        }

        // A notify socket whose receive queue is full must refuse at once
        // instead of blocking startup until the reader drains it.
        #[test]
        fn ready_refuses_a_stalled_notify_socket_without_blocking() {
            let dir = scratch();
            let path = dir.join("stalled");
            let listener = net::socket_with(
                AddressFamily::UNIX,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let address = SocketAddrUnix::new(path.as_os_str().as_bytes()).unwrap();
            net::bind(&listener, &address).unwrap();
            // A sender's own buffer can fill before the receive queue does,
            // so keep adding fresh senders until a fresh one would block.
            let mut fillers = Vec::new();
            let mut queued = 0;
            loop {
                let filler = net::socket_with(
                    AddressFamily::UNIX,
                    SocketType::DGRAM,
                    SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                    None,
                )
                .unwrap();
                let mut sent = 0;
                loop {
                    match net::sendto(&filler, READY, SendFlags::NOSIGNAL, &address) {
                        Ok(_) => sent += 1,
                        Err(rustix::io::Errno::AGAIN) => break,
                        Err(other) => panic!("fill: {other}"),
                    }
                }
                fillers.push(filler);
                queued += sent;
                if sent == 0 {
                    break;
                }
                assert!(fillers.len() < 10_000, "the queue never filled");
            }
            assert!(queued > 0);
            let (done, result) = std::sync::mpsc::channel();
            let target = address.clone();
            std::thread::spawn(move || done.send(send_ready(&target)).unwrap());
            let sent = result
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("send_ready blocked on a stalled notify socket");
            assert!(!sent);
            drop(listener);
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn ready_refuses_an_unsendable_or_invalid_notify_socket() {
            assert!(ready(None));
            let missing = scratch();
            let path = missing.join("absent");
            assert!(!send_ready(
                &SocketAddrUnix::new(path.as_os_str().as_bytes()).unwrap()
            ));
            std::fs::remove_dir_all(missing).unwrap();
            // Refused before any socket is opened. The fixed path itself is
            // not exercised here: on a systemd test host it would notify PID 1.
            for bad in [&b""[..], b"@notify", b"/tmp/notify", b"relative"] {
                assert!(!ready(Some(bad)));
            }
        }

        #[test]
        fn stop_statuses_are_distinct_and_keep_the_not_enrolled_status() {
            let all = [
                Stopped::Refused(LookupRefusal::NotEnrolled),
                Stopped::Refused(LookupRefusal::Unavailable),
                Stopped::Refused(LookupRefusal::Expired),
                Stopped::Refused(LookupRefusal::Peer),
                Stopped::Refused(LookupRefusal::Malformed),
                Stopped::Refused(LookupRefusal::Stale),
                Stopped::Refused(LookupRefusal::Custody),
                Stopped::Refused(LookupRefusal::Unverified),
                Stopped::Refused(LookupRefusal::Disagreement),
                Stopped::Refused(LookupRefusal::Ineligible),
                Stopped::Listener,
                Stopped::Readiness,
                Stopped::Credentials,
            ];
            let statuses: BTreeSet<u8> = all.iter().map(|s| status_of(*s)).collect();
            assert_eq!(statuses, (80..=92).collect());
            let labels: BTreeSet<&str> = all.iter().map(|s| s.label()).collect();
            assert_eq!(labels.len(), all.len());
            assert_eq!(status_of(Stopped::Refused(LookupRefusal::NotEnrolled)), 80);
        }

        #[test]
        // The test runner is never sealed, so the service body refuses at its
        // seal check, before any readiness or health probe.
        fn an_unsealed_service_stops_without_signalling_readiness() {
            struct Spy(usize);
            impl Host for Spy {
                fn ready(&mut self) -> bool {
                    self.0 += 1;
                    true
                }
                fn healthy(&mut self) -> bool {
                    self.0 += 1;
                    true
                }
            }
            let mut spy = Spy(0);
            // Unsealed (`Unavailable`); a runner already under a filter
            // still has no installed release (`NotEnrolled`).
            assert!(matches!(
                arxd::service::account_lookup::run(&mut spy),
                Stopped::Refused(LookupRefusal::Unavailable | LookupRefusal::NotEnrolled)
            ));
            assert_eq!(spy.0, 0);
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run())
}
