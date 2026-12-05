//! The host image registry (ADR 0087 PR 4a).
//!
//! A read-only OCI distribution endpoint bound exclusively to
//! `127.0.0.1:<enrolled port>` (`SO_EXCLUSIVEADDRUSE` on Windows), serving a
//! held content store ([`store`]). A guest reaches it only as
//! `10.0.2.2:<port>`, which the patched slirp translates to that loopback
//! listener.
//!
//! The registry runs inside the arxd process that hosts the VM supervisor:
//! the foreground daemon, or the ADR 0086 owner worker's VM host, under the
//! owner's login in both cases. It serves on its own thread and runtime, so
//! it outlives every VM boot on that supervisor and ends only when the
//! supervisor drops it.
//!
//! [`HostRegistry`] is the only [`HostPortCustody`]. Its check passes only
//! while the serving loop is alive and the host's TCP listener tables show
//! exactly one listener on the port, `127.0.0.1:<port>`, owned by this
//! process. A watchdog reruns that check while serving. Any failure marks
//! the registry lost for good and cancels [`lost`], which retires every VM
//! boot that relies on the port.
//!
//! **Port release order.** Losing the registry never releases the port
//! while a guest may still reach it. Each host-port boot takes a
//! [`RegistryLease`] immediately before QEMU launches. A lease is a
//! duplicate handle of the exclusive socket, so the socket stays bound
//! while any lease or the registry lives. A lease is released only through
//! [`RegistryLease::settle`] with a checked stop that confirmed the QEMU
//! process exited and its Job is empty. Any other end, including an
//! unconfirmed stop, a failed launch, a cancelled boot future or an unwind,
//! retains the socket until this process exits (the custody rule of ADR
//! 0086 PR 3: never release on an unconfirmed exit). A new registry on that
//! port then fails closed until arxd restarts. After a loss the serving
//! thread keeps the socket in a refusing state: it accepts and closes every
//! connection without reading. An abrupt end of the arxd process itself
//! closes the socket and the boots' Job handles in the same process rundown;
//! that ordering is **unverified on real hardware**.
//!
//! [`lost`]: HostRegistry::lost

mod assemble;
mod http;
#[cfg(all(windows, target_arch = "x86_64"))]
mod import;
pub(crate) mod store;
#[cfg(test)]
mod tests;

pub use assemble::calm_life_image_cli;
pub(crate) use store::{Digest, HeldImages, import_layout};

use super::public_egress::{EgressRefusal, HostPortCustody, host_port_enrollable};
use crate::service::Shutdown;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

/// `arxd registry-import --store DIR --layout DIR --repository NAME
/// --manifest sha256:HEX`: adds one image from an OCI image layout to the
/// held content store by manifest digest. It only adds content, prints the
/// imported image as one JSON line and never starts a registry.
pub fn registry_import_cli(args: &[std::ffi::OsString]) -> i32 {
    let parsed = match args {
        [
            store_flag,
            store,
            layout_flag,
            layout,
            repository_flag,
            repository,
            manifest_flag,
            manifest,
        ] if store_flag == "--store"
            && layout_flag == "--layout"
            && repository_flag == "--repository"
            && manifest_flag == "--manifest" =>
        {
            repository
                .to_str()
                .zip(manifest.to_str().and_then(Digest::parse))
                .map(|(repository, manifest)| (store, layout, repository, manifest))
        }
        _ => None,
    };
    let Some((store, layout, repository, manifest)) = parsed else {
        eprintln!(
            "usage: arxd registry-import --store DIR --layout DIR --repository NAME --manifest sha256:HEX"
        );
        return 2;
    };
    match import_layout(
        std::path::Path::new(store),
        std::path::Path::new(layout),
        repository,
        manifest,
    ) {
        Ok(image) => {
            println!(
                "{}",
                serde_json::json!({
                    "repository": image.repository,
                    "manifest": image.manifest.to_string(),
                    "bytes": image.bytes,
                })
            );
            0
        }
        Err(refusal) => {
            eprintln!("arxd: registry import refused: {refusal:?}");
            1
        }
    }
}

/// How often the serving loop reruns the ownership check.
const WATCH: Duration = Duration::from_secs(2);
/// Consecutive unreadable listener tables tolerated by the watchdog.
const TABLE_RETRIES: u32 = 3;

/// One TCP listener of the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ListenerRow {
    pub(crate) address: SocketAddr,
    pub(crate) pid: u32,
}

/// The host's IPv4 and IPv6 TCP listener tables.
pub(crate) trait ListenerTable: Send + Sync + 'static {
    /// # Errors
    ///
    /// The tables cannot be read consistently.
    fn listeners(&self) -> io::Result<Vec<ListenerRow>>;
}

/// The native tables (`GetExtendedTcpTable`). Other platforms have none, so
/// the ownership check, and with it the production host port, never passes
/// there.
pub(crate) struct NativeListeners;

impl ListenerTable for NativeListeners {
    #[cfg(windows)]
    fn listeners(&self) -> io::Result<Vec<ListenerRow>> {
        // Listener churn between the sizing call and the read is refused by
        // the table helper; retry a few snapshots before reporting it.
        let mut last = None;
        for _ in 0..4 {
            match crate::win32::tcp_listener_table(2, 6)
                .and_then(|ipv4| crate::win32::tcp_listener_table(23, 14).map(|ipv6| (ipv4, ipv6)))
            {
                Ok((ipv4, ipv6)) => return Ok(table_rows(&ipv4, &ipv6)),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| io::ErrorKind::Other.into()))
    }

    #[cfg(not(windows))]
    fn listeners(&self) -> io::Result<Vec<ListenerRow>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Decodes listener rows: `MIB_TCPROW_OWNER_PID` (6 words: state, address,
/// port, remote address, remote port, PID) and `MIB_TCP6ROW_OWNER_PID`
/// (14 words: address ×4, scope, port, remote ×4, scope, port, state, PID).
/// Addresses are in network byte order and ports in the low 16 bits, big
/// endian.
pub(crate) fn table_rows(ipv4: &[u32], ipv6: &[u32]) -> Vec<ListenerRow> {
    // The low 16 bits hold the port in network order; Windows is little
    // endian, so those are the word's first two bytes in memory.
    let port = |word: u32| {
        let [high, low, ..] = word.to_ne_bytes();
        u16::from_be_bytes([high, low])
    };
    let v4 = ipv4.chunks_exact(6).map(|row| ListenerRow {
        address: SocketAddr::from((Ipv4Addr::from(row[1].to_ne_bytes()), port(row[2]))),
        pid: row[5],
    });
    let v6 = ipv6.chunks_exact(14).map(|row| {
        let mut octets = [0; 16];
        for (chunk, word) in octets.chunks_exact_mut(4).zip(&row[..4]) {
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        ListenerRow {
            address: SocketAddr::from((Ipv6Addr::from(octets), port(row[5]))),
            pid: row[13],
        }
    });
    v4.chain(v6).collect()
}

/// ADR 0087 PR 4: exactly one TCP listener on `port` across both families,
/// and it is `127.0.0.1:<port>` owned by `pid`. A wildcard, another loopback
/// address, an IPv6 or dual-stack listener, or another process on the port
/// is foreign; no listener at all is lost.
pub(crate) fn exclusive_owner(
    rows: &[ListenerRow],
    port: u16,
    pid: u32,
) -> Result<(), EgressRefusal> {
    let mut on_port = rows.iter().filter(|row| row.address.port() == port);
    let only = on_port.next().ok_or(EgressRefusal::HostPortLost)?;
    if on_port.next().is_some()
        || only.address != SocketAddr::from((Ipv4Addr::LOCALHOST, port))
        || only.pid != pid
    {
        return Err(EgressRefusal::HostPortForeign);
    }
    Ok(())
}

/// The listener table's classification of `port`, without the lost-flag
/// short circuit. An unreadable table is [`EgressRefusal::HostPortUnheld`];
/// `exclusive_owner` supplies lost and foreign.
fn observed_owner(table: &dyn ListenerTable, port: u16) -> Result<(), EgressRefusal> {
    let rows = table
        .listeners()
        .map_err(|_| EgressRefusal::HostPortUnheld)?;
    exclusive_owner(&rows, port, std::process::id())
}

// When set, `bind_with` waits to verify until the serving thread has
// cancelled `lost`. Tokio's interval ticks immediately, so this is the
// ordering that turned a foreign table into `HostPortLost` on hosted macOS.
#[cfg(test)]
thread_local! {
    static HOLD_VERIFY_UNTIL_LOSS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
struct LossHold {
    announce: Option<std::sync::mpsc::Sender<()>>,
    wait: Option<std::sync::mpsc::Receiver<()>>,
}

#[cfg(test)]
fn take_loss_hold() -> LossHold {
    if !HOLD_VERIFY_UNTIL_LOSS.with(|cell| cell.replace(false)) {
        return LossHold {
            announce: None,
            wait: None,
        };
    }
    let (announce, wait) = std::sync::mpsc::channel();
    LossHold {
        announce: Some(announce),
        wait: Some(wait),
    }
}

/// The held registry: an exclusive loopback listener served on its own
/// thread for as long as this value lives.
pub(crate) struct HostRegistry {
    port: u16,
    held: Arc<HeldPort>,
    lost: Shutdown,
    stop: Shutdown,
    table: Arc<dyn ListenerTable>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HostRegistry {
    /// Binds `127.0.0.1:<port>` exclusively, serves `images` read-only and
    /// returns only after the ownership check passes. `port` must be an
    /// enrollable host port.
    pub(crate) fn bind(port: u16, images: HeldImages) -> Result<Self, EgressRefusal> {
        if !host_port_enrollable(port) {
            return Err(EgressRefusal::HostPortMismatch);
        }
        Self::bind_with(port, images, Arc::new(NativeListeners), WATCH)
    }

    fn bind_with(
        port: u16,
        images: HeldImages,
        table: Arc<dyn ListenerTable>,
        watch: Duration,
    ) -> Result<Self, EgressRefusal> {
        let lost = Shutdown::default();
        let stop = Shutdown::default();
        let (bound_tx, bound_rx) = std::sync::mpsc::sync_channel(1);
        #[cfg(test)]
        let LossHold {
            announce: announce_loss,
            wait: loss_wait,
        } = take_loss_hold();
        let serving = Serving {
            images: Arc::new(images),
            table: table.clone(),
            lost: lost.clone(),
            stop: stop.clone(),
            watch,
            #[cfg(test)]
            announce_loss,
        };
        let thread = std::thread::Builder::new()
            .name("arx-host-registry".into())
            .spawn(move || serving.run(port, &bound_tx))
            .map_err(|_| EgressRefusal::HostPortUnheld)?;
        let bound = bound_rx.recv().map_err(|_| EgressRefusal::HostPortUnheld);
        let (port, held) = match bound.and_then(|bound| bound) {
            Ok(bound) => bound,
            Err(refusal) => {
                stop.cancel();
                let _ = thread.join();
                return Err(refusal);
            }
        };
        let registry = Self {
            port,
            held,
            lost,
            stop,
            table,
            thread: Some(thread),
        };
        // A test can hold this verify until the serving thread has cancelled
        // `lost`. The watchdog's first tick does that immediately, which is
        // what rewrote a typed refusal into `HostPortLost`.
        #[cfg(test)]
        if let Some(wait) = loss_wait {
            wait.recv_timeout(Duration::from_secs(15))
                .expect("host registry watchdog did not mark the listener lost before verify");
        }
        registry.verify(port)?;
        Ok(registry)
    }

    /// A lease for one host-port boot about to launch against `port`. It is
    /// refused unless the ownership check passes now. Settle it with the
    /// boot's checked stop; dropped any other way, it retains the port.
    pub(crate) fn lease(&self, port: u16) -> Result<RegistryLease, EgressRefusal> {
        self.verify(port)?;
        Ok(RegistryLease {
            held: Some(self.held.clone()),
        })
    }

    /// The bound loopback port.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// Cancelled, for good, when the registry stops serving or fails its
    /// ownership check.
    pub(crate) fn lost(&self) -> Shutdown {
        self.lost.clone()
    }
}

impl HostPortCustody for HostRegistry {
    fn verify(&self, port: u16) -> Result<(), EgressRefusal> {
        if self.lost.is_cancelled() {
            return Err(EgressRefusal::HostPortLost);
        }
        if port != self.port {
            return Err(EgressRefusal::HostPortMismatch);
        }
        observed_owner(self.table.as_ref(), port)?;
        // A loss observed during the table read wins over its result.
        if self.lost.is_cancelled() {
            return Err(EgressRefusal::HostPortLost);
        }
        Ok(())
    }
}

impl Drop for HostRegistry {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A duplicate handle of the registry's exclusive socket. The socket stays
/// bound while any handle lives.
struct HeldPort {
    _socket: std::net::TcpListener,
}

/// Keeps `127.0.0.1:<port>` exclusive to arxd while the boot holding this
/// lease may reach it.
pub(crate) struct RegistryLease {
    held: Option<Arc<HeldPort>>,
}

/// Sockets of leases that ended without a confirmed QEMU exit. They stay
/// bound until this process exits.
static RETAINED: std::sync::Mutex<Vec<Arc<HeldPort>>> = std::sync::Mutex::new(Vec::new());

impl RegistryLease {
    /// Ends the lease with its boot's checked stop. Only a release that
    /// confirmed the QEMU exit and an empty Job (`CleanRelease` or
    /// `DirtyRelease`) lets the socket go; `ChargedQuarantine` retains it.
    pub(crate) fn settle(mut self, disposition: crate::vm::runtime::StopDisposition) {
        use crate::vm::runtime::StopDisposition;
        if matches!(
            disposition,
            StopDisposition::CleanRelease | StopDisposition::DirtyRelease
        ) {
            self.held = None;
        }
    }
}

impl Drop for RegistryLease {
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            let mut retained = RETAINED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            retained.push(held);
        }
    }
}

/// Marks the registry lost when the serving thread ends for any reason,
/// including an unwind.
struct LostOnExit(Shutdown);

impl Drop for LostOnExit {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct Serving {
    images: Arc<HeldImages>,
    table: Arc<dyn ListenerTable>,
    lost: Shutdown,
    stop: Shutdown,
    watch: Duration,
    /// Signalled after `lost` is cancelled, so a test can verify second.
    #[cfg(test)]
    announce_loss: Option<std::sync::mpsc::Sender<()>>,
}

type Bound = std::sync::mpsc::SyncSender<Result<(u16, Arc<HeldPort>), EgressRefusal>>;

impl Serving {
    fn run(self, port: u16, bound: &Bound) {
        let _lost = LostOnExit(self.lost.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(4)
            .build();
        match runtime {
            Ok(runtime) => runtime.block_on(self.serve(port, bound)),
            Err(_) => {
                let _ = bound.send(Err(EgressRefusal::HostPortUnheld));
            }
        }
        // `_lost` marks the registry lost however the thread ends.
    }

    async fn serve(self, port: u16, bound: &Bound) {
        let Ok(listener) = exclusive_listener(port) else {
            let _ = bound.send(Err(EgressRefusal::HostPortForeign));
            return;
        };
        let held = listener
            .local_addr()
            .and_then(|local| held_port(&listener).map(|held| (local, held)));
        let Ok((local, held)) = held else {
            let _ = bound.send(Err(EgressRefusal::HostPortUnheld));
            return;
        };
        // Classify before publishing and before the watchdog. Its first tick
        // completes immediately and cancels `lost` on any refusal, so a later
        // verify would report `HostPortLost` instead of this typed error.
        // Failure leaves the accept loop unentered; the listener drops with
        // this stack frame and the caller joins the thread.
        if let Err(refusal) = observed_owner(self.table.as_ref(), local.port()) {
            let _ = bound.send(Err(refusal));
            return;
        }
        if bound.send(Ok((local.port(), held))).is_err() {
            return;
        }
        let authorities = Arc::new(http::Authorities::new(local.port()));
        let mut watch = tokio::time::interval(self.watch);
        watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut unreadable = 0;
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = self.stop.cancelled() => break,
                _ = watch.tick() => {
                    if let Ok(rows) = self.table.listeners() {
                        unreadable = 0;
                        if exclusive_owner(&rows, local.port(), std::process::id()).is_err() {
                            break;
                        }
                    } else {
                        unreadable += 1;
                        if unreadable >= TABLE_RETRIES {
                            break;
                        }
                    }
                },
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        if peer.ip().is_loopback() && tasks.len() < http::CONNECTIONS {
                            tasks.spawn(http::connection(
                                stream,
                                self.images.clone(),
                                authorities.clone(),
                            ));
                        }
                    }
                    Err(error) if transient(&error) => {}
                    Err(_) => break,
                },
            }
        }
        // Mark the loss first, so no check or lease can pass, then end every
        // open connection.
        self.lost.cancel();
        #[cfg(test)]
        if let Some(announce) = &self.announce_loss {
            let _ = announce.send(());
        }
        tasks.shutdown().await;
        // Refusing state: the socket stays bound and every connection is
        // closed unread until the registry is dropped. Leases keep it bound
        // beyond that.
        loop {
            tokio::select! {
                biased;
                () = self.stop.cancelled() => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => drop(stream),
                    Err(error) if transient(&error) => {}
                    Err(_) => break,
                },
            }
        }
    }
}

/// A duplicate handle of the bound listening socket.
fn held_port(listener: &tokio::net::TcpListener) -> io::Result<Arc<HeldPort>> {
    #[cfg(windows)]
    let socket = {
        use std::os::windows::io::AsSocket;
        std::net::TcpListener::from(listener.as_socket().try_clone_to_owned()?)
    };
    #[cfg(unix)]
    let socket = {
        use std::os::fd::AsFd;
        std::net::TcpListener::from(listener.as_fd().try_clone_to_owned()?)
    };
    Ok(Arc::new(HeldPort { _socket: socket }))
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

/// On Windows, `SO_EXCLUSIVEADDRUSE` reserves `127.0.0.1:<port>`
/// for arxd. A later wildcard bind can cover other interfaces on the same
/// port. The listener-table check classifies that listener as foreign.
fn exclusive_listener(port: u16) -> io::Result<tokio::net::TcpListener> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    #[cfg(windows)]
    crate::win32::socket_option(
        &socket,
        windows_sys::Win32::Networking::WinSock::SO_EXCLUSIVEADDRUSE,
        1,
    )?;
    socket.bind((Ipv4Addr::LOCALHOST, port).into())?;
    socket.listen(64)
}
