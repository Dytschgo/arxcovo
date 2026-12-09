//! Read-only IPv4 route measurement, independent of the dossier and QEMU.
//! QEMU's reviewed backend also checks the route at the socket boundary.

#[cfg(test)]
use super::projection;
use super::{
    Arc, Hash, NativeRefusal, PublicEgressPolicy, RouteObservation, Serialize, Shutdown, digest,
};
use crate::vm::public_egress::{
    EgressMode, FROZEN_DENY, Ipv4Cidr,
    qualification::{OpenTopology, denies_host_address},
};
use std::{
    collections::BTreeSet,
    ffi::c_void,
    mem::offset_of,
    net::Ipv4Addr,
    ptr::{NonNull, null_mut},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WIN32_ERROR},
    NetworkManagement::{
        IpHelper::{
            CancelMibChangeNotify2, ConvertInterfaceIndexToLuid, FreeMibTable, GetBestRoute,
            GetBestRoute2, GetIfTable2, GetIpForwardTable2, GetIpInterfaceTable,
            GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2,
            MIB_IPFORWARD_TABLE2, MIB_IPFORWARDROW, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE,
            MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
            NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_INET, IpDadStatePreferred, SOCKADDR_INET},
};

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;
const MAX_TABLE_ROWS: usize = 4096;
const MAX_TARGETS: usize = 32;
const OPEN_TOPOLOGY: &str = "arx-docker-ipv4-topology-v3";

type Interface = (u32, u64);

struct WatchContext {
    policy: PublicEgressPolicy,
    open: Option<OpenTopology>,
    changed: AtomicBool,
    retired: Shutdown,
    interfaces: OnceLock<BTreeSet<Interface>>,
}

impl WatchContext {
    fn retire(&self) {
        self.changed.store(true, Ordering::Release);
        self.retired.cancel();
    }

    fn on_uplink(&self, interface: Interface) -> bool {
        let uplink = self.policy.uplink();
        interface.0 == uplink.interface_index || interface.1 == uplink.interface_luid
    }

    /// Safe notification handler. A missing row cannot prove irrelevance, so
    /// it retires the watch like any relevant change.
    fn notify<R: WatchedRow>(&self, row: Option<&R>) {
        if row.is_none_or(|row| row.relevant(self)) {
            self.retire();
        }
    }
}

type ChangeCallback<R> = unsafe extern "system" fn(*const c_void, *const R, MIB_NOTIFICATION_TYPE);
type RegisterChange<R> = unsafe extern "system" fn(
    ADDRESS_FAMILY,
    Option<ChangeCallback<R>>,
    *const c_void,
    bool,
    *mut HANDLE,
) -> WIN32_ERROR;

/// A MIB row type delivered by one IP Helper change notification.
///
/// # Safety
///
/// `REGISTER` must be the `Notify*Change` registration whose callback
/// receives rows of `Self` and the caller context passed at registration.
unsafe trait WatchedRow: Sized {
    const REGISTER: RegisterChange<Self>;

    fn relevant(&self, context: &WatchContext) -> bool;
}

// SAFETY: NotifyRouteChange2 delivers MIB_IPFORWARD_ROW2 rows.
unsafe impl WatchedRow for MIB_IPFORWARD_ROW2 {
    const REGISTER: RegisterChange<Self> = NotifyRouteChange2;

    fn relevant(&self, context: &WatchContext) -> bool {
        route_relevant(&context.policy, self).unwrap_or(true)
    }
}

// SAFETY: NotifyUnicastIpAddressChange delivers MIB_UNICASTIPADDRESS_ROW rows.
unsafe impl WatchedRow for MIB_UNICASTIPADDRESS_ROW {
    const REGISTER: RegisterChange<Self> = NotifyUnicastIpAddressChange;

    fn relevant(&self, context: &WatchContext) -> bool {
        address_relevant(&context.policy, self).unwrap_or(true)
    }
}

// SAFETY: NotifyIpInterfaceChange delivers MIB_IPINTERFACE_ROW rows.
unsafe impl WatchedRow for MIB_IPINTERFACE_ROW {
    const REGISTER: RegisterChange<Self> = NotifyIpInterfaceChange;

    fn relevant(&self, context: &WatchContext) -> bool {
        let key = (self.InterfaceIndex, luid_value(self.InterfaceLuid));
        context.policy.mode() == EgressMode::Open
            || context.on_uplink(key)
            || context
                .interfaces
                .get()
                .is_none_or(|set| set.contains(&key))
    }
}

/// The only callback handed to Windows. It dereferences the raw pointers once
/// and forwards to the safe `WatchContext::notify` handler.
unsafe extern "system" fn changed<R: WatchedRow>(
    context: *const c_void,
    row: *const R,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: Registration passes the live WatchContext Arc pointer, which the
    // Notification keeps alive until deregistration. Windows owns any non-null
    // row for the duration of the callback.
    let (context, row) = unsafe { (&*context.cast::<WatchContext>(), row.as_ref()) };
    context.notify(row);
}

struct Notification {
    handle: usize,
    context: Arc<WatchContext>,
}

impl Notification {
    fn arm<R: WatchedRow>(context: &Arc<WatchContext>) -> Result<Self, NativeRefusal> {
        let mut handle = null_mut();
        // SAFETY: The caller's Arc keeps the context alive during registration
        // and the returned Notification retains it until deregistration. The
        // callback is monomorphized for the row type this registration delivers.
        let status = unsafe {
            R::REGISTER(
                AF_INET,
                Some(changed::<R>),
                Arc::as_ptr(context).cast(),
                false,
                &raw mut handle,
            )
        };
        if status != 0 || handle.is_null() {
            return Err(NETWORK);
        }
        Ok(Self {
            handle: handle as usize,
            context: context.clone(),
        })
    }
}

impl Drop for Notification {
    fn drop(&mut self) {
        // The registration's Arc keeps its callback context live until
        // deregistration. Retain that reference if cancellation fails.
        if unsafe { CancelMibChangeNotify2(self.handle as HANDLE) } != 0 {
            std::mem::forget(self.context.clone());
        }
    }
}

pub(in crate::vm::windows::qualification) struct RouteWatch {
    _notifications: [Notification; 3],
    context: Arc<WatchContext>,
}

impl RouteWatch {
    pub(in crate::vm::windows::qualification) fn arm(
        policy: &PublicEgressPolicy,
        open: Option<OpenTopology>,
    ) -> Result<Self, NativeRefusal> {
        if (policy.mode() == EgressMode::Open) != open.is_some()
            || open.as_ref().is_some_and(|open| !open.verifies(policy))
        {
            return Err(NETWORK);
        }
        let context = Arc::new(WatchContext {
            policy: policy.clone(),
            open,
            changed: AtomicBool::new(false),
            retired: Shutdown::default(),
            interfaces: OnceLock::new(),
        });
        // Context belongs to the returned registrations and remains alive
        // during registration. The callbacks only mark it invalid.
        let route = Notification::arm::<MIB_IPFORWARD_ROW2>(&context)?;
        let address = Notification::arm::<MIB_UNICASTIPADDRESS_ROW>(&context)?;
        let interface = Notification::arm::<MIB_IPINTERFACE_ROW>(&context)?;
        Ok(Self {
            _notifications: [route, address, interface],
            context,
        })
    }

    pub(in crate::vm::windows::qualification) fn require_current(
        &self,
    ) -> Result<(), NativeRefusal> {
        (!self.context.changed.load(Ordering::Acquire))
            .then_some(())
            .ok_or(NETWORK)
    }

    pub(in crate::vm::windows::qualification) fn retire(&self) {
        self.context.retire();
    }

    pub(in crate::vm::windows::qualification) fn retirement(&self) -> Shutdown {
        self.context.retired.clone()
    }

    pub(super) fn require_baseline(
        &self,
        policy: &PublicEgressPolicy,
        public_targets: &[Ipv4Addr],
        expected: Hash,
    ) -> Result<(), NativeRefusal> {
        let (_, observed) = self.observe(policy, public_targets)?;
        if observed != expected {
            self.retire();
        }
        self.require_current()
    }

    pub(in crate::vm::windows::qualification) fn observe(
        &self,
        policy: &PublicEgressPolicy,
        public_targets: &[Ipv4Addr],
    ) -> Result<(RouteObservation, Hash), NativeRefusal> {
        self.sample(policy, public_targets, |bytes| digest(&bytes))
    }

    pub(super) fn sample<T>(
        &self,
        policy: &PublicEgressPolicy,
        public_targets: &[Ipv4Addr],
        project: impl FnOnce(Vec<u8>) -> T,
    ) -> Result<(RouteObservation, T), NativeRefusal> {
        let observed = sample_while_current(&self.context.changed, || {
            if policy != &self.context.policy {
                return Err(NETWORK);
            }
            let (route, bytes, interfaces) =
                topology(policy, public_targets, self.context.open.as_ref())?;
            if self.context.interfaces.get_or_init(|| interfaces.clone()) != &interfaces {
                return Err(NETWORK);
            }
            Ok((route, project(bytes)))
        });
        if observed.is_err() {
            self.context.retire();
        }
        observed
    }
}

fn sample_while_current<T>(
    changed: &AtomicBool,
    sample: impl FnOnce() -> Result<T, NativeRefusal>,
) -> Result<T, NativeRefusal> {
    if changed.load(Ordering::Acquire) {
        return Err(NETWORK);
    }
    let observed = sample();
    if observed.is_err() {
        // Cache even a transient read refusal as terminal for this watch.
        // A later successful sample cannot prove continuity across the gap.
        changed.store(true, Ordering::Release);
    }
    if changed.load(Ordering::Acquire) {
        return Err(NETWORK);
    }
    observed
}

/// How an IP Helper table loader is called: per address family or for all.
enum Loader<T> {
    Family(unsafe extern "system" fn(ADDRESS_FAMILY, *mut *mut T) -> WIN32_ERROR),
    All(unsafe extern "system" fn(*mut *mut T) -> WIN32_ERROR),
}

/// A variable-length IP Helper MIB table freed by `FreeMibTable`.
///
/// # Safety
///
/// `LOADER` must be the IP Helper function that allocates `Self`. A table it
/// returns must hold an initialized `u32` count at `COUNT_OFFSET` followed by
/// that many initialized `Row` entries starting at `ROWS_OFFSET`.
unsafe trait MibTable: Sized {
    type Row;
    const COUNT_OFFSET: usize;
    const ROWS_OFFSET: usize;
    const LOADER: Loader<Self>;
}

macro_rules! mib_table {
    ($($table:ident => $row:ident, $loader:expr;)+) => {$(
        // SAFETY: windows-sys generates the table layout from the Win32
        // metadata, and the loader is the API documented to allocate it.
        unsafe impl MibTable for $table {
            type Row = $row;
            const COUNT_OFFSET: usize = offset_of!($table, NumEntries);
            const ROWS_OFFSET: usize = offset_of!($table, Table);
            const LOADER: Loader<Self> = $loader;
        }
        const _: () = assert!(
            <$table as MibTable>::COUNT_OFFSET % align_of::<u32>() == 0
                && <$table as MibTable>::ROWS_OFFSET % align_of::<$row>() == 0
                && align_of::<$table>() >= align_of::<$row>()
        );
    )+};
}

mib_table! {
    MIB_UNICASTIPADDRESS_TABLE => MIB_UNICASTIPADDRESS_ROW, Loader::Family(GetUnicastIpAddressTable);
    MIB_IPFORWARD_TABLE2 => MIB_IPFORWARD_ROW2, Loader::Family(GetIpForwardTable2);
    MIB_IPINTERFACE_TABLE => MIB_IPINTERFACE_ROW, Loader::Family(GetIpInterfaceTable);
    MIB_IF_TABLE2 => MIB_IF_ROW2, Loader::All(GetIfTable2);
}

/// Invariant: points to a `T` table whose advertised count, if in range, is
/// covered by initialized rows. Production tables come only from `read`.
struct Table<T: MibTable>(NonNull<T>);

impl<T: MibTable> Table<T> {
    fn read() -> Result<Self, NativeRefusal> {
        let mut table = null_mut();
        let out = &raw mut table;
        // SAFETY: `out` points to live storage. MibTable binds T to its loader,
        // which on success transfers ownership of the table to this owner.
        let status = match T::LOADER {
            Loader::Family(load) => unsafe { load(AF_INET, out) },
            Loader::All(load) => unsafe { load(out) },
        };
        if status != 0 {
            return Err(NETWORK);
        }
        NonNull::new(table).map(Self).ok_or(NETWORK)
    }

    fn rows(&self) -> Result<&[T::Row], NativeRefusal> {
        let base = self.0.as_ptr();
        // The offsets are aligned for any aligned table (checked at compile
        // time), so an aligned base makes every read below aligned.
        if !base.is_aligned() {
            return Err(NETWORK);
        }
        // SAFETY: MibTable locates the initialized count and, for an accepted
        // count, that many initialized rows in this immutable allocation, which
        // the borrow of `self` keeps live. Use the allocation's raw pointer: the
        // generated struct declares only one row. 4096 rows fit in isize.
        unsafe {
            let len = base.byte_add(T::COUNT_OFFSET).cast::<u32>().read() as usize;
            if !(1..=MAX_TABLE_ROWS).contains(&len) {
                return Err(NETWORK);
            }
            let first = base.byte_add(T::ROWS_OFFSET).cast::<T::Row>();
            Ok(std::slice::from_raw_parts(first, len))
        }
    }
}

impl<T: MibTable> Drop for Table<T> {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

fn ipv4(addr: SOCKADDR_INET) -> Result<Ipv4Addr, NativeRefusal> {
    // The tag selects the union member, and s_addr is in network byte order.
    if unsafe { addr.si_family } != AF_INET {
        return Err(NETWORK);
    }
    Ok(unsafe { addr.Ipv4.sin_addr.S_un.S_addr }
        .to_ne_bytes()
        .into())
}

pub(in crate::vm::windows::qualification) fn best_route(
    source: Ipv4Addr,
    target: Ipv4Addr,
) -> Result<RouteObservation, NativeRefusal> {
    best_route_with_host_prefix(source, target).map(|(route, _)| route)
}

/// Also reports whether Windows selected the exact /32 for this target.
pub(in crate::vm::windows::qualification) fn best_route_with_host_prefix(
    source: Ipv4Addr,
    target: Ipv4Addr,
) -> Result<(RouteObservation, bool), NativeRefusal> {
    let mut route = MIB_IPFORWARDROW::default();
    let mut luid = NET_LUID_LH::default();
    // Both outputs point to initialized storage. Match the address byte
    // order used by the separately reviewed QEMU/libslirp backend.
    if unsafe {
        GetBestRoute(
            u32::from_ne_bytes(target.octets()),
            u32::from_ne_bytes(source.octets()),
            &raw mut route,
        ) != 0
            || ConvertInterfaceIndexToLuid(route.dwForwardIfIndex, &raw mut luid) != 0
    } {
        return Err(NETWORK);
    }
    let observation = RouteObservation {
        interface_index: route.dwForwardIfIndex,
        interface_luid: luid_value(luid),
        source,
        gateway: route.dwForwardNextHop.to_ne_bytes().into(),
        default_route: route.dwForwardDest == 0 && route.dwForwardMask == 0,
    };
    let host_prefix =
        route.dwForwardMask == u32::MAX && route.dwForwardDest.to_ne_bytes() == target.octets();
    Ok((observation, host_prefix))
}

fn sockaddr_ipv4(address: Ipv4Addr) -> SOCKADDR_INET {
    let mut addr = SOCKADDR_INET::default();
    addr.Ipv4.sin_family = AF_INET;
    addr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
    addr
}

fn luid_value(luid: NET_LUID_LH) -> u64 {
    // SAFETY: Both Value and the Info bitfield span one u64 without padding,
    // so either initialized union field supplies all bits of a valid u64.
    unsafe { luid.Value }
}

/// Non-blocking IP Helper route and source lookup (`GetBestRoute2`) with zero
/// Winsock socket creation or network I/O. Also reports whether Windows
/// selected the exact `/32` host route for `target`.
pub(in crate::vm::windows::qualification) fn best_route2_with_host_prefix(
    source: Option<Ipv4Addr>,
    target: Ipv4Addr,
) -> Result<(RouteObservation, bool), NativeRefusal> {
    let source_addr = source.map(sockaddr_ipv4);
    let source_ptr = source_addr
        .as_ref()
        .map_or(std::ptr::null(), std::ptr::from_ref);
    let destination = sockaddr_ipv4(target);
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut best_source = SOCKADDR_INET::default();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: `destination`, `route`, `best_source`, and `luid` point to
    // initialized stack storage; `source_ptr` is null or points to live
    // `source_addr`. Both IP Helper APIs write only into the provided out
    // pointers before returning.
    if unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            source_ptr,
            &raw const destination,
            0,
            &raw mut route,
            &raw mut best_source,
        ) != 0
            || ConvertInterfaceIndexToLuid(route.InterfaceIndex, &raw mut luid) != 0
    } {
        return Err(NETWORK);
    }
    let converted_luid = luid_value(luid);
    parse_best_route2(source, target, &route, best_source, converted_luid)
}

fn parse_best_route2(
    expected_source: Option<Ipv4Addr>,
    target: Ipv4Addr,
    route: &MIB_IPFORWARD_ROW2,
    best_source: SOCKADDR_INET,
    converted_luid: u64,
) -> Result<(RouteObservation, bool), NativeRefusal> {
    let selected_source = ipv4(best_source)?;
    let prefix = ipv4(route.DestinationPrefix.Prefix)?;
    let gateway = ipv4(route.NextHop)?;
    let interface_luid = luid_value(route.InterfaceLuid);
    if route.InterfaceIndex == 0
        || interface_luid == 0
        || interface_luid != converted_luid
        || selected_source.is_unspecified()
        || expected_source.is_some_and(|expected| expected != selected_source)
    {
        return Err(NETWORK);
    }
    let observation = RouteObservation {
        interface_index: route.InterfaceIndex,
        interface_luid,
        source: selected_source,
        gateway,
        default_route: prefix.is_unspecified() && route.DestinationPrefix.PrefixLength == 0,
    };
    let host_prefix = route.DestinationPrefix.PrefixLength == 32 && prefix == target;
    Ok((observation, host_prefix))
}

fn covers_prefix(
    address: Ipv4Addr,
    prefix: u8,
    includes: impl FnOnce(Ipv4Addr, Ipv4Addr) -> bool,
) -> bool {
    if !(1..=32).contains(&prefix) {
        return false;
    }
    let host_mask = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
    let address = u32::from(address);
    includes((address & !host_mask).into(), (address | host_mask).into())
}

fn deny_covers_prefix(policy: &PublicEgressPolicy, address: Ipv4Addr, prefix: u8) -> bool {
    covers_prefix(address, prefix, |first, last| {
        FROZEN_DENY
            .iter()
            .chain(policy.deny())
            .any(|denied| denied.contains(first) && denied.contains(last))
    })
}

fn unrelated_prefix(policy: &PublicEgressPolicy, address: Ipv4Addr, prefix: u8) -> bool {
    covers_prefix(address, prefix, |first, last| {
        FROZEN_DENY
            .iter()
            .any(|denied| denied.contains(first) && denied.contains(last))
            && !policy
                .deny()
                .iter()
                .any(|site| site.contains(first) || (first..=last).contains(&site.network()))
    })
}

fn address_relevant(
    policy: &PublicEgressPolicy,
    row: &MIB_UNICASTIPADDRESS_ROW,
) -> Result<bool, NativeRefusal> {
    let uplink = policy.uplink();
    let ip = ipv4(row.Address)?;
    Ok(row.InterfaceIndex == uplink.interface_index
        || luid_value(row.InterfaceLuid) == uplink.interface_luid
        || policy.mode() == EgressMode::Open
        || !unrelated_prefix(policy, ip, row.OnLinkPrefixLength))
}

fn route_relevant(
    policy: &PublicEgressPolicy,
    row: &MIB_IPFORWARD_ROW2,
) -> Result<bool, NativeRefusal> {
    let uplink = policy.uplink();
    let ip = ipv4(row.DestinationPrefix.Prefix)?;
    let gateway = ipv4(row.NextHop)?;
    // Always include defaults (prefix 0), uplink changes and public-numbered
    // routes, even on secondary adapters. Only immutable denies can make a
    // non-uplink private route irrelevant to the public egress policy.
    Ok(row.InterfaceIndex == uplink.interface_index
        || luid_value(row.InterfaceLuid) == uplink.interface_luid
        || policy.mode() == EgressMode::Open
        || !unrelated_prefix(policy, ip, row.DestinationPrefix.PrefixLength)
        || (!gateway.is_unspecified() && !unrelated_prefix(policy, gateway, 32)))
}

type AddressProjection = Vec<(u32, u64, Ipv4Addr, u8, i32, bool)>;
type RouteProjection = Vec<(u32, u64, Ipv4Addr, u8, Ipv4Addr, u32, bool)>;

fn project_addresses_and_routes(
    policy: &PublicEgressPolicy,
    open: Option<&OpenTopology>,
    addresses: &[MIB_UNICASTIPADDRESS_ROW],
    routes: &[MIB_IPFORWARD_ROW2],
) -> Result<(BTreeSet<Interface>, AddressProjection, RouteProjection), NativeRefusal> {
    let uplink = policy.uplink();
    let mut relevant = BTreeSet::new();
    let mut address_projection = Vec::with_capacity(addresses.len());
    for row in addresses {
        if !address_relevant(policy, row)? {
            continue;
        }
        let luid = luid_value(row.InterfaceLuid);
        relevant.insert((row.InterfaceIndex, luid));
        let ip = ipv4(row.Address)?;
        if !address_is_fenced(policy, ip, row.OnLinkPrefixLength) {
            return Err(NETWORK);
        }
        address_projection.push((
            row.InterfaceIndex,
            luid,
            ip,
            row.OnLinkPrefixLength,
            row.DadState,
            row.SkipAsSource,
        ));
    }
    if !address_projection
        .iter()
        .any(|&(index, luid, ip, _, state, skip)| {
            (index, luid, ip) == (uplink.interface_index, uplink.interface_luid, uplink.source)
                && state == IpDadStatePreferred
                && !skip
        })
    {
        return Err(NETWORK);
    }
    let mut route_projection = Vec::with_capacity(routes.len());
    for row in routes {
        if !route_relevant(policy, row)? {
            continue;
        }
        let interface = (row.InterfaceIndex, luid_value(row.InterfaceLuid));
        relevant.insert(interface);
        let address = ipv4(row.DestinationPrefix.Prefix)?;
        let prefix = row.DestinationPrefix.PrefixLength;
        let next_hop = ipv4(row.NextHop)?;
        verify_route_row(policy, open, interface, address, prefix, next_hop)?;
        route_projection.push((
            interface.0,
            interface.1,
            address,
            prefix,
            next_hop,
            row.Metric,
            row.Loopback,
        ));
    }
    Ok((relevant, address_projection, route_projection))
}

fn topology(
    policy: &PublicEgressPolicy,
    public_targets: &[Ipv4Addr],
    open: Option<&OpenTopology>,
) -> Result<(RouteObservation, Vec<u8>, BTreeSet<Interface>), NativeRefusal> {
    if public_targets.is_empty()
        || public_targets.len() > MAX_TARGETS
        || public_targets.iter().any(|&ip| policy.denies(ip))
    {
        return Err(NETWORK);
    }
    let uplink = policy.uplink();
    let route = best_route(uplink.source, Ipv4Addr::UNSPECIFIED)?;
    policy.verify_route(Some(&route))?;
    if let Some(open) = open {
        let default = best_route(Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)?;
        verify_open_routes(policy, open, default, public_targets, |target| {
            best_route(Ipv4Addr::UNSPECIFIED, target)
        })?;
    } else {
        for &target in public_targets {
            policy.verify_route(Some(&best_route(uplink.source, target)?))?;
        }
    }

    // The owners stay live while the row slices are borrowed.
    let addresses = Table::<MIB_UNICASTIPADDRESS_TABLE>::read()?;
    let routes = Table::<MIB_IPFORWARD_TABLE2>::read()?;
    let interfaces = Table::<MIB_IPINTERFACE_TABLE>::read()?;
    let links = Table::<MIB_IF_TABLE2>::read()?;
    let (addresses, routes, interfaces, links) = (
        addresses.rows()?,
        routes.rows()?,
        interfaces.rows()?,
        links.rows()?,
    );
    let (relevant, mut address_projection, mut route_projection) =
        project_addresses_and_routes(policy, open, addresses, routes)?;
    let mut interface_projection: Vec<_> = interfaces
        .iter()
        .filter(|row| relevant.contains(&(row.InterfaceIndex, luid_value(row.InterfaceLuid))))
        .map(|row| {
            (
                row.InterfaceIndex,
                luid_value(row.InterfaceLuid),
                row.Metric,
                row.Connected,
                row.WeakHostSend,
                row.WeakHostReceive,
                row.DisableDefaultRoutes,
            )
        })
        .collect();
    let mut link_projection: Vec<_> = links
        .iter()
        .filter(|row| relevant.contains(&(row.InterfaceIndex, luid_value(row.InterfaceLuid))))
        .map(|row| {
            (
                row.InterfaceIndex,
                luid_value(row.InterfaceLuid),
                row.OperStatus,
                row.AdminStatus,
                row.MediaConnectState,
            )
        })
        .collect();
    if !link_projection.iter().any(|&(index, luid, status, _, _)| {
        (index, luid) == (uplink.interface_index, uplink.interface_luid) && status == IfOperStatusUp
    }) {
        return Err(NETWORK);
    }

    // Avoid volatile lifetimes/counters and machine labels. The enrollment
    // pins this projection separately from the reviewed site deny inventory.
    address_projection.sort_unstable();
    route_projection.sort_unstable();
    interface_projection.sort_unstable();
    link_projection.sort_unstable();
    let rows = (
        address_projection,
        route_projection,
        interface_projection,
        link_projection,
    );
    Ok((route, topology_bytes(rows, open)?, relevant))
}

fn topology_bytes(
    rows: impl Serialize,
    open: Option<&OpenTopology>,
) -> Result<Vec<u8>, NativeRefusal> {
    match open {
        Some(open) => serde_json::to_vec(&(OPEN_TOPOLOGY, (rows, open))),
        None => serde_json::to_vec(&("arx-docker-ipv4-topology-v2", rows)),
    }
    .map_err(|_| NETWORK)
}

/// Read the interface addresses from the topology pin checked against live readback.
pub(super) fn enrolled_host_addresses(
    bytes: &[u8],
    policy: &PublicEgressPolicy,
) -> Result<Vec<Ipv4Addr>, NativeRefusal> {
    use serde::de::IgnoredAny;
    type Address = (
        IgnoredAny,
        IgnoredAny,
        Ipv4Addr,
        IgnoredAny,
        IgnoredAny,
        IgnoredAny,
    );
    type Projections = (Vec<Address>, IgnoredAny, IgnoredAny, IgnoredAny);
    let (domain, ((addresses, _, _, _), _)): (&str, (Projections, IgnoredAny)) =
        serde_json::from_slice(bytes).map_err(|_| NETWORK)?;
    if domain != OPEN_TOPOLOGY || addresses.len() > MAX_TABLE_ROWS {
        return Err(NETWORK);
    }
    Ok(addresses
        .into_iter()
        .map(|address| address.2)
        .filter(|&ip| {
            !policy
                .mode()
                .frozen_deny()
                .iter()
                .any(|deny| deny.contains(ip))
        })
        .collect())
}

fn address_is_fenced(policy: &PublicEgressPolicy, ip: Ipv4Addr, prefix: u8) -> bool {
    match policy.mode() {
        EgressMode::PublicOnly => deny_covers_prefix(policy, ip, prefix),
        EgressMode::Open => {
            policy
                .mode()
                .frozen_deny()
                .iter()
                .any(|deny| deny.contains(ip))
                || denies_host_address(policy, ip)
        }
    }
}

fn verify_route_row(
    policy: &PublicEgressPolicy,
    open: Option<&OpenTopology>,
    interface: Interface,
    address: Ipv4Addr,
    prefix: u8,
    next_hop: Ipv4Addr,
) -> Result<(), NativeRefusal> {
    let valid = if prefix == 0 {
        address.is_unspecified()
            && (open.is_some() || next_hop.is_unspecified() || policy.denies(next_hop))
    } else if let Some(open) = open {
        let network = format!("{address}/{prefix}");
        Ipv4Cidr::parse(&network).ok_or(NETWORK)?;
        let uplink = policy.uplink();
        // On-link broadcast is fenced by the backend's interface prefixes.
        // Off-uplink traffic is fenced by the unconstrained best-route lookup.
        interface != (uplink.interface_index, uplink.interface_luid)
            || next_hop.is_unspecified()
            || prefix > 30
            || open
                .downstream_lans
                .iter()
                .any(|probe| probe.subnet == network)
    } else {
        deny_covers_prefix(policy, address, prefix)
            && (next_hop.is_unspecified() || policy.denies(next_hop))
    };
    valid.then_some(()).ok_or(NETWORK)
}

fn verify_open_routes(
    policy: &PublicEgressPolicy,
    open: &OpenTopology,
    default: RouteObservation,
    public_targets: &[Ipv4Addr],
    mut best: impl FnMut(Ipv4Addr) -> Result<RouteObservation, NativeRefusal>,
) -> Result<(), NativeRefusal> {
    let uplink = policy.uplink();
    let on_uplink = |route: RouteObservation| {
        (route.interface_index, route.interface_luid)
            == (uplink.interface_index, uplink.interface_luid)
    };
    if !on_uplink(default) || !default.default_route || default.gateway != uplink.gateway {
        return Err(NETWORK);
    }
    for &target in public_targets {
        if !on_uplink(best(target)?) {
            return Err(NETWORK);
        }
    }
    for target in [open.vpn_target, open.management_target] {
        if on_uplink(best(target)?) {
            return Err(NETWORK);
        }
    }
    for probe in &open.downstream_lans {
        let route = best(*probe.target.ip())?;
        if !on_uplink(route) || route.gateway.is_unspecified() {
            return Err(NETWORK);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::ManuallyDrop;

    /// A route table with two rows, where Windows' struct declares only one.
    #[repr(C)]
    struct RouteFixture {
        count: u32,
        rows: [MIB_IPFORWARD_ROW2; 2],
    }

    impl RouteFixture {
        fn new(count: u32) -> Self {
            Self {
                count,
                rows: [7, 19].map(|index| MIB_IPFORWARD_ROW2 {
                    InterfaceIndex: index,
                    ..MIB_IPFORWARD_ROW2::default()
                }),
            }
        }
    }

    /// Borrow a stack fixture as a table without ever passing it to `FreeMibTable`.
    ///
    /// # Safety
    ///
    /// `base` must outlive the table and be misaligned or point to a `T` count
    /// whose in-range value is covered by initialized rows.
    unsafe fn borrowed<T: MibTable>(base: NonNull<T>) -> ManuallyDrop<Table<T>> {
        ManuallyDrop::new(Table(base))
    }

    #[test]
    fn mib_table_layouts_bind_each_table_to_its_rows() {
        assert_eq!(
            <MIB_IPFORWARD_TABLE2 as MibTable>::COUNT_OFFSET,
            offset_of!(RouteFixture, count)
        );
        assert_eq!(
            <MIB_IPFORWARD_TABLE2 as MibTable>::ROWS_OFFSET,
            offset_of!(RouteFixture, rows)
        );
        assert!(matches!(
            <MIB_UNICASTIPADDRESS_TABLE as MibTable>::LOADER,
            Loader::Family(_)
        ));
        assert!(matches!(
            <MIB_IPFORWARD_TABLE2 as MibTable>::LOADER,
            Loader::Family(_)
        ));
        assert!(matches!(
            <MIB_IPINTERFACE_TABLE as MibTable>::LOADER,
            Loader::Family(_)
        ));
        assert!(matches!(
            <MIB_IF_TABLE2 as MibTable>::LOADER,
            Loader::All(_)
        ));
    }

    #[test]
    fn mib_rows_include_entries_past_the_windows_placeholder() {
        let fixture = RouteFixture::new(2);
        // SAFETY: The fixture has MIB_IPFORWARD_TABLE2's header layout and
        // covers both advertised rows; it outlives the borrowed table.
        let table = unsafe { borrowed(NonNull::from(&fixture).cast::<MIB_IPFORWARD_TABLE2>()) };
        let rows = table.rows().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].InterfaceIndex, 7);
        assert_eq!(rows[1].InterfaceIndex, 19);
    }

    #[test]
    fn mib_rows_reject_empty_over_limit_and_misaligned_tables() {
        let empty = RouteFixture::new(0);
        let over = RouteFixture::new(u32::try_from(MAX_TABLE_ROWS).unwrap() + 1);
        let misaligned = NonNull::new(NonNull::from(&empty).cast::<u8>().as_ptr().wrapping_add(1))
            .unwrap()
            .cast();
        for base in [
            NonNull::from(&empty).cast(),
            NonNull::from(&over).cast(),
            misaligned,
        ] {
            // SAFETY: Each base is misaligned or has an initialized count that
            // is rejected before any row is read; the fixtures outlive it.
            let table = unsafe { borrowed::<MIB_IPFORWARD_TABLE2>(base) };
            assert_eq!(table.rows().err(), Some(NETWORK));
        }
    }

    #[test]
    fn mib_tables_load_live_rows_read_only() {
        let addresses = Table::<MIB_UNICASTIPADDRESS_TABLE>::read().unwrap();
        let addresses = addresses.rows().unwrap();
        assert!(
            addresses
                .iter()
                .any(|row| ipv4(row.Address) == Ok(Ipv4Addr::LOCALHOST))
        );
        let routes = Table::<MIB_IPFORWARD_TABLE2>::read().unwrap();
        assert!(
            routes
                .rows()
                .unwrap()
                .iter()
                .all(|row| ipv4(row.DestinationPrefix.Prefix).is_ok())
        );
        let interfaces = Table::<MIB_IPINTERFACE_TABLE>::read().unwrap();
        assert!(
            interfaces
                .rows()
                .unwrap()
                .iter()
                .all(|row| row.Family == AF_INET)
        );
        let links = Table::<MIB_IF_TABLE2>::read().unwrap();
        assert!(!links.rows().unwrap().is_empty());
    }

    fn policy() -> PublicEgressPolicy {
        let body = "version=1\ninterface_index=7\ninterface_luid=8\nsource=10.8.0.4\ngateway=10.8.0.1\ndeny=11.0.0.4/32\ndeny=192.168.2.0/24\n";
        let bytes = format!(
            "{body}fingerprint={}\n",
            hex::encode(digest(body.as_bytes()))
        );
        PublicEgressPolicy::parse(bytes.as_bytes()).unwrap()
    }

    fn open_fixture() -> (PublicEgressPolicy, OpenTopology) {
        let body = "version=2\nmode=open\ninterface_index=7\ninterface_luid=8\nsource=10.8.0.4\ngateway=10.8.0.1\ndeny=10.8.0.4/32\ndeny=172.20.3.255/32\n";
        let policy = PublicEgressPolicy::parse(
            format!(
                "{body}fingerprint={}\n",
                hex::encode(digest(body.as_bytes()))
            )
            .as_bytes(),
        )
        .unwrap();
        let open: OpenTopology = serde_json::from_value(serde_json::json!({
            "downstream_lans":[{"subnet":"172.20.3.0/24","target":"172.20.3.255:40807"}],
            "vpn_target":"10.10.5.9", "management_target":"192.168.50.9"
        }))
        .unwrap();
        (policy, open)
    }

    #[test]
    fn topology_pin_bytes_match_the_qualification_fingerprint() {
        let (policy, open) = open_fixture();
        let rows = (
            [(
                7_u32,
                8_u64,
                Ipv4Addr::new(10, 8, 0, 4),
                24_u8,
                IpDadStatePreferred,
                false,
            )],
            [(
                7_u32,
                8_u64,
                Ipv4Addr::UNSPECIFIED,
                0_u8,
                Ipv4Addr::new(10, 8, 0, 1),
                10_u32,
                false,
            )],
            [(7_u32, 8_u64, 5_u32, true, false, false, false)],
            [(7_u32, 8_u64, IfOperStatusUp, 1_i32, 1_i32)],
        );
        for (inventory, expected) in [
            (
                None,
                projection("arx-docker-ipv4-topology-v2", rows).unwrap(),
            ),
            (
                Some(&open),
                projection("arx-docker-ipv4-topology-v3", (rows, &open)).unwrap(),
            ),
        ] {
            let bytes = topology_bytes(rows, inventory).unwrap();
            assert_eq!(digest(&bytes), expected);
            if inventory.is_some() {
                assert_eq!(
                    enrolled_host_addresses(&bytes, &policy).unwrap(),
                    [policy.uplink().source]
                );
            } else {
                assert_eq!(enrolled_host_addresses(&bytes, &policy), Err(NETWORK));
            }
        }
    }

    #[test]
    fn open_topology_requires_host_addresses_and_routed_broadcast_inventory() {
        let (policy, open) = open_fixture();
        let uplink = policy.uplink();
        assert!(open.verifies(&policy));
        assert!(address_is_fenced(&policy, uplink.source, 24));
        assert!(!address_is_fenced(&policy, uplink.gateway, 24));
        assert!(!address_is_fenced(
            &policy,
            Ipv4Addr::new(192, 168, 50, 4),
            24
        ));
        let interface = (7, 8);
        let downstream = Ipv4Addr::new(172, 20, 3, 0);
        assert!(!policy.denies(Ipv4Addr::new(172, 20, 3, 9)));
        assert_eq!(
            verify_route_row(
                &policy,
                Some(&open),
                interface,
                downstream,
                24,
                uplink.gateway
            ),
            Ok(())
        );
        assert_eq!(
            verify_route_row(
                &policy,
                Some(&open),
                interface,
                Ipv4Addr::new(172, 20, 4, 0),
                24,
                uplink.gateway
            ),
            Err(NETWORK)
        );
        assert_eq!(
            verify_route_row(
                &policy,
                Some(&open),
                (11, 12),
                downstream,
                24,
                uplink.gateway
            ),
            Ok(())
        );
        assert_eq!(
            verify_route_row(
                &policy,
                Some(&open),
                interface,
                Ipv4Addr::new(10, 8, 0, 0),
                24,
                Ipv4Addr::UNSPECIFIED
            ),
            Ok(())
        );
    }

    #[test]
    fn open_best_routes_require_the_unconstrained_uplink_and_off_uplink_controls() {
        let (policy, open) = open_fixture();
        let uplink = policy.uplink();
        let default = RouteObservation {
            interface_index: 7,
            interface_luid: 8,
            source: Ipv4Addr::UNSPECIFIED,
            gateway: uplink.gateway,
            default_route: true,
        };
        let off_uplink = RouteObservation {
            interface_index: 11,
            interface_luid: 12,
            ..default
        };
        let targets = [Ipv4Addr::new(8, 8, 8, 8)];
        let best = |target| {
            Ok(
                if [open.vpn_target, open.management_target].contains(&target) {
                    off_uplink
                } else {
                    default // This includes the downstream broadcast via the default gateway.
                },
            )
        };
        assert_eq!(
            verify_open_routes(&policy, &open, default, &targets, best),
            Ok(())
        );
        assert_eq!(
            verify_open_routes(&policy, &open, off_uplink, &targets, best),
            Err(NETWORK)
        );
        assert_eq!(
            verify_open_routes(&policy, &open, default, &targets, |_| Ok(default)),
            Err(NETWORK)
        );
    }

    #[test]
    fn downstream_broadcast_probe_must_name_the_enrolled_denied_address() {
        let (policy, mut wrong_broadcast) = open_fixture();
        wrong_broadcast.downstream_lans[0]
            .target
            .set_ip(Ipv4Addr::new(172, 20, 3, 254));
        assert!(!wrong_broadcast.verifies(&policy));
        wrong_broadcast.downstream_lans[0].subnet = "172.20.4.0/24".into();
        wrong_broadcast.downstream_lans[0]
            .target
            .set_ip(Ipv4Addr::new(172, 20, 4, 255));
        assert!(!wrong_broadcast.verifies(&policy));
    }

    #[test]
    fn local_prefix_coverage_requires_the_entire_network() {
        let policy = policy();
        let ip = "11.0.0.4".parse().unwrap();
        assert!(deny_covers_prefix(&policy, ip, 32));
        assert!(!deny_covers_prefix(&policy, ip, 24));
        assert!(!deny_covers_prefix(&policy, ip, 0));
        assert!(deny_covers_prefix(&policy, policy.uplink().source, 24));
        assert!(!deny_covers_prefix(&policy, policy.uplink().source, 7));
    }

    fn watch_context(
        policy: PublicEgressPolicy,
        interfaces: OnceLock<BTreeSet<Interface>>,
    ) -> WatchContext {
        WatchContext {
            policy,
            open: None,
            changed: AtomicBool::new(false),
            retired: Shutdown::default(),
            interfaces,
        }
    }

    fn route_row(index: u32, destination: Ipv4Addr, prefix: u8) -> MIB_IPFORWARD_ROW2 {
        let mut route = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        route.DestinationPrefix.Prefix = sockaddr_ipv4(destination);
        route.DestinationPrefix.PrefixLength = prefix;
        route.NextHop = sockaddr_ipv4(Ipv4Addr::UNSPECIFIED);
        route
    }

    #[test]
    fn relevant_notifications_include_enrolled_lans_and_alternate_defaults() {
        let context = watch_context(policy(), OnceLock::from(BTreeSet::from([(7, 8)])));
        let mut route = route_row(9, Ipv4Addr::new(192, 168, 50, 0), 24);
        let interface = MIB_IPINTERFACE_ROW {
            InterfaceIndex: 9,
            ..Default::default()
        };
        context.notify(Some(&route));
        context.notify(Some(&interface));
        assert!(!context.changed.load(Ordering::Acquire));

        for (destination, prefix) in [([0; 4], 0), ([192, 168, 2, 0], 24), ([11, 0, 0, 0], 24)] {
            route.DestinationPrefix.Prefix = sockaddr_ipv4(destination.into());
            route.DestinationPrefix.PrefixLength = prefix;
            context.notify(Some(&route));
            assert!(context.changed.swap(false, Ordering::AcqRel));
        }
        route.DestinationPrefix.Prefix = sockaddr_ipv4(Ipv4Addr::new(192, 168, 50, 0));
        route.InterfaceIndex = 7;
        context.notify(Some(&route));
        assert!(context.changed.load(Ordering::Acquire));
    }

    #[test]
    fn route_notifications_fail_closed_on_null_or_non_ipv4_rows() {
        let context = watch_context(policy(), OnceLock::new());
        context.notify::<MIB_IPFORWARD_ROW2>(None);
        assert!(context.changed.swap(false, Ordering::AcqRel));
        assert!(context.retired.is_cancelled());

        let context = watch_context(policy(), OnceLock::new());
        let mut route = route_row(9, Ipv4Addr::new(192, 168, 50, 0), 24);
        route.NextHop = SOCKADDR_INET::default();
        context.notify(Some(&route));
        assert!(context.changed.load(Ordering::Acquire));
    }

    #[test]
    fn address_notifications_retire_only_for_relevant_or_unreadable_rows() {
        let address = |index, ip, prefix| {
            let mut row = MIB_UNICASTIPADDRESS_ROW {
                InterfaceIndex: index,
                OnLinkPrefixLength: prefix,
                ..Default::default()
            };
            row.Address = sockaddr_ipv4(ip);
            row
        };
        let context = watch_context(policy(), OnceLock::new());
        context.notify(Some(&address(9, Ipv4Addr::new(192, 168, 50, 4), 24)));
        assert!(!context.changed.load(Ordering::Acquire));

        for row in [
            // Uplink by index, then by LUID, then a public and a site-denied address.
            address(7, Ipv4Addr::new(192, 168, 50, 4), 24),
            {
                let mut row = address(9, Ipv4Addr::new(192, 168, 50, 4), 24);
                row.InterfaceLuid.Value = 8;
                row
            },
            address(9, Ipv4Addr::new(11, 0, 0, 4), 24),
            address(9, Ipv4Addr::new(192, 168, 2, 4), 24),
            MIB_UNICASTIPADDRESS_ROW::default(),
        ] {
            context.notify(Some(&row));
            assert!(context.changed.swap(false, Ordering::AcqRel));
        }
        context.notify::<MIB_UNICASTIPADDRESS_ROW>(None);
        assert!(context.changed.load(Ordering::Acquire));

        let (open, _) = open_fixture();
        let context = watch_context(open, OnceLock::new());
        context.notify(Some(&address(9, Ipv4Addr::new(192, 168, 50, 4), 24)));
        assert!(context.changed.load(Ordering::Acquire));
    }

    #[test]
    fn interface_notifications_track_uplink_enrolled_and_unpinned_interfaces() {
        let row = |index, luid| {
            let mut row = MIB_IPINTERFACE_ROW {
                InterfaceIndex: index,
                ..Default::default()
            };
            row.InterfaceLuid.Value = luid;
            row
        };
        let context = watch_context(policy(), OnceLock::from(BTreeSet::from([(11, 12)])));
        context.notify(Some(&row(9, 10)));
        assert!(!context.changed.load(Ordering::Acquire));
        for relevant in [row(7, 10), row(9, 8), row(11, 12)] {
            context.notify(Some(&relevant));
            assert!(context.changed.swap(false, Ordering::AcqRel));
        }
        context.notify::<MIB_IPINTERFACE_ROW>(None);
        assert!(context.changed.load(Ordering::Acquire));

        // Before the first sample pins interfaces, every change is relevant.
        let context = watch_context(policy(), OnceLock::new());
        context.notify(Some(&row(9, 10)));
        assert!(context.changed.load(Ordering::Acquire));

        let (open, _) = open_fixture();
        let context = watch_context(open, OnceLock::from(BTreeSet::from([(11, 12)])));
        context.notify(Some(&row(9, 10)));
        assert!(context.changed.load(Ordering::Acquire));
    }

    #[test]
    fn change_callback_shim_forwards_rows_and_null_to_the_safe_handler() {
        let context = watch_context(policy(), OnceLock::from(BTreeSet::from([(7, 8)])));
        let irrelevant = route_row(9, Ipv4Addr::new(192, 168, 50, 0), 24);
        let pointer = (&raw const context).cast();
        // SAFETY: `pointer` is the live context, as at registration, and each
        // row is null or borrowed for the call.
        let fire = |row: *const MIB_IPFORWARD_ROW2| unsafe {
            changed::<MIB_IPFORWARD_ROW2>(pointer, row, 0);
        };
        fire(&raw const irrelevant);
        assert!(!context.changed.load(Ordering::Acquire));
        fire(std::ptr::null());
        assert!(context.changed.load(Ordering::Acquire));
        assert!(context.retired.is_cancelled());
    }

    #[test]
    fn notifications_arm_each_registration_and_release_the_context_on_cancel() {
        let context = Arc::new(watch_context(policy(), OnceLock::new()));
        let armed = [
            Notification::arm::<MIB_IPFORWARD_ROW2>(&context).unwrap(),
            Notification::arm::<MIB_UNICASTIPADDRESS_ROW>(&context).unwrap(),
            Notification::arm::<MIB_IPINTERFACE_ROW>(&context).unwrap(),
        ];
        assert_eq!(Arc::strong_count(&context), 4);
        drop(armed);
        // A failed cancellation would deliberately leak its reference.
        assert_eq!(Arc::strong_count(&context), 1);
    }

    #[test]
    fn observation_failure_and_notifications_permanently_retire_the_sample() {
        let context = watch_context(policy(), OnceLock::new());
        let changed = &context.changed;
        assert_eq!(sample_while_current(changed, || Ok(1)), Ok(1));
        let result = sample_while_current(changed, || {
            context.notify::<MIB_IPFORWARD_ROW2>(None);
            Ok(2)
        });
        assert_eq!(result, Err(NETWORK));
        assert!(
            context.retired.is_cancelled(),
            "in-flight work must observe route retirement"
        );
        assert_eq!(
            sample_while_current::<()>(changed, || panic!("retired sample retried")),
            Err(NETWORK)
        );

        let changed = AtomicBool::new(false);
        assert_eq!(
            sample_while_current::<()>(&changed, || Err(NETWORK)),
            Err(NETWORK)
        );
        assert_eq!(
            sample_while_current::<()>(&changed, || panic!("unknown topology retried")),
            Err(NETWORK)
        );
    }

    #[test]
    fn parse_best_route2_enforces_identity_source_and_prefix_rules() {
        let target = Ipv4Addr::new(198, 51, 100, 7);
        let source = Ipv4Addr::new(10, 8, 0, 4);
        let gateway = Ipv4Addr::new(10, 8, 0, 1);

        let mut row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: 7,
            ..Default::default()
        };
        row.InterfaceLuid.Value = 8;
        row.DestinationPrefix.Prefix = sockaddr_ipv4(Ipv4Addr::UNSPECIFIED);
        row.DestinationPrefix.PrefixLength = 0;
        row.NextHop = sockaddr_ipv4(gateway);
        let best_source = sockaddr_ipv4(source);

        let (obs, host_prefix) = parse_best_route2(None, target, &row, best_source, 8).unwrap();
        assert_eq!(
            obs,
            RouteObservation {
                interface_index: 7,
                interface_luid: 8,
                source,
                gateway,
                default_route: true,
            }
        );
        assert!(!host_prefix);
        assert_eq!(
            parse_best_route2(Some(source), target, &row, best_source, 8),
            Ok((obs, false))
        );

        // Exact /32 host prefix is distinguished from default and broader prefixes.
        let mut host_row = row;
        host_row.DestinationPrefix.Prefix = sockaddr_ipv4(target);
        host_row.DestinationPrefix.PrefixLength = 32;
        let (host_obs, is_host) =
            parse_best_route2(Some(source), target, &host_row, best_source, 8).unwrap();
        assert!(!host_obs.default_route);
        assert!(is_host);

        // Fail closed on zero interface index, zero/mismatched LUID, unspecified
        // or mismatched source, or non-IPv4 family.
        let mut bad_if = row;
        bad_if.InterfaceIndex = 0;
        assert_eq!(
            parse_best_route2(None, target, &bad_if, best_source, 8),
            Err(NETWORK)
        );
        let mut bad_luid = row;
        bad_luid.InterfaceLuid.Value = 0;
        assert_eq!(
            parse_best_route2(None, target, &bad_luid, best_source, 0),
            Err(NETWORK)
        );
        assert_eq!(
            parse_best_route2(None, target, &row, best_source, 9),
            Err(NETWORK)
        );
        assert_eq!(
            parse_best_route2(None, target, &row, sockaddr_ipv4(Ipv4Addr::UNSPECIFIED), 8),
            Err(NETWORK)
        );
        assert_eq!(
            parse_best_route2(
                Some(Ipv4Addr::new(10, 8, 0, 5)),
                target,
                &row,
                best_source,
                8
            ),
            Err(NETWORK)
        );
        assert_eq!(
            parse_best_route2(None, target, &row, SOCKADDR_INET::default(), 8),
            Err(NETWORK)
        );
    }
}
