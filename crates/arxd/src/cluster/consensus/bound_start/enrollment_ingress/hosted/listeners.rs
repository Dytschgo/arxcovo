use super::{Job, Layout, Plan, SocketAddr, peer_transport, runtime::InheritedListeners};
use std::net::{IpAddr, TcpListener, UdpSocket};

pub(super) fn private_ip() -> Result<IpAddr, &'static str> {
    let route = UdpSocket::bind("0.0.0.0:0").map_err(|_| "route bind")?;
    // Resolve the local route without sending a datagram.
    route.connect("192.0.2.1:9").map_err(|_| "route lookup")?;
    let ip = route.local_addr().map_err(|_| "route address")?.ip();
    match ip {
        IpAddr::V4(ip) if ip.is_private() => Ok(ip.into()),
        _ => Err("fixture requires a private unicast address"),
    }
}

pub(super) fn plan_with_listeners(
    layout: &Layout,
    mode: &str,
    ip: IpAddr,
) -> Result<(Plan, [SocketAddr; 2], InheritedListeners), &'static str> {
    let peer = TcpListener::bind(SocketAddr::new(ip, 0)).map_err(|_| "reserve peer")?;
    let enrollment = TcpListener::bind(SocketAddr::new(ip, 0)).map_err(|_| "reserve enrollment")?;
    let addresses = [
        peer.local_addr().map_err(|_| "peer address")?,
        enrollment.local_addr().map_err(|_| "enrollment address")?,
    ];
    let mut plan = layout.plan(mode);
    [plan.peer, plan.enrollment] = addresses.map(|addr| addr.to_string());
    peer_transport::endpoint(&plan.peer).map_err(|_| "qualify peer")?;
    peer_transport::endpoint(&plan.enrollment).map_err(|_| "qualify enrollment")?;
    let listeners = InheritedListeners {
        peer: Some(peer),
        enrollment: Some(enrollment),
        listening: true,
    };
    Ok((plan, addresses, listeners))
}

pub(super) fn hand_off_listeners(job: &Job, listeners: InheritedListeners) {
    // Call directly after dispatch, before the current-thread runtime can
    // poll the spawned startup task.
    assert_eq!(
        tokio::runtime::Handle::current().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::CurrentThread,
    );
    job.state().inherited = Some(listeners);
}
