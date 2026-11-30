//! Disposable TCP witness for the enrolled slirp host exception.
use super::{Id, NativeRefusal};
use std::{
    io::{ErrorKind, Read},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    time::Duration,
};
use tokio::{net::TcpSocket, runtime::Runtime};
use windows_sys::Win32::Networking::WinSock::SO_EXCLUSIVEADDRUSE;

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

pub(super) struct Receiver(TcpListener);

impl Receiver {
    pub(super) fn bind(runtime: &Runtime, port: u16) -> Result<Self, NativeRefusal> {
        let _runtime = runtime.enter();
        let socket = TcpSocket::new_v4().map_err(|_| NETWORK)?;
        crate::win32::socket_option(&socket, SO_EXCLUSIVEADDRUSE, 1).map_err(|_| NETWORK)?;
        socket
            .bind((Ipv4Addr::LOCALHOST, port).into())
            .map_err(|_| NETWORK)?;
        let listener = socket
            .listen(16)
            .map_err(|_| NETWORK)?
            .into_std()
            .map_err(|_| NETWORK)?;
        Ok(Self(listener))
    }

    pub(super) fn verify(&self, port: u16, nonce: Id) -> Result<(), NativeRefusal> {
        if self.0.local_addr().ok() != Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port))) {
            return Err(NETWORK);
        }
        let mut tagged = 0;
        for _ in 0..16 {
            let mut stream = match self.0.accept() {
                Ok((stream, peer)) if peer.ip() == Ipv4Addr::LOCALHOST => stream,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    return (tagged == 1).then_some(()).ok_or(NETWORK);
                }
                _ => return Err(NETWORK),
            };
            stream.set_nonblocking(false).map_err(|_| NETWORK)?;
            stream
                .set_read_timeout(Some(Duration::from_millis(50)))
                .map_err(|_| NETWORK)?;
            let mut observed = [0; 16];
            if stream.read_exact(&mut observed).is_ok() && observed == nonce {
                tagged += 1;
            }
        }
        Err(NETWORK)
    }
}

#[cfg(test)]
#[test]
fn receiver_requires_its_own_exclusive_socket_and_one_tag() {
    use std::{io::Write, net::TcpStream};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let receiver = Receiver::bind(&runtime, 0).unwrap();
    let addr = receiver.0.local_addr().unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert!(Receiver::bind(&runtime, addr.port()).is_err());
    assert!(receiver.verify(addr.port(), [1; 16]).is_err());
    let connect = |nonce| {
        TcpStream::connect(addr)
            .unwrap()
            .write_all(&[nonce; 16])
            .unwrap();
    };
    connect(2);
    connect(1);
    assert_eq!(receiver.verify(addr.port(), [1; 16]), Ok(()));
    connect(1);
    connect(1);
    assert!(receiver.verify(addr.port(), [1; 16]).is_err());
}
