//! Loopback addresses for tests that need a peer which refuses connections.

use std::net::{SocketAddr, TcpListener, TcpStream};

/// Accepts on the helper listener before it gives up on its own connection.
/// A stray connect from another test lands in the same backlog and is dropped.
const MAX_ACCEPTS: usize = 16;

/// Both ends of the loopback connection that [`closed_port`] makes.
///
/// While this value is alive, the port of the address stays in use.
pub struct ReservedPort {
    _client: TcpStream,
    _server: TcpStream,
}

/// Returns a [`ReservedPort`] and an address on which a connect is refused.
///
/// The address is the client end of an open loopback connection. No socket
/// listens on it, so a connect is refused on Linux and on macOS. A socket that
/// is only bound is not sufficient: macOS drops the SYN, and the connect waits
/// for its timeout. Both ends stay open, so the kernel does not give the port
/// to another test. Keep the [`ReservedPort`] until the test no longer uses
/// the address.
///
/// # Examples
///
/// ```
/// let (_reserved, addr) = rvc::test_net::closed_port();
/// assert!(std::net::TcpStream::connect(addr).is_err());
/// ```
pub fn closed_port() -> (ReservedPort, SocketAddr) {
    hold_client_end(TcpListener::bind("127.0.0.1:0").expect("closed-port listener"))
}

fn hold_client_end(listener: TcpListener) -> (ReservedPort, SocketAddr) {
    let client = TcpStream::connect(listener.local_addr().expect("listener addr"))
        .expect("closed-port connect");
    let addr = client.local_addr().expect("closed-port local_addr");
    let server = (0..MAX_ACCEPTS)
        .map(|_| listener.accept().expect("closed-port accept"))
        .find_map(|(stream, peer)| (peer == addr).then_some(stream))
        .expect("closed-port accept: own connection not found");
    (ReservedPort { _client: client, _server: server }, addr)
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};

    use tokio::net::TcpSocket;

    use super::*;

    #[test]
    fn test_closed_port_refuses_connect() {
        let (_reserved, addr) = closed_port();

        let err = TcpStream::connect(addr).expect_err("closed port must refuse");

        assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    }

    #[test]
    fn test_closed_port_holds_its_own_connection_after_a_stray_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let _stray = TcpStream::connect(listener.local_addr().expect("listener addr"))
            .expect("stray connect");

        let (reserved, addr) = hold_client_end(listener);

        assert_eq!(reserved._server.peer_addr().expect("server peer"), addr);
    }

    #[tokio::test]
    async fn test_closed_port_keeps_port_reserved_while_alive() {
        let (mut reserved, addr) = closed_port();
        reserved._client.write_all(&[1]).expect("held connection is open");
        let mut byte = [0];
        reserved._server.read_exact(&mut byte).expect("held connection is open");

        let socket = TcpSocket::new_v4().expect("socket");
        let err = socket.bind(addr).expect_err("reserved port must not rebind");

        assert_eq!(err.kind(), ErrorKind::AddrInUse);
    }
}
