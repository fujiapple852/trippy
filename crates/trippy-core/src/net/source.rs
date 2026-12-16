use crate::PortDirection;
use crate::error::Error::InvalidSourceAddr;
use crate::error::Result;
use crate::net::platform::Platform;
use crate::net::socket::Socket;
use crate::types::Port;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};

/// The port used for local address discovery if not dest port is available.
const DISCOVERY_PORT: Port = Port(80);

/// Discover or validate a source address.
pub struct SourceAddr;

impl SourceAddr {
    /// Discover the source `IpAddr`.
    pub fn discover<S: Socket, P: Platform>(
        target_addr: IpAddr,
        target_ipv6_scope_id: u32,
        port_direction: PortDirection,
        interface: Option<&str>,
    ) -> Result<IpAddr> {
        let port = port_direction.dest().unwrap_or(DISCOVERY_PORT).0;
        match interface.as_ref() {
            Some(interface) => P::lookup_interface_addr(target_addr, interface),
            None => P::discover_local_addr(target_addr, port, target_ipv6_scope_id),
        }
    }

    /// Validate that we can bind to the source `IpAddr`.
    pub fn validate<S: Socket>(source_addr: IpAddr, target_ipv6_scope_id: u32) -> Result<IpAddr> {
        let mut socket = match source_addr {
            IpAddr::V4(_) => S::new_udp_dgram_socket_ipv4(),
            IpAddr::V6(_) => S::new_udp_dgram_socket_ipv6(),
        }?;
        let sock_addr = match source_addr {
            IpAddr::V6(addr) if addr.is_unicast_link_local() => {
                SocketAddr::V6(SocketAddrV6::new(addr, 0, 0, target_ipv6_scope_id))
            }
            _ => SocketAddr::new(source_addr, 0),
        };
        match socket.bind(sock_addr) {
            Ok(()) => Ok(source_addr),
            Err(_) => Err(InvalidSourceAddr(sock_addr.ip())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::IoError;
    use crate::net::platform::MockPlatform;
    use crate::net::socket::MockSocket;
    use mockall::predicate;
    use std::str::FromStr;
    use std::sync::Mutex;

    static MTX: Mutex<()> = Mutex::new(());

    #[test]
    fn test_discover_local_addr_default_port() {
        let _m = MTX.lock();

        let direction = PortDirection::None;
        let interface = None;
        let expected_target = IpAddr::from_str("1.2.3.4").unwrap();
        let expected_port = DISCOVERY_PORT.0;
        let expected_src = IpAddr::from_str("192.168.0.1").unwrap();

        let ctx = MockPlatform::discover_local_addr_context();
        ctx.expect()
            .with(
                predicate::eq(expected_target),
                predicate::eq(expected_port),
                predicate::eq(0),
            )
            .times(1)
            .returning(move |_, _, _| Ok(expected_src));

        let src_addr = SourceAddr::discover::<MockSocket, MockPlatform>(
            expected_target,
            0,
            direction,
            interface,
        )
        .unwrap();
        assert_eq!(expected_src, src_addr);
    }

    #[test]
    fn test_discover_local_addr_fixed_dest_port() {
        let _m = MTX.lock();

        let direction = PortDirection::FixedDest(Port(99));
        let interface = None;
        let expected_target = IpAddr::from_str("1.2.3.4").unwrap();
        let expected_port = 99;
        let expected_src = IpAddr::from_str("192.168.0.1").unwrap();

        let ctx = MockPlatform::discover_local_addr_context();
        ctx.expect()
            .with(
                predicate::eq(expected_target),
                predicate::eq(expected_port),
                predicate::eq(0),
            )
            .times(1)
            .returning(move |_, _, _| Ok(expected_src));

        let src_addr = SourceAddr::discover::<MockSocket, MockPlatform>(
            expected_target,
            0,
            direction,
            interface,
        )
        .unwrap();
        assert_eq!(expected_src, src_addr);
    }

    #[test]
    fn test_discover_local_addr_fixed_both_port() {
        let _m = MTX.lock();

        let direction = PortDirection::FixedBoth(Port(1), Port(99));
        let interface = None;
        let expected_target = IpAddr::from_str("1.2.3.4").unwrap();
        let expected_port = 99;
        let expected_src = IpAddr::from_str("192.168.0.1").unwrap();

        let ctx = MockPlatform::discover_local_addr_context();
        ctx.expect()
            .with(
                predicate::eq(expected_target),
                predicate::eq(expected_port),
                predicate::eq(0),
            )
            .times(1)
            .returning(move |_, _, _| Ok(expected_src));

        let src_addr = SourceAddr::discover::<MockSocket, MockPlatform>(
            expected_target,
            0,
            direction,
            interface,
        )
        .unwrap();
        assert_eq!(expected_src, src_addr);
    }

    #[test]
    fn test_discover_local_addr_ipv6_scope() {
        let _m = MTX.lock();

        let direction = PortDirection::None;
        let interface = None;
        let expected_target = IpAddr::from_str("fe80::1").unwrap();
        let expected_port = DISCOVERY_PORT.0;
        let expected_src = IpAddr::from_str("fe80::2").unwrap();

        let ctx = MockPlatform::discover_local_addr_context();
        ctx.expect()
            .with(
                predicate::eq(expected_target),
                predicate::eq(expected_port),
                predicate::eq(2),
            )
            .times(1)
            .returning(move |_, _, _| Ok(expected_src));

        let src_addr = SourceAddr::discover::<MockSocket, MockPlatform>(
            expected_target,
            2,
            direction,
            interface,
        )
        .unwrap();
        assert_eq!(expected_src, src_addr);
    }

    #[test]
    fn test_validate_link_local_ipv6_uses_target_scope() {
        let _m = MTX.lock();

        let addr = IpAddr::from_str("fe80::2").unwrap();
        let expected_bind_addr = SocketAddr::V6(SocketAddrV6::new(
            std::net::Ipv6Addr::from_str("fe80::2").unwrap(),
            0,
            0,
            2,
        ));

        let ctx = MockSocket::new_udp_dgram_socket_ipv6_context();
        ctx.expect().times(1).returning(move || {
            let mut mocket = MockSocket::new();
            mocket
                .expect_bind()
                .with(predicate::eq(expected_bind_addr))
                .times(1)
                .returning(|_| Ok(()));
            Ok(mocket)
        });

        let src_addr = SourceAddr::validate::<MockSocket>(addr, 2).unwrap();
        assert_eq!(addr, src_addr);
    }

    #[test]
    fn test_discover_lookup_interface() {
        let _m = MTX.lock();

        let direction = PortDirection::None;
        let interface = Some("en0");
        let expected_target = IpAddr::from_str("1.2.3.4").unwrap();
        let expected_src = IpAddr::from_str("192.168.0.1").unwrap();
        let expected_interface = "en0";

        let ctx = MockPlatform::lookup_interface_addr_context();
        ctx.expect()
            .with(
                predicate::eq(expected_target),
                predicate::eq(expected_interface),
            )
            .times(1)
            .returning(move |_, _| Ok(expected_src));

        let src_addr = SourceAddr::discover::<MockSocket, MockPlatform>(
            expected_target,
            0,
            direction,
            interface,
        )
        .unwrap();
        assert_eq!(expected_src, src_addr);
    }

    #[test]
    fn test_validate_ipv4() {
        let _m = MTX.lock();

        let addr = IpAddr::from_str("192.168.0.1").unwrap();
        let expected_bind_addr = SocketAddr::new(addr, 0);

        let ctx = MockSocket::new_udp_dgram_socket_ipv4_context();
        ctx.expect().times(1).returning(move || {
            let mut mocket = MockSocket::new();
            mocket
                .expect_bind()
                .with(predicate::eq(expected_bind_addr))
                .times(1)
                .returning(|_| Ok(()));
            Ok(mocket)
        });

        let src_addr = SourceAddr::validate::<MockSocket>(addr, 0).unwrap();
        assert_eq!(addr, src_addr);
    }

    #[test]
    fn test_validate_ipv6() {
        let _m = MTX.lock();

        let addr = IpAddr::from_str("2a00:1450:4009:815::200e").unwrap();
        let expected_bind_addr = SocketAddr::new(addr, 0);

        let ctx = MockSocket::new_udp_dgram_socket_ipv6_context();
        ctx.expect().times(1).returning(move || {
            let mut mocket = MockSocket::new();
            mocket
                .expect_bind()
                .with(predicate::eq(expected_bind_addr))
                .times(1)
                .returning(|_| Ok(()));
            Ok(mocket)
        });

        let src_addr = SourceAddr::validate::<MockSocket>(addr, 0).unwrap();
        assert_eq!(addr, src_addr);
    }

    #[test]
    fn test_validate_invalid() {
        let _m = MTX.lock();

        let addr = IpAddr::from_str("1.2.3.4").unwrap();
        let expected_bind_addr = SocketAddr::new(addr, 0);

        let ctx = MockSocket::new_udp_dgram_socket_ipv4_context();
        ctx.expect().times(1).returning(move || {
            let mut mocket = MockSocket::new();
            mocket
                .expect_bind()
                .with(predicate::eq(expected_bind_addr))
                .times(1)
                .returning(|addr| Err(IoError::Bind(std::io::Error::last_os_error(), addr)));
            Ok(mocket)
        });

        let err = SourceAddr::validate::<MockSocket>(addr, 0).unwrap_err();
        assert!(matches!(err, InvalidSourceAddr(_)));
    }
}
