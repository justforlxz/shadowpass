//! Linux socket-option wrappers. All `unsafe` in the project lives here.
//!
//! Safety contract for every function in this module:
//! - `fd` must be an open file descriptor owned by the caller for the duration of the call.
//! - buffers passed to `getsockopt` are sized exactly as documented by the kernel ABI
//!   (16 bytes for `sockaddr_in`, 28 bytes for `sockaddr_in6`).
//! - `setsockopt` values point to initialized, properly aligned integers of the stated size.

use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::RawFd;
use std::path::Path;

/// SO_MARK value applied to every socket this process opens (direct and fallback).
/// The nftables rule set starts with `meta mark 0x5350 return` so our own traffic
/// never re-enters the transparent listener. 0x5350 does not overlap the
/// Tailscale connmark mask 0x80000/0xff0000 observed in phase 0.
pub const SELF_MARK: u32 = 0x5350;

/// `SO_ORIGINAL_DST` on Linux (netfilter/ipv4). Same numeric value as `IP6T_SO_ORIGINAL_DST`.
const SO_ORIGINAL_DST: libc::c_int = 80;
const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
/// `SO_MARK` on Linux.
const SO_MARK: libc::c_int = 36;

/// Read the original destination of a REDIRECTed accepted socket.
///
/// `ipv6` selects the address family of the listener socket that accepted the
/// connection; the kernel returns `ENOENT` when the conntrack entry is gone, in
/// which case the caller must fail closed and close the connection.
pub fn original_destination(fd: RawFd, ipv6: bool) -> io::Result<SocketAddr> {
    if ipv6 {
        let mut buf = [0u8; 28];
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: `fd` is a valid socket owned by the caller; `buf` is 28 bytes as
        // required for sockaddr_in6; `len` is initialized to buf.len().
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IP6T_SO_ORIGINAL_DST,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        parse_sockaddr_in6(&buf, len as usize)
    } else {
        let mut buf = [0u8; 16];
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: `fd` is a valid socket owned by the caller; `buf` is 16 bytes as
        // required for sockaddr_in; `len` is initialized to buf.len().
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IP,
                SO_ORIGINAL_DST,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        parse_sockaddr_in(&buf, len as usize)
    }
}

/// Parse a raw `sockaddr_in` buffer (16 bytes) into a `SocketAddr`.
pub fn parse_sockaddr_in(buf: &[u8], len: usize) -> io::Result<SocketAddr> {
    if len < 16 || buf.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sockaddr_in buffer too short",
        ));
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    if family != libc::AF_INET as u16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected address family {family}"),
        ));
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

/// Parse a raw `sockaddr_in6` buffer (28 bytes) into a `SocketAddr`.
pub fn parse_sockaddr_in6(buf: &[u8], len: usize) -> io::Result<SocketAddr> {
    if len < 28 || buf.len() < 28 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sockaddr_in6 buffer too short",
        ));
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    if family != libc::AF_INET6 as u16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected address family {family}"),
        ));
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&buf[8..24]);
    let ip = Ipv6Addr::from(octets);
    let scope_id = u32::from_ne_bytes([buf[24], buf[25], buf[26], buf[27]]);
    Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)))
}

/// Set `SO_MARK` on a socket so it bypasses the `meta mark 0x5350 return` rule.
pub fn set_mark(fd: RawFd, mark: u32) -> io::Result<()> {
    let value = mark;
    // SAFETY: `fd` is a valid socket owned by the caller; `value` is an initialized
    // u32 and the size passed matches its size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_MARK,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set `SO_LINGER` to `{ onoff: 1, linger: 0 }` so closing the socket sends a RST.
pub fn set_linger_zero(fd: RawFd) -> io::Result<()> {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `fd` is a valid socket owned by the caller; `linger` is initialized
    // and the size passed matches `struct linger`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set `IPV6_V6ONLY` on a socket before bind (phase 0: setting it after bind returns EINVAL).
pub fn set_ipv6_only(fd: RawFd, on: bool) -> io::Result<()> {
    let value: libc::c_int = i32::from(on);
    // SAFETY: `fd` is a valid socket owned by the caller; `value` is an initialized
    // c_int and the size passed matches it.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// True when `ip` is one of the always-excluded address classes (loopback,
/// link-local, multicast, broadcast, unspecified, private, CGNAT, benchmark).
pub fn is_default_excluded(ip: IpAddr) -> bool {
    let nets = crate::config::builtin_exclude_cidrs();
    nets.iter().any(|n| n.contains(&ip))
}

/// Create, configure and bind a TCP listener socket. IPv6 sockets always set
/// IPV6_V6ONLY before bind so IPv4 and IPv6 transparent listeners can share a port.
pub fn bind_tcp_listener(
    addr: IpAddr,
    port: u16,
    ipv6: bool,
    backlog: u32,
) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if ipv6 {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let sock_addr = SocketAddr::new(addr, port);
    socket.bind(&sock_addr.into())?;
    socket.listen(backlog as i32)?;
    Ok(socket.into())
}

/// Verify that the current process is allowed to set SO_MARK on a socket.
/// Used at daemon startup when the firewall is enabled so a missing
/// CAP_NET_ADMIN fails fast instead of silently bypassing the anti-loop mark.
pub fn probe_self_mark() -> io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::fd::AsRawFd;
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    set_mark(socket.as_raw_fd(), SELF_MARK)
}

/// Takes an exclusive, non-blocking advisory lock used to prevent two daemon
/// instances from sharing one control socket (and thus from racing firewall
/// ownership on duplicate startup). The returned File must stay alive.
pub fn acquire_instance_lock(path: &Path) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    // SAFETY: file owns an open descriptor for the duration of the call; flock
    // only inspects that descriptor and does not retain pointers.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(file);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock || error.raw_os_error() == Some(libc::EWOULDBLOCK)
    {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "another shadowpass instance holds the control socket lock",
        ))
    } else {
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_v4_sockaddr() {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        buf[2..4].copy_from_slice(&8080u16.to_be_bytes());
        buf[4..8].copy_from_slice(&[192, 0, 2, 1]);
        let addr = parse_sockaddr_in(&buf, 16).unwrap();
        assert_eq!(addr, "192.0.2.1:8080".parse().unwrap());
    }

    #[test]
    fn parse_v6_sockaddr() {
        let mut buf = [0u8; 28];
        buf[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        buf[2..4].copy_from_slice(&443u16.to_be_bytes());
        let mut octets = [0u8; 16];
        octets[0] = 0x20;
        octets[1] = 0x01;
        octets[2] = 0x0d;
        octets[3] = 0xb8;
        octets[15] = 0x01;
        buf[8..24].copy_from_slice(&octets);
        let addr = parse_sockaddr_in6(&buf, 28).unwrap();
        assert_eq!(addr, "[2001:db8::1]:443".parse().unwrap());
    }

    #[test]
    fn parse_rejects_short_or_wrong_family() {
        assert!(parse_sockaddr_in(&[0u8; 8], 8).is_err());
        assert!(parse_sockaddr_in6(&[0u8; 20], 20).is_err());
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        assert!(parse_sockaddr_in(&buf, 16).is_err());
    }

    #[test]
    fn original_destination_bad_fd_returns_error_not_panic() {
        let err = original_destination(-1, false).unwrap_err();
        assert!(err.raw_os_error().is_some());
        let err = original_destination(-1, true).unwrap_err();
        assert!(err.raw_os_error().is_some());
    }

    #[test]
    fn set_mark_bad_fd_returns_error_not_panic() {
        assert!(set_mark(-1, SELF_MARK).is_err());
        assert!(set_linger_zero(-1).is_err());
        assert!(set_ipv6_only(-1, true).is_err());
    }

    #[test]
    fn default_excluded_classes() {
        assert!(is_default_excluded("127.0.0.1".parse().unwrap()));
        assert!(is_default_excluded("::1".parse().unwrap()));
        assert!(is_default_excluded("169.254.1.1".parse().unwrap()));
        assert!(is_default_excluded("fe80::1".parse().unwrap()));
        assert!(is_default_excluded("224.0.0.1".parse().unwrap()));
        assert!(is_default_excluded("ff02::1".parse().unwrap()));
        assert!(is_default_excluded("198.18.0.1".parse().unwrap()));
        assert!(is_default_excluded("100.64.0.1".parse().unwrap()));
        assert!(is_default_excluded("192.168.1.1".parse().unwrap()));
        assert!(is_default_excluded("10.1.2.3".parse().unwrap()));
        assert!(!is_default_excluded("192.0.2.1".parse().unwrap()));
        assert!(!is_default_excluded("2001:db8::1".parse().unwrap()));
    }
}
