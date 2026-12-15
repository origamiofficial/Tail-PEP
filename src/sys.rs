#![allow(unsafe_code, dead_code)]
use ipnet::Ipv6Net;
use libc::{c_int, c_void, socklen_t};
use rustix::pipe::{PipeFlags, SpliceFlags, fcntl_setpipe_size, pipe_with, splice};
use std::fs;
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram};
use std::path::Path;
use std::ptr;
use std::time::Duration;
const IP6T_SO_ORIGINAL_DST: c_int = 80;
const TCP_CA_NAME_MAX: usize = 16;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveParams {
    pub enabled: bool,
    pub idle_sec: u32,
    pub intvl_sec: u32,
    pub count: u32,
}
fn setsockopt_raw<T>(fd: BorrowedFd<'_>, level: c_int, opt: c_int, val: &T) -> io::Result<()> {
    let len = socklen_t::try_from(size_of::<T>())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "sockopt size overflow"))?;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            ptr::from_ref(val).cast::<c_void>(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
fn getsockopt_raw<T>(fd: BorrowedFd<'_>, level: c_int, opt: c_int) -> io::Result<T> {
    let mut buf = MaybeUninit::<T>::zeroed();
    let mut len = socklen_t::try_from(size_of::<T>())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "sockopt size overflow"))?;
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            buf.as_mut_ptr().cast::<c_void>(),
            ptr::from_mut(&mut len),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<T>() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "unexpected getsockopt length",
        ));
    }
    Ok(unsafe { buf.assume_init() })
}
fn to_nonneg_c_int(val: u32, name: &str) -> io::Result<c_int> {
    c_int::try_from(val)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, format!("{name} exceeds c_int")))
}
pub fn original_dst_v4(fd: BorrowedFd<'_>) -> io::Result<SocketAddrV4> {
    let sa: libc::sockaddr_in = getsockopt_raw(fd, libc::SOL_IP, libc::SO_ORIGINAL_DST)?;
    if c_int::from(sa.sin_family) != libc::AF_INET {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "SO_ORIGINAL_DST non-AF_INET family",
        ));
    }
    let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
    Ok(SocketAddrV4::new(ip, u16::from_be(sa.sin_port)))
}
pub fn original_dst_v6(fd: BorrowedFd<'_>) -> io::Result<SocketAddrV6> {
    let sa: libc::sockaddr_in6 = getsockopt_raw(fd, libc::SOL_IPV6, IP6T_SO_ORIGINAL_DST)?;
    if c_int::from(sa.sin6_family) != libc::AF_INET6 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "IP6T_SO_ORIGINAL_DST non-AF_INET6 family",
        ));
    }
    let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
    Ok(SocketAddrV6::new(
        ip,
        u16::from_be(sa.sin6_port),
        u32::from_be(sa.sin6_flowinfo),
        sa.sin6_scope_id,
    ))
}
pub fn original_dst(fd: BorrowedFd<'_>, is_ipv6: bool) -> io::Result<SocketAddr> {
    if is_ipv6 {
        original_dst_v6(fd).map(SocketAddr::V6)
    } else {
        original_dst_v4(fd).map(SocketAddr::V4)
    }
}
pub fn set_congestion_algo(fd: BorrowedFd<'_>, algo: &str) -> io::Result<()> {
    let b = algo.as_bytes();
    if b.is_empty()
        || b.len() >= TCP_CA_NAME_MAX
        || !b
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid congestion control name",
        ));
    }
    let len = b.len() as socklen_t;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            b.as_ptr().cast::<c_void>(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
pub fn get_congestion_algo(fd: BorrowedFd<'_>) -> io::Result<String> {
    let mut buf = [0u8; 32];
    let mut len = buf.len() as socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            buf.as_mut_ptr().cast::<c_void>(),
            ptr::from_mut(&mut len),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let used = (len as usize).min(buf.len());
    let end = buf[..used].iter().position(|&c| c == 0).unwrap_or(used);
    std::str::from_utf8(&buf[..end])
        .map(str::to_owned)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "non-UTF8 congestion algo"))
}
pub fn set_and_verify_congestion_algo(fd: BorrowedFd<'_>, algo: &str) -> io::Result<()> {
    set_congestion_algo(fd, algo)?;
    let actual = get_congestion_algo(fd)?;
    if actual != algo {
        return Err(io::Error::other(format!(
            "congestion algo mismatch: requested={algo} actual={actual}"
        )));
    }
    Ok(())
}
pub fn probe_congestion_algo(algo: &str) -> io::Result<()> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    set_and_verify_congestion_algo(sock.as_fd(), algo)
}
pub fn set_max_pacing_rate(fd: BorrowedFd<'_>, bytes_per_sec: u64) -> io::Result<bool> {
    if bytes_per_sec == 0 {
        return Ok(false);
    }
    let val = u32::try_from(bytes_per_sec)
        .ok()
        .filter(|&v| v != u32::MAX)
        .ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "SO_MAX_PACING_RATE out of u32 range",
            )
        })?;
    setsockopt_raw(fd, libc::SOL_SOCKET, libc::SO_MAX_PACING_RATE, &val)?;
    Ok(true)
}
pub fn get_max_pacing_rate(fd: BorrowedFd<'_>) -> io::Result<u32> {
    getsockopt_raw(fd, libc::SOL_SOCKET, libc::SO_MAX_PACING_RATE)
}
pub fn set_tcp_notsent_lowat(fd: BorrowedFd<'_>, bytes: u32) -> io::Result<bool> {
    if bytes == 0 {
        return Ok(false);
    }
    let val = to_nonneg_c_int(bytes, "TCP_NOTSENT_LOWAT")?;
    setsockopt_raw(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, &val)?;
    Ok(true)
}
pub fn get_tcp_notsent_lowat(fd: BorrowedFd<'_>) -> io::Result<u32> {
    getsockopt_raw(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT)
}
pub fn set_tcp_user_timeout(fd: BorrowedFd<'_>, timeout_ms: u32) -> io::Result<bool> {
    if timeout_ms == 0 {
        return Ok(false);
    }
    let val = to_nonneg_c_int(timeout_ms, "TCP_USER_TIMEOUT")?;
    setsockopt_raw(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, &val)?;
    Ok(true)
}
pub fn get_tcp_user_timeout(fd: BorrowedFd<'_>) -> io::Result<u32> {
    getsockopt_raw(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT)
}
pub fn set_keepalive(fd: BorrowedFd<'_>, params: KeepaliveParams) -> io::Result<()> {
    setsockopt_raw(
        fd,
        libc::SOL_SOCKET,
        libc::SO_KEEPALIVE,
        &c_int::from(params.enabled),
    )?;
    if !params.enabled {
        return Ok(());
    }
    if params.idle_sec == 0 || params.intvl_sec == 0 || params.count == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "keepalive parameters must be > 0",
        ));
    }
    setsockopt_raw(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPIDLE,
        &to_nonneg_c_int(params.idle_sec, "TCP_KEEPIDLE")?,
    )?;
    setsockopt_raw(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPINTVL,
        &to_nonneg_c_int(params.intvl_sec, "TCP_KEEPINTVL")?,
    )?;
    setsockopt_raw(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPCNT,
        &to_nonneg_c_int(params.count, "TCP_KEEPCNT")?,
    )
}
pub fn set_tcp_nodelay(fd: BorrowedFd<'_>, enabled: bool) -> io::Result<()> {
    setsockopt_raw(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_NODELAY,
        &c_int::from(enabled),
    )
}
pub fn set_reuseaddr(fd: BorrowedFd<'_>, enabled: bool) -> io::Result<()> {
    setsockopt_raw(
        fd,
        libc::SOL_SOCKET,
        libc::SO_REUSEADDR,
        &c_int::from(enabled),
    )
}
pub fn set_nonblocking(fd: BorrowedFd<'_>, nonblocking: bool) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let next = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, next) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub fn is_nonblocking(fd: BorrowedFd<'_>) -> io::Result<bool> {
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok((flags & libc::O_NONBLOCK) != 0)
    }
}
pub fn take_socket_error(fd: BorrowedFd<'_>) -> io::Result<Option<io::Error>> {
    let code: c_int = getsockopt_raw(fd, libc::SOL_SOCKET, libc::SO_ERROR)?;
    Ok((code != 0).then(|| io::Error::from_raw_os_error(code)))
}
pub fn is_cloexec(fd: BorrowedFd<'_>) -> io::Result<bool> {
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok((flags & libc::FD_CLOEXEC) != 0)
    }
}
#[derive(Debug)]
pub struct PipePair {
    pub read: OwnedFd,
    pub write: OwnedFd,
    pub capacity: Option<usize>,
}
pub fn create_pipe_pair(requested_size: usize) -> io::Result<PipePair> {
    let (read, write) =
        pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).map_err(io::Error::from)?;
    let capacity = if requested_size > 0 && requested_size <= i32::MAX as usize {
        fcntl_setpipe_size(&write, requested_size).ok()
    } else {
        None
    };
    Ok(PipePair {
        read,
        write,
        capacity,
    })
}
pub fn splice_once(fd_in: BorrowedFd<'_>, fd_out: BorrowedFd<'_>, len: usize) -> io::Result<usize> {
    if len == 0 {
        return Ok(0);
    }
    splice(
        fd_in,
        None,
        fd_out,
        None,
        len,
        SpliceFlags::NONBLOCK | SpliceFlags::MOVE,
    )
    .map_err(io::Error::from)
}
pub fn recv_peek_nonblocking(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let rc = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        usize::try_from(rc).map_err(|_| io::Error::other("recv"))
    }
}
pub fn sd_notify_to(socket: &str, state: &str) -> io::Result<bool> {
    if socket.is_empty() {
        return Ok(false);
    }
    if state.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "sd_notify state must not be empty",
        ));
    }
    let sock = UnixDatagram::unbound()?;
    if let Some(abstract_name) = socket.strip_prefix('@') {
        if abstract_name.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "empty abstract NOTIFY_SOCKET",
            ));
        }
        let addr = UnixSocketAddr::from_abstract_name(abstract_name.as_bytes())?;
        sock.send_to_addr(state.as_bytes(), &addr)?;
    } else if socket.starts_with('/') {
        sock.send_to(state.as_bytes(), Path::new(socket))?;
    } else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "NOTIFY_SOCKET must start with / or @",
        ));
    }
    Ok(true)
}
pub fn sd_notify(state: &str) -> io::Result<bool> {
    match std::env::var("NOTIFY_SOCKET") {
        Ok(sock) if !sock.is_empty() => sd_notify_to(&sock, state),
        _ => Ok(false),
    }
}
pub fn parse_watchdog_usec(
    usec_raw: Option<&str>,
    pid_raw: Option<&str>,
    my_pid: u32,
) -> Option<Duration> {
    if let Some(pid_s) = pid_raw.filter(|s| !s.is_empty()) {
        let pid: u32 = pid_s.parse().ok()?;
        if pid != my_pid {
            return None;
        }
    }
    let usec: u64 = usec_raw?.trim().parse().ok()?;
    (usec > 0).then(|| Duration::from_micros(usec))
}
pub fn watchdog_heartbeat_interval(
    watchdog: Option<Duration>,
    has_notify_socket: bool,
    ratio: f64,
    fallback_sec: u64,
) -> Option<Duration> {
    if let Some(w) = watchdog {
        if !ratio.is_finite() || ratio <= 0.0 || ratio >= 1.0 {
            return None;
        }
        return Some(Duration::from_secs_f64((w.as_secs_f64() * ratio).max(0.05)));
    }
    (has_notify_socket && fallback_sec > 0).then(|| Duration::from_secs(fallback_sec))
}
pub fn watchdog_interval_from_env(ratio: f64, fallback_sec: u64) -> Option<Duration> {
    let has_sock = std::env::var("NOTIFY_SOCKET")
        .ok()
        .is_some_and(|s| !s.is_empty());
    let usec = std::env::var("WATCHDOG_USEC").ok();
    let pid = std::env::var("WATCHDOG_PID").ok();
    let w = parse_watchdog_usec(usec.as_deref(), pid.as_deref(), std::process::id());
    watchdog_heartbeat_interval(w, has_sock, ratio, fallback_sec)
}
const IFA_F_DADFAILED: u8 = 0x08;
const IFA_F_DEPRECATED: u8 = 0x20;
const IFA_F_TENTATIVE: u8 = 0x40;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfInet6Entry {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
    pub scope: u8,
    pub flags: u8,
    pub iface: String,
}
pub fn parse_proc_if_inet6(contents: &str) -> Vec<IfInet6Entry> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let mut p = line.split_whitespace();
        let (Some(hex), Some(_), Some(plen), Some(scope), Some(flags), Some(iface), None) = (
            p.next(),
            p.next(),
            p.next(),
            p.next(),
            p.next(),
            p.next(),
            p.next(),
        ) else {
            continue;
        };
        if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let (Ok(raw), Ok(prefix_len), Ok(scope), Ok(flags)) = (
            u128::from_str_radix(hex, 16),
            u8::from_str_radix(plen, 16),
            u8::from_str_radix(scope, 16),
            u8::from_str_radix(flags, 16),
        ) else {
            continue;
        };
        out.push(IfInet6Entry {
            addr: Ipv6Addr::from(raw),
            prefix_len,
            scope,
            flags,
            iface: iface.to_owned(),
        });
    }
    out
}
pub fn detect_tailnet_ipv6_from_str(
    contents: &str,
    iface: &str,
    prefix: Ipv6Net,
) -> Option<Ipv6Addr> {
    let mut fallback = None;
    for e in parse_proc_if_inet6(contents) {
        if e.iface != iface || !prefix.contains(&e.addr) {
            continue;
        }
        if e.addr.is_unspecified() || e.addr.is_loopback() || e.addr.is_multicast() {
            continue;
        }
        if (e.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) != 0 {
            continue;
        }
        if (e.flags & IFA_F_DEPRECATED) == 0 {
            return Some(e.addr);
        }
        if fallback.is_none() {
            fallback = Some(e.addr);
        }
    }
    fallback
}
pub fn detect_tailnet_ipv6(iface: &str, prefix: Ipv6Net) -> io::Result<Option<Ipv6Addr>> {
    match fs::read_to_string("/proc/net/if_inet6") {
        Ok(raw) => Ok(detect_tailnet_ipv6_from_str(&raw, iface, prefix)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    #[test]
    fn loopback_sockopts_and_zero_skip_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_reuseaddr(listener.as_fd(), true).unwrap();
        assert_ne!(
            getsockopt_raw::<c_int>(listener.as_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR)
                .unwrap(),
            0
        );
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_srv, _) = listener.accept().unwrap();
        let fd = client.as_fd();
        set_tcp_nodelay(fd, true).unwrap();
        assert_ne!(
            getsockopt_raw::<c_int>(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY).unwrap(),
            0
        );
        set_tcp_nodelay(fd, false).unwrap();
        assert_eq!(
            getsockopt_raw::<c_int>(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY).unwrap(),
            0
        );
        set_nonblocking(fd, true).unwrap();
        assert!(is_nonblocking(fd).unwrap());
        set_nonblocking(fd, false).unwrap();
        assert!(!is_nonblocking(fd).unwrap());
        assert!(take_socket_error(fd).unwrap().is_none());
        set_keepalive(
            fd,
            KeepaliveParams {
                enabled: true,
                idle_sec: 60,
                intvl_sec: 15,
                count: 4,
            },
        )
        .unwrap();
        assert_eq!(
            getsockopt_raw::<c_int>(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE).unwrap(),
            60
        );
        assert_eq!(
            getsockopt_raw::<c_int>(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL).unwrap(),
            15
        );
        assert_eq!(
            getsockopt_raw::<c_int>(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT).unwrap(),
            4
        );
        assert!(
            set_keepalive(
                fd,
                KeepaliveParams {
                    enabled: true,
                    idle_sec: 0,
                    intvl_sec: 15,
                    count: 4
                }
            )
            .is_err()
        );
        set_keepalive(
            fd,
            KeepaliveParams {
                enabled: false,
                idle_sec: 0,
                intvl_sec: 0,
                count: 0,
            },
        )
        .unwrap();
        assert!(set_tcp_user_timeout(fd, 5_000).unwrap());
        assert!(!set_tcp_user_timeout(fd, 0).unwrap());
        assert_eq!(get_tcp_user_timeout(fd).unwrap(), 5_000);
        assert!(set_tcp_notsent_lowat(fd, 16_384).unwrap());
        assert!(!set_tcp_notsent_lowat(fd, 0).unwrap());
        assert_eq!(get_tcp_notsent_lowat(fd).unwrap(), 16_384);
        assert!(set_max_pacing_rate(fd, 1_000_000).unwrap());
        assert!(!set_max_pacing_rate(fd, 0).unwrap());
        assert_eq!(get_max_pacing_rate(fd).unwrap(), 1_000_000);
        assert!(set_max_pacing_rate(fd, u64::from(u32::MAX)).is_err());
    }
    #[test]
    fn congestion_algo_and_original_dst_loopback() {
        let l4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let c4 = TcpStream::connect(l4.local_addr().unwrap()).unwrap();
        let (s4, _) = l4.accept().unwrap();
        let cur = get_congestion_algo(c4.as_fd()).unwrap();
        assert!(!cur.is_empty());
        set_and_verify_congestion_algo(c4.as_fd(), &cur).unwrap();
        probe_congestion_algo(&cur).unwrap();
        for bad in ["", "bad\0cc", "aaaaaaaaaaaaaaaa", "no_such_cc_xyz"] {
            assert!(set_congestion_algo(c4.as_fd(), bad).is_err());
        }
        if let Ok(dst) = original_dst(s4.as_fd(), false) {
            assert_eq!(dst, s4.local_addr().unwrap());
        }
        if let Ok(l6) = TcpListener::bind("[::1]:0") {
            let _c6 = TcpStream::connect(l6.local_addr().unwrap()).unwrap();
            let (s6, _) = l6.accept().unwrap();
            if let Ok(dst) = original_dst(s6.as_fd(), true) {
                assert_eq!(dst, s6.local_addr().unwrap());
            }
        }
    }
    #[test]
    fn pipe_splice_and_msg_peek_loopback() {
        use std::io::{Read, Write};
        let pipe = create_pipe_pair(65_536).unwrap();
        assert!(
            is_nonblocking(pipe.read.as_fd()).unwrap()
                && is_nonblocking(pipe.write.as_fd()).unwrap()
        );
        assert!(is_cloexec(pipe.read.as_fd()).unwrap() && is_cloexec(pipe.write.as_fd()).unwrap());
        assert!(create_pipe_pair(usize::MAX).unwrap().capacity.is_none());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (srv, _) = l.accept().unwrap();
        set_nonblocking(srv.as_fd(), true).unwrap();
        let mut peek = [0u8; 32];
        assert_eq!(
            recv_peek_nonblocking(srv.as_fd(), &mut peek)
                .unwrap_err()
                .kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(recv_peek_nonblocking(srv.as_fd(), &mut []).unwrap(), 0);
        let msg = b"tailscale-splice-peek";
        client.write_all(msg).unwrap();
        let mut got = 0usize;
        for _ in 0..40 {
            match recv_peek_nonblocking(srv.as_fd(), &mut peek) {
                Ok(n) if n >= msg.len() => {
                    got = n;
                    break;
                }
                Ok(_) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("peek failed: {e}"),
            }
        }
        assert_eq!(&peek[..got], msg);
        let mut in_pipe = 0usize;
        while in_pipe < msg.len() {
            match splice_once(srv.as_fd(), pipe.write.as_fd(), msg.len() - in_pipe) {
                Ok(n) => {
                    assert!(n > 0);
                    in_pipe += n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("splice in failed: {e}"),
            }
        }
        assert_eq!(
            splice_once(srv.as_fd(), pipe.write.as_fd(), 64)
                .unwrap_err()
                .kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(splice_once(srv.as_fd(), pipe.write.as_fd(), 0).unwrap(), 0);
        let mut out = 0usize;
        while out < in_pipe {
            match splice_once(pipe.read.as_fd(), srv.as_fd(), in_pipe - out) {
                Ok(n) => {
                    assert!(n > 0);
                    out += n;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("splice out failed: {e}"),
            }
        }
        let mut echoed = [0u8; 21];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, msg);
    }
    #[test]
    fn sd_notify_and_watchdog_parser() {
        let sock_path = std::env::temp_dir().join(format!("ts-notify-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let rx = UnixDatagram::bind(&sock_path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert!(sd_notify_to(sock_path.to_str().unwrap(), "READY=1").unwrap());
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let _ = fs::remove_file(&sock_path);
        let abs = format!("tailscale-splitter-notify-{}", std::process::id());
        let rx_abs =
            UnixDatagram::bind_addr(&UnixSocketAddr::from_abstract_name(abs.as_bytes()).unwrap())
                .unwrap();
        rx_abs
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(sd_notify_to(&format!("@{abs}"), "WATCHDOG=1").unwrap());
        let n = rx_abs.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"WATCHDOG=1");
        assert!(!sd_notify_to("", "READY=1").unwrap());
        for (s, st) in [("/tmp/x", ""), ("rel.sock", "READY=1"), ("@", "READY=1")] {
            assert!(sd_notify_to(s, st).is_err());
        }
        assert_eq!(
            parse_watchdog_usec(Some("30000000"), None, 100),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_watchdog_usec(Some("30000000"), Some("100"), 100),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_watchdog_usec(Some("30000000"), Some("101"), 100),
            None
        );
        assert_eq!(parse_watchdog_usec(Some("0"), None, 100), None);
        assert_eq!(parse_watchdog_usec(Some("bad"), None, 100), None);
        assert_eq!(
            watchdog_heartbeat_interval(Some(Duration::from_secs(30)), true, 0.5, 15),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            watchdog_heartbeat_interval(None, true, 0.5, 15),
            Some(Duration::from_secs(15))
        );
        assert_eq!(watchdog_heartbeat_interval(None, false, 0.5, 15), None);
        assert_eq!(
            watchdog_heartbeat_interval(Some(Duration::from_secs(30)), true, 1.0, 15),
            None
        );
    }
    #[test]
    fn proc_if_inet6_parser_and_tailnet_detect() {
        let ula: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        let sample = "\
00000000000000000000000000000001 01 80 10 80 lo\n\
fe800000000000000000000000000001 03 40 20 80 tailscale0\n\
fd7a115ca1e0000000000000000000aa 03 80 00 40 tailscale0\n\
fd7a115ca1e0000000000000000000bb 03 80 00 20 tailscale0\n\
fd7a115ca1e0000000000000000000cc 03 80 00 80 tailscale0\n\
fd7a115ca1e0000000000000000000dd 02 80 00 80 eth0\n\
malformed line\n";
        assert_eq!(parse_proc_if_inet6(sample).len(), 6);
        assert_eq!(
            detect_tailnet_ipv6_from_str(sample, "tailscale0", ula),
            Some("fd7a:115c:a1e0::cc".parse().unwrap())
        );
        let dep = "fd7a115ca1e0000000000000000000bb 03 80 00 20 tailscale0\n";
        assert_eq!(
            detect_tailnet_ipv6_from_str(dep, "tailscale0", ula),
            Some("fd7a:115c:a1e0::bb".parse().unwrap())
        );
        assert_eq!(detect_tailnet_ipv6_from_str(sample, "wlan0", ula), None);
        assert_eq!(
            detect_tailnet_ipv6("nonexistent_iface_xyz", ula).unwrap(),
            None
        );
    }
}
