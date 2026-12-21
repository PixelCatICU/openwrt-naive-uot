//! Linux TProxy TCP + UDP inbound (`IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`).

use crate::inbound::RouterContext;
use std::io;
use std::sync::Arc;

#[cfg(not(target_os = "linux"))]
pub async fn serve_tproxy(_ctx: Arc<RouterContext>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TProxy inbound is only supported on Linux/OpenWrt",
    ))
}

#[cfg(target_os = "linux")]
pub async fn serve_tproxy(ctx: Arc<RouterContext>) -> io::Result<()> {
    linux_tproxy::serve_tproxy_linux(ctx).await
}

#[cfg(target_os = "linux")]
mod linux_tproxy {
    use crate::inbound::{relay_tcp, RouterContext, UdpRelayPool, UdpReply};
    use crate::socks5::{set_socket_mark, TargetAddr};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io;
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use tokio::io::unix::AsyncFd;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    fn bind_transparent_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_reuse_address(true)?;
        if addr.is_ipv6() {
            sock.set_only_v6(true)?;
        }
        set_ip_transparent(sock.as_raw_fd(), addr.is_ipv6())?;
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        sock.listen(512)?;
        let std_listener: std::net::TcpListener = sock.into();
        TcpListener::from_std(std_listener)
    }

    fn bind_transparent_udp(addr: SocketAddr) -> io::Result<Socket> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        if addr.is_ipv6() {
            sock.set_only_v6(true)?;
        }
        set_ip_transparent(sock.as_raw_fd(), addr.is_ipv6())?;
        set_recv_orig_dst(sock.as_raw_fd(), addr.is_ipv6())?;
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        Ok(sock)
    }

    fn set_ip_transparent(fd: i32, is_v6: bool) -> io::Result<()> {
        let val: libc::c_int = 1;
        let (level, opt) = if is_v6 {
            (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
        } else {
            (libc::SOL_IP, libc::IP_TRANSPARENT)
        };
        let ret = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &val as *const _ as *const libc::c_void,
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_recv_orig_dst(fd: i32, is_v6: bool) -> io::Result<()> {
        let val: libc::c_int = 1;
        let (level, opt) = if is_v6 {
            (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
        } else {
            (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
        };
        let ret = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &val as *const _ as *const libc::c_void,
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub async fn serve_tproxy_linux(ctx: Arc<RouterContext>) -> io::Result<()> {
        let v4_addr: SocketAddr = ctx
            .cfg
            .tproxy
            .listen_v4
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid tproxy.listen_v4: {e}")))?;

        let tcp_v4 = bind_transparent_tcp(v4_addr)?;
        let udp_v4 = bind_transparent_udp(v4_addr)?;

        let (reply_tx, mut reply_rx) = mpsc::channel::<UdpReply>(256);
        let udp_pool = UdpRelayPool::new(ctx.clone(), reply_tx);

        // Reply writer for TProxy UDP (binds transparent socket to original remote src addr and sends to LAN client)
        let so_mark = ctx.cfg.so_mark;
        tokio::spawn(async move {
            while let Some(reply) = reply_rx.recv().await {
                let _ = send_tproxy_udp_reply(reply.src, reply.dst, &reply.payload, so_mark);
            }
        });

        spawn_tproxy_tcp_loop(ctx.clone(), tcp_v4);
        spawn_tproxy_udp_loop(udp_pool.clone(), udp_v4)?;

        if ctx.cfg.ipv6 {
            if let Ok(v6_addr) = ctx.cfg.tproxy.listen_v6.parse::<SocketAddr>() {
                if let Ok(tcp_v6) = bind_transparent_tcp(v6_addr) {
                    spawn_tproxy_tcp_loop(ctx.clone(), tcp_v6);
                }
                if let Ok(udp_v6) = bind_transparent_udp(v6_addr) {
                    let _ = spawn_tproxy_udp_loop(udp_pool.clone(), udp_v6);
                }
            }
        }

        eprintln!(
            "[tproxy] listening on v4={} (ipv6={})",
            ctx.cfg.tproxy.listen_v4, ctx.cfg.ipv6
        );
        std::future::pending::<()>().await;
        Ok(())
    }

    fn spawn_tproxy_tcp_loop(ctx: Arc<RouterContext>, listener: TcpListener) {
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    continue;
                };
                // On Linux TProxy sockets, local_addr() returns the original destination address!
                let Ok(orig_dst) = stream.local_addr() else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let c = ctx.clone();
                tokio::spawn(async move {
                    let _ = relay_tcp(c, Some(peer.ip()), TargetAddr::Ip(orig_dst), stream, Vec::new()).await;
                });
            }
        });
    }

    fn spawn_tproxy_udp_loop(pool: Arc<UdpRelayPool>, sock: Socket) -> io::Result<()> {
        let async_fd = unsafe { AsyncFd::register(sock)? };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok(mut guard) = async_fd.readable().await else {
                    break;
                };
                match recv_tproxy_udp(async_fd.as_raw_fd(), &mut buf) {
                    Ok((n, peer, orig_dst)) => {
                        let p = pool.clone();
                        let data = buf[..n].to_vec();
                        tokio::spawn(async move {
                            p.handle_packet(peer, orig_dst, data).await;
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                    }
                    Err(_) => {
                        guard.clear_ready();
                    }
                }
            }
        });
        Ok(())
    }

    fn recv_tproxy_udp(fd: i32, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        let mut src_storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 128];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = &mut src_storage as *mut _ as *mut libc::c_void;
        msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_buf.len() as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = sockaddr_storage_to_std(&src_storage)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid peer sockaddr"))?;

        let mut orig_dst = None;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let level = (*cmsg).cmsg_level;
                let ty = (*cmsg).cmsg_type;
                if level == libc::SOL_IP && ty == libc::IP_ORIGDSTADDR {
                    let sin = &*(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                    break;
                } else if level == libc::SOL_IPV6 && ty == libc::IPV6_ORIGDSTADDR {
                    let sin6 = &*(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6);
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V6(ip), port));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        let dst = orig_dst
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing ORIGDSTADDR cmsg"))?;
        Ok((n as usize, peer, dst))
    }

    fn sockaddr_storage_to_std(st: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match st.ss_family as libc::c_int {
            libc::AF_INET => {
                let sin = unsafe { &*(st as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::new(IpAddr::V4(ip), port))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(st as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(SocketAddr::new(IpAddr::V6(ip), port))
            }
            _ => None,
        }
    }

    fn send_tproxy_udp_reply(src: SocketAddr, dst: SocketAddr, payload: &[u8], so_mark: u32) -> io::Result<()> {
        let domain = match src {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        set_ip_transparent(sock.as_raw_fd(), src.is_ipv6())?;
        set_socket_mark(&sock, so_mark)?;
        sock.bind(&src.into())?;
        sock.send_to(payload, &dst.into())?;
        Ok(())
    }
}
