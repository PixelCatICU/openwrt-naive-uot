//! Linux TUN inbound (`/dev/net/tun`) with pure-Rust `smoltcp` userspace TCP stack
//! and direct IPv4/IPv6 UDP packet processing (full-cone NAT over UoT v2/v1 or Direct SO_MARK).

use crate::inbound::RouterContext;
use std::io;
use std::sync::Arc;

/// Platform-independent userspace TUN TCP/UDP stack and packet helpers (also unit-tested on macOS/Linux).
pub mod stack {
    use crate::socks5::normalize_socket_addr;
    use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::socket::tcp::{self, State as TcpState};
    use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
    use std::collections::{HashMap, VecDeque};
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::sync::Notify;

    pub struct TunBridgeDevice {
        pub mtu: usize,
        pub rx_queue: VecDeque<Vec<u8>>,
        pub tx_queue: VecDeque<Vec<u8>>,
    }

    impl TunBridgeDevice {
        pub fn new(mtu: usize) -> Self {
            Self {
                mtu,
                rx_queue: VecDeque::with_capacity(256),
                tx_queue: VecDeque::with_capacity(256),
            }
        }
    }

    pub struct BufRxToken(Vec<u8>);
    impl RxToken for BufRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    pub struct BufTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
    impl<'a> TxToken for BufTxToken<'a> {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len];
            let res = f(&mut buf);
            self.0.push_back(buf);
            res
        }
    }

    impl Device for TunBridgeDevice {
        type RxToken<'a> = BufRxToken where Self: 'a;
        type TxToken<'a> = BufTxToken<'a> where Self: 'a;

        fn receive(
            &mut self,
            _timestamp: SmolInstant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let pkt = self.rx_queue.pop_front()?;
            Some((BufRxToken(pkt), BufTxToken(&mut self.tx_queue)))
        }

        fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
            Some(BufTxToken(&mut self.tx_queue))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = self.mtu;
            caps
        }
    }

    /// Shared bounded bidirectional buffer between a `smoltcp` TCP socket and Tokio `VirtualTcpStream`.
    /// Properly registers wakers on backpressure (NEVER returns `Ok(0)` from `poll_write`!)
    /// and propagates TCP half-close (FIN) in both directions.
    pub struct TcpBridgeShared {
        pub to_app: VecDeque<u8>,
        pub to_app_eof: bool,
        pub to_app_closed: bool,
        pub app_read_waker: Option<Waker>,

        pub from_app: VecDeque<u8>,
        pub from_app_shutdown: bool,
        pub smol_closed: bool,
        pub app_write_waker: Option<Waker>,

        pub max_buf: usize,
    }

    impl TcpBridgeShared {
        pub fn new(max_buf: usize) -> Self {
            Self {
                to_app: VecDeque::new(),
                to_app_eof: false,
                to_app_closed: false,
                app_read_waker: None,
                from_app: VecDeque::new(),
                from_app_shutdown: false,
                smol_closed: false,
                app_write_waker: None,
                max_buf: max_buf.max(1024),
            }
        }
    }

    /// Virtual `AsyncRead`/`AsyncWrite` stream bridging a `smoltcp` TCP socket to Tokio `relay_tcp`.
    pub struct VirtualTcpStream {
        shared: Arc<Mutex<TcpBridgeShared>>,
        tun_notify: Arc<Notify>,
    }

    impl VirtualTcpStream {
        pub fn new(shared: Arc<Mutex<TcpBridgeShared>>, tun_notify: Arc<Notify>) -> Self {
            Self { shared, tun_notify }
        }
    }

    impl Drop for VirtualTcpStream {
        fn drop(&mut self) {
            {
                let mut st = self.shared.lock().unwrap();
                st.to_app_closed = true;
                st.from_app_shutdown = true;
                st.to_app.clear();
                st.app_read_waker = None;
                st.app_write_waker = None;
            }
            self.tun_notify.notify_one();
        }
    }

    impl AsyncRead for VirtualTcpStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut notify_tun = false;
            let poll = {
                let mut st = self.shared.lock().unwrap();
                if !st.to_app.is_empty() {
                    let mut remaining = buf.remaining();
                    while remaining > 0 && !st.to_app.is_empty() {
                        let (s1, _) = st.to_app.as_slices();
                        let n = s1.len().min(remaining);
                        buf.put_slice(&s1[..n]);
                        st.to_app.drain(..n);
                        remaining -= n;
                    }
                    notify_tun = true;
                    Poll::Ready(Ok(()))
                } else if st.to_app_eof || st.smol_closed {
                    Poll::Ready(Ok(()))
                } else {
                    st.app_read_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            };
            if notify_tun {
                self.tun_notify.notify_one();
            }
            poll
        }
    }

    impl AsyncWrite for VirtualTcpStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut notify_tun = false;
            let poll = {
                let mut st = self.shared.lock().unwrap();
                if st.smol_closed || st.from_app_shutdown {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TUN TCP socket closed",
                    )))
                } else {
                    let avail = st.max_buf.saturating_sub(st.from_app.len());
                    if avail == 0 {
                        st.app_write_waker = Some(cx.waker().clone());
                        notify_tun = true;
                        Poll::Pending
                    } else {
                        let n = buf.len().min(avail);
                        st.from_app.extend(&buf[..n]);
                        notify_tun = true;
                        Poll::Ready(Ok(n))
                    }
                }
            };
            if notify_tun {
                self.tun_notify.notify_one();
            }
            poll
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.tun_notify.notify_one();
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            {
                let mut st = self.shared.lock().unwrap();
                st.from_app_shutdown = true;
            }
            self.tun_notify.notify_one();
            Poll::Ready(Ok(()))
        }
    }

    /// Outcome of ingesting a single raw IP packet into `TunStack`.
    pub enum IngestEvent {
        None,
        Udp {
            src: SocketAddr,
            dst: SocketAddr,
            payload: Vec<u8>,
        },
        NewTcp {
            src: SocketAddr,
            dst: SocketAddr,
            stream: VirtualTcpStream,
        },
    }

    /// Self-contained userspace `smoltcp` TCP stack driver over IP packets.
    pub struct TunStack {
        pub dev: TunBridgeDevice,
        iface: Interface,
        sockets: SocketSet<'static>,
        tcp_bridges: HashMap<SocketHandle, Arc<Mutex<TcpBridgeShared>>>,
        active_tuples: HashMap<(SocketAddr, SocketAddr), SocketHandle>,
        pub tun_notify: Arc<Notify>,
        tcp_buf_size: usize,
        max_tcp_sockets: usize,
        ipv6_enabled: bool,
        epoch: Instant,
    }

    impl TunStack {
        pub fn new(
            mtu: usize,
            ipv4_cidr: &str,
            ipv6_cidr: &str,
            tcp_buf_size: usize,
            ipv6_enabled: bool,
        ) -> Self {
            let mut dev = TunBridgeDevice::new(mtu);
            let mut iface_cfg = Config::new(HardwareAddress::Ip);
            let seed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x4e61_6976_6555_6f54)
                ^ 0x4e61_6976_6555_6f54;
            iface_cfg.random_seed = seed;
            let epoch = Instant::now();
            let mut iface = Interface::new(iface_cfg, &mut dev, SmolInstant::from_micros(0));
            iface.set_any_ip(true);

            let (v4_ip, v4_pfx) =
                parse_v4_cidr(ipv4_cidr).unwrap_or((Ipv4Addr::new(172, 19, 0, 1), 30));
            let (v6_ip, v6_pfx) = parse_v6_cidr(ipv6_cidr)
                .unwrap_or((Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1), 126));

            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(v4_ip), v4_pfx));
                if ipv6_enabled {
                    let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(v6_ip), v6_pfx));
                }
            });

            // CRITICAL for smoltcp 0.12 AnyIP: the default route's gateway MUST be one of
            // the interface's own `ip_addrs` (smoltcp checks `self.has_ip_addr(router_addr)`),
            // otherwise smoltcp silently drops every packet addressed to non-local IPs!
            let _ = iface.routes_mut().add_default_ipv4_route(v4_ip);
            if ipv6_enabled {
                let _ = iface.routes_mut().add_default_ipv6_route(v6_ip);
            }

            let tcp_buf_size = tcp_buf_size.max(4096);
            let max_tcp_sockets = if tcp_buf_size <= 16384 { 512 } else { 2048 };
            Self {
                dev,
                iface,
                sockets: SocketSet::new(vec![]),
                tcp_bridges: HashMap::new(),
                active_tuples: HashMap::new(),
                tun_notify: Arc::new(Notify::new()),
                tcp_buf_size,
                max_tcp_sockets,
                ipv6_enabled,
                epoch,
            }
        }

        /// Monotonic smoltcp clock immune to OpenWrt NTP wall-clock steps (`SmolInstant::now()` uses `SystemTime`).
        fn smol_now(&self) -> SmolInstant {
            let micros = self.epoch.elapsed().as_micros().min(i64::MAX as u128) as i64;
            SmolInstant::from_micros(micros)
        }

        pub fn active_tcp_count(&self) -> usize {
            self.tcp_bridges.len()
        }

        pub fn active_tuple_count(&self) -> usize {
            self.active_tuples.len()
        }

        /// Ingest one raw IPv4/IPv6 packet from the TUN interface.
        pub fn ingest_packet(&mut self, pkt: &[u8]) -> IngestEvent {
            if pkt.is_empty() {
                return IngestEvent::None;
            }
            if (pkt[0] >> 4) == 6 && !self.ipv6_enabled {
                return IngestEvent::None;
            }
            match inspect_ip_packet(pkt) {
                Some(IpPacketInfo::Udp { src, dst, payload }) => IngestEvent::Udp {
                    src,
                    dst,
                    payload: payload.to_vec(),
                },
                Some(IpPacketInfo::TcpSyn { src, dst }) => {
                    // Flush any queued packets from the same batch first so RST/FIN transitions settle
                    // before we inspect `old_dead` or open a temporary Listen socket.
                    if !self.dev.rx_queue.is_empty() {
                        let now = self.smol_now();
                        self.iface.poll(now, &mut self.dev, &mut self.sockets);
                    }

                    // Clean up stale tuple if the previous socket already closed / entered TimeWait
                    if let Some(&old_handle) = self.active_tuples.get(&(src, dst)) {
                        let old_dead = matches!(
                            self.sockets.get::<tcp::Socket>(old_handle).state(),
                            TcpState::Closed | TcpState::TimeWait
                        );
                        if old_dead {
                            self.cleanup_handle(old_handle);
                        } else {
                            // Retransmitted SYN for an existing live socket
                            self.dev.rx_queue.push_back(pkt.to_vec());
                            return IngestEvent::None;
                        }
                    }

                    if self.tcp_bridges.len() >= self.max_tcp_sockets {
                        return IngestEvent::None;
                    }

                    let rx_buf = tcp::SocketBuffer::new(vec![0u8; self.tcp_buf_size]);
                    let tx_buf = tcp::SocketBuffer::new(vec![0u8; self.tcp_buf_size]);
                    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                    sock.set_nagle_enabled(false);
                    sock.set_timeout(Some(SmolDuration::from_secs(60)));
                    sock.set_keep_alive(Some(SmolDuration::from_secs(30)));
                    let listen_ep = IpListenEndpoint {
                        addr: Some(to_smol_ip(dst.ip())),
                        port: dst.port(),
                    };
                    if sock.listen(listen_ep).is_err() {
                        return IngestEvent::None;
                    }
                    let handle = self.sockets.add(sock);
                    // Feed SYN immediately so smoltcp binds this exact socket to `src` (and rejects bad checksums)
                    self.dev.rx_queue.push_back(pkt.to_vec());
                    let now = self.smol_now();
                    self.iface.poll(now, &mut self.dev, &mut self.sockets);

                    let state = self.sockets.get::<tcp::Socket>(handle).state();
                    if matches!(state, TcpState::Listen | TcpState::Closed) {
                        // smoltcp rejected the SYN (e.g. bad checksum); do not leak socket or spawn relay
                        self.sockets.remove(handle);
                        return IngestEvent::None;
                    }

                    let shared = Arc::new(Mutex::new(TcpBridgeShared::new(self.tcp_buf_size)));
                    self.tcp_bridges.insert(handle, shared.clone());
                    self.active_tuples.insert((src, dst), handle);
                    let stream = VirtualTcpStream::new(shared, self.tun_notify.clone());
                    IngestEvent::NewTcp { src, dst, stream }
                }
                Some(IpPacketInfo::TcpOther) => {
                    self.dev.rx_queue.push_back(pkt.to_vec());
                    IngestEvent::None
                }
                None => IngestEvent::None,
            }
        }

        /// Poll smoltcp, pump data between all active `VirtualTcpStream`s and smoltcp sockets,
        /// clean up closed sockets, and return the recommended delay before the next timer poll.
        pub fn poll_and_pump(&mut self) -> Duration {
            let now = self.smol_now();
            self.iface.poll(now, &mut self.dev, &mut self.sockets);

            let mut dead_handles = Vec::new();
            let mut wakers_to_wake = Vec::new();

            for (&handle, shared) in self.tcp_bridges.iter() {
                let sock = self.sockets.get_mut::<tcp::Socket>(handle);
                let mut st = shared.lock().unwrap();
                let mut woke_reader = false;
                let mut woke_writer = false;

                // 1. Pull from smoltcp RX -> to_app (respecting bounded max_buf)
                if !st.to_app_closed && sock.can_recv() {
                    let avail = st.max_buf.saturating_sub(st.to_app.len());
                    if avail > 0 {
                        let mut pulled = 0usize;
                        let _ = sock.recv(|data| {
                            let take = data.len().min(avail);
                            st.to_app.extend(&data[..take]);
                            pulled = take;
                            (take, ())
                        });
                        if pulled > 0 {
                            woke_reader = true;
                        }
                    }
                }

                // 2. Propagate client FIN (half-close) once all RX data has been drained
                let state = sock.state();
                if !st.to_app_eof
                    && !sock.can_recv()
                    && !sock.may_recv()
                    && !matches!(
                        state,
                        TcpState::Listen | TcpState::SynReceived | TcpState::SynSent
                    )
                {
                    st.to_app_eof = true;
                    woke_reader = true;
                }

                // 3. Push from_app -> smoltcp TX (draining both VecDeque slices if space allows)
                for _ in 0..2 {
                    if !sock.can_send() || st.from_app.is_empty() {
                        break;
                    }
                    let (s1, _) = st.from_app.as_slices();
                    if s1.is_empty() {
                        break;
                    }
                    match sock.send_slice(s1) {
                        Ok(sent) if sent > 0 => {
                            st.from_app.drain(..sent);
                            woke_writer = true;
                        }
                        _ => break,
                    }
                }

                // 4. Propagate app shutdown (FIN) or abrupt drop on handshake (RST)
                if st.from_app_shutdown && st.from_app.is_empty() {
                    if st.to_app_closed
                        && matches!(sock.state(), TcpState::Listen | TcpState::SynReceived)
                    {
                        sock.abort();
                    } else if matches!(
                        sock.state(),
                        TcpState::Established
                            | TcpState::CloseWait
                            | TcpState::Listen
                            | TcpState::SynReceived
                    ) {
                        sock.close();
                    }
                }

                if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait)
                    && (st.to_app_closed || !sock.can_recv())
                {
                    st.smol_closed = true;
                    st.to_app_eof = true;
                    woke_reader = true;
                    woke_writer = true;
                    dead_handles.push(handle);
                }

                if woke_reader {
                    if let Some(w) = st.app_read_waker.take() {
                        wakers_to_wake.push(w);
                    }
                }
                if woke_writer {
                    if let Some(w) = st.app_write_waker.take() {
                        wakers_to_wake.push(w);
                    }
                }
            }

            for w in wakers_to_wake {
                w.wake();
            }

            for handle in dead_handles {
                self.cleanup_handle(handle);
            }

            // Re-poll immediately so outgoing segments / FINs / ACKs enter tx_queue right away
            let now2 = self.smol_now();
            self.iface.poll(now2, &mut self.dev, &mut self.sockets);

            if self.tcp_bridges.is_empty() {
                Duration::from_millis(500)
            } else {
                match self.iface.poll_delay(now2, &self.sockets) {
                    Some(d) => Duration::from_millis(d.total_millis().clamp(1, 50)),
                    None => Duration::from_millis(50),
                }
            }
        }

        fn cleanup_handle(&mut self, handle: SocketHandle) {
            if let Some(shared) = self.tcp_bridges.remove(&handle) {
                let (rw, ww) = {
                    let mut st = shared.lock().unwrap();
                    st.smol_closed = true;
                    st.to_app_eof = true;
                    (st.app_read_waker.take(), st.app_write_waker.take())
                };
                if let Some(w) = rw {
                    w.wake();
                }
                if let Some(w) = ww {
                    w.wake();
                }
            }
            self.active_tuples.retain(|_, h| *h != handle);
            self.sockets.remove(handle);
        }
    }

    fn parse_v4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
        let (ip_s, pfx_s) = cidr.split_once('/')?;
        let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
        let pfx: u8 = pfx_s.trim().parse().ok()?;
        if pfx > 32 {
            return None;
        }
        Some((ip, pfx))
    }

    fn parse_v6_cidr(cidr: &str) -> Option<(Ipv6Addr, u8)> {
        let (ip_s, pfx_s) = cidr.split_once('/')?;
        let ip: Ipv6Addr = ip_s.trim().parse().ok()?;
        let pfx: u8 = pfx_s.trim().parse().ok()?;
        if pfx > 128 {
            return None;
        }
        Some((ip, pfx))
    }

    fn to_smol_ip(ip: IpAddr) -> IpAddress {
        match ip {
            IpAddr::V4(v4) => IpAddress::Ipv4(v4),
            IpAddr::V6(v6) => IpAddress::Ipv6(v6),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum IpPacketInfo<'a> {
        TcpSyn { src: SocketAddr, dst: SocketAddr },
        TcpOther,
        Udp { src: SocketAddr, dst: SocketAddr, payload: &'a [u8] },
    }

    /// Inspect a raw IPv4 or IPv6 packet, validating header lengths, total/payload length bounds,
    /// IPv4 fragmentation flags, IPv6 extension headers, and L4 TCP/UDP header bounds.
    pub fn inspect_ip_packet(pkt: &[u8]) -> Option<IpPacketInfo<'_>> {
        if pkt.is_empty() {
            return None;
        }
        let version = pkt[0] >> 4;
        match version {
            4 => {
                if pkt.len() < 20 {
                    return None;
                }
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                    return None;
                }
                // Reject IPv4 fragments (MF bit 0x2000 or non-zero fragment offset 0x1fff)
                let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
                if (frag & 0x3fff) != 0 {
                    return None;
                }
                let proto = pkt[9];
                let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
                let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
                let l4 = &pkt[ihl..total_len];
                classify_l4(proto, src_ip, dst_ip, l4)
            }
            6 => {
                if pkt.len() < 40 {
                    return None;
                }
                let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
                let end = 40usize.checked_add(payload_len)?;
                if end > pkt.len() {
                    return None;
                }
                let mut sb = [0u8; 16];
                let mut db = [0u8; 16];
                sb.copy_from_slice(&pkt[8..24]);
                db.copy_from_slice(&pkt[24..40]);
                let src_ip = IpAddr::V6(Ipv6Addr::from(sb));
                let dst_ip = IpAddr::V6(Ipv6Addr::from(db));

                // Walk standard IPv6 extension headers safely (bounded at 8)
                let mut next_hdr = pkt[6];
                let mut offset = 40usize;
                for _ in 0..8 {
                    match next_hdr {
                        6 | 17 => break,
                        // Hop-by-Hop (0), Routing (43), Destination Options (60)
                        0 | 43 | 60 => {
                            if offset + 2 > end {
                                return None;
                            }
                            let nh = pkt[offset];
                            let ext_len = ((pkt[offset + 1] as usize) + 1) * 8;
                            if offset + ext_len > end {
                                return None;
                            }
                            next_hdr = nh;
                            offset += ext_len;
                        }
                        // Fragment header (44): only accept atomic (offset=0, M=0)
                        44 => {
                            if offset + 8 > end {
                                return None;
                            }
                            let frag_off_m = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                            if (frag_off_m & 0xfff9) != 0 {
                                return None;
                            }
                            next_hdr = pkt[offset];
                            offset += 8;
                        }
                        _ => return None,
                    }
                }
                classify_l4(next_hdr, src_ip, dst_ip, &pkt[offset..end])
            }
            _ => None,
        }
    }

    fn classify_l4<'a>(
        proto: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        l4: &'a [u8],
    ) -> Option<IpPacketInfo<'a>> {
        match proto {
            6 => {
                // TCP
                if l4.len() < 20 {
                    return None;
                }
                let data_offset = ((l4[12] >> 4) as usize) * 4;
                if data_offset < 20 || data_offset > l4.len() {
                    return None;
                }
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let flags = l4[13];
                // Pure SYN (SYN=1, ACK=0, RST=0, FIN=0)
                let is_syn = (flags & 0x17) == 0x02;
                if is_syn {
                    Some(IpPacketInfo::TcpSyn {
                        src: SocketAddr::new(src_ip, src_port),
                        dst: SocketAddr::new(dst_ip, dst_port),
                    })
                } else {
                    Some(IpPacketInfo::TcpOther)
                }
            }
            17 => {
                // UDP
                if l4.len() < 8 {
                    return None;
                }
                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                if udp_len < 8 || udp_len > l4.len() {
                    return None;
                }
                Some(IpPacketInfo::Udp {
                    src: SocketAddr::new(src_ip, src_port),
                    dst: SocketAddr::new(dst_ip, dst_port),
                    payload: &l4[8..udp_len],
                })
            }
            _ => None,
        }
    }

    /// Build a complete IPv4 or IPv6 UDP reply packet with accurate IP & UDP checksums.
    /// Automatically unmaps IPv4-mapped IPv6 addresses.
    pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
        let src = normalize_socket_addr(src);
        let dst = normalize_socket_addr(dst);
        match (src, dst) {
            (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
                let udp_len = 8 + payload.len();
                let total_len = 20 + udp_len;
                if total_len > 65535 {
                    return None;
                }
                let mut pkt = vec![0u8; total_len];
                pkt[0] = 0x45;
                pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                pkt[6] = 0x40; // DF
                pkt[8] = 64; // TTL
                pkt[9] = 17; // UDP
                pkt[12..16].copy_from_slice(&s4.ip().octets());
                pkt[16..20].copy_from_slice(&d4.ip().octets());
                let ip_ck = internet_checksum(&pkt[0..20]);
                pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

                pkt[20..22].copy_from_slice(&s4.port().to_be_bytes());
                pkt[22..24].copy_from_slice(&d4.port().to_be_bytes());
                pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[28..].copy_from_slice(payload);

                let udp_ck = udp_v4_checksum(s4.ip().octets(), d4.ip().octets(), &pkt[20..]);
                pkt[26..28].copy_from_slice(&udp_ck.to_be_bytes());
                Some(pkt)
            }
            (SocketAddr::V6(s6), SocketAddr::V6(d6)) => {
                let udp_len = 8 + payload.len();
                if udp_len > 65535 {
                    return None;
                }
                let mut pkt = vec![0u8; 40 + udp_len];
                pkt[0] = 0x60;
                pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[6] = 17; // Next Header: UDP
                pkt[7] = 64; // Hop Limit
                pkt[8..24].copy_from_slice(&s6.ip().octets());
                pkt[24..40].copy_from_slice(&d6.ip().octets());

                pkt[40..42].copy_from_slice(&s6.port().to_be_bytes());
                pkt[42..44].copy_from_slice(&d6.port().to_be_bytes());
                pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[48..].copy_from_slice(payload);

                let udp_ck = udp_v6_checksum(s6.ip().octets(), d6.ip().octets(), &pkt[40..]);
                pkt[46..48].copy_from_slice(&udp_ck.to_be_bytes());
                Some(pkt)
            }
            _ => None,
        }
    }

    pub fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = data.as_chunks::<2>();
        for &c in chunks {
            sum += u16::from_be_bytes(c) as u32;
        }
        if let Some(&last) = remainder.first() {
            sum += (last as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    pub fn udp_v4_checksum(src: [u8; 4], dst: [u8; 4], udp: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(12 + udp.len());
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(udp);
        let ck = internet_checksum(&pseudo);
        if ck == 0 {
            0xffff
        } else {
            ck
        }
    }

    pub fn udp_v6_checksum(src: [u8; 16], dst: [u8; 16], udp: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(40 + udp.len());
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(udp);
        let ck = internet_checksum(&pseudo);
        if ck == 0 {
            0xffff
        } else {
            ck
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn serve_tun(_ctx: Arc<RouterContext>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN inbound is only supported on Linux/OpenWrt",
    ))
}

#[cfg(target_os = "linux")]
pub async fn serve_tun(ctx: Arc<RouterContext>) -> io::Result<()> {
    linux_tun::serve_tun_linux(ctx).await
}

#[cfg(target_os = "linux")]
mod linux_tun {
    use super::stack::{build_udp_ip_packet, IngestEvent, TunStack};
    use crate::inbound::{relay_tcp, RouterContext, UdpRelayPool, UdpReply};
    use crate::socks5::TargetAddr;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::mpsc;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    // Linux `_IOW('T', 202, int)`: MIPS/PowerPC/SPARC use _IOC_WRITE=4 at shift 29 (0x8004_54ca);
    // x86/ARM/aarch64/RISC-V use _IOC_WRITE=1 at shift 30 (0x4004_54ca).
    #[cfg(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))]
    const TUNSETIFF: libc::c_ulong = 0x8004_54ca;
    #[cfg(not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64"
    )))]
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    fn open_tun_device(name: &str) -> io::Result<std::fs::File> {
        let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
        let mut req = IfReq {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0; 22],
        };
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(libc::IFNAMSIZ - 1);
        for (dst_byte, &src_byte) in req.ifr_name[..copy_len].iter_mut().zip(bytes) {
            *dst_byte = src_byte as libc::c_char;
        }
        let ret = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        // Set non-blocking
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }

    pub async fn serve_tun_linux(ctx: Arc<RouterContext>) -> io::Result<()> {
        let tun_file = open_tun_device(&ctx.cfg.tun.name)?;
        let mtu = ctx.cfg.tun.mtu;
        // SAFETY: `tun_file` is an exclusively owned, open, non-blocking TUN file descriptor
        // whose lifetime is managed solely by `AsyncFd`.
        let tun_fd = unsafe { AsyncFd::register(tun_file)? };

        let tcp_buf_size = if ctx.cfg.low_mem_mode { 16384 } else { 65535 };
        let mut stack = TunStack::new(
            mtu,
            &ctx.cfg.tun.ipv4,
            &ctx.cfg.tun.ipv6,
            tcp_buf_size,
            ctx.cfg.ipv6,
        );
        let tun_notify = stack.tun_notify.clone();

        let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<UdpReply>(256);
        let udp_pool = UdpRelayPool::new(ctx.clone(), udp_reply_tx);

        let mut pkt_buf = vec![0u8; mtu + 128];

        eprintln!(
            "[tun] started interface {} (mtu={}, ipv6={})",
            ctx.cfg.tun.name, mtu, ctx.cfg.ipv6
        );

        loop {
            // 1. Drain UDP replies into TUN tx queue
            while let Ok(reply) = udp_reply_rx.try_recv() {
                if let Some(ip_pkt) = build_udp_ip_packet(reply.src, reply.dst, &reply.payload) {
                    stack.dev.tx_queue.push_back(ip_pkt);
                }
            }

            // 2. Read available packets from /dev/net/tun without blocking (bounded batch per iteration)
            let mut got_tun = false;
            for _ in 0..128 {
                let n = unsafe {
                    libc::read(
                        tun_fd.as_raw_fd(),
                        pkt_buf.as_mut_ptr() as *mut libc::c_void,
                        pkt_buf.len(),
                    )
                };
                if n > 0 {
                    got_tun = true;
                    let pkt = &pkt_buf[..n as usize];
                    match stack.ingest_packet(pkt) {
                        IngestEvent::Udp { src, dst, payload } => {
                            let pool = udp_pool.clone();
                            tokio::spawn(async move {
                                pool.handle_packet(src, dst, payload).await;
                            });
                        }
                        IngestEvent::NewTcp { src, dst, stream } => {
                            let c = ctx.clone();
                            tokio::spawn(async move {
                                let _ = relay_tcp(
                                    c,
                                    Some(src.ip()),
                                    TargetAddr::Ip(dst),
                                    stream,
                                    Vec::new(),
                                )
                                .await;
                            });
                        }
                        IngestEvent::None => {}
                    }
                } else if n == 0 {
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        io::ErrorKind::Interrupted => continue,
                        io::ErrorKind::WouldBlock => break,
                        _ => return Err(err),
                    }
                }
            }

            // 3. Poll smoltcp & pump all TCP streams
            let next_delay = stack.poll_and_pump();

            // 4. Flush tx_queue to /dev/net/tun (retrying on EINTR; yielding on WouldBlock without spinning)
            let mut tx_blocked = false;
            'flush: while let Some(out_pkt) = stack.dev.tx_queue.pop_front() {
                loop {
                    let n = unsafe {
                        libc::write(
                            tun_fd.as_raw_fd(),
                            out_pkt.as_ptr() as *const libc::c_void,
                            out_pkt.len(),
                        )
                    };
                    if n >= 0 {
                        break;
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        // Cap backlog so memory stays bounded if kernel TUN queue stalls
                        if stack.dev.tx_queue.len() < 512 {
                            stack.dev.tx_queue.push_front(out_pkt);
                        }
                        tx_blocked = true;
                        break 'flush;
                    }
                    break;
                }
            }

            if !got_tun || tx_blocked {
                let wait_delay = if tx_blocked {
                    next_delay.min(std::time::Duration::from_millis(2))
                } else {
                    next_delay
                };
                tokio::select! {
                    _ = tokio::time::sleep(wait_delay) => {}
                    _ = tun_notify.notified(), if !tx_blocked => {}
                    guard = tun_fd.writable(), if tx_blocked => {
                        match guard {
                            Ok(mut g) => g.clear_ready(),
                            Err(e) => return Err(e),
                        }
                    }
                    guard = tun_fd.readable(), if !tx_blocked => {
                        match guard {
                            Ok(mut g) => g.clear_ready(),
                            Err(e) => return Err(e),
                        }
                    }
                    Some(reply) = udp_reply_rx.recv(), if !tx_blocked => {
                        if let Some(ip_pkt) = build_udp_ip_packet(reply.src, reply.dst, &reply.payload) {
                            stack.dev.tx_queue.push_back(ip_pkt);
                        }
                    }
                }
            }
        }
    }
}
