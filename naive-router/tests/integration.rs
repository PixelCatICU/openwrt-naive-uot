use naive_router::api::{handle_http_api, serve_api};
use naive_router::config::{
    ApiConfig, DnsConfig, DnsMode, LanAclConfig, LanAclDefault, LanAclEntry, LanDevicePolicy,
    ProxyMode, RouterConfig, RoutingMode, RulesConfig, UpstreamConfig,
};
use naive_router::dns::fakeip::FakeIpPool;
use naive_router::dns::wire::{
    build_ip_response, build_query, extract_answer_ips, has_edns0_opt, parse_question, QTYPE_A,
    QTYPE_AAAA, QTYPE_HTTPS, QTYPE_SVCB,
};
use naive_router::dns::SplitDnsService;
use naive_router::inbound::mixed::handle_mixed_client;
use naive_router::inbound::tun::stack::{
    build_udp_ip_packet, inspect_ip_packet, internet_checksum, IngestEvent, IpPacketInfo,
    TcpBridgeShared, TunStack, VirtualTcpStream,
};
use naive_router::inbound::{
    relay_tcp, DirectDnsCache, RouterContext, TrafficStats, UdpRelayPool, UpstreamManager,
};
use naive_router::router::domain_trie::DomainMatcher;
use naive_router::router::{Action, RuleEngine};
use naive_router::sniff::{is_quic_initial, sniff_tcp, SniffResult};
use naive_router::socks5::TargetAddr;
use naive_router::uot::{
    encode_v2_request, read_uot_packet, read_v2_request, write_uot_packet, UotConn,
    MAX_UDP_PAYLOAD, UOT_V1_MAGIC_HOST, UOT_V2_MAGIC_HOST,
};
use naive_router::uri::{parse_import_text, parse_naive_uri};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};

/// Spawn a mock SOCKS5 + PixelCatICU/forwardproxy UoT v1/v2 server that forwards UDP to real UDP sockets.
async fn spawn_mock_naive_uot_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = handle_mock_socks_uot(stream).await;
            });
        }
    });
    addr
}

async fn handle_mock_socks_uot(mut stream: TcpStream) -> std::io::Result<()> {
    // Greeting
    let mut g = [0u8; 3];
    stream.read_exact(&mut g).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    // Request
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let host = match hdr[3] {
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            stream.read_exact(&mut dom).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            String::from_utf8_lossy(&dom).into_owned()
        }
        _ => return Ok(()),
    };
    // Reply success
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let (is_connect, fixed_dest) = if host == UOT_V2_MAGIC_HOST {
        let (ic, dst) = read_v2_request(&mut stream).await?;
        (ic, Some(dst))
    } else if host == UOT_V1_MAGIC_HOST {
        (false, None)
    } else {
        return Ok(());
    };

    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let mut udp_buf = vec![0u8; 4096];

    loop {
        let (addr_opt, payload) = match read_uot_packet(&mut stream, is_connect).await {
            Ok(v) => v,
            Err(_) => break,
        };
        let target = addr_opt
            .or_else(|| fixed_dest.clone())
            .expect("target must exist");
        if let TargetAddr::Ip(sa) = target {
            // Simulate PixelCatICU/forwardproxy 198.18.0.0/15 SSRF drop
            if let IpAddr::V4(v4) = sa.ip() {
                if v4.octets()[0] == 198 && (v4.octets()[1] == 18 || v4.octets()[1] == 19) {
                    continue;
                }
            }
            udp.send_to(&payload, sa).await?;
            let (n, peer) =
                tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut udp_buf))
                    .await
                    .unwrap()?;
            write_uot_packet(&mut stream, is_connect, &TargetAddr::Ip(peer), &udp_buf[..n]).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_uot_v2_multiplexed_connected_and_v1() {
    let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = echo_udp.send_to(&reply, peer).await;
        }
    });

    let proxy_addr = spawn_mock_naive_uot_server().await.to_string();

    // 1. UoT v2 Multiplexed PacketConn mode
    let mut v2_mux = UotConn::dial_multiplexed(&proxy_addr, 2, Duration::from_secs(3))
        .await
        .unwrap();
    v2_mux
        .send_packet(&TargetAddr::Ip(echo_addr), b"hello-v2-mux")
        .await
        .unwrap();
    let (src, data) = v2_mux.recv_packet().await.unwrap();
    assert_eq!(src, TargetAddr::Ip(echo_addr));
    assert_eq!(data, b"echo:hello-v2-mux");
    v2_mux.shutdown().await.unwrap();

    // 2. UoT v2 Connected mode
    let mut v2_conn = UotConn::dial_connected(
        &proxy_addr,
        2,
        TargetAddr::Ip(echo_addr),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    v2_conn
        .send_packet(&TargetAddr::Ip(echo_addr), b"hello-v2-conn")
        .await
        .unwrap();
    let (src2, data2) = v2_conn.recv_packet().await.unwrap();
    assert_eq!(src2, TargetAddr::Ip(echo_addr));
    assert_eq!(data2, b"echo:hello-v2-conn");

    // 3. UoT v1 Legacy mode
    let mut v1 = UotConn::dial_multiplexed(&proxy_addr, 1, Duration::from_secs(3))
        .await
        .unwrap();
    v1.send_packet(&TargetAddr::Ip(echo_addr), b"hello-v1")
        .await
        .unwrap();
    let (src3, data3) = v1.recv_packet().await.unwrap();
    assert_eq!(src3, TargetAddr::Ip(echo_addr));
    assert_eq!(data3, b"echo:hello-v1");
}

#[tokio::test]
async fn test_uot_v2_ipv4_mapped_unmapping_and_bounds() {
    let mapped_v6 = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped()),
        53,
    );
    let hdr = encode_v2_request(true, &TargetAddr::Ip(mapped_v6)).unwrap();
    // Should be encoded as SOCKS_ATYP_IPV4 (0x01), not IPv6 (0x04)
    assert_eq!(hdr[0], 1);
    assert_eq!(hdr[1], 0x01);
    let mut cursor = std::io::Cursor::new(hdr);
    let (is_conn, decoded) = read_v2_request(&mut cursor).await.unwrap();
    assert!(is_conn);
    assert_eq!(
        decoded,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53))
    );

    // Reject empty FQDN
    assert!(encode_v2_request(true, &TargetAddr::Domain(String::new(), 53)).is_err());

    // Reject oversized UDP payload (> MAX_UDP_PAYLOAD) on both write and read
    let mut out = Vec::new();
    let big = vec![0u8; MAX_UDP_PAYLOAD + 1];
    assert!(write_uot_packet(&mut out, true, &decoded, &big).await.is_err());

    let mut oversized_wire = Vec::new();
    oversized_wire.extend_from_slice(&((MAX_UDP_PAYLOAD + 1) as u16).to_be_bytes());
    oversized_wire.extend_from_slice(&big);
    let mut r = std::io::Cursor::new(oversized_wire);
    assert!(read_uot_packet(&mut r, true).await.is_err());
}

#[test]
fn test_routing_engine_all_6_modes_and_precedence() {
    let dir = std::env::temp_dir().join(format!("naive_router_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    fs::write(
        dir.join("chinalist.txt"),
        "server=/baidu.com/114.114.114.114\nqq.com\nfull:exact-cn.test\n",
    )
    .unwrap();
    fs::write(dir.join("chnroute.txt"), "114.114.114.0/24\n223.5.5.0/24\n").unwrap();
    fs::write(dir.join("chnroute6.txt"), "2400:3200::/32\n").unwrap();
    // Base64-encoded "[AutoProxy 0.2.9]\n||google.com\n.youtube.com\n"
    fs::write(
        dir.join("gfwlist.txt"),
        "W0F1dG9Qcm94eSAwLjIuOV0KfHxnb29nbGUuY29tCi55b3V0dWJlLmNvbQo=",
    )
    .unwrap();
    // Include cosmetic hiding rules (`##` / `#@#`) that MUST NOT turn into domain blocks!
    fs::write(
        dir.join("adblock.txt"),
        "||doubleclick.net^\n0.0.0.0 ads.bad.com ads2.bad.com\ngithub.com##.sponsored-banner\nexample.org#@#.ad\n",
    )
    .unwrap();
    fs::write(dir.join("custom_direct.txt"), "my-direct.org\n1.2.3.4/32\n").unwrap();
    fs::write(dir.join("custom_proxy.txt"), "force-proxy.cn\n114.114.114.8/32\n").unwrap();
    fs::write(dir.join("custom_block.txt"), "blocked.site\n").unwrap();
    fs::write(dir.join("remote_whitelist.txt"), "remote-white.io\n").unwrap();
    fs::write(dir.join("remote_blacklist.txt"), "remote-black.cn\n").unwrap();

    let mut cfg = RouterConfig {
        rules: RulesConfig {
            dir: dir.to_string_lossy().into_owned(),
            ..RulesConfig::default()
        },
        upstream: UpstreamConfig {
            server_ips: vec!["45.33.32.156".to_string()],
            server_domains: vec!["vps.example.com".to_string()],
            ..UpstreamConfig::default()
        },
        lan_acl: LanAclConfig {
            default_policy: LanAclDefault::Default,
            rules: vec![
                LanAclEntry {
                    ip: "192.168.1.50".to_string(),
                    mac: String::new(),
                    policy: LanDevicePolicy::Direct,
                    remark: "TV".to_string(),
                },
                LanAclEntry {
                    ip: "192.168.1.60".to_string(),
                    mac: String::new(),
                    policy: LanDevicePolicy::Global,
                    remark: "Workstation".to_string(),
                },
            ],
        },
        ..RouterConfig::default()
    };

    let lan_normal = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
    let lan_direct = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
    let lan_direct_v6mapped = Some(IpAddr::V6(Ipv4Addr::new(192, 168, 1, 50).to_ipv6_mapped()));
    let lan_global = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60)));

    // Mode 1: BypassCn (default) — loads chinalist & chnroute, skips gfwlist on demand
    cfg.routing_mode = RoutingMode::BypassCn;
    cfg.block_quic_udp443 = true;
    let eng = RuleEngine::build(&cfg);
    assert_eq!(eng.stats().chinalist_domains, 3);
    assert_eq!(eng.stats().chnroute_v4, 2);
    assert_eq!(eng.stats().chnroute_v6, 1);
    assert_eq!(eng.stats().gfwlist_domains, 0);
    // Proxy server anti-loop
    assert_eq!(
        eng.decide(lan_global, Some("vps.example.com"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng.decide(
            lan_global,
            None,
            Some(IpAddr::V4(Ipv4Addr::new(45, 33, 32, 156))),
            false,
            443
        ),
        Action::Direct
    );
    // Private IP always direct
    assert_eq!(
        eng.decide(
            lan_global,
            None,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            false,
            80
        ),
        Action::Direct
    );
    // Adblock & Custom block (multi-host line works, cosmetic `##` does NOT block github.com!)
    assert_eq!(
        eng.decide(lan_normal, Some("a.doubleclick.net"), None, false, 443),
        Action::Block
    );
    assert_eq!(
        eng.decide(lan_normal, Some("ads2.bad.com"), None, false, 443),
        Action::Block
    );
    assert_eq!(
        eng.decide(lan_normal, Some("github.com"), None, false, 443),
        Action::Proxy
    );
    assert_eq!(
        eng.decide(lan_normal, Some("blocked.site"), None, false, 443),
        Action::Block
    );
    // Whitelist & Remote whitelist
    assert_eq!(
        eng.decide(lan_normal, Some("my-direct.org"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng.decide(lan_normal, Some("sub.remote-white.io"), None, false, 443),
        Action::Direct
    );
    // Proxy blacklist overrides CN IP for normal LAN clients
    assert_eq!(
        eng.decide(
            lan_normal,
            Some("force-proxy.cn"),
            Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 8))),
            false,
            443
        ),
        Action::Proxy
    );
    assert_eq!(
        eng.decide(lan_normal, Some("remote-black.cn"), None, false, 443),
        Action::Proxy
    );
    // LAN ACL Direct overrides even custom_proxy (and works for IPv4-mapped IPv6!)
    assert_eq!(
        eng.decide(lan_direct, Some("force-proxy.cn"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng.decide(lan_direct_v6mapped, Some("google.com"), None, false, 443),
        Action::Direct
    );
    // Normal BypassCn decisions
    assert_eq!(
        eng.decide(lan_normal, Some("www.baidu.com"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng.decide(
            lan_normal,
            None,
            Some(IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap())),
            false,
            443
        ),
        Action::Direct
    );
    // UDP 443 QUIC blocked on proxied traffic, UDP 53/3478 allowed
    assert_eq!(
        eng.decide(lan_normal, Some("youtube.com"), None, true, 443),
        Action::Block
    );
    assert_eq!(
        eng.decide(lan_normal, Some("youtube.com"), None, true, 3478),
        Action::Proxy
    );
    // LAN ACL Global
    assert_eq!(
        eng.decide(lan_global, Some("www.baidu.com"), None, false, 443),
        Action::Proxy
    );

    // WhitelistOnly mode: unlisted device MUST stay Direct even for custom_proxy.txt!
    let mut cfg_wl = cfg.clone();
    cfg_wl.lan_acl.default_policy = LanAclDefault::WhitelistOnly;
    let eng_wl = RuleEngine::build(&cfg_wl);
    assert_eq!(
        eng_wl.decide(lan_normal, Some("force-proxy.cn"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng_wl.decide(lan_global, Some("www.baidu.com"), None, false, 443),
        Action::Proxy
    );

    // Mode 2: ProxyForeign (GFWList) — loads gfwlist, skips chinalist & chnroute on demand
    cfg.routing_mode = RoutingMode::ProxyForeign;
    let eng_gfw = RuleEngine::build(&cfg);
    assert_eq!(eng_gfw.stats().gfwlist_domains, 2);
    assert_eq!(eng_gfw.stats().chinalist_domains, 0);
    assert_eq!(eng_gfw.stats().chnroute_v4, 0);
    assert_eq!(eng_gfw.stats().chnroute_v6, 0);
    assert_eq!(
        eng_gfw.decide(lan_normal, Some("www.google.com"), None, false, 443),
        Action::Proxy
    );
    assert_eq!(
        eng_gfw.decide(lan_normal, Some("m.youtube.com"), None, false, 443),
        Action::Proxy
    );
    assert_eq!(
        eng_gfw.decide(lan_normal, Some("example.com"), None, false, 443),
        Action::Direct
    );

    // Mode 3: Global — skips chinalist, chnroute, and gfwlist; keeps server/adblock/direct/proxy
    cfg.routing_mode = RoutingMode::Global;
    let eng_global = RuleEngine::build(&cfg);
    assert_eq!(eng_global.stats().chinalist_domains, 0);
    assert_eq!(eng_global.stats().chnroute_v4, 0);
    assert_eq!(eng_global.stats().chnroute_v6, 0);
    assert_eq!(eng_global.stats().gfwlist_domains, 0);
    assert!(eng_global.stats().adblock_domains > 0);
    assert!(eng_global.stats().direct_domains > 0);
    assert!(eng_global.stats().proxy_domains > 0);
    assert_eq!(
        eng_global.decide(lan_normal, Some("www.baidu.com"), None, false, 443),
        Action::Proxy
    );
    assert_eq!(
        eng_global.decide(lan_normal, Some("my-direct.org"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng_global.decide(lan_normal, Some("a.doubleclick.net"), None, false, 443),
        Action::Block
    );
    assert_eq!(
        eng_global.decide(lan_global, Some("vps.example.com"), None, false, 443),
        Action::Direct
    );

    // Per-device LAN ACL BypassCn/ProxyForeign under Global mode still loads required rulesets
    let mut cfg_acl_mix = cfg.clone();
    cfg_acl_mix.routing_mode = RoutingMode::Global;
    cfg_acl_mix.lan_acl.rules.push(LanAclEntry {
        ip: "192.168.1.70".to_string(),
        mac: String::new(),
        policy: LanDevicePolicy::BypassCn,
        remark: "BypassCn-Dev".to_string(),
    });
    cfg_acl_mix.lan_acl.rules.push(LanAclEntry {
        ip: "192.168.1.80".to_string(),
        mac: String::new(),
        policy: LanDevicePolicy::ProxyForeign,
        remark: "Gfw-Dev".to_string(),
    });
    let eng_acl_mix = RuleEngine::build(&cfg_acl_mix);
    assert_eq!(eng_acl_mix.stats().chinalist_domains, 3);
    assert_eq!(eng_acl_mix.stats().gfwlist_domains, 2);
    assert_eq!(
        eng_acl_mix.decide(
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 70))),
            Some("www.baidu.com"),
            None,
            false,
            443
        ),
        Action::Direct
    );
    assert_eq!(
        eng_acl_mix.decide(
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 80))),
            Some("www.google.com"),
            None,
            false,
            443
        ),
        Action::Proxy
    );
    assert_eq!(
        eng_acl_mix.decide(
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 80))),
            Some("example.com"),
            None,
            false,
            443
        ),
        Action::Direct
    );

    // Mode 4: BypassCnIp
    cfg.routing_mode = RoutingMode::BypassCnIp;
    let eng_ip = RuleEngine::build(&cfg);
    assert_eq!(
        eng_ip.decide(
            lan_normal,
            None,
            Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
            false,
            443
        ),
        Action::Direct
    );
    assert_eq!(
        eng_ip.decide(
            lan_normal,
            None,
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            false,
            443
        ),
        Action::Proxy
    );

    // Mode 5: Custom
    cfg.routing_mode = RoutingMode::Custom;
    let eng_custom = RuleEngine::build(&cfg);
    assert_eq!(
        eng_custom.decide(lan_normal, Some("google.com"), None, false, 443),
        Action::Direct
    );
    assert_eq!(
        eng_custom.decide(lan_normal, Some("force-proxy.cn"), None, false, 443),
        Action::Proxy
    );

    // Mode 6: Direct
    cfg.routing_mode = RoutingMode::Direct;
    let eng_direct = RuleEngine::build(&cfg);
    assert_eq!(
        eng_direct.decide(lan_normal, Some("google.com"), None, false, 443),
        Action::Direct
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_split_dns_adblock_fakeip_and_aaaa_filter() {
    let dir = std::env::temp_dir().join(format!("naive_dns_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("adblock.txt"), "ads.tracker.test\n").unwrap();
    fs::write(dir.join("chinalist.txt"), "baidu.com\n").unwrap();

    let cfg = RouterConfig {
        routing_mode: RoutingMode::BypassCn,
        rules: RulesConfig {
            dir: dir.to_string_lossy().into_owned(),
            ..RulesConfig::default()
        },
        dns: DnsConfig {
            mode: DnsMode::Fakeip,
            filter_proxy_aaaa: true,
            adblock_enabled: true,
            ..DnsConfig::default()
        },
        ..RouterConfig::default()
    };

    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules,
        Arc::new(|| "127.0.0.1:1080".to_string()),
    );

    // 1. AdBlock -> NXDOMAIN (RCODE = 3)
    let q_ad = build_query(0x1111, "sub.ads.tracker.test", QTYPE_A);
    let r_ad = dns.handle_query(&q_ad).await.unwrap();
    assert_eq!(r_ad[3] & 0x0f, 3);

    // 2. Proxied AAAA with filter_proxy_aaaa -> empty NOERROR (RCODE=0, ANCOUNT=0)
    let q_aaaa = build_query(0x2222, "www.google.com", QTYPE_AAAA);
    let r_aaaa = dns.handle_query(&q_aaaa).await.unwrap();
    assert_eq!(r_aaaa[3] & 0x0f, 0);
    assert_eq!(u16::from_be_bytes([r_aaaa[6], r_aaaa[7]]), 0);

    // 3. Proxied A in FakeIP mode (with EDNS0 OPT) -> 198.18.0.x, echoes OPT, & reverse lookup works
    let mut q_a = build_query(0x3333, "www.google.com", QTYPE_A);
    q_a[11] = 1; // ARCOUNT = 1
    q_a.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    assert!(has_edns0_opt(&q_a));
    let r_a = dns.handle_query(&q_a).await.unwrap();
    assert!(has_edns0_opt(&r_a));
    // Verify response has QR=1 and parse_question rejects DNS responses as queries
    assert_ne!(r_a[2] & 0x80, 0);
    assert!(parse_question(&r_a).is_none());
    assert!(dns.handle_query(&r_a).await.is_err());
    let ips = extract_answer_ips(&r_a);
    assert_eq!(ips.len(), 1);
    assert!(dns.is_fake_ip(ips[0]));
    assert_eq!(dns.lookup_domain(ips[0]).as_deref(), Some("www.google.com"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_dns_wire_malformed_packets_txid_check_and_concurrent_cn_race() {
    // 1. Self-referential compression loop at offset 12 (0xC00C) -> must reject cleanly
    let self_loop = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00,
        0x01, 0x00, 0x01,
    ];
    assert!(parse_question(&self_loop).is_none());

    // 2. Mutual 2-node compression cycle (12 -> 14, 14 -> 12) -> must reject cleanly
    let mutual_loop = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0e, 0xc0,
        0x0c, 0x00, 0x01, 0x00, 0x01,
    ];
    assert!(parse_question(&mutual_loop).is_none());

    // 3. Reserved label type (0x40) -> must reject
    let bad_label = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, b'a', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];
    assert!(parse_question(&bad_label).is_none());

    // 4. Truncated name without NUL terminator -> must reject
    let truncated = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w', b'w',
        b'w',
    ];
    assert!(parse_question(&truncated).is_none());

    // 5. Concurrent CN DNS race + TXID mismatch protection + SERVFAIL non-caching
    let bad_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = bad_dns.recv_from(&mut buf).await {
            if let Some(q) = parse_question(&buf[..n]) {
                // Send spoofed WRONG TXID first, then never send matching TXID
                let mut spoof = build_ip_response(
                    &buf[..n],
                    &q,
                    IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6)),
                    60,
                );
                spoof[0] ^= 0xff;
                let _ = bad_dns.send_to(&spoof, peer).await;
            }
        }
    });

    let good_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let good_addr = good_dns.local_addr().unwrap();
    let good_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = good_hits.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = good_dns.recv_from(&mut buf).await {
            let hit = hits_clone.fetch_add(1, Ordering::SeqCst);
            if let Some(q) = parse_question(&buf[..n]) {
                if q.name == "flaky.cn" && hit == 0 {
                    // First query returns SERVFAIL (RCODE=2) -> must NOT be cached!
                    let mut sf = build_ip_response(
                        &buf[..n],
                        &q,
                        IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
                        60,
                    );
                    sf[3] = (sf[3] & 0xf0) | 2; // RCODE=2 SERVFAIL
                    sf[7] = 0; // ANCOUNT=0
                    sf.truncate(q.question_end);
                    let _ = good_dns.send_to(&sf, peer).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let ok_resp = build_ip_response(
                        &buf[..n],
                        &q,
                        IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
                        60,
                    );
                    let _ = good_dns.send_to(&ok_resp, peer).await;
                }
            }
        }
    });

    let cfg = RouterConfig {
        routing_mode: RoutingMode::Direct,
        dns: DnsConfig {
            mode: DnsMode::Realip,
            cn_servers: vec![bad_addr.to_string(), good_addr.to_string()],
            ..DnsConfig::default()
        },
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules,
        Arc::new(|| "127.0.0.1:1080".to_string()),
    );

    // First query to flaky.cn gets SERVFAIL from good_dns (ignoring spoofed TXID from bad_dns)
    let q1 = build_query(0x5555, "flaky.cn", QTYPE_A);
    let r1 = dns.handle_query(&q1).await.unwrap();
    assert_eq!(r1[3] & 0x0f, 2);

    // Second query MUST hit upstream again (SERVFAIL was not cached) and return real 114.114.114.114
    let q2 = build_query(0x5556, "flaky.cn", QTYPE_A);
    let r2 = dns.handle_query(&q2).await.unwrap();
    assert_eq!(r2[3] & 0x0f, 0);
    assert_eq!(
        extract_answer_ips(&r2),
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
    );
    assert!(good_hits.load(Ordering::SeqCst) >= 2);
}

#[test]
fn test_fakeip_pool_small_cidr_exhaustion_and_eviction() {
    // Small CIDRs (/29 v4 has 5 usable host slots .2..=.6, /124 v6 has 13 usable slots ::2..=::e)
    let pool = FakeIpPool::new("198.18.1.0/29", "fc00::/124");
    assert_eq!(pool.v4_capacity(), 5);
    assert_eq!(pool.v6_capacity(), 13);

    for i in 0..50 {
        let dom = format!("d{i}.example.com");
        let ip4 = pool.allocate_v4(&dom);
        assert!(
            pool.is_fake_ip(IpAddr::V4(ip4)),
            "allocated {ip4} overflowed 198.18.1.0/29!"
        );
        assert_ne!(ip4, Ipv4Addr::new(198, 18, 1, 0));
        assert_ne!(ip4, Ipv4Addr::new(198, 18, 1, 1));
        assert_ne!(ip4, Ipv4Addr::new(198, 18, 1, 7)); // broadcast
        assert_eq!(pool.lookup(IpAddr::V4(ip4)).as_deref(), Some(dom.as_str()));

        let ip6 = pool.allocate_v6(&dom);
        assert!(
            pool.is_fake_ip(IpAddr::V6(ip6)),
            "allocated {ip6} overflowed fc00::/124!"
        );
        assert_eq!(pool.lookup(IpAddr::V6(ip6)).as_deref(), Some(dom.as_str()));
    }

    // Oldest domain d0 was evicted and re-allocating it gives a fresh in-range IP
    let new_ip4 = pool.allocate_v4("d0.example.com");
    assert!(pool.is_fake_ip(IpAddr::V4(new_ip4)));
    assert_eq!(
        pool.lookup(IpAddr::V4(new_ip4)).as_deref(),
        Some("d0.example.com")
    );
}

#[tokio::test]
async fn test_tun_virtual_tcp_backpressure_and_half_close() {
    // Small 2048-byte buffer with 64 KiB transfer proves poll_write returns Poll::Pending
    // + waker registration instead of Ok(0)/WriteZero (both split and copy_bidirectional)!
    let shared = Arc::new(Mutex::new(TcpBridgeShared::new(2048)));
    let notify = Arc::new(Notify::new());
    let mut vstream = VirtualTcpStream::new(shared.clone(), notify.clone());

    let payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    // Background driver simulating smoltcp draining from_app into a buffer and feeding to_app
    let drv_shared = shared.clone();
    let drv_notify = notify.clone();
    let driver = tokio::spawn(async move {
        let mut received = Vec::with_capacity(65536);
        let mut echo_offset = 0usize;
        let mut finished_read = false;

        while !finished_read || echo_offset < received.len() {
            let (rw, ww) = {
                let mut st = drv_shared.lock().unwrap();
                let mut rw = None;
                let mut ww = None;
                if !st.from_app.is_empty() {
                    let drained: Vec<u8> = st.from_app.drain(..).collect();
                    received.extend_from_slice(&drained);
                    ww = st.app_write_waker.take();
                }
                if st.from_app_shutdown && st.from_app.is_empty() {
                    finished_read = true;
                }
                // Echo back into to_app respecting max_buf
                if echo_offset < received.len() {
                    let avail = st.max_buf.saturating_sub(st.to_app.len());
                    if avail > 0 {
                        let take = (received.len() - echo_offset).min(avail);
                        st.to_app
                            .extend(&received[echo_offset..echo_offset + take]);
                        echo_offset += take;
                        rw = rw.or_else(|| st.app_read_waker.take());
                    }
                }
                if finished_read && echo_offset == received.len() && !st.to_app_eof {
                    st.to_app_eof = true;
                    rw = rw.or_else(|| st.app_read_waker.take());
                }
                (rw, ww)
            };
            if let Some(w) = ww {
                w.wake();
            }
            if let Some(w) = rw {
                w.wake();
            }
            if !finished_read || echo_offset < received.len() {
                let _ = tokio::time::timeout(Duration::from_millis(5), drv_notify.notified()).await;
            }
        }
        received
    });

    // Exercise tokio::io::copy_bidirectional directly (the exact relay_tcp code path!)
    let (client_side, mut remote_side) = tokio::io::duplex(2048);
    let relay = tokio::spawn(async move {
        tokio::io::copy_bidirectional(&mut vstream, &mut remote_side)
            .await
            .unwrap()
    });

    let (mut cr, mut cw) = tokio::io::split(client_side);
    let write_task = tokio::spawn(async move {
        cw.write_all(&payload).await.unwrap();
        cw.shutdown().await.unwrap();
    });

    let mut echoed = Vec::new();
    cr.read_to_end(&mut echoed).await.unwrap();
    write_task.await.unwrap();
    let (tx, rx) = relay.await.unwrap();
    let driver_got = driver.await.unwrap();

    assert_eq!(tx as usize, expected.len());
    assert_eq!(rx as usize, expected.len());
    assert_eq!(driver_got, expected);
    assert_eq!(echoed, expected);
}

#[tokio::test]
async fn test_tun_smoltcp_full_handshake_transfer_and_cleanup() {
    use naive_router::inbound::tun::stack::TunBridgeDevice;
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::socket::tcp as smol_tcp;
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

    let mut server_stack =
        TunStack::new(1500, "172.19.0.1/30", "fdfe:dcba:9876::1/126", 4096, true);

    // Client-side smoltcp interface representing LAN client 192.168.1.50 dialing 93.184.216.34:443
    let mut cli_dev = TunBridgeDevice::new(1500);
    let mut cli_cfg = Config::new(HardwareAddress::Ip);
    cli_cfg.random_seed = 0x1234_5678;
    let mut cli_iface = Interface::new(cli_cfg, &mut cli_dev, SmolInstant::now());
    cli_iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(192, 168, 1, 50), 24));
    });
    let _ = cli_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(192, 168, 1, 1));

    let mut cli_sockets = SocketSet::new(vec![]);
    let cli_sock = smol_tcp::Socket::new(
        smol_tcp::SocketBuffer::new(vec![0u8; 8192]),
        smol_tcp::SocketBuffer::new(vec![0u8; 8192]),
    );
    let cli_handle = cli_sockets.add(cli_sock);
    let cx = cli_iface.context();
    cli_sockets
        .get_mut::<smol_tcp::Socket>(cli_handle)
        .connect(cx, (IpAddress::v4(93, 184, 216, 34), 443), 49152)
        .unwrap();

    let payload: Vec<u8> = (0..24576).map(|i| (i % 199) as u8).collect();
    let mut sent_off = 0usize;
    let mut cli_closed = false;
    let mut cli_recv = Vec::with_capacity(payload.len());
    let mut echo_task = None;

    for _ in 0..4000 {
        let mut moved = false;
        let now = SmolInstant::now();
        cli_iface.poll(now, &mut cli_dev, &mut cli_sockets);

        // Deliver client -> server TUN packets
        while let Some(pkt) = cli_dev.tx_queue.pop_front() {
            moved = true;
            if let IngestEvent::NewTcp { src, dst, stream } = server_stack.ingest_packet(&pkt) {
                assert_eq!(src, "192.168.1.50:49152".parse::<SocketAddr>().unwrap());
                assert_eq!(dst, "93.184.216.34:443".parse::<SocketAddr>().unwrap());
                // Echo server over VirtualTcpStream via copy_bidirectional + duplex echo peer
                let (mut app_r, mut app_w) = tokio::io::split(stream);
                echo_task = Some(tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = app_r.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        app_w.write_all(&buf[..n]).await.unwrap();
                    }
                    app_w.shutdown().await.unwrap();
                }));
            }
        }

        let _ = server_stack.poll_and_pump();

        // Deliver server -> client TUN packets
        while let Some(pkt) = server_stack.dev.tx_queue.pop_front() {
            moved = true;
            cli_dev.rx_queue.push_back(pkt);
        }

        cli_iface.poll(SmolInstant::now(), &mut cli_dev, &mut cli_sockets);

        let cs = cli_sockets.get_mut::<smol_tcp::Socket>(cli_handle);
        if cs.can_send() && sent_off < payload.len() {
            if let Ok(n) = cs.send_slice(&payload[sent_off..]) {
                if n > 0 {
                    sent_off += n;
                    moved = true;
                }
            }
        }
        if sent_off == payload.len() && !cli_closed && cs.state() == smol_tcp::State::Established {
            cs.close();
            cli_closed = true;
            moved = true;
        }
        if cs.can_recv() {
            let _ = cs.recv(|data| {
                cli_recv.extend_from_slice(data);
                if !data.is_empty() {
                    moved = true;
                }
                (data.len(), ())
            });
        }

        if cli_recv.len() == payload.len()
            && server_stack.active_tcp_count() == 0
            && server_stack.active_tuple_count() == 0
        {
            break;
        }
        if moved {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    if let Some(t) = echo_task {
        tokio::time::timeout(Duration::from_secs(2), t)
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(cli_recv, payload);
    assert_eq!(server_stack.active_tcp_count(), 0);
    assert_eq!(server_stack.active_tuple_count(), 0);

    // Also verify IPv6 AnyIP TCP handshake + echo through TunStack
    let mut v6_dev = TunBridgeDevice::new(1500);
    let mut v6_cfg = Config::new(HardwareAddress::Ip);
    v6_cfg.random_seed = 0x8765_4321;
    let mut v6_iface = Interface::new(v6_cfg, &mut v6_dev, SmolInstant::now());
    let cli_v6: Ipv6Addr = "fd00::50".parse().unwrap();
    let gw_v6: Ipv6Addr = "fd00::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    v6_iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(cli_v6), 64));
    });
    let _ = v6_iface.routes_mut().add_default_ipv6_route(gw_v6);

    let mut v6_sockets = SocketSet::new(vec![]);
    let v6_sock = smol_tcp::Socket::new(
        smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
        smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
    );
    let v6_handle = v6_sockets.add(v6_sock);
    let v6_cx = v6_iface.context();
    v6_sockets
        .get_mut::<smol_tcp::Socket>(v6_handle)
        .connect(v6_cx, (IpAddress::Ipv6(dst_v6), 443), 51000)
        .unwrap();

    let mut v6_sent = false;
    let mut v6_recv = Vec::new();
    let mut v6_task = None;
    for _ in 0..500 {
        let mut moved = false;
        v6_iface.poll(SmolInstant::now(), &mut v6_dev, &mut v6_sockets);
        while let Some(pkt) = v6_dev.tx_queue.pop_front() {
            moved = true;
            if let IngestEvent::NewTcp { src, dst, stream } = server_stack.ingest_packet(&pkt) {
                assert_eq!(src, SocketAddr::new(IpAddr::V6(cli_v6), 51000));
                assert_eq!(dst, SocketAddr::new(IpAddr::V6(dst_v6), 443));
                let (mut r, mut w) = tokio::io::split(stream);
                v6_task = Some(tokio::spawn(async move {
                    let mut b = [0u8; 256];
                    let n = r.read(&mut b).await.unwrap();
                    w.write_all(&b[..n]).await.unwrap();
                    w.shutdown().await.unwrap();
                }));
            }
        }
        let _ = server_stack.poll_and_pump();
        while let Some(pkt) = server_stack.dev.tx_queue.pop_front() {
            moved = true;
            v6_dev.rx_queue.push_back(pkt);
        }
        v6_iface.poll(SmolInstant::now(), &mut v6_dev, &mut v6_sockets);
        let s = v6_sockets.get_mut::<smol_tcp::Socket>(v6_handle);
        if s.can_send() && !v6_sent {
            let _ = s.send_slice(b"ipv6-anyip-ok");
            s.close();
            v6_sent = true;
            moved = true;
        }
        if s.can_recv() {
            let _ = s.recv(|d| {
                v6_recv.extend_from_slice(d);
                if !d.is_empty() {
                    moved = true;
                }
                (d.len(), ())
            });
        }
        if v6_recv == b"ipv6-anyip-ok" && server_stack.active_tcp_count() == 0 {
            break;
        }
        if moved {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    if let Some(t) = v6_task {
        tokio::time::timeout(Duration::from_secs(2), t)
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(v6_recv, b"ipv6-anyip-ok");
    assert_eq!(server_stack.active_tcp_count(), 0);
}

#[test]
fn test_tun_packet_inspection_and_udp_checksums() {
    // 1. IPv4 UDP packet round-trip + checksum validation + trailing padding truncation
    let src4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
    let dst4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 51234);
    let mut pkt4 = build_udp_ip_packet(src4, dst4, b"dns-reply").unwrap();
    // IPv4 header checksum verification: computing internet_checksum over valid header gives 0
    assert_eq!(internet_checksum(&pkt4[..20]), 0);
    assert_ne!(&pkt4[26..28], &[0, 0]);
    // Append trailing padding beyond IPv4 total_len
    pkt4.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(
        inspect_ip_packet(&pkt4),
        Some(IpPacketInfo::Udp {
            src: src4,
            dst: dst4,
            payload: b"dns-reply",
        })
    );

    // 2. Fragmented IPv4 packet (MF bit set) MUST be rejected
    let mut frag4 = build_udp_ip_packet(src4, dst4, b"frag").unwrap();
    frag4[6] = 0x20; // MF=1
    assert_eq!(inspect_ip_packet(&frag4), None);

    // 3. IPv6 UDP packet round-trip + Hop-by-Hop extension header walking
    let src6 = SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), 53);
    let dst6 = SocketAddr::new(IpAddr::V6("fd00::10".parse().unwrap()), 55555);
    let pkt6 = build_udp_ip_packet(src6, dst6, b"v6-reply").unwrap();
    assert_ne!(&pkt6[46..48], &[0, 0]);
    assert_eq!(
        inspect_ip_packet(&pkt6),
        Some(IpPacketInfo::Udp {
            src: src6,
            dst: dst6,
            payload: b"v6-reply",
        })
    );

    // Insert 8-byte Hop-by-Hop extension header before UDP
    let mut ext6 = Vec::new();
    ext6.extend_from_slice(&pkt6[..40]);
    let new_plen = (u16::from_be_bytes([pkt6[4], pkt6[5]]) + 8).to_be_bytes();
    ext6[4..6].copy_from_slice(&new_plen);
    ext6[6] = 0; // Hop-by-Hop
    ext6.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]); // next_hdr=UDP(17), len=(0+1)*8=8
    ext6.extend_from_slice(&pkt6[40..]);
    assert_eq!(
        inspect_ip_packet(&ext6),
        Some(IpPacketInfo::Udp {
            src: src6,
            dst: dst6,
            payload: b"v6-reply",
        })
    );

    // 4. IPv4-mapped IPv6 unmaps automatically when building IPv4 UDP reply
    let mapped_src = SocketAddr::new(IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped()), 53);
    let unmapped_pkt = build_udp_ip_packet(mapped_src, dst4, b"ok").unwrap();
    assert_eq!(unmapped_pkt[0] >> 4, 4);

    // 5. Bad-checksum TCP SYN does not leak a smoltcp socket in TunStack
    let mut stack = TunStack::new(1500, "172.19.0.1/30", "fdfe:dcba:9876::1/126", 16384, true);
    let mut bad_syn = vec![0u8; 40];
    bad_syn[0] = 0x45;
    bad_syn[2..4].copy_from_slice(&40u16.to_be_bytes());
    bad_syn[8] = 64;
    bad_syn[9] = 6; // TCP
    bad_syn[12..16].copy_from_slice(&[192, 168, 1, 10]);
    bad_syn[16..20].copy_from_slice(&[93, 184, 216, 34]);
    let ip_ck = internet_checksum(&bad_syn[..20]);
    bad_syn[10..12].copy_from_slice(&ip_ck.to_be_bytes());
    bad_syn[20..22].copy_from_slice(&50000u16.to_be_bytes());
    bad_syn[22..24].copy_from_slice(&443u16.to_be_bytes());
    bad_syn[32] = 0x50; // data offset = 20
    bad_syn[33] = 0x02; // SYN
    bad_syn[36..38].copy_from_slice(&[0xde, 0xad]); // deliberately bad TCP checksum
    assert!(matches!(stack.ingest_packet(&bad_syn), IngestEvent::None));
    assert_eq!(stack.active_tcp_count(), 0);
    assert_eq!(stack.active_tuple_count(), 0);
}

#[tokio::test]
async fn test_fakeip_anti_ssrf_never_leaks_to_upstream() {
    // Mock SOCKS5 server that counts ANY connection attempt (must stay 0 for 198.18.x.y!)
    let leak_count = Arc::new(AtomicUsize::new(0));
    let leak_clone = leak_count.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            leak_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Test in RealIP mode too (stale 198.18.x.y must STILL never leak!)
    let cfg = RouterConfig {
        routing_mode: RoutingMode::Global,
        so_mark: 0,
        upstream: UpstreamConfig {
            primary_socks: socks_addr.to_string(),
            ..UpstreamConfig::default()
        },
        dns: DnsConfig {
            mode: DnsMode::Realip,
            ..DnsConfig::default()
        },
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let u2 = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || u2.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });

    // 1. TCP to raw 198.18.0.55 with HTTP Host: 198.18.0.55 -> must drop, ZERO upstream dials!
    let (mut cli, srv) = tokio::io::duplex(1024);
    cli.write_all(b"GET / HTTP/1.1\r\nHost: 198.18.0.55\r\n\r\n")
        .await
        .unwrap();
    drop(cli);
    let _ = relay_tcp(
        ctx.clone(),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 55)), 80)),
        srv,
        Vec::new(),
    )
    .await;

    // 2. TCP with domain literal "198.18.0.55" (e.g. SOCKS5 ATYP=0x03) -> must drop!
    let (_cli2, srv2) = tokio::io::duplex(1024);
    let _ = relay_tcp(
        ctx.clone(),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        TargetAddr::Domain("198.18.0.55".to_string(), 443),
        srv2,
        Vec::new(),
    )
    .await;

    // 3. UDP to 198.18.0.55:53 -> must drop, ZERO UoT dials!
    let (reply_tx, _reply_rx) = mpsc::channel(16);
    let udp_pool = UdpRelayPool::new(ctx.clone(), reply_tx);
    udp_pool
        .handle_packet(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 50000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 55)), 53),
            b"fakeip-udp".to_vec(),
        )
        .await;

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        leak_count.load(Ordering::SeqCst),
        0,
        "198.18.0.0/15 leaked to upstream proxy!"
    );
}

#[tokio::test]
async fn test_mixed_inbound_http_absolute_uri_rewrite_and_socks5_errors() {
    // Spawn mock origin HTTP server that echoes back the raw request line + headers it received
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    let body = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let cfg = RouterConfig {
        routing_mode: RoutingMode::Direct,
        so_mark: 0,
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let u2 = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || u2.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });

    // Helper: connect a TcpStream pair via ephemeral listener to exercise handle_mixed_client
    let mixed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed_addr = mixed.local_addr().unwrap();
    let ctx_m = ctx.clone();
    tokio::spawn(async move {
        while let Ok((stream, peer)) = mixed.accept().await {
            let c = ctx_m.clone();
            tokio::spawn(async move {
                let _ = handle_mixed_client(c, stream, peer.ip()).await;
            });
        }
    });

    // 1. Plain HTTP absolute-form request -> rewritten to origin-form, Proxy-Connection stripped!
    let mut cli = TcpStream::connect(mixed_addr).await.unwrap();
    let req = format!(
        "GET http://{origin_addr}/test/path?k=v HTTP/1.1\r\n\
         Host: {origin_addr}\r\n\
         Proxy-Connection: keep-alive\r\n\
         X-Test: 1\r\n\r\n"
    );
    cli.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    cli.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("GET /test/path?k=v HTTP/1.1\r\n"), "got: {resp}");
    assert!(!resp.to_ascii_lowercase().contains("proxy-connection"), "got: {resp}");
    assert!(resp.contains("X-Test: 1\r\n"));

    // 2. SOCKS5 unsupported auth method -> [0x05, 0xFF]
    let mut s_cli = TcpStream::connect(mixed_addr).await.unwrap();
    s_cli.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut reply = [0u8; 2];
    s_cli.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0x05, 0xff]);

    // 3. SOCKS5 unsupported command (BIND=0x02) -> reply code 0x07
    let mut s_cli2 = TcpStream::connect(mixed_addr).await.unwrap();
    s_cli2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    s_cli2.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0x05, 0x00]);
    s_cli2
        .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let mut cmd_rep = [0u8; 10];
    s_cli2.read_exact(&mut cmd_rep).await.unwrap();
    assert_eq!(cmd_rep[1], 0x07);

    // 4. Malformed HTTP request (no Host and relative URI) -> 400 Bad Request
    let mut h_bad = TcpStream::connect(mixed_addr).await.unwrap();
    h_bad.write_all(b"GET /no-host HTTP/1.1\r\n\r\n").await.unwrap();
    let mut bad_resp = String::new();
    h_bad.read_to_string(&mut bad_resp).await.unwrap();
    assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));
}

#[tokio::test]
async fn test_api_endpoints_and_loopback_guard() {
    let dir = std::env::temp_dir().join(format!("naive_api_mode_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("chinalist.txt"), "baidu.com\nqq.com\n").unwrap();
    fs::write(dir.join("chnroute.txt"), "114.114.114.0/24\n").unwrap();
    fs::write(dir.join("gfwlist.txt"), "google.com\nyoutube.com\ngithub.com\n").unwrap();

    let cfg = RouterConfig {
        routing_mode: RoutingMode::BypassCn,
        so_mark: 0,
        rules: RulesConfig {
            dir: dir.to_string_lossy().into_owned(),
            ..RulesConfig::default()
        },
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let u2 = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || u2.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let ctx_a = ctx.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = api_listener.accept().await {
            let c = ctx_a.clone();
            tokio::spawn(async move {
                let _ = handle_http_api(c, stream).await;
            });
        }
    });

    // 1. GET /status (BypassCn initially: chinalist=2, chnroute_v4=1, gfwlist=0)
    let mut c1 = TcpStream::connect(api_addr).await.unwrap();
    c1.write_all(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out1 = String::new();
    c1.read_to_string(&mut out1).await.unwrap();
    assert!(out1.starts_with("HTTP/1.1 200 OK"));
    assert!(out1.contains("Cache-Control: no-store"));
    assert!(out1.contains("\"version\""));
    assert!(out1.contains("\"routing_mode\":\"bypass-cn\""));
    assert!(out1.contains("\"chinalist_domains\":2"));
    assert!(out1.contains("\"gfwlist_domains\":0"));

    // 2. GET /test-socks?addr=8.8.8.8:1080 -> MUST reject non-loopback with 400!
    let mut c2 = TcpStream::connect(api_addr).await.unwrap();
    c2.write_all(b"GET /test-socks?addr=8.8.8.8:1080 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out2 = String::new();
    c2.read_to_string(&mut out2).await.unwrap();
    assert!(out2.starts_with("HTTP/1.1 400 Bad Request"), "got: {out2}");

    // 3. POST /reload -> 200 OK
    let mut c3 = TcpStream::connect(api_addr).await.unwrap();
    c3.write_all(b"POST /reload HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out3 = String::new();
    c3.read_to_string(&mut out3).await.unwrap();
    assert!(out3.starts_with("HTTP/1.1 200 OK"));
    assert!(out3.contains("\"ok\":true"));

    // 4. POST /mode?routing_mode=proxy-foreign -> rebuilds RuleEngine (loads gfwlist=3, frees chinalist=0)
    let mut c_mode = TcpStream::connect(api_addr).await.unwrap();
    c_mode
        .write_all(b"POST /mode?routing_mode=proxy-foreign HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out_mode = String::new();
    c_mode.read_to_string(&mut out_mode).await.unwrap();
    assert!(out_mode.starts_with("HTTP/1.1 200 OK"), "got: {out_mode}");
    assert!(out_mode.contains("\"routing_mode\":\"proxy-foreign\""));
    assert!(out_mode.contains("\"gfwlist_domains\":3"));
    assert!(out_mode.contains("\"chinalist_domains\":0"));
    assert!(out_mode.contains("\"chnroute_v4\":0"));

    // Subsequent GET /status reflects updated mode and loaded rulesets
    let mut c_st = TcpStream::connect(api_addr).await.unwrap();
    c_st.write_all(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out_st = String::new();
    c_st.read_to_string(&mut out_st).await.unwrap();
    assert!(out_st.contains("\"routing_mode\":\"proxy-foreign\""));
    assert!(out_st.contains("\"gfwlist_domains\":3"));
    assert!(out_st.contains("\"chinalist_domains\":0"));

    // POST /mode?routing_mode=global -> frees both chinalist and gfwlist
    let mut c_glob = TcpStream::connect(api_addr).await.unwrap();
    c_glob
        .write_all(b"POST /mode?routing_mode=global HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out_glob = String::new();
    c_glob.read_to_string(&mut out_glob).await.unwrap();
    assert!(out_glob.starts_with("HTTP/1.1 200 OK"), "got: {out_glob}");
    assert!(out_glob.contains("\"gfwlist_domains\":0"));
    assert!(out_glob.contains("\"chinalist_domains\":0"));

    // Invalid mode -> 400 Bad Request
    let mut c_bad = TcpStream::connect(api_addr).await.unwrap();
    c_bad
        .write_all(b"POST /mode?routing_mode=invalid HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out_bad = String::new();
    c_bad.read_to_string(&mut out_bad).await.unwrap();
    assert!(out_bad.starts_with("HTTP/1.1 400 Bad Request"), "got: {out_bad}");

    // 5. Unknown route -> 404
    let mut c4 = TcpStream::connect(api_addr).await.unwrap();
    c4.write_all(b"GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out4 = String::new();
    c4.read_to_string(&mut out4).await.unwrap();
    assert!(out4.starts_with("HTTP/1.1 404 Not Found"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_uri_and_json_import_parser() {
    let text = r#"
naive+https://user%401:p%3Ass%2F@proxy.example.com:8443?padding=1&uot=2#HK-UoT Node
naive+quic://alice:secret@[2001:db8::1]:443?padding=0&uot=1#IPv6-QUIC
"#;
    let nodes = parse_import_text(text);
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol, "https");
    assert_eq!(nodes[0].username, "user@1");
    assert_eq!(nodes[0].password, "p:ss/");
    assert_eq!(nodes[0].server, "proxy.example.com");
    assert_eq!(nodes[0].port, 8443);
    assert!(nodes[0].padding);
    assert_eq!(nodes[0].uot_version, 2);
    assert_eq!(nodes[0].remark, "HK-UoT Node");

    assert_eq!(nodes[1].protocol, "quic");
    assert_eq!(nodes[1].server, "2001:db8::1");
    assert!(!nodes[1].padding);
    assert_eq!(nodes[1].uot_version, 1);

    // PixelCatICU/forwardproxy JSON export format (respecting padding: false)
    let json = r#"{
      "type": "naive",
      "tag": "naive-uot-out",
      "server": "vps.pixelcat.icu",
      "server_port": 443,
      "username": "cat",
      "password": "secret!",
      "quic": false,
      "padding": false,
      "udp_over_tcp": { "enabled": true, "version": 2 }
    }"#;
    let jnodes = parse_import_text(json);
    assert_eq!(jnodes.len(), 1);
    assert_eq!(jnodes[0].server, "vps.pixelcat.icu");
    assert_eq!(jnodes[0].uot_version, 2);
    assert_eq!(jnodes[0].remark, "naive-uot-out");
    assert!(!jnodes[0].padding);
}

#[test]
fn test_sniff_tls_http_and_quic_and_config_validation() {
    // Build minimal valid TLS 1.2 ClientHello with SNI "api.openai.com"
    let host = b"api.openai.com";
    let mut sni_ext = Vec::new();
    let list_len = (1 + 2 + host.len()) as u16;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    ch.extend_from_slice(&[0u8; 32]); // Random
    ch.push(0); // SessionID len
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites
    ch.extend_from_slice(&[0x01, 0x00]); // Compression
    ch.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&sni_ext);

    let mut hs = vec![
        0x01,
        0x00,
        ((ch.len() >> 8) & 0xff) as u8,
        (ch.len() & 0xff) as u8,
    ];
    hs.extend_from_slice(&ch);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    assert_eq!(
        sniff_tcp(&rec),
        Some(SniffResult::TlsSni("api.openai.com".to_string()))
    );

    // HTTP POST with non-UTF-8 binary body after headers still sniffs Host cleanly!
    let mut http_bin = b"POST /upload HTTP/1.1\r\nHost: GitHub.com:80\r\n\r\n".to_vec();
    http_bin.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80]);
    assert_eq!(
        sniff_tcp(&http_bin),
        Some(SniffResult::HttpHost("github.com".to_string()))
    );

    // IP literal in Host header MUST NOT be returned as a sniffed domain (FakeIP protection!)
    let http_ip = b"GET / HTTP/1.1\r\nHost: 198.18.0.5:80\r\n\r\n";
    assert_eq!(sniff_tcp(http_ip), None);

    let quic_v1 = [0xc3u8, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
    assert!(is_quic_initial(&quic_v1));

    // Config validation checks
    let mut bad_cfg = RouterConfig::default();
    bad_cfg.tun.name = "this_tun_name_is_far_too_long".to_string();
    assert!(bad_cfg.validate().is_err());

    let mut bad_cfg2 = RouterConfig::default();
    bad_cfg2.upstream.probe_host = "example.com\r\nX-Inject: 1".to_string();
    assert!(bad_cfg2.validate().is_err());
}

#[tokio::test]
async fn test_fakeip_udp_remote_dns_cache_and_direct_policy() {
    // 1. Mock SOCKS5 server serving TCP DNS (1.1.1.1:53) and counting total remote dials
    let dns_dials = Arc::new(AtomicUsize::new(0));
    let dials_clone = dns_dials.clone();
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = socks_listener.accept().await {
            let dc = dials_clone.clone();
            tokio::spawn(async move {
                dc.fetch_add(1, Ordering::SeqCst);
                let mut g = [0u8; 3];
                if stream.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if stream.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                match hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = stream.read_exact(&mut skip).await;
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        let _ = stream.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = stream.read_exact(&mut len).await;
                        let mut skip = vec![0u8; len[0] as usize + 2];
                        let _ = stream.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                let _ = stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;

                // RFC 7766 TCP DNS query -> answer with public IP 93.184.216.34
                let mut lb = [0u8; 2];
                if stream.read_exact(&mut lb).await.is_err() {
                    return;
                }
                let qlen = u16::from_be_bytes(lb) as usize;
                let mut qbuf = vec![0u8; qlen];
                if stream.read_exact(&mut qbuf).await.is_err() {
                    return;
                }
                if let Some(q) = parse_question(&qbuf) {
                    let resp = build_ip_response(
                        &qbuf,
                        &q,
                        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        120,
                    );
                    let mut framed = Vec::with_capacity(2 + resp.len());
                    framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&resp);
                    let _ = stream.write_all(&framed).await;
                }
            });
        }
    });

    // Direct UDP echo server simulating a CN/Direct endpoint
    let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
            let mut reply = b"direct:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = echo_udp.send_to(&reply, peer).await;
        }
    });

    let cfg = RouterConfig {
        routing_mode: RoutingMode::Global,
        so_mark: 0,
        upstream: UpstreamConfig {
            primary_socks: socks_addr.to_string(),
            ..UpstreamConfig::default()
        },
        dns: DnsConfig {
            mode: DnsMode::Fakeip,
            remote_servers: vec!["1.1.1.1:53".to_string()],
            ..DnsConfig::default()
        },
        lan_acl: LanAclConfig {
            default_policy: LanAclDefault::Default,
            rules: vec![LanAclEntry {
                ip: "192.168.1.77".to_string(),
                mac: String::new(),
                policy: LanDevicePolicy::Direct,
                remark: "DirectDevice".to_string(),
            }],
        },
        ..RouterConfig::default()
    };

    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let u2 = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || u2.active_socks()),
    );

    // Calling resolve_remote_ip 5 times MUST cache in resp_cache and only dial SOCKS5 ONCE!
    for _ in 0..5 {
        let ip = dns.resolve_remote_ip("game.example.com", false).await;
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }
    assert_eq!(
        dns_dials.load(Ordering::SeqCst),
        1,
        "resolve_remote_ip must reuse DNS cache instead of dialing SOCKS5 per UDP packet"
    );

    // 2. Direct-policy LAN device sending UDP to FakeIP must resolve direct & reverse-map reply src
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns: dns.clone(),
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });
    let fake_ip = dns.fakeip.allocate_v4("direct-udp.example.com");
    ctx.direct_dns_cache
        .insert("direct-udp.example.com", vec![echo_addr.ip()]);

    let (reply_tx, mut reply_rx) = mpsc::channel(16);
    let udp_pool = UdpRelayPool::new(ctx, reply_tx);
    let client_sa: SocketAddr = "192.168.1.77:51000".parse().unwrap();
    let fake_dst = SocketAddr::new(IpAddr::V4(fake_ip), echo_addr.port());
    udp_pool
        .handle_packet(client_sa, fake_dst, b"ping".to_vec())
        .await;

    let reply = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
        .await
        .expect("direct FakeIP UDP reply timed out")
        .expect("reply channel closed");
    assert_eq!(reply.src, fake_dst, "reply src must be reverse-mapped back to FakeIP");
    assert_eq!(reply.dst, client_sa);
    assert_eq!(reply.payload, b"direct:ping");
}

#[tokio::test]
async fn test_split_dns_https_svcb_fakeip_adblock_toggle_and_servfail_fallback() {
    let dir = std::env::temp_dir().join(format!("naive_dns_regress_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("adblock.txt"), "ads.example.test\n").unwrap();

    // Server 1 returns fast SERVFAIL (RCODE=2); Server 2 returns healthy NOERROR after 30ms
    let sf_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sf_addr = sf_dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sf_dns.recv_from(&mut buf).await {
            if let Some(q) = parse_question(&buf[..n]) {
                let mut sf = build_ip_response(
                    &buf[..n],
                    &q,
                    IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                    60,
                );
                sf[3] = (sf[3] & 0xf0) | 2; // SERVFAIL
                sf[7] = 0;
                sf.truncate(q.question_end);
                let _ = sf_dns.send_to(&sf, peer).await;
            }
        }
    });

    let ok_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ok_addr = ok_dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = ok_dns.recv_from(&mut buf).await {
            if let Some(q) = parse_question(&buf[..n]) {
                tokio::time::sleep(Duration::from_millis(30)).await;
                let resp = build_ip_response(
                    &buf[..n],
                    &q,
                    IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                    60,
                );
                let _ = ok_dns.send_to(&resp, peer).await;
            }
        }
    });

    // 1. FakeIP mode suppresses HTTPS (65) and SVCB (64) for proxied domains with empty NOERROR
    let cfg = RouterConfig {
        routing_mode: RoutingMode::Global,
        rules: RulesConfig {
            dir: dir.to_string_lossy().into_owned(),
            ..RulesConfig::default()
        },
        dns: DnsConfig {
            mode: DnsMode::Fakeip,
            cn_servers: vec![sf_addr.to_string(), ok_addr.to_string()],
            adblock_enabled: true,
            ..DnsConfig::default()
        },
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(|| "127.0.0.1:1".to_string()),
    );

    let q_https = build_query(0x4141, "www.google.com", QTYPE_HTTPS);
    let r_https = dns.handle_query(&q_https).await.unwrap();
    assert_eq!(r_https[3] & 0x0f, 0);
    assert_eq!(u16::from_be_bytes([r_https[6], r_https[7]]), 0);

    let q_svcb = build_query(0x4242, "www.google.com", QTYPE_SVCB);
    let r_svcb = dns.handle_query(&q_svcb).await.unwrap();
    assert_eq!(r_svcb[3] & 0x0f, 0);
    assert_eq!(u16::from_be_bytes([r_svcb[6], r_svcb[7]]), 0);

    // 2. adblock_enabled=false + Direct mode + SERVFAIL fallback to healthy CN DNS server
    let mut cfg2 = cfg.clone();
    cfg2.routing_mode = RoutingMode::Direct;
    cfg2.dns.mode = DnsMode::Realip;
    cfg2.dns.adblock_enabled = false;
    let rules2 = Arc::new(RwLock::new(RuleEngine::build(&cfg2)));
    let dns2 = SplitDnsService::new(
        cfg2.dns.clone(),
        0,
        rules2,
        Arc::new(|| "127.0.0.1:1".to_string()),
    );

    let q_ad = build_query(0x4343, "ads.example.test", QTYPE_A);
    let r_ad = dns2.handle_query(&q_ad).await.unwrap();
    assert_eq!(r_ad[3] & 0x0f, 0, "adblock_enabled=false must resolve instead of NXDOMAIN, and fall back past SERVFAIL");
    assert_eq!(
        extract_answer_ips(&r_ad),
        vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_anti_ssrf_bracketed_dot_and_multisegment_tls_sniff() {
    let dialed_targets = Arc::new(Mutex::new(Vec::<String>::new()));
    let dt_clone = dialed_targets.clone();
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = socks_listener.accept().await {
            let dt = dt_clone.clone();
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if stream.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if stream.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let host = match hdr[3] {
                    0x03 => {
                        let mut l = [0u8; 1];
                        let _ = stream.read_exact(&mut l).await;
                        let mut b = vec![0u8; l[0] as usize + 2];
                        let _ = stream.read_exact(&mut b).await;
                        String::from_utf8_lossy(&b[..l[0] as usize]).into_owned()
                    }
                    0x01 => {
                        let mut b = [0u8; 6];
                        let _ = stream.read_exact(&mut b).await;
                        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
                    }
                    _ => "other".to_string(),
                };
                dt.lock().unwrap().push(host);
                let _ = stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
            });
        }
    });

    let cfg = RouterConfig {
        routing_mode: RoutingMode::Global,
        so_mark: 0,
        upstream: UpstreamConfig {
            primary_socks: socks_addr.to_string(),
            ..UpstreamConfig::default()
        },
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let u2 = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || u2.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });

    // 1. Trailing dot and bracketed IPv4-mapped FakeIP must NEVER leak to SOCKS5
    let (_c1, s1) = tokio::io::duplex(512);
    let _ = relay_tcp(
        ctx.clone(),
        None,
        TargetAddr::Domain("198.18.0.5.".to_string(), 80),
        s1,
        Vec::new(),
    )
    .await;
    let (_c2, s2) = tokio::io::duplex(512);
    let _ = relay_tcp(
        ctx.clone(),
        None,
        TargetAddr::Domain("[::ffff:198.18.0.5]".to_string(), 443),
        s2,
        Vec::new(),
    )
    .await;
    assert!(
        dialed_targets.lock().unwrap().is_empty(),
        "obfuscated 198.18.0.0/15 literals leaked to upstream!"
    );

    // 2. Multi-segment TLS ClientHello split across 3 writes (simulating PQ ClientHello on small MTU)
    let host = b"pq-tls.example.com";
    let mut sni_ext = Vec::new();
    let list_len = (1 + 2 + host.len()) as u16;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0u8; 32]);
    ch.push(0);
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    ch.extend_from_slice(&[0x01, 0x00]);
    ch.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&sni_ext);
    let mut hs = vec![0x01, 0x00, ((ch.len() >> 8) & 0xff) as u8, (ch.len() & 0xff) as u8];
    hs.extend_from_slice(&ch);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    let (mut cli, srv) = tokio::io::duplex(4096);
    let ctx2 = ctx.clone();
    let relay_handle = tokio::spawn(async move {
        let _ = relay_tcp(
            ctx2,
            None,
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443)),
            srv,
            Vec::new(),
        )
        .await;
    });

    let p1 = 10;
    let p2 = rec.len() / 2;
    cli.write_all(&rec[..p1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    cli.write_all(&rec[p1..p2]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    cli.write_all(&rec[p2..]).await.unwrap();
    drop(cli);
    let _ = relay_handle.await;

    assert_eq!(
        dialed_targets.lock().unwrap().as_slice(),
        &["pq-tls.example.com".to_string()]
    );
}

#[tokio::test]
async fn test_mixed_socks5_port_zero_and_http_host_consistency() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    let body = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let cfg = RouterConfig {
        routing_mode: RoutingMode::Direct,
        so_mark: 0,
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let u2 = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || u2.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });

    let mixed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mixed_addr = mixed.local_addr().unwrap();
    let ctx_m = ctx.clone();
    tokio::spawn(async move {
        while let Ok((stream, peer)) = mixed.accept().await {
            let c = ctx_m.clone();
            tokio::spawn(async move {
                let _ = handle_mixed_client(c, stream, peer.ip()).await;
            });
        }
    });

    // 1. SOCKS5 CONNECT to port 0 MUST be rejected
    let mut s_cli = TcpStream::connect(mixed_addr).await.unwrap();
    s_cli.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    s_cli.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [0x05, 0x00]);
    s_cli
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    s_cli.read_exact(&mut rep).await.unwrap();
    assert_ne!(rep[1], 0x00, "SOCKS5 port 0 must be rejected");

    // 2. Plain HTTP absolute URI with #fragment and mismatched Host header -> rewrites Host & strips #fragment
    let mut h_cli = TcpStream::connect(mixed_addr).await.unwrap();
    let req = format!(
        "GET http://{origin_addr}/check#sec HTTP/1.1\r\nHost: spoofed.invalid\r\n\r\n"
    );
    h_cli.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    h_cli.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("GET /check HTTP/1.1\r\n"), "got: {resp}");
    assert!(resp.contains(&format!("Host: {origin_addr}\r\n")), "got: {resp}");
    assert!(!resp.contains("spoofed.invalid"), "mismatched Host must be replaced: {resp}");

    // 3. Invalid host with '@' userinfo -> 400 Bad Request
    let mut h_bad = TcpStream::connect(mixed_addr).await.unwrap();
    h_bad
        .write_all(b"GET http://user@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let mut bad_resp = String::new();
    h_bad.read_to_string(&mut bad_resp).await.unwrap();
    assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {bad_resp}");
}

#[tokio::test]
async fn test_api_fragmented_http_probe_and_empty_listen() {
    // Mock SOCKS5 server returning HTTP response fragmented as "H" then "TTP/1.1 204..."
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = socks_listener.accept().await {
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if s.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                if hdr[3] == 0x03 {
                    let mut l = [0u8; 1];
                    let _ = s.read_exact(&mut l).await;
                    let mut skip = vec![0u8; l[0] as usize + 2];
                    let _ = s.read_exact(&mut skip).await;
                }
                let _ = s
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                let mut req_buf = [0u8; 256];
                let _ = s.read(&mut req_buf).await;
                let _ = s.write_all(b"H").await;
                let _ = s.flush().await;
                tokio::time::sleep(Duration::from_millis(15)).await;
                let _ = s.write_all(b"TTP/1.1 204 No Content\r\n\r\n").await;
            });
        }
    });

    let cfg = RouterConfig {
        api: ApiConfig {
            listen: String::new(),
        },
        ..RouterConfig::default()
    };
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let u2 = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || u2.active_socks()),
    );
    let ctx = Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });

    // 1. Empty api.listen cleanly returns Ok(()) instead of failing to bind ""
    serve_api(ctx.clone()).await.unwrap();

    // 2. Fragmented HTTP/1.1 probe reply succeeds via /test-socks
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let ctx_a = ctx.clone();
    tokio::spawn(async move {
        if let Ok((stream, _)) = api_listener.accept().await {
            let _ = handle_http_api(ctx_a, stream).await;
        }
    });
    let mut cli = TcpStream::connect(api_addr).await.unwrap();
    let req = format!("GET /test-socks?addr={socks_addr} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    cli.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    cli.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
    assert!(resp.contains("\"ok\":true"), "fragmented HTTP probe failed: {resp}");
}

#[test]
fn test_adblock_modifiers_lan_acl_cidr_uri_and_config_edge_cases() {
    // 1. AdBlock conditional/negation modifiers MUST NOT globally block domains
    let mut dm = DomainMatcher::new();
    assert!(!dm.add_rule_line("||good.example.com^$badfilter"));
    assert!(!dm.add_rule_line("||youtube.com^$third-party"));
    assert!(!dm.add_rule_line("||cdn.example.com^$domain=evil.com"));
    assert!(dm.add_rule_line("||ads.example.com^$important"));
    dm.compact();
    assert!(!dm.matches("good.example.com"));
    assert!(!dm.matches("youtube.com"));
    assert!(!dm.matches("cdn.example.com"));
    assert!(dm.matches("sub.ads.example.com"));

    // 2. LAN ACL supports CIDR subnets in RuleEngine
    let cfg_acl = RouterConfig {
        routing_mode: RoutingMode::Global,
        lan_acl: LanAclConfig {
            default_policy: LanAclDefault::Default,
            rules: vec![LanAclEntry {
                ip: "192.168.50.0/24".to_string(),
                mac: String::new(),
                policy: LanDevicePolicy::Direct,
                remark: "GuestVLAN".to_string(),
            }],
        },
        ..RouterConfig::default()
    };
    let eng = RuleEngine::build(&cfg_acl);
    assert_eq!(eng.stats().lan_acl_entries, 1);
    assert_eq!(
        eng.decide(
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 99))),
            Some("google.com"),
            None,
            false,
            443
        ),
        Action::Direct
    );
    assert_eq!(
        eng.decide(
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 51, 99))),
            Some("google.com"),
            None,
            false,
            443
        ),
        Action::Proxy
    );

    // 3. URI parser rejects unbracketed IPv6 and supports case-insensitive schemes
    assert!(parse_naive_uri("naive+https://user:pass@2001:db8::1").is_err());
    let upper = parse_naive_uri("NAIVE+HTTPS://alice:pw@proxy.example.com:8443?uot=no#Upper").unwrap();
    assert_eq!(upper.protocol, "https");
    assert_eq!(upper.server, "proxy.example.com");
    assert_eq!(upper.port, 8443);
    assert_eq!(upper.uot_version, 0);

    // 4. Config validation catches probe_port=0, tun.name with ':', backup_socks whitespace, invalid tproxy.listen_v6
    let mut c1 = RouterConfig::default();
    c1.upstream.probe_port = 0;
    assert!(c1.validate().is_err());

    let mut c2 = RouterConfig::default();
    c2.tun.name = "naive:0".to_string();
    assert!(c2.validate().is_err());

    let mut c3 = RouterConfig::default();
    c3.upstream.backup_socks = Some("127.0.0.1: 1081".to_string());
    assert!(c3.validate().is_err());

    let mut c4 = RouterConfig {
        proxy_mode: ProxyMode::Tproxy,
        ipv6: true,
        ..RouterConfig::default()
    };
    c4.tproxy.listen_v6 = "127.0.0.1:1082".to_string(); // IPv4 in listen_v6 must fail
    assert!(c4.validate().is_err());
}
