use naive_router::config::{
    DnsConfig, DnsMode, LanAclConfig, LanAclDefault, LanAclEntry, LanDevicePolicy, RouterConfig,
    RoutingMode, RulesConfig, UpstreamConfig,
};
use naive_router::dns::wire::{build_query, parse_question, QTYPE_A, QTYPE_AAAA};
use naive_router::dns::SplitDnsService;
use naive_router::router::{Action, RuleEngine};
use naive_router::sniff::{is_quic_initial, sniff_tcp, SniffResult};
use naive_router::socks5::TargetAddr;
use naive_router::uot::{
    read_uot_packet, read_v2_request, write_uot_packet, UotConn, UOT_V1_MAGIC_HOST,
    UOT_V2_MAGIC_HOST,
};
use naive_router::uri::parse_import_text;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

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
            let (n, peer) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut udp_buf))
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
    fs::write(dir.join("adblock.txt"), "||doubleclick.net^\n0.0.0.0 ads.bad.com\n").unwrap();
    fs::write(dir.join("custom_direct.txt"), "my-direct.org\n1.2.3.4/32\n").unwrap();
    fs::write(dir.join("custom_proxy.txt"), "force-proxy.cn\n114.114.114.8/32\n").unwrap();
    fs::write(dir.join("custom_block.txt"), "blocked.site\n").unwrap();
    fs::write(dir.join("remote_whitelist.txt"), "remote-white.io\n").unwrap();
    fs::write(dir.join("remote_blacklist.txt"), "remote-black.cn\n").unwrap();

    let mut cfg = RouterConfig::default();
    cfg.rules = RulesConfig {
        dir: dir.to_string_lossy().into_owned(),
        ..RulesConfig::default()
    };
    cfg.upstream = UpstreamConfig {
        server_ips: vec!["45.33.32.156".to_string()],
        server_domains: vec!["vps.example.com".to_string()],
        ..UpstreamConfig::default()
    };
    cfg.lan_acl = LanAclConfig {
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
    };

    let lan_normal = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
    let lan_direct = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
    let lan_global = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60)));

    // Mode 1: BypassCn (default)
    cfg.routing_mode = RoutingMode::BypassCn;
    cfg.block_quic_udp443 = true;
    let eng = RuleEngine::build(&cfg);
    assert_eq!(eng.stats().chinalist_domains, 3);
    assert_eq!(eng.stats().gfwlist_domains, 2);
    // Proxy server anti-loop
    assert_eq!(eng.decide(lan_global, Some("vps.example.com"), None, false, 443), Action::Direct);
    assert_eq!(
        eng.decide(lan_global, None, Some(IpAddr::V4(Ipv4Addr::new(45, 33, 32, 156))), false, 443),
        Action::Direct
    );
    // Private IP always direct
    assert_eq!(
        eng.decide(lan_global, None, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), false, 80),
        Action::Direct
    );
    // Adblock & Custom block
    assert_eq!(eng.decide(lan_normal, Some("a.doubleclick.net"), None, false, 443), Action::Block);
    assert_eq!(eng.decide(lan_normal, Some("blocked.site"), None, false, 443), Action::Block);
    // Whitelist & Remote whitelist
    assert_eq!(eng.decide(lan_normal, Some("my-direct.org"), None, false, 443), Action::Direct);
    assert_eq!(eng.decide(lan_normal, Some("sub.remote-white.io"), None, false, 443), Action::Direct);
    // Proxy blacklist overrides CN IP
    assert_eq!(
        eng.decide(lan_normal, Some("force-proxy.cn"), Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 8))), false, 443),
        Action::Proxy
    );
    assert_eq!(eng.decide(lan_normal, Some("remote-black.cn"), None, false, 443), Action::Proxy);
    // Normal BypassCn decisions
    assert_eq!(eng.decide(lan_normal, Some("www.baidu.com"), None, false, 443), Action::Direct);
    assert_eq!(
        eng.decide(lan_normal, None, Some(IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap())), false, 443),
        Action::Direct
    );
    assert_eq!(eng.decide(lan_normal, Some("github.com"), None, false, 443), Action::Proxy);
    // UDP 443 QUIC blocked on proxied traffic, UDP 53/3478 allowed
    assert_eq!(eng.decide(lan_normal, Some("youtube.com"), None, true, 443), Action::Block);
    assert_eq!(eng.decide(lan_normal, Some("youtube.com"), None, true, 3478), Action::Proxy);
    // LAN ACL overrides
    assert_eq!(eng.decide(lan_direct, Some("google.com"), None, false, 443), Action::Direct);
    assert_eq!(eng.decide(lan_global, Some("www.baidu.com"), None, false, 443), Action::Proxy);

    // Mode 2: ProxyForeign (GFWList)
    cfg.routing_mode = RoutingMode::ProxyForeign;
    let eng_gfw = RuleEngine::build(&cfg);
    assert_eq!(eng_gfw.decide(lan_normal, Some("www.google.com"), None, false, 443), Action::Proxy);
    assert_eq!(eng_gfw.decide(lan_normal, Some("m.youtube.com"), None, false, 443), Action::Proxy);
    assert_eq!(eng_gfw.decide(lan_normal, Some("example.com"), None, false, 443), Action::Direct);

    // Mode 3: Global
    cfg.routing_mode = RoutingMode::Global;
    let eng_global = RuleEngine::build(&cfg);
    assert_eq!(eng_global.decide(lan_normal, Some("www.baidu.com"), None, false, 443), Action::Proxy);
    // Custom direct still respected even in Global
    assert_eq!(eng_global.decide(lan_normal, Some("my-direct.org"), None, false, 443), Action::Direct);

    // Mode 4: BypassCnIp
    cfg.routing_mode = RoutingMode::BypassCnIp;
    let eng_ip = RuleEngine::build(&cfg);
    assert_eq!(
        eng_ip.decide(lan_normal, None, Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))), false, 443),
        Action::Direct
    );
    assert_eq!(
        eng_ip.decide(lan_normal, None, Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), false, 443),
        Action::Proxy
    );

    // Mode 5: Custom
    cfg.routing_mode = RoutingMode::Custom;
    let eng_custom = RuleEngine::build(&cfg);
    assert_eq!(eng_custom.decide(lan_normal, Some("google.com"), None, false, 443), Action::Direct);
    assert_eq!(eng_custom.decide(lan_normal, Some("force-proxy.cn"), None, false, 443), Action::Proxy);

    // Mode 6: Direct
    cfg.routing_mode = RoutingMode::Direct;
    let eng_direct = RuleEngine::build(&cfg);
    assert_eq!(eng_direct.decide(lan_normal, Some("google.com"), None, false, 443), Action::Direct);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_split_dns_adblock_fakeip_and_aaaa_filter() {
    let dir = std::env::temp_dir().join(format!("naive_dns_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("adblock.txt"), "ads.tracker.test\n").unwrap();
    fs::write(dir.join("chinalist.txt"), "baidu.com\n").unwrap();

    let mut cfg = RouterConfig::default();
    cfg.rules.dir = dir.to_string_lossy().into_owned();
    cfg.routing_mode = RoutingMode::BypassCn;
    cfg.dns = DnsConfig {
        mode: DnsMode::Fakeip,
        filter_proxy_aaaa: true,
        adblock_enabled: true,
        ..DnsConfig::default()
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

    // 3. Proxied A in FakeIP mode -> 198.18.0.x & reverse lookup works
    let q_a = build_query(0x3333, "www.google.com", QTYPE_A);
    let r_a = dns.handle_query(&q_a).await.unwrap();
    let parsed_q = parse_question(&r_a).unwrap();
    assert_eq!(parsed_q.name, "www.google.com");
    let ips = naive_router::dns::wire::extract_answer_ips(&r_a);
    assert_eq!(ips.len(), 1);
    assert!(dns.is_fake_ip(ips[0]));
    assert_eq!(dns.lookup_domain(ips[0]).as_deref(), Some("www.google.com"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_uri_and_json_import_parser() {
    let text = r#"
naive+https://user%401:p%3Ass%2F@proxy.example.com:8443?padding=1&uot=2#HK-UoT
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
    assert_eq!(nodes[0].remark, "HK-UoT");

    assert_eq!(nodes[1].protocol, "quic");
    assert_eq!(nodes[1].server, "2001:db8::1");
    assert!(!nodes[1].padding);
    assert_eq!(nodes[1].uot_version, 1);

    // PixelCatICU/forwardproxy JSON export format
    let json = r#"{
      "type": "naive",
      "tag": "naive-uot-out",
      "server": "vps.pixelcat.icu",
      "server_port": 443,
      "username": "cat",
      "password": "secret!",
      "quic": false,
      "udp_over_tcp": { "enabled": true, "version": 2 }
    }"#;
    let jnodes = parse_import_text(json);
    assert_eq!(jnodes.len(), 1);
    assert_eq!(jnodes[0].server, "vps.pixelcat.icu");
    assert_eq!(jnodes[0].uot_version, 2);
    assert_eq!(jnodes[0].remark, "naive-uot-out");
}

#[test]
fn test_sniff_tls_http_and_quic() {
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

    let mut hs = vec![0x01, 0x00, ((ch.len() >> 8) & 0xff) as u8, (ch.len() & 0xff) as u8];
    hs.extend_from_slice(&ch);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    assert_eq!(sniff_tcp(&rec), Some(SniffResult::TlsSni("api.openai.com".to_string())));

    let http = b"GET / HTTP/1.1\r\nHost: GitHub.com:80\r\nUser-Agent: curl\r\n\r\n";
    assert_eq!(sniff_tcp(http), Some(SniffResult::HttpHost("github.com".to_string())));

    let quic_v1 = [0xc3u8, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
    assert!(is_quic_initial(&quic_v1));
}
