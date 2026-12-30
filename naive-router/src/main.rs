use naive_router::api::serve_api;
use naive_router::config::{ProxyMode, RouterConfig};
use naive_router::dns::SplitDnsService;
use naive_router::inbound::{
    mixed::serve_mixed, tproxy::serve_tproxy, tun::serve_tun, DirectDnsCache, RouterContext,
    TrafficStats, UpstreamManager,
};
use naive_router::router::RuleEngine;
use naive_router::uri::parse_import_text;
use std::io::Read;
use std::sync::{Arc, RwLock};

fn print_usage() {
    eprintln!(
        "naive-router v{}\n\
         Usage:\n  \
           naive-router -c <config.json>     Run transparent proxy router daemon\n  \
           naive-router check -c <path>      Validate JSON configuration\n  \
           naive-router parse-uri [text]     Parse naive+https:// / naive+quic:// / JSON to JSON\n  \
           naive-router --version            Show version",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        print_usage();
        std::process::exit(1);
    }

    match args[1].as_str() {
        "-V" | "--version" | "version" => {
            println!("naive-router {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        "-h" | "--help" => {
            print_usage();
            return;
        }
        "parse-uri" => {
            let input = if args.len() > 2 {
                args[2..].join("\n")
            } else {
                let mut buf = String::new();
                let _ = std::io::stdin().read_to_string(&mut buf);
                buf
            };
            let nodes = parse_import_text(&input);
            println!("{}", serde_json::to_string_pretty(&nodes).unwrap_or_else(|_| "[]".to_string()));
            return;
        }
        "check" => {
            let cfg_path = extract_config_arg(&args[2..]).unwrap_or_else(|| {
                eprintln!("missing -c <config.json>");
                std::process::exit(2);
            });
            match RouterConfig::load_from_file(&cfg_path) {
                Ok(cfg) => {
                    println!(
                        "OK (proxy_mode={:?}, routing_mode={:?}, dns_mode={:?}, uot_v{})",
                        cfg.proxy_mode, cfg.routing_mode, cfg.dns.mode, cfg.uot_version
                    );
                    return;
                }
                Err(e) => {
                    eprintln!("CONFIG ERROR: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {}
    }

    let cfg_path = extract_config_arg(&args[1..]).unwrap_or_else(|| {
        print_usage();
        std::process::exit(2);
    });

    let cfg = match RouterConfig::load_from_file(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[fatal] {e}");
            std::process::exit(1);
        }
    };

    let workers = cfg.effective_worker_threads();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime");

    rt.block_on(async move {
        run_daemon(cfg).await;
    });
}

fn extract_config_arg(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if (args[i] == "-c" || args[i] == "--config") && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

async fn run_daemon(cfg: RouterConfig) {
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let rule_stats = rules.read().unwrap().stats();
    eprintln!(
        "[router] loaded rules: chinalist={}, chnroute_v4={}, chnroute_v6={}, gfwlist={}, adblock={}, custom_direct={}/{}, custom_proxy={}/{}",
        rule_stats.chinalist_domains,
        rule_stats.chnroute_v4,
        rule_stats.chnroute_v6,
        rule_stats.gfwlist_domains,
        rule_stats.adblock_domains,
        rule_stats.direct_domains,
        rule_stats.direct_ips,
        rule_stats.proxy_domains,
        rule_stats.proxy_ips
    );

    let upstream = UpstreamManager::new(cfg.upstream.clone());
    upstream.spawn_failover_loop();

    let upstream_for_dns = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        cfg.so_mark,
        rules.clone(),
        Arc::new(move || upstream_for_dns.active_socks()),
    );

    let ctx = Arc::new(RouterContext {
        cfg: cfg.clone(),
        rules,
        dns: dns.clone(),
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    });

    // 1. Start Split DNS
    if cfg.dns.enabled {
        let dns_svc = dns.clone();
        tokio::spawn(async move {
            eprintln!("[dns] listening on {} (mode={:?})", cfg.dns.listen, cfg.dns.mode);
            if let Err(e) = dns_svc.serve().await {
                eprintln!("[dns] error: {e}");
            }
        });
    }

    // 2. Start local control HTTP API
    if !cfg.api.listen.trim().is_empty() {
        let api_ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_api(api_ctx).await {
                eprintln!("[api] error: {e}");
            }
        });
    }

    // 3. Start Mixed SOCKS5/HTTP LAN proxy
    if cfg.mixed.enabled {
        let mixed_ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_mixed(mixed_ctx).await {
                eprintln!("[mixed] error: {e}");
            }
        });
    }

    // 4. Start primary transparent proxy inbound (TUN or TProxy)
    {
        let in_ctx = ctx.clone();
        tokio::spawn(async move {
            let res = match in_ctx.cfg.proxy_mode {
                ProxyMode::Tun => serve_tun(in_ctx).await,
                ProxyMode::Tproxy => serve_tproxy(in_ctx).await,
            };
            if let Err(e) = res {
                eprintln!("[inbound] fatal error: {e}");
                std::process::exit(1);
            }
        });
    }

    // 5. Signal handling: SIGHUP hot-reload rules, SIGINT/SIGTERM clean exit
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sighup = signal(SignalKind::hangup()).expect("install SIGHUP");
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM");
        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT");

        loop {
            tokio::select! {
                _ = sighup.recv() => {
                    let c = ctx.clone();
                    match tokio::task::spawn_blocking(move || c.reload_rules()).await {
                        Ok(st) => {
                            eprintln!(
                                "[router] SIGHUP reloaded rules: chinalist={}, chnroute_v4={}, chnroute_v6={}, gfwlist={}, adblock={}",
                                st.chinalist_domains, st.chnroute_v4, st.chnroute_v6, st.gfwlist_domains, st.adblock_domains
                            );
                        }
                        Err(e) => eprintln!("[router] SIGHUP reload task error: {e}"),
                    }
                }
                _ = sigterm.recv() => {
                    eprintln!("[router] SIGTERM received, shutting down cleanly");
                    break;
                }
                _ = sigint.recv() => {
                    eprintln!("[router] SIGINT received, shutting down cleanly");
                    break;
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
