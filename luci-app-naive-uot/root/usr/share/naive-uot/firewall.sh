#!/bin/sh
# firewall4 / nftables transparent proxy rules for luci-app-naive-uot.
# Supports TUN (default, policy routing + kernel CN-IP offload) and TProxy (zero-TUN offload).
# Completely isolated in `table inet naive_uot` so stopping/disabling leaves fw4 untouched.

set -eu

RUN_DIR="/var/etc/naive-uot"
RULES_DIR="/etc/naive-uot/rules"
NFT_FILE="${RUN_DIR}/naive_uot.nft"
ROUTE_TABLE=100
PROXY_FWMARK="0x100"

fw_stop() {
	nft delete table inet naive_uot 2>/dev/null || true
	ip rule del fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" 2>/dev/null || true
	ip -6 rule del fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" 2>/dev/null || true
	ip route flush table "$ROUTE_TABLE" 2>/dev/null || true
	ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null || true
}

format_nft_elements() {
	# Convert newline-separated IPv4 or IPv6 list into comma-separated nft elements
	awk 'NF && $1 !~ /^#/ { if (c++) printf ", "; printf "%s", $1 }'
}

extract_ipv4_cidrs() {
	grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' "$1" 2>/dev/null | format_nft_elements || true
}

extract_ipv6_cidrs() {
	grep -E '^[0-9a-fA-F:]+:[0-9a-fA-F:]+(/[0-9]+)?$' "$1" 2>/dev/null | format_nft_elements || true
}

fw_start() {
	fw_stop

	ENABLED="$(uci -q get naive-uot.main.enabled || echo 0)"
	[ "$ENABLED" = "1" ] || return 0

	PROXY_MODE="$(uci -q get naive-uot.main.proxy_mode || echo tun)"
	ROUTING_MODE="$(uci -q get naive-uot.main.routing_mode || echo bypass-cn)"
	IPV6="$(uci -q get naive-uot.main.ipv6 || echo 1)"
	KERNEL_CN_BYPASS="$(uci -q get naive-uot.main.kernel_cn_bypass || echo 1)"
	SO_MARK="$(uci -q get naive-uot.main.so_mark || echo 255)"
	TUN_NAME="$(uci -q get naive-uot.main.tun_name || echo naive0)"
	TUN_MTU="$(uci -q get naive-uot.main.tun_mtu || echo 1500)"
	TPROXY_PORT="$(uci -q get naive-uot.main.tproxy_port || echo 1082)"
	HIJACK_DNS="$(uci -q get naive-uot.dns.hijack_lan_dns || echo 1)"
	DNS_PORT="$(uci -q get naive-uot.dns.listen_port || echo 5353)"

	# Direct mode: no transparent interception, keep only optional LAN DNS hijack if desired
	if [ "$ROUTING_MODE" = "direct" ]; then
		return 0
	fi

	# Setup TUN interface & policy routing
	if [ "$PROXY_MODE" = "tun" ]; then
		# Wait briefly for naive-router to create naive0
		i=0
		while [ $i -lt 25 ] && ! ip link show "$TUN_NAME" >/dev/null 2>&1; do
			sleep 0.2 2>/dev/null || sleep 1
			i=$((i + 1))
		done
		ip link set dev "$TUN_NAME" mtu "$TUN_MTU" up 2>/dev/null || true
		ip addr replace 172.19.0.1/30 dev "$TUN_NAME" 2>/dev/null || true
		ip rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE"
		ip route replace default dev "$TUN_NAME" table "$ROUTE_TABLE"
		if [ "$IPV6" = "1" ]; then
			ip -6 addr replace fdfe:dcba:9876::1/126 dev "$TUN_NAME" 2>/dev/null || true
			ip -6 rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE"
			ip -6 route replace default dev "$TUN_NAME" table "$ROUTE_TABLE"
		fi
	else
		# TProxy policy routing to local loopback delivery
		ip rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE"
		ip route replace local 0.0.0.0/0 dev lo table "$ROUTE_TABLE"
		if [ "$IPV6" = "1" ]; then
			ip -6 rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE"
			ip -6 route replace local ::/0 dev lo table "$ROUTE_TABLE"
		fi
	fi

	# Collect server IPs, LAN ACL IPs, custom proxy IPs, and optional kernel CN IP sets
	SERVER_V4="$(extract_ipv4_cidrs "${RUN_DIR}/server_ips.txt")"
	SERVER_V6="$(extract_ipv6_cidrs "${RUN_DIR}/server_ips.txt")"
	LAN_DIRECT_V4="$(extract_ipv4_cidrs "${RUN_DIR}/lan_direct.txt")"
	LAN_GLOBAL_V4="$(extract_ipv4_cidrs "${RUN_DIR}/lan_global.txt")"

	CUSTOM_PROXY_V4=""
	CUSTOM_PROXY_V6=""
	if [ -f "${RULES_DIR}/custom_proxy.txt" ] || [ -f "${RULES_DIR}/remote_blacklist.txt" ]; then
		cat "${RULES_DIR}/custom_proxy.txt" "${RULES_DIR}/remote_blacklist.txt" 2>/dev/null > "${RUN_DIR}/_cproxy.tmp" || true
		CUSTOM_PROXY_V4="$(extract_ipv4_cidrs "${RUN_DIR}/_cproxy.tmp")"
		CUSTOM_PROXY_V6="$(extract_ipv6_cidrs "${RUN_DIR}/_cproxy.tmp")"
		rm -f "${RUN_DIR}/_cproxy.tmp"
	fi

	USE_KERNEL_CN=0
	CN_V4=""
	CN_V6=""
	if [ "$KERNEL_CN_BYPASS" = "1" ] && { [ "$ROUTING_MODE" = "bypass-cn" ] || [ "$ROUTING_MODE" = "bypass-cn-ip" ]; }; then
		if [ -s "${RULES_DIR}/chnroute.txt" ]; then
			CN_V4="$(extract_ipv4_cidrs "${RULES_DIR}/chnroute.txt")"
			[ -n "$CN_V4" ] && USE_KERNEL_CN=1
		fi
		if [ "$IPV6" = "1" ] && [ -s "${RULES_DIR}/chnroute6.txt" ]; then
			CN_V6="$(extract_ipv6_cidrs "${RULES_DIR}/chnroute6.txt")"
		fi
	fi

	mkdir -p "$RUN_DIR"
	{
		cat <<EOF
table inet naive_uot {
	set bypass_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = {
			0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
			169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
			224.0.0.0/4, 240.0.0.0/4$([ -n "$SERVER_V4" ] && printf ', %s' "$SERVER_V4")
		}
	}

	set bypass_v6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = {
			::/128, ::1/128, fe80::/10, ff00::/8, fdfe:dcba:9876::/126$([ -n "$SERVER_V6" ] && printf ', %s' "$SERVER_V6")
		}
	}
EOF
		if [ -n "$LAN_DIRECT_V4" ]; then
			cat <<EOF
	set lan_direct_v4 {
		type ipv4_addr
		elements = { ${LAN_DIRECT_V4} }
	}
EOF
		fi
		if [ -n "$LAN_GLOBAL_V4" ]; then
			cat <<EOF
	set lan_global_v4 {
		type ipv4_addr
		elements = { ${LAN_GLOBAL_V4} }
	}
EOF
		fi
		if [ -n "$CUSTOM_PROXY_V4" ]; then
			cat <<EOF
	set custom_proxy_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { ${CUSTOM_PROXY_V4} }
	}
EOF
		fi
		if [ -n "$CUSTOM_PROXY_V6" ]; then
			cat <<EOF
	set custom_proxy_v6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = { ${CUSTOM_PROXY_V6} }
	}
EOF
		fi
		if [ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ]; then
			cat <<EOF
	set cn_ipv4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { ${CN_V4} }
	}
EOF
		fi
		if [ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V6" ]; then
			cat <<EOF
	set cn_ipv6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = { ${CN_V6} }
	}
EOF
		fi

		# Optional LAN DNS 53 hijack (prevents hardcoded 8.8.8.8 / 114.114.114.114 leaks)
		if [ "$HIJACK_DNS" = "1" ]; then
			cat <<EOF
	chain dns_hijack {
		type nat hook prerouting priority dstnat - 5; policy accept;
		meta l4proto { tcp, udp } th dport 53 iifname "br-lan" redirect to :53
	}
EOF
		fi

		if [ "$PROXY_MODE" = "tun" ]; then
			cat <<EOF
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname "${TUN_NAME}" return
		meta mark ${SO_MARK} return
		meta l4proto != { tcp, udp } return
		ip daddr @bypass_v4 return
		$([ "$IPV6" = "1" ] && echo "ip6 daddr @bypass_v6 return" || echo "meta nfproto ipv6 return")
		$([ -n "$LAN_DIRECT_V4" ] && echo "ip saddr @lan_direct_v4 return")
		$([ -n "$LAN_GLOBAL_V4" ] && echo "ip saddr @lan_global_v4 meta mark set ${PROXY_FWMARK} return")
		$([ -n "$CUSTOM_PROXY_V4" ] && echo "ip daddr @custom_proxy_v4 meta mark set ${PROXY_FWMARK} return")
		$([ -n "$CUSTOM_PROXY_V6" ] && [ "$IPV6" = "1" ] && echo "ip6 daddr @custom_proxy_v6 meta mark set ${PROXY_FWMARK} return")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "ip daddr @cn_ipv4 return")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V6" ] && [ "$IPV6" = "1" ] && echo "ip6 daddr @cn_ipv6 return")
		meta mark set ${PROXY_FWMARK}
	}

	chain output {
		type route hook output priority mangle; policy accept;
		oifname "${TUN_NAME}" return
		meta mark ${SO_MARK} return
		meta l4proto != { tcp, udp } return
		ip daddr @bypass_v4 return
		$([ "$IPV6" = "1" ] && echo "ip6 daddr @bypass_v6 return" || echo "meta nfproto ipv6 return")
		$([ -n "$CUSTOM_PROXY_V4" ] && echo "ip daddr @custom_proxy_v4 meta mark set ${PROXY_FWMARK} return")
		$([ -n "$CUSTOM_PROXY_V6" ] && [ "$IPV6" = "1" ] && echo "ip6 daddr @custom_proxy_v6 meta mark set ${PROXY_FWMARK} return")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "ip daddr @cn_ipv4 return")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V6" ] && [ "$IPV6" = "1" ] && echo "ip6 daddr @cn_ipv6 return")
		meta mark set ${PROXY_FWMARK}
	}
EOF
		else
			# TProxy mode
			cat <<EOF
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		meta mark ${SO_MARK} return
		meta l4proto != { tcp, udp } return
		ip daddr @bypass_v4 return
		$([ "$IPV6" = "1" ] && echo "ip6 daddr @bypass_v6 return" || echo "meta nfproto ipv6 return")
		$([ -n "$LAN_DIRECT_V4" ] && echo "ip saddr @lan_direct_v4 return")
		$([ -n "$LAN_GLOBAL_V4" ] && echo "ip saddr @lan_global_v4 meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept")
		$([ -n "$LAN_GLOBAL_V4" ] && echo "ip saddr @lan_global_v4 meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept")
		$([ -n "$CUSTOM_PROXY_V4" ] && echo "ip daddr @custom_proxy_v4 meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept")
		$([ -n "$CUSTOM_PROXY_V4" ] && echo "ip daddr @custom_proxy_v4 meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "ip daddr @cn_ipv4 return")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V6" ] && [ "$IPV6" = "1" ] && echo "ip6 daddr @cn_ipv6 return")
		meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept
		meta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept
		$([ "$IPV6" = "1" ] && echo "meta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept")
		$([ "$IPV6" = "1" ] && echo "meta nfproto ipv6 meta l4proto udp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept")
	}

	chain output {
		type route hook output priority mangle; policy accept;
		meta mark ${SO_MARK} return
		meta l4proto != { tcp, udp } return
		ip daddr @bypass_v4 return
		$([ "$IPV6" = "1" ] && echo "ip6 daddr @bypass_v6 return" || echo "meta nfproto ipv6 return")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "ip daddr @cn_ipv4 return")
		$([ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V6" ] && [ "$IPV6" = "1" ] && echo "ip6 daddr @cn_ipv6 return")
		meta mark set ${PROXY_FWMARK}
	}
EOF
		fi
		echo "}"
	} > "$NFT_FILE"

	nft -f "$NFT_FILE"
}

case "${1:-}" in
	start)   fw_start ;;
	stop)    fw_stop ;;
	restart) fw_stop; fw_start ;;
	*)       echo "Usage: $0 {start|stop|restart}" >&2; exit 1 ;;
esac
