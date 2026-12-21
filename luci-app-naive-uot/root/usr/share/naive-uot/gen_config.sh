#!/bin/sh
# Generate /var/etc/naive-uot/naive.json and /var/etc/naive-uot/router.json from UCI config.
# POSIX /bin/sh compatible (BusyBox ash).

set -eu

RUN_DIR="/var/etc/naive-uot"
RULES_DIR="/etc/naive-uot/rules"
mkdir -p "$RUN_DIR" "$RULES_DIR"

. /lib/functions.sh

json_escape() {
	printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g'
}

urlencode() {
	# Pure POSIX percent-encoder for username/password in naive proxy URI
	printf '%s' "$1" | awk '
	BEGIN {
		for (i = 0; i < 256; i++) ord[sprintf("%c", i)] = i
	}
	{
		s = $0
		out = ""
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (c ~ /^[A-Za-z0-9._~-]$/) out = out c
			else out = out sprintf("%%%02X", ord[c])
		}
		printf "%s", out
	}'
}

resolve_host_ips() {
	host="$1"
	static_ip="$2"
	if [ -n "$static_ip" ]; then
		printf '%s\n' "$static_ip"
		return 0
	fi
	case "$host" in
		*:*|[0-9]*.[0-9]*.[0-9]*.[0-9]*)
			printf '%s\n' "$host"
			return 0
			;;
	esac
	if command -v nslookup >/dev/null 2>&1; then
		nslookup "$host" 223.5.5.5 2>/dev/null | awk '/^Address( 1)?:/ {print $NF}' | grep -E '^[0-9a-fA-F:.]+$' | grep -v '^223\.5\.5\.5$' | head -n 4 || true
	fi
}

build_proxy_uri() {
	sec="$1"
	proto="$(uci -q get "naive-uot.${sec}.protocol" || echo https)"
	server="$(uci -q get "naive-uot.${sec}.server" || echo '')"
	port="$(uci -q get "naive-uot.${sec}.port" || echo 443)"
	user="$(uci -q get "naive-uot.${sec}.username" || echo '')"
	pass="$(uci -q get "naive-uot.${sec}.password" || echo '')"
	padding="$(uci -q get "naive-uot.${sec}.padding" || echo 1)"

	[ -n "$server" ] || return 1

	case "$server" in
		*:*) host_fmt="[${server}]" ;;
		*)   host_fmt="${server}" ;;
	esac

	auth=""
	if [ -n "$user" ] || [ -n "$pass" ]; then
		eu="$(urlencode "$user")"
		ep="$(urlencode "$pass")"
		auth="${eu}:${ep}@"
	fi

	uri="${proto}://${auth}${host_fmt}:${port}"
	if [ "$padding" = "0" ]; then
		uri="${uri}?padding=0"
	fi
	printf '%s' "$uri"
}

config_load naive-uot

ACTIVE_NODE="$(uci -q get naive-uot.main.active_node || echo '')"
BACKUP_NODE="$(uci -q get naive-uot.main.backup_node || echo '')"
FAILOVER="$(uci -q get naive-uot.main.failover_enabled || echo 0)"
PROXY_MODE="$(uci -q get naive-uot.main.proxy_mode || echo tun)"
ROUTING_MODE="$(uci -q get naive-uot.main.routing_mode || echo bypass-cn)"
IPV6="$(uci -q get naive-uot.main.ipv6 || echo 1)"
UDP_ENABLED="$(uci -q get naive-uot.main.udp_enabled || echo 1)"
UOT_VERSION="$(uci -q get naive-uot.main.uot_version || echo 2)"
BLOCK_QUIC="$(uci -q get naive-uot.main.block_quic_udp443 || echo 1)"
LOW_MEM="$(uci -q get naive-uot.main.low_mem_mode || echo 0)"
WORKERS="$(uci -q get naive-uot.main.worker_threads || echo 0)"
PRIMARY_PORT="$(uci -q get naive-uot.main.local_socks_port || echo 1080)"
BACKUP_PORT="$(uci -q get naive-uot.main.backup_socks_port || echo 1081)"
TPROXY_PORT="$(uci -q get naive-uot.main.tproxy_port || echo 1082)"
MIXED_ENABLED="$(uci -q get naive-uot.main.mixed_enabled || echo 1)"
MIXED_PORT="$(uci -q get naive-uot.main.mixed_port || echo 1088)"
API_PORT="$(uci -q get naive-uot.main.api_port || echo 19090)"
SO_MARK="$(uci -q get naive-uot.main.so_mark || echo 255)"
TUN_NAME="$(uci -q get naive-uot.main.tun_name || echo naive0)"
TUN_MTU="$(uci -q get naive-uot.main.tun_mtu || echo 1500)"
PROBE_HOST="$(uci -q get naive-uot.main.probe_host || echo www.gstatic.com)"
PROBE_PORT="$(uci -q get naive-uot.main.probe_port || echo 80)"
PROBE_INTERVAL="$(uci -q get naive-uot.main.probe_interval || echo 30)"

if [ -z "$ACTIVE_NODE" ]; then
	echo "ERROR: No active node selected in UCI (naive-uot.main.active_node)" >&2
	exit 1
fi

PRIMARY_URI="$(build_proxy_uri "$ACTIVE_NODE")" || {
	echo "ERROR: Invalid active node configuration: $ACTIVE_NODE" >&2
	exit 1
}

PRIMARY_SERVER="$(uci -q get "naive-uot.${ACTIVE_NODE}.server" || echo '')"
PRIMARY_STATIC_IP="$(uci -q get "naive-uot.${ACTIVE_NODE}.host_resolver_ip" || echo '')"
PRIMARY_CONC="$(uci -q get "naive-uot.${ACTIVE_NODE}.insecure_concurrency" || echo 1)"
PRIMARY_EXTRA_HDR="$(uci -q get "naive-uot.${ACTIVE_NODE}.extra_headers" || echo '')"
PRIMARY_NO_PQ="$(uci -q get "naive-uot.${ACTIVE_NODE}.no_post_quantum" || echo 0)"
PRIMARY_UOT="$(uci -q get "naive-uot.${ACTIVE_NODE}.uot_version" || echo "$UOT_VERSION")"
[ -n "$PRIMARY_UOT" ] && UOT_VERSION="$PRIMARY_UOT"

USE_BACKUP=0
BACKUP_URI=""
BACKUP_SERVER=""
BACKUP_STATIC_IP=""
if [ "$FAILOVER" = "1" ] && [ -n "$BACKUP_NODE" ] && [ "$BACKUP_NODE" != "$ACTIVE_NODE" ]; then
	if BACKUP_URI="$(build_proxy_uri "$BACKUP_NODE" 2>/dev/null)"; then
		USE_BACKUP=1
		BACKUP_SERVER="$(uci -q get "naive-uot.${BACKUP_NODE}.server" || echo '')"
		BACKUP_STATIC_IP="$(uci -q get "naive-uot.${BACKUP_NODE}.host_resolver_ip" || echo '')"
	fi
fi

# Resolve server IPs for anti-loop bypass in nftables and naive-router
: > "${RUN_DIR}/server_ips.txt"
: > "${RUN_DIR}/server_domains.txt"

if [ -n "$PRIMARY_SERVER" ]; then
	printf '%s\n' "$PRIMARY_SERVER" >> "${RUN_DIR}/server_domains.txt"
	resolve_host_ips "$PRIMARY_SERVER" "$PRIMARY_STATIC_IP" >> "${RUN_DIR}/server_ips.txt"
fi
if [ "$USE_BACKUP" = "1" ] && [ -n "$BACKUP_SERVER" ]; then
	printf '%s\n' "$BACKUP_SERVER" >> "${RUN_DIR}/server_domains.txt"
	resolve_host_ips "$BACKUP_SERVER" "$BACKUP_STATIC_IP" >> "${RUN_DIR}/server_ips.txt"
fi
sort -u "${RUN_DIR}/server_ips.txt" -o "${RUN_DIR}/server_ips.txt"
sort -u "${RUN_DIR}/server_domains.txt" -o "${RUN_DIR}/server_domains.txt"

# Build host-resolver-rules for naive if static IPs are configured
HOST_RULES=""
if [ -n "$PRIMARY_STATIC_IP" ] && [ -n "$PRIMARY_SERVER" ]; then
	HOST_RULES="MAP ${PRIMARY_SERVER} ${PRIMARY_STATIC_IP}"
fi
if [ "$USE_BACKUP" = "1" ] && [ -n "$BACKUP_STATIC_IP" ] && [ -n "$BACKUP_SERVER" ]; then
	[ -n "$HOST_RULES" ] && HOST_RULES="${HOST_RULES}, "
	HOST_RULES="${HOST_RULES}MAP ${BACKUP_SERVER} ${BACKUP_STATIC_IP}"
fi

# 1. Write /var/etc/naive-uot/naive.json (single process multi-listen if backup enabled)
{
	echo '{'
	if [ "$USE_BACKUP" = "1" ]; then
		printf '  "listen": ["socks://127.0.0.1:%s", "socks://127.0.0.1:%s"],\n' "$PRIMARY_PORT" "$BACKUP_PORT"
		printf '  "proxy": ["%s", "%s"]' "$(json_escape "$PRIMARY_URI")" "$(json_escape "$BACKUP_URI")"
	else
		printf '  "listen": "socks://127.0.0.1:%s",\n' "$PRIMARY_PORT"
		printf '  "proxy": "%s"' "$(json_escape "$PRIMARY_URI")"
	fi
	if [ "${PRIMARY_CONC:-1}" -gt 1 ] 2>/dev/null; then
		printf ',\n  "insecure-concurrency": %s' "$PRIMARY_CONC"
	fi
	if [ -n "$PRIMARY_EXTRA_HDR" ]; then
		printf ',\n  "extra-headers": "%s"' "$(json_escape "$PRIMARY_EXTRA_HDR")"
	fi
	if [ -n "$HOST_RULES" ]; then
		printf ',\n  "host-resolver-rules": "%s"' "$(json_escape "$HOST_RULES")"
	fi
	if [ "$PRIMARY_NO_PQ" = "1" ]; then
		printf ',\n  "no-post-quantum": true'
	fi
	printf ',\n  "log": "/tmp/naive-uot-core.log"\n}\n'
} > "${RUN_DIR}/naive.json"
chmod 600 "${RUN_DIR}/naive.json"

# Helper: format JSON string array from newline or space-separated list
json_str_array_from_words() {
	first=1
	printf '['
	for item in $1; do
		[ -n "$item" ] || continue
		[ "$first" = "1" ] && first=0 || printf ', '
		printf '"%s"' "$(json_escape "$item")"
	done
	printf ']'
}

json_str_array_from_file() {
	first=1
	printf '['
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		[ "$first" = "1" ] && first=0 || printf ', '
		printf '"%s"' "$(json_escape "$line")"
	done < "$1"
	printf ']'
}

# Build LAN ACL JSON array & helper IP files for nftables
: > "${RUN_DIR}/lan_direct.txt"
: > "${RUN_DIR}/lan_global.txt"
LAN_ACL_JSON="["
LAN_FIRST=1

append_lan_device() {
	sec="$1"
	dev_ip="$(uci -q get "naive-uot.${sec}.ip" || echo '')"
	dev_mac="$(uci -q get "naive-uot.${sec}.mac" || echo '')"
	dev_pol="$(uci -q get "naive-uot.${sec}.policy" || echo direct)"
	dev_rem="$(uci -q get "naive-uot.${sec}.remark" || echo '')"

	# Resolve MAC to current IPv4 via ARP/neigh table if IP omitted
	if [ -z "$dev_ip" ] && [ -n "$dev_mac" ]; then
		dev_ip="$(ip neigh show 2>/dev/null | awk -v m="$(printf '%s' "$dev_mac" | tr 'A-F' 'a-f')" 'tolower($5)==m && $1 ~ /^[0-9]+\./ {print $1; exit}' || true)"
	fi
	[ -n "$dev_ip" ] || return 0

	case "$dev_pol" in
		direct) printf '%s\n' "$dev_ip" >> "${RUN_DIR}/lan_direct.txt" ;;
		global) printf '%s\n' "$dev_ip" >> "${RUN_DIR}/lan_global.txt" ;;
	esac

	[ "$LAN_FIRST" = "1" ] && LAN_FIRST=0 || LAN_ACL_JSON="${LAN_ACL_JSON}, "
	LAN_ACL_JSON="${LAN_ACL_JSON}{\"ip\":\"$(json_escape "$dev_ip")\",\"mac\":\"$(json_escape "$dev_mac")\",\"policy\":\"$(json_escape "$dev_pol")\",\"remark\":\"$(json_escape "$dev_rem")\"}"
}
config_foreach append_lan_device lan_device
LAN_ACL_JSON="${LAN_ACL_JSON}]"

# DNS & Rules UCI values
DNS_ENABLED="$(uci -q get naive-uot.dns.enabled || echo 1)"
DNS_PORT="$(uci -q get naive-uot.dns.listen_port || echo 5353)"
DNS_MODE="$(uci -q get naive-uot.dns.mode || echo realip)"
FAKEIP_V4="$(uci -q get naive-uot.dns.fakeip_v4 || echo 198.18.0.0/15)"
FAKEIP_V6="$(uci -q get naive-uot.dns.fakeip_v6 || echo fc00::/18)"
CN_DNS="$(uci -q get naive-uot.dns.cn_servers || echo '223.5.5.5:53 119.29.29.29:53')"
REMOTE_DNS="$(uci -q get naive-uot.dns.remote_servers || echo '1.1.1.1:53 8.8.8.8:53')"
FILTER_AAAA="$(uci -q get naive-uot.dns.filter_proxy_aaaa || echo 0)"
ADBLOCK_DNS="$(uci -q get naive-uot.dns.adblock_enabled || echo 1)"
DNS_CACHE="$(uci -q get naive-uot.dns.cache_size || echo 4096)"

EN_CNLIST="$(uci -q get naive-uot.rules.enable_chinalist || echo 1)"
EN_CNROUTE="$(uci -q get naive-uot.rules.enable_chnroute || echo 1)"
EN_GFW="$(uci -q get naive-uot.rules.enable_gfwlist || echo 1)"
EN_ADBLOCK="$(uci -q get naive-uot.rules.enable_adblock || echo 1)"
EN_RWHITE="$(uci -q get naive-uot.rules.enable_remote_whitelist || echo 0)"
EN_RBLACK="$(uci -q get naive-uot.rules.enable_remote_blacklist || echo 0)"
EN_RBLOCK="$(uci -q get naive-uot.rules.enable_remote_blocklist || echo 0)"
LAN_DEFAULT="$(uci -q get naive-uot.lan_acl.default_policy || echo default)"

bval() { [ "$1" = "1" ] && printf 'true' || printf 'false'; }

# 2. Write /var/etc/naive-uot/router.json
{
	cat <<EOF
{
  "proxy_mode": "$(json_escape "$PROXY_MODE")",
  "routing_mode": "$(json_escape "$ROUTING_MODE")",
  "ipv6": $(bval "$IPV6"),
  "udp_enabled": $(bval "$UDP_ENABLED"),
  "uot_version": ${UOT_VERSION},
  "block_quic_udp443": $(bval "$BLOCK_QUIC"),
  "so_mark": ${SO_MARK},
  "low_mem_mode": $(bval "$LOW_MEM"),
  "worker_threads": ${WORKERS},
  "tun": {
    "name": "$(json_escape "$TUN_NAME")",
    "mtu": ${TUN_MTU},
    "ipv4": "172.19.0.1/30",
    "ipv6": "fdfe:dcba:9876::1/126"
  },
  "tproxy": {
    "listen_v4": "0.0.0.0:${TPROXY_PORT}",
    "listen_v6": "[::]:${TPROXY_PORT}"
  },
  "mixed": {
    "enabled": $(bval "$MIXED_ENABLED"),
    "listen": "0.0.0.0:${MIXED_PORT}"
  },
  "upstream": {
    "primary_socks": "127.0.0.1:${PRIMARY_PORT}",
    "backup_socks": $([ "$USE_BACKUP" = "1" ] && printf '"127.0.0.1:%s"' "$BACKUP_PORT" || printf 'null'),
    "failover_enabled": $(bval "$USE_BACKUP"),
    "probe_interval_secs": ${PROBE_INTERVAL},
    "fail_threshold": 3,
    "recover_threshold": 2,
    "probe_host": "$(json_escape "$PROBE_HOST")",
    "probe_port": ${PROBE_PORT},
    "server_ips": $(json_str_array_from_file "${RUN_DIR}/server_ips.txt"),
    "server_domains": $(json_str_array_from_file "${RUN_DIR}/server_domains.txt")
  },
  "dns": {
    "enabled": $(bval "$DNS_ENABLED"),
    "listen": "127.0.0.1:${DNS_PORT}",
    "mode": "$(json_escape "$DNS_MODE")",
    "fakeip_v4": "$(json_escape "$FAKEIP_V4")",
    "fakeip_v6": "$(json_escape "$FAKEIP_V6")",
    "cn_servers": $(json_str_array_from_words "$CN_DNS"),
    "remote_servers": $(json_str_array_from_words "$REMOTE_DNS"),
    "filter_proxy_aaaa": $(bval "$FILTER_AAAA"),
    "adblock_enabled": $(bval "$ADBLOCK_DNS"),
    "cache_size": ${DNS_CACHE}
  },
  "rules": {
    "dir": "${RULES_DIR}",
    "enable_chinalist": $(bval "$EN_CNLIST"),
    "enable_chnroute": $(bval "$EN_CNROUTE"),
    "enable_gfwlist": $(bval "$EN_GFW"),
    "enable_adblock": $(bval "$EN_ADBLOCK"),
    "enable_remote_whitelist": $(bval "$EN_RWHITE"),
    "enable_remote_blacklist": $(bval "$EN_RBLACK"),
    "enable_remote_blocklist": $(bval "$EN_RBLOCK")
  },
  "lan_acl": {
    "default_policy": "$(json_escape "$LAN_DEFAULT")",
    "rules": ${LAN_ACL_JSON}
  },
  "api": {
    "listen": "127.0.0.1:${API_PORT}"
  }
}
EOF
} > "${RUN_DIR}/router.json"

if command -v naive-router >/dev/null 2>&1; then
	naive-router check -c "${RUN_DIR}/router.json" >/dev/null
fi
