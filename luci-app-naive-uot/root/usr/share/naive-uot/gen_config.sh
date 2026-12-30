#!/bin/sh
# Generate /var/etc/naive-uot/naive.json and /var/etc/naive-uot/router.json from UCI config.
# POSIX /bin/sh compatible (BusyBox ash).

set -e

RUN_DIR="${RUN_DIR:-/var/etc/naive-uot}"
RULES_DIR="${RULES_DIR:-/etc/naive-uot/rules}"
FUNCTIONS_SH="${FUNCTIONS_SH:-/lib/functions.sh}"
mkdir -p "$RUN_DIR" "$RULES_DIR"

. "$FUNCTIONS_SH"

json_escape() {
	printf '%s.' "$1" | LC_ALL=C awk '
	BEGIN {
		esc["\\"] = "\\\\"
		esc["\""] = "\\\""
		esc["\b"] = "\\b"
		esc["\f"] = "\\f"
		esc["\r"] = "\\r"
		esc["\t"] = "\\t"
		for (i = 1; i < 32; i++) {
			ch = sprintf("%c", i)
			if (!(ch in esc)) esc[ch] = sprintf("\\u%04x", i)
		}
	}
	{
		if (NR > 1) {
			emit(prev)
			printf "\\n"
		}
		prev = $0
	}
	END {
		if (NR > 0) emit(substr(prev, 1, length(prev) - 1))
	}
	function emit(s,   i, n, c, out) {
		n = length(s)
		out = ""
		for (i = 1; i <= n; i++) {
			c = substr(s, i, 1)
			if (c in esc) out = out esc[c]
			else out = out c
		}
		printf "%s", out
	}'
}

urlencode() {
	# Pure POSIX percent-encoder (byte-safe under LC_ALL=C) for username/password in naive proxy URI
	printf '%s.' "$1" | LC_ALL=C awk '
	BEGIN {
		for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
	}
	{
		if (NR > 1) {
			enc(prev)
			printf "%%0A"
		}
		prev = $0
	}
	END {
		if (NR > 0) enc(substr(prev, 1, length(prev) - 1))
	}
	function enc(s,   i, n, c, out) {
		n = length(s)
		out = ""
		for (i = 1; i <= n; i++) {
			c = substr(s, i, 1)
			if (c ~ /^[A-Za-z0-9._~-]$/) out = out c
			else out = out sprintf("%%%02X", ord[c])
		}
		printf "%s", out
	}'
}

san_uint() {
	val="$1"
	def="$2"
	min="${3:-0}"
	max="${4:-}"
	case "$val" in
		''|*[!0-9]*)
			printf '%s' "$def"
			return 0
			;;
	esac
	if [ "$val" -lt "$min" ] 2>/dev/null; then
		printf '%s' "$def"
		return 0
	fi
	if [ -n "$max" ] && [ "$val" -gt "$max" ] 2>/dev/null; then
		printf '%s' "$def"
		return 0
	fi
	printf '%s' "$val"
}

is_safe_section() {
	case "$1" in
		''|*[!A-Za-z0-9_]*) return 1 ;;
		*) return 0 ;;
	esac
}

strip_brackets() {
	s="$1"
	s="${s#\[}"
	s="${s%\]}"
	printf '%s' "$s"
}

is_ipv4_literal() {
	printf '%s\n' "$1" | awk '
	/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {
		split($0, a, ".")
		for (i = 1; i <= 4; i++) if (a[i] + 0 > 255) exit 1
		exit 0
	}
	{ exit 1 }'
}

is_ipv6_literal() {
	printf '%s\n' "$1" | awk '
	BEGIN { ok = 0 }
	{
		s = $0
		if (s ~ /^\[.*\]$/) s = substr(s, 2, length(s) - 2)
		if (s !~ /^[0-9a-fA-F:]+$/) exit 1
		if (s == ":" || s ~ /^:[^:]/ || s ~ /[^:]:$/) exit 1
		if (index(s, ":::") > 0) exit 1
		tmp = s
		dc = gsub(/::/, "::", tmp)
		if (dc > 1) exit 1
		n = split(s, p, ":")
		if (n < 3) exit 1
		nonempty = 0
		for (i = 1; i <= n; i++) {
			if (p[i] != "") {
				if (length(p[i]) > 4) exit 1
				nonempty++
			}
		}
		if (dc == 0 && nonempty != 8) exit 1
		if (dc == 1 && nonempty > 7) exit 1
		ok = 1
	}
	END { exit ok ? 0 : 1 }'
}

is_ipv4_cidr() {
	val="$1"
	addr="${val%%/*}"
	[ "$addr" != "$val" ] || return 1
	prefix="${val#*/}"
	case "$prefix" in
		''|*[!0-9]*) return 1 ;;
	esac
	is_ipv4_literal "$addr" && [ "$prefix" -ge 1 ] && [ "$prefix" -le 32 ]
}

is_ipv6_cidr() {
	val="$1"
	addr="${val%%/*}"
	[ "$addr" != "$val" ] || return 1
	prefix="${val#*/}"
	case "$prefix" in
		''|*[!0-9]*) return 1 ;;
	esac
	is_ipv6_literal "$addr" && [ "$prefix" -ge 1 ] && [ "$prefix" -le 128 ]
}

is_ip_or_cidr() {
	val="$1"
	addr="${val%%/*}"
	if [ "$addr" != "$val" ]; then
		prefix="${val#*/}"
		case "$prefix" in
			''|*[!0-9]*) return 1 ;;
		esac
		if is_ipv4_literal "$addr"; then
			[ "$prefix" -ge 1 ] && [ "$prefix" -le 32 ]
			return $?
		elif is_ipv6_literal "$addr"; then
			[ "$prefix" -ge 1 ] && [ "$prefix" -le 128 ]
			return $?
		fi
		return 1
	fi
	is_ipv4_literal "$addr" || is_ipv6_literal "$addr"
}

sort_unique_inplace() {
	f="$1"
	sort -u "$f" > "${f}.tmp" && mv -f "${f}.tmp" "$f"
}

parse_nslookup_ips() {
	# Handles OpenWrt nslookup_lede, classic BusyBox nslookup, and BIND nslookup (IPv4 + IPv6)
	awk '
	/^Name:/ { in_ans = 1; next }
	in_ans && /^Address([[:space:]]+[0-9]+)?:/ {
		line = $0
		sub(/^[^:]*:[[:space:]]*/, "", line)
		split(line, tok, /[[:space:]]+/)
		ip = tok[1]
		sub(/#[0-9]+$/, "", ip)
		if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
			split(ip, o, ".")
			if (o[1]+0 <= 255 && o[2]+0 <= 255 && o[3]+0 <= 255 && o[4]+0 <= 255) {
				printf "%d.%d.%d.%d\n", o[1]+0, o[2]+0, o[3]+0, o[4]+0
			}
		} else if (ip ~ /^[0-9a-fA-F:]+$/ && ip != ":" && ip !~ /^:[^:]/ && ip !~ /[^:]:$/ && index(ip, ":::") == 0) {
			tmp = ip
			dc = gsub(/::/, "::", tmp)
			if (dc <= 1) {
				n = split(ip, g, ":")
				if (n >= 3) {
					nonempty = 0; bad = 0
					for (i = 1; i <= n; i++) {
						if (g[i] != "") {
							if (length(g[i]) > 4) { bad = 1; break }
							nonempty++
						}
					}
					if (!bad && ((dc == 0 && nonempty == 8) || (dc == 1 && nonempty <= 7))) {
						print ip
					}
				}
			}
		}
	}'
}

resolve_host_ips() {
	host="$(strip_brackets "$1")"
	static_ip="$(strip_brackets "$2")"
	dns_list="${3:-223.5.5.5}"

	if [ -n "$static_ip" ] && { is_ipv4_literal "$static_ip" || is_ipv6_literal "$static_ip"; }; then
		printf '%s\n' "$static_ip"
		return 0
	fi

	if is_ipv4_literal "$host" || is_ipv6_literal "$host"; then
		printf '%s\n' "$host"
		return 0
	fi

	if command -v nslookup >/dev/null 2>&1; then
		ips=""
		for ds in $dns_list 223.5.5.5 119.29.29.29; do
			is_ipv4_literal "$ds" || continue
			ips="$(nslookup "$host" "$ds" 2>/dev/null | parse_nslookup_ips | head -n 8 || true)"
			[ -n "$ips" ] && break
		done
		[ -n "$ips" ] && printf '%s\n' "$ips"
	fi
	return 0
}

build_proxy_uri() {
	sec="$1"
	is_safe_section "$sec" || return 1
	[ "$(uci -q get "naive-uot.${sec}" || echo '')" = "node" ] || return 1

	proto="$(uci -q get "naive-uot.${sec}.protocol" || echo https)"
	case "$proto" in
		https|quic) ;;
		*) proto="https" ;;
	esac
	server="$(uci -q get "naive-uot.${sec}.server" || echo '')"
	server="$(printf '%s' "$server" | tr -d ' \t\r\n')"
	port="$(san_uint "$(uci -q get "naive-uot.${sec}.port" || echo 443)" 443 1 65535)"
	user="$(uci -q get "naive-uot.${sec}.username" || echo '')"
	pass="$(uci -q get "naive-uot.${sec}.password" || echo '')"
	padding="$(uci -q get "naive-uot.${sec}.padding" || echo 1)"

	[ -n "$server" ] || return 1

	clean_srv="$(strip_brackets "$server")"
	case "$clean_srv" in
		''|*/*|*\?*|*\#*|*@*) return 1 ;;
	esac
	if is_ipv6_literal "$clean_srv"; then
		host_fmt="[${clean_srv}]"
	else
		case "$clean_srv" in
			*:*) return 1 ;;
		esac
		host_fmt="${clean_srv}"
	fi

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
case "$PROXY_MODE" in
	tun|tproxy) ;;
	*) PROXY_MODE="tun" ;;
esac
ROUTING_MODE="$(uci -q get naive-uot.main.routing_mode || echo bypass-cn)"
case "$ROUTING_MODE" in
	bypass-cn|proxy-foreign|global|bypass-cn-ip|custom|direct) ;;
	*) ROUTING_MODE="bypass-cn" ;;
esac
IPV6="$(uci -q get naive-uot.main.ipv6 || echo 1)"
UDP_ENABLED="$(uci -q get naive-uot.main.udp_enabled || echo 1)"
UOT_VERSION="$(san_uint "$(uci -q get naive-uot.main.uot_version || echo 2)" 2 0 2)"
BLOCK_QUIC="$(uci -q get naive-uot.main.block_quic_udp443 || echo 1)"
LOW_MEM="$(uci -q get naive-uot.main.low_mem_mode || echo 0)"
WORKERS="$(san_uint "$(uci -q get naive-uot.main.worker_threads || echo 0)" 0 0 64)"
PRIMARY_PORT="$(san_uint "$(uci -q get naive-uot.main.local_socks_port || echo 1080)" 1080 1 65535)"
BACKUP_PORT="$(san_uint "$(uci -q get naive-uot.main.backup_socks_port || echo 1081)" 1081 1 65535)"
TPROXY_PORT="$(san_uint "$(uci -q get naive-uot.main.tproxy_port || echo 1082)" 1082 1 65535)"
MIXED_ENABLED="$(uci -q get naive-uot.main.mixed_enabled || echo 1)"
MIXED_PORT="$(san_uint "$(uci -q get naive-uot.main.mixed_port || echo 1088)" 1088 1 65535)"
API_PORT="$(san_uint "$(uci -q get naive-uot.main.api_port || echo 19090)" 19090 1 65535)"
SO_MARK="$(san_uint "$(uci -q get naive-uot.main.so_mark || echo 255)" 255 0 4294967295)"
TUN_NAME="$(uci -q get naive-uot.main.tun_name || echo naive0)"
case "$TUN_NAME" in
	''|*[!A-Za-z0-9._-]*) TUN_NAME="naive0" ;;
esac
[ "${#TUN_NAME}" -lt 16 ] || TUN_NAME="naive0"
TUN_MTU="$(san_uint "$(uci -q get naive-uot.main.tun_mtu || echo 1500)" 1500 576 9000)"
PROBE_HOST="$(uci -q get naive-uot.main.probe_host || true)"
PROBE_HOST="$(printf '%s' "$PROBE_HOST" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
case "$PROBE_HOST" in
	''|*[!A-Za-z0-9._:-]*) PROBE_HOST="www.gstatic.com" ;;
esac
PROBE_PORT="$(san_uint "$(uci -q get naive-uot.main.probe_port || echo 80)" 80 1 65535)"
PROBE_INTERVAL="$(san_uint "$(uci -q get naive-uot.main.probe_interval || echo 30)" 30 5 3600)"

if [ -z "$ACTIVE_NODE" ] || ! is_safe_section "$ACTIVE_NODE"; then
	echo "ERROR: No active node selected in UCI (naive-uot.main.active_node)" >&2
	exit 1
fi

PRIMARY_URI="$(build_proxy_uri "$ACTIVE_NODE")" || {
	echo "ERROR: Invalid or missing active node configuration: $ACTIVE_NODE" >&2
	exit 1
}

PRIMARY_SERVER="$(strip_brackets "$(uci -q get "naive-uot.${ACTIVE_NODE}.server" || echo '')")"
PRIMARY_SERVER="$(printf '%s' "$PRIMARY_SERVER" | tr -d ' \t\r\n')"
PRIMARY_STATIC_IP="$(strip_brackets "$(uci -q get "naive-uot.${ACTIVE_NODE}.host_resolver_ip" || echo '')")"
PRIMARY_STATIC_IP="$(printf '%s' "$PRIMARY_STATIC_IP" | tr -d ' \t\r\n')"
if [ -n "$PRIMARY_STATIC_IP" ] && ! is_ipv4_literal "$PRIMARY_STATIC_IP" && ! is_ipv6_literal "$PRIMARY_STATIC_IP"; then
	PRIMARY_STATIC_IP=""
fi
PRIMARY_CONC="$(san_uint "$(uci -q get "naive-uot.${ACTIVE_NODE}.insecure_concurrency" || echo 1)" 1 1 8)"
PRIMARY_EXTRA_HDR="$(uci -q get "naive-uot.${ACTIVE_NODE}.extra_headers" || echo '')"
PRIMARY_NO_PQ="$(uci -q get "naive-uot.${ACTIVE_NODE}.no_post_quantum" || echo 0)"
PRIMARY_UOT_RAW="$(uci -q get "naive-uot.${ACTIVE_NODE}.uot_version" || echo '')"
if [ -n "$PRIMARY_UOT_RAW" ]; then
	UOT_VERSION="$(san_uint "$PRIMARY_UOT_RAW" "$UOT_VERSION" 0 2)"
fi
if [ "$UDP_ENABLED" != "1" ]; then
	UOT_VERSION=0
fi

USE_BACKUP=0
BACKUP_URI=""
BACKUP_SERVER=""
BACKUP_STATIC_IP=""
if [ "$FAILOVER" = "1" ] && [ -n "$BACKUP_NODE" ] && [ "$BACKUP_NODE" != "$ACTIVE_NODE" ] && is_safe_section "$BACKUP_NODE"; then
	if BACKUP_URI="$(build_proxy_uri "$BACKUP_NODE" 2>/dev/null)"; then
		USE_BACKUP=1
		BACKUP_SERVER="$(strip_brackets "$(uci -q get "naive-uot.${BACKUP_NODE}.server" || echo '')")"
		BACKUP_SERVER="$(printf '%s' "$BACKUP_SERVER" | tr -d ' \t\r\n')"
		BACKUP_STATIC_IP="$(strip_brackets "$(uci -q get "naive-uot.${BACKUP_NODE}.host_resolver_ip" || echo '')")"
		BACKUP_STATIC_IP="$(printf '%s' "$BACKUP_STATIC_IP" | tr -d ' \t\r\n')"
		if [ -n "$BACKUP_STATIC_IP" ] && ! is_ipv4_literal "$BACKUP_STATIC_IP" && ! is_ipv6_literal "$BACKUP_STATIC_IP"; then
			BACKUP_STATIC_IP=""
		fi
		if [ "$BACKUP_PORT" = "$PRIMARY_PORT" ]; then
			if [ "$PRIMARY_PORT" -lt 65535 ]; then
				BACKUP_PORT=$((PRIMARY_PORT + 1))
			else
				BACKUP_PORT=$((PRIMARY_PORT - 1))
			fi
		fi
	fi
fi

# DNS & Rules UCI values (read CN_DNS early so resolve_host_ips can use configured CN DNS)
DNS_ENABLED="$(uci -q get naive-uot.dns.enabled || echo 1)"
DNS_PORT="$(san_uint "$(uci -q get naive-uot.dns.listen_port || echo 5353)" 5353 1 65535)"
DNS_MODE="$(uci -q get naive-uot.dns.mode || echo realip)"
case "$DNS_MODE" in
	realip|fakeip) ;;
	*) DNS_MODE="realip" ;;
esac
FAKEIP_V4="$(uci -q get naive-uot.dns.fakeip_v4 || echo 198.18.0.0/15)"
is_ipv4_cidr "$FAKEIP_V4" || FAKEIP_V4="198.18.0.0/15"
FAKEIP_V6="$(uci -q get naive-uot.dns.fakeip_v6 || echo fc00::/18)"
is_ipv6_cidr "$FAKEIP_V6" || FAKEIP_V6="fc00::/18"
CN_DNS="$(uci -q get naive-uot.dns.cn_servers || true)"
[ -n "$(printf '%s' "$CN_DNS" | tr -d ' \t\r\n')" ] || CN_DNS="223.5.5.5:53 119.29.29.29:53"
REMOTE_DNS="$(uci -q get naive-uot.dns.remote_servers || true)"
[ -n "$(printf '%s' "$REMOTE_DNS" | tr -d ' \t\r\n')" ] || REMOTE_DNS="1.1.1.1:53 8.8.8.8:53"
FILTER_AAAA="$(uci -q get naive-uot.dns.filter_proxy_aaaa || echo 0)"
ADBLOCK_DNS="$(uci -q get naive-uot.dns.adblock_enabled || echo 1)"
DNS_CACHE="$(san_uint "$(uci -q get naive-uot.dns.cache_size || echo 4096)" 4096 64 65536)"

CN_DNS_IPS=""
for item in $CN_DNS; do
	cand="${item%:*}"
	cand="$(strip_brackets "$cand")"
	if is_ipv4_literal "$cand"; then
		CN_DNS_IPS="${CN_DNS_IPS} ${cand}"
	fi
done
[ -n "$(printf '%s' "$CN_DNS_IPS" | tr -d ' \t\r\n')" ] || CN_DNS_IPS="223.5.5.5"

# Resolve server IPs for anti-loop bypass in nftables and naive-router
if [ "${1:-}" = "--refresh-server-ips" ]; then
	tmp_ips="${RUN_DIR}/server_ips.txt.refresh.$$"
	: > "$tmp_ips"
	partial_fail=0
	if [ -n "$PRIMARY_SERVER" ]; then
		p_ips="$(resolve_host_ips "$PRIMARY_SERVER" "$PRIMARY_STATIC_IP" "$CN_DNS_IPS" || true)"
		if [ -n "$p_ips" ]; then
			printf '%s\n' "$p_ips" >> "$tmp_ips"
		else
			partial_fail=1
		fi
	fi
	if [ "$USE_BACKUP" = "1" ] && [ -n "$BACKUP_SERVER" ]; then
		b_ips="$(resolve_host_ips "$BACKUP_SERVER" "$BACKUP_STATIC_IP" "$CN_DNS_IPS" || true)"
		if [ -n "$b_ips" ]; then
			printf '%s\n' "$b_ips" >> "$tmp_ips"
		else
			partial_fail=1
		fi
	fi
	if [ "$partial_fail" = "1" ] && [ -s "${RUN_DIR}/server_ips.txt" ]; then
		cat "${RUN_DIR}/server_ips.txt" >> "$tmp_ips"
	fi
	if [ -s "$tmp_ips" ]; then
		sort -u "$tmp_ips" > "${RUN_DIR}/server_ips.txt.tmp" && mv -f "${RUN_DIR}/server_ips.txt.tmp" "${RUN_DIR}/server_ips.txt"
	fi
	rm -f "$tmp_ips"
	exit 0
fi

: > "${RUN_DIR}/server_ips.txt"
: > "${RUN_DIR}/server_domains.txt"

if [ -n "$PRIMARY_SERVER" ]; then
	if ! is_ipv4_literal "$PRIMARY_SERVER" && ! is_ipv6_literal "$PRIMARY_SERVER"; then
		printf '%s\n' "$PRIMARY_SERVER" >> "${RUN_DIR}/server_domains.txt"
	fi
	resolve_host_ips "$PRIMARY_SERVER" "$PRIMARY_STATIC_IP" "$CN_DNS_IPS" >> "${RUN_DIR}/server_ips.txt" || true
fi
if [ "$USE_BACKUP" = "1" ] && [ -n "$BACKUP_SERVER" ]; then
	if ! is_ipv4_literal "$BACKUP_SERVER" && ! is_ipv6_literal "$BACKUP_SERVER"; then
		printf '%s\n' "$BACKUP_SERVER" >> "${RUN_DIR}/server_domains.txt"
	fi
	resolve_host_ips "$BACKUP_SERVER" "$BACKUP_STATIC_IP" "$CN_DNS_IPS" >> "${RUN_DIR}/server_ips.txt" || true
fi
sort_unique_inplace "${RUN_DIR}/server_ips.txt"
sort_unique_inplace "${RUN_DIR}/server_domains.txt"

# Build host-resolver-rules for naive if static IPs are configured
HOST_RULES=""
if [ -n "$PRIMARY_STATIC_IP" ] && [ -n "$PRIMARY_SERVER" ] && [ "$PRIMARY_SERVER" != "$PRIMARY_STATIC_IP" ]; then
	HOST_RULES="MAP ${PRIMARY_SERVER} ${PRIMARY_STATIC_IP}"
fi
if [ "$USE_BACKUP" = "1" ] && [ -n "$BACKUP_STATIC_IP" ] && [ -n "$BACKUP_SERVER" ] && [ "$BACKUP_SERVER" != "$BACKUP_STATIC_IP" ]; then
	[ -n "$HOST_RULES" ] && HOST_RULES="${HOST_RULES}, "
	HOST_RULES="${HOST_RULES}MAP ${BACKUP_SERVER} ${BACKUP_STATIC_IP}"
fi

# 1. Write /var/etc/naive-uot/naive.json atomically with 0600 from creation
(
	umask 077
	{
		echo '{'
		if [ "$USE_BACKUP" = "1" ]; then
			printf '  "listen": ["socks://127.0.0.1:%s", "socks://127.0.0.1:%s"],\n' "$PRIMARY_PORT" "$BACKUP_PORT"
			printf '  "proxy": ["%s", "%s"]' "$(json_escape "$PRIMARY_URI")" "$(json_escape "$BACKUP_URI")"
		else
			printf '  "listen": "socks://127.0.0.1:%s",\n' "$PRIMARY_PORT"
			printf '  "proxy": "%s"' "$(json_escape "$PRIMARY_URI")"
		fi
		if [ "$PRIMARY_CONC" -gt 1 ] 2>/dev/null; then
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
	} > "${RUN_DIR}/naive.json.tmp"
)
chmod 600 "${RUN_DIR}/naive.json.tmp"
mv -f "${RUN_DIR}/naive.json.tmp" "${RUN_DIR}/naive.json"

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

resolve_mac_ips() {
	mac_l="$(printf '%s' "$1" | tr 'A-F' 'a-f' | tr -d ' \t\r\n')"
	[ -n "$mac_l" ] || return 0
	found=""
	if command -v ip >/dev/null 2>&1; then
		found="$(ip neigh show 2>/dev/null | awk -v m="$mac_l" '
		$NF != "FAILED" {
			for (i = 2; i < NF; i++) {
				if ($i == "lladdr" && tolower($(i + 1)) == m) {
					ip = $1
					# Skip IPv6 link-local fe80::
					if (tolower(ip) !~ /^fe80:/) print ip
					break
				}
			}
		}' || true)"
	fi
	if [ -z "$found" ] && [ -r /tmp/dhcp.leases ]; then
		found="$(awk -v m="$mac_l" 'tolower($2) == m && $3 != "" { print $3; exit }' /tmp/dhcp.leases 2>/dev/null || true)"
	fi
	[ -n "$found" ] && printf '%s\n' "$found" | sort -u
	return 0
}

# Build LAN ACL JSON array & helper IP files for nftables
: > "${RUN_DIR}/lan_direct.txt"
: > "${RUN_DIR}/lan_global.txt"
LAN_ACL_JSON="["
LAN_FIRST=1

append_lan_device_ip() {
	ip_val="$1"
	mac_val="$2"
	pol_val="$3"
	rem_val="$4"

	ip_val="$(strip_brackets "$(printf '%s' "$ip_val" | tr -d ' \t\r\n')")"
	is_ip_or_cidr "$ip_val" || return 0

	case "$pol_val" in
		direct) printf '%s\n' "$ip_val" >> "${RUN_DIR}/lan_direct.txt" ;;
		global) printf '%s\n' "$ip_val" >> "${RUN_DIR}/lan_global.txt" ;;
	esac

	# naive-router LanAclEntry supports both exact IpAddr and CIDR subnets
	[ "$LAN_FIRST" = "1" ] && LAN_FIRST=0 || LAN_ACL_JSON="${LAN_ACL_JSON}, "
	LAN_ACL_JSON="${LAN_ACL_JSON}{\"ip\":\"$(json_escape "$ip_val")\",\"mac\":\"$(json_escape "$mac_val")\",\"policy\":\"$(json_escape "$pol_val")\",\"remark\":\"$(json_escape "$rem_val")\"}"
	return 0
}

append_lan_device() {
	sec="$1"
	dev_ip="$(uci -q get "naive-uot.${sec}.ip" || echo '')"
	dev_ip="$(printf '%s' "$dev_ip" | tr -d ' \t\r\n')"
	dev_mac="$(uci -q get "naive-uot.${sec}.mac" || echo '')"
	dev_mac="$(printf '%s' "$dev_mac" | tr -d ' \t\r\n')"
	dev_pol="$(uci -q get "naive-uot.${sec}.policy" || echo direct)"
	case "$dev_pol" in
		direct|global|bypass-cn|proxy-foreign) ;;
		*) dev_pol="direct" ;;
	esac
	dev_rem="$(uci -q get "naive-uot.${sec}.remark" || echo '')"

	if [ -n "$dev_ip" ]; then
		append_lan_device_ip "$dev_ip" "$dev_mac" "$dev_pol" "$dev_rem"
	elif [ -n "$dev_mac" ]; then
		mac_ips="$(resolve_mac_ips "$dev_mac" || true)"
		for mip in $mac_ips; do
			append_lan_device_ip "$mip" "$dev_mac" "$dev_pol" "$dev_rem"
		done
	fi
	return 0
}
config_foreach append_lan_device lan_device
LAN_ACL_JSON="${LAN_ACL_JSON}]"
sort_unique_inplace "${RUN_DIR}/lan_direct.txt"
sort_unique_inplace "${RUN_DIR}/lan_global.txt"

EN_CNLIST="$(uci -q get naive-uot.rules.enable_chinalist || echo 1)"
EN_CNROUTE="$(uci -q get naive-uot.rules.enable_chnroute || echo 1)"
EN_GFW="$(uci -q get naive-uot.rules.enable_gfwlist || echo 1)"
EN_ADBLOCK="$(uci -q get naive-uot.rules.enable_adblock || echo 1)"
EN_RWHITE="$(uci -q get naive-uot.rules.enable_remote_whitelist || echo 0)"
EN_RBLACK="$(uci -q get naive-uot.rules.enable_remote_blacklist || echo 0)"
EN_RBLOCK="$(uci -q get naive-uot.rules.enable_remote_blocklist || echo 0)"
LAN_DEFAULT="$(uci -q get naive-uot.lan_acl.default_policy || echo default)"
case "$LAN_DEFAULT" in
	default|whitelist-only) ;;
	*) LAN_DEFAULT="default" ;;
esac

bval() { [ "$1" = "1" ] && printf 'true' || printf 'false'; }

if [ "$USE_BACKUP" = "1" ]; then
	BACKUP_SOCKS_JSON="\"127.0.0.1:${BACKUP_PORT}\""
else
	BACKUP_SOCKS_JSON="null"
fi

# 2. Write /var/etc/naive-uot/router.json atomically and validate before replacing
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
    "backup_socks": ${BACKUP_SOCKS_JSON},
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
    "dir": "$(json_escape "$RULES_DIR")",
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
} > "${RUN_DIR}/router.json.tmp"

if command -v naive-router >/dev/null 2>&1; then
	if ! naive-router check -c "${RUN_DIR}/router.json.tmp" >/dev/null; then
		rm -f "${RUN_DIR}/router.json.tmp"
		exit 1
	fi
fi
mv -f "${RUN_DIR}/router.json.tmp" "${RUN_DIR}/router.json"
