#!/bin/sh
# firewall4 / nftables transparent proxy rules for luci-app-naive-uot.
# Supports TUN (default, policy routing + kernel CN-IP offload) and TProxy (zero-TUN offload).
# Completely isolated in `table inet naive_uot` so stopping/disabling leaves fw4 untouched.

set -eu

RUN_DIR="${RUN_DIR:-/var/etc/naive-uot}"
RULES_DIR="${RULES_DIR:-/etc/naive-uot/rules}"
NFT_FILE="${RUN_DIR}/naive_uot.nft"
LOCK_DIR="${LOCK_DIR:-/var/lock/naive-uot-fw.lock}"
FW4_NFT_PRE_DIR="${FW4_NFT_PRE_DIR:-/usr/share/nftables.d/chain-pre}"
FW4_DROPIN_NAME="90-naive-uot.nft"
FW4_COMMENT="naive-uot-tun"
ROUTE_TABLE=100
PROXY_FWMARK="0x100"

acquire_lock() {
	mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
	tries=0
	while ! mkdir "$LOCK_DIR" 2>/dev/null; do
		if [ -f "${LOCK_DIR}/pid" ]; then
			holder="$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)"
			if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
				rm -rf "$LOCK_DIR"
				continue
			fi
		fi
		tries=$((tries + 1))
		if [ "$tries" -ge 150 ]; then
			holder="$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)"
			if [ -n "$holder" ] && kill -0 "$holder" 2>/dev/null; then
				logger -t naive-uot -p user.err "firewall lock held by live PID ${holder}; aborting"
				exit 1
			fi
			rm -rf "$LOCK_DIR"
			tries=0
			continue
		fi
		sleep 0.2 2>/dev/null || sleep 1
	done
	printf '%s\n' "$$" > "${LOCK_DIR}/pid"
	trap 'if [ "$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)" = "$$" ]; then rm -rf "$LOCK_DIR"; fi' EXIT INT TERM
}

san_uint() {
	val="$1"
	def="$2"
	min="${3:-0}"
	max="${4:-}"
	case "$val" in
		''|*[!0-9]*) printf '%s' "$def"; return 0 ;;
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

fw4_tun_cleanup() {
	rm -f \
		"${FW4_NFT_PRE_DIR}/forward/${FW4_DROPIN_NAME}" \
		"${FW4_NFT_PRE_DIR}/input/${FW4_DROPIN_NAME}" \
		"${FW4_NFT_PRE_DIR}/output/${FW4_DROPIN_NAME}" 2>/dev/null || true

	if command -v nft >/dev/null 2>&1; then
		for _chain in forward input output; do
			_handles="$(nft -a list chain inet fw4 "$_chain" 2>/dev/null | awk -v c="comment \"${FW4_COMMENT}\"" 'index($0, c) > 0 && /# handle [0-9]+/ { sub(/^.*# handle /, ""); print $1 }' || true)"
			for _h in $_handles; do
				case "$_h" in
					''|*[!0-9]*) continue ;;
				esac
				nft delete rule inet fw4 "$_chain" handle "$_h" 2>/dev/null || true
			done
		done
	fi
}

fw4_tun_setup() {
	_tun="$1"
	fw4_tun_cleanup

	# Persist fw4 chain-pre includes so rules survive `fw4 reload` / `firewall restart`
	# and execute BEFORE fw4's `ct state invalid drop`.
	for _chain in forward input output; do
		mkdir -p "${FW4_NFT_PRE_DIR}/${_chain}"
	done

	cat > "${FW4_NFT_PRE_DIR}/forward/${FW4_DROPIN_NAME}.tmp" <<EOF
oifname "${_tun}" accept comment "${FW4_COMMENT}"
iifname "${_tun}" accept comment "${FW4_COMMENT}"
EOF
	mv -f "${FW4_NFT_PRE_DIR}/forward/${FW4_DROPIN_NAME}.tmp" "${FW4_NFT_PRE_DIR}/forward/${FW4_DROPIN_NAME}"

	cat > "${FW4_NFT_PRE_DIR}/input/${FW4_DROPIN_NAME}.tmp" <<EOF
iifname "${_tun}" accept comment "${FW4_COMMENT}"
EOF
	mv -f "${FW4_NFT_PRE_DIR}/input/${FW4_DROPIN_NAME}.tmp" "${FW4_NFT_PRE_DIR}/input/${FW4_DROPIN_NAME}"

	cat > "${FW4_NFT_PRE_DIR}/output/${FW4_DROPIN_NAME}.tmp" <<EOF
oifname "${_tun}" accept comment "${FW4_COMMENT}"
EOF
	mv -f "${FW4_NFT_PRE_DIR}/output/${FW4_DROPIN_NAME}.tmp" "${FW4_NFT_PRE_DIR}/output/${FW4_DROPIN_NAME}"

	# Inject live rules into table inet fw4 immediately (zero reload overhead)
	_inject=""
	if nft list chain inet fw4 forward >/dev/null 2>&1; then
		_inject="${_inject}insert rule inet fw4 forward iifname \"${_tun}\" accept comment \"${FW4_COMMENT}\"
insert rule inet fw4 forward oifname \"${_tun}\" accept comment \"${FW4_COMMENT}\"
"
	fi
	if nft list chain inet fw4 input >/dev/null 2>&1; then
		_inject="${_inject}insert rule inet fw4 input iifname \"${_tun}\" accept comment \"${FW4_COMMENT}\"
"
	fi
	if nft list chain inet fw4 output >/dev/null 2>&1; then
		_inject="${_inject}insert rule inet fw4 output oifname \"${_tun}\" accept comment \"${FW4_COMMENT}\"
"
	fi
	if [ -n "$_inject" ]; then
		if ! printf '%s' "$_inject" | nft -f -; then
			logger -t naive-uot -p user.err "failed to inject ${FW4_COMMENT} rules into inet fw4"
			fw4_tun_cleanup
			return 1
		fi
	fi
	return 0
}

fw4_tproxy_setup() {
	fw4_tun_cleanup

	# Allow TProxy-marked packets into inet fw4 input chain (needed for restricted/guest zones)
	mkdir -p "${FW4_NFT_PRE_DIR}/input"
	cat > "${FW4_NFT_PRE_DIR}/input/${FW4_DROPIN_NAME}.tmp" <<EOF
meta mark ${PROXY_FWMARK} accept comment "${FW4_COMMENT}"
EOF
	mv -f "${FW4_NFT_PRE_DIR}/input/${FW4_DROPIN_NAME}.tmp" "${FW4_NFT_PRE_DIR}/input/${FW4_DROPIN_NAME}"

	if nft list chain inet fw4 input >/dev/null 2>&1; then
		if ! printf 'insert rule inet fw4 input meta mark %s accept comment "%s"\n' "$PROXY_FWMARK" "$FW4_COMMENT" | nft -f -; then
			logger -t naive-uot -p user.err "failed to inject ${FW4_COMMENT} TProxy rule into inet fw4 input"
			fw4_tun_cleanup
			return 1
		fi
	fi
	return 0
}

fw_stop() {
	fw4_tun_cleanup
	nft delete table inet naive_uot 2>/dev/null || true
	_del_n=0
	while [ "$_del_n" -lt 16 ] && ip rule del fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" 2>/dev/null; do
		_del_n=$((_del_n + 1))
	done
	_del_n=0
	while [ "$_del_n" -lt 16 ] && ip -6 rule del fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" 2>/dev/null; do
		_del_n=$((_del_n + 1))
	done
	ip route flush table "$ROUTE_TABLE" 2>/dev/null || true
	ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null || true
}

format_nft_elements() {
	# Deduplicate and convert newline-separated IPv4 or IPv6 list into comma-separated nft elements
	awk 'NF && $1 !~ /^#/ { if (!seen[$1]++) { if (c++) printf ", "; printf "%s", $1 } }'
}

filter_ipv4_cidrs() {
	awk '
	{
		sub(/#.*/, "")
		gsub(/^[[:space:]]+|[[:space:]]+$/, "")
		if ($0 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) {
			s = $0
			has_p = 0
			p = 32
			if (index(s, "/") > 0) {
				np = split(s, parts, "/")
				if (np != 2) next
				addr = parts[1]
				if (parts[2] !~ /^[0-9]+$/) next
				p = parts[2] + 0
				if (p < 1 || p > 32) next
				has_p = 1
			} else {
				addr = s
			}
			split(addr, o, ".")
			if (o[1]+0 <= 255 && o[2]+0 <= 255 && o[3]+0 <= 255 && o[4]+0 <= 255) {
				if (has_p) {
					printf "%d.%d.%d.%d/%d\n", o[1]+0, o[2]+0, o[3]+0, o[4]+0, p
				} else {
					printf "%d.%d.%d.%d\n", o[1]+0, o[2]+0, o[3]+0, o[4]+0
				}
			}
		}
	}'
}

filter_ipv6_cidrs() {
	awk '
	{
		sub(/#.*/, "")
		gsub(/^[[:space:]]+|[[:space:]]+$/, "")
		s = $0
		if (s == "") next
		addr = s
		has_p = 0
		p = 128
		if (index(s, "/") > 0) {
			np = split(s, parts, "/")
			if (np != 2) next
			addr = parts[1]
			if (parts[2] !~ /^[0-9]+$/) next
			p = parts[2] + 0
			if (p < 1 || p > 128) next
			has_p = 1
		}
		if (addr !~ /^[0-9a-fA-F:]+$/) next
		if (addr == ":" || addr ~ /^:[^:]/ || addr ~ /[^:]:$/) next
		if (index(addr, ":::") > 0) next
		tmp = addr
		dc = gsub(/::/, "::", tmp)
		if (dc > 1) next
		n = split(addr, g, ":")
		if (n < 3) next
		nonempty = 0
		bad = 0
		for (i = 1; i <= n; i++) {
			if (g[i] != "") {
				if (length(g[i]) > 4) { bad = 1; break }
				nonempty++
			}
		}
		if (bad) next
		if (dc == 0 && nonempty != 8) next
		if (dc == 1 && nonempty > 7) next
		if (has_p) {
			printf "%s/%d\n", addr, p
		} else {
			print addr
		}
	}'
}

extract_ipv4_cidrs() {
	[ -r "$1" ] || return 0
	tr -d '\r' < "$1" 2>/dev/null | filter_ipv4_cidrs | format_nft_elements || true
}

extract_ipv6_cidrs() {
	[ -r "$1" ] || return 0
	tr -d '\r' < "$1" 2>/dev/null | filter_ipv6_cidrs | format_nft_elements || true
}

detect_zone_ifaces() {
	zone_kind="$1"
	tun_skip="$2"
	raw_devs=""
	zone_nets=""

	# 1. Inspect firewall zone(s) and resolve each network / device to its L3 device
	if command -v uci >/dev/null 2>&1; then
		i=0
		while zname="$(uci -q get "firewall.@zone[${i}].name")"; do
			match=0
			if [ "$zone_kind" = "lan" ] && [ "$zname" = "lan" ]; then
				match=1
			elif [ "$zone_kind" = "wan" ]; then
				zmasq="$(uci -q get "firewall.@zone[${i}].masq" || echo 0)"
				if [ "$zname" = "wan" ] || [ "$zmasq" = "1" ]; then
					match=1
				fi
			fi
			if [ "$match" = "1" ]; then
				znets="$(uci -q get "firewall.@zone[${i}].network" || true)"
				zdevs="$(uci -q get "firewall.@zone[${i}].device" || true)"
				zone_nets="${zone_nets} ${znets}"
				raw_devs="${raw_devs} ${zdevs}"
			fi
			i=$((i + 1))
		done
	fi
	if [ -z "$(printf '%s' "${zone_nets}${raw_devs}" | tr -d ' \t\r\n')" ]; then
		if [ "$zone_kind" = "lan" ]; then
			zone_nets="lan"
		else
			zone_nets="wan wan6"
		fi
	fi

	for net in $zone_nets; do
		case "$net" in
			''|*[!A-Za-z0-9._-]*) continue ;;
		esac
		dev=""
		if command -v ubus >/dev/null 2>&1; then
			dev="$(ubus call "network.interface.${net}" status 2>/dev/null | awk '
				{
					if (match($0, /"l3_device"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
						s = substr($0, RSTART, RLENGTH)
						sub(/^"l3_device"[[:space:]]*:[[:space:]]*"/, "", s)
						sub(/"$/, "", s)
						l3 = s
					}
					if (match($0, /"device"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
						s = substr($0, RSTART, RLENGTH)
						sub(/^"device"[[:space:]]*:[[:space:]]*"/, "", s)
						sub(/"$/, "", s)
						d = s
					}
				}
				END { if (l3 != "") print l3; else if (d != "") print d }
			' || true)"
		fi
		if [ -z "$dev" ] && command -v uci >/dev/null 2>&1; then
			dev="$(uci -q get "network.${net}.device" || uci -q get "network.${net}.ifname" || true)"
		fi
		for d in $dev; do
			raw_devs="${raw_devs} ${d}"
		done
	done

	# 2. Fallback to br-lan if present for LAN
	if [ "$zone_kind" = "lan" ] && [ -z "$(printf '%s' "$raw_devs" | tr -d ' \t\r\n')" ]; then
		if ip link show br-lan >/dev/null 2>&1; then
			raw_devs="br-lan"
		fi
	fi

	# Deduplicate and validate safe interface names
	for d in $raw_devs; do
		case "$d" in
			""|"lo"|"$tun_skip"|*[!A-Za-z0-9._:+-]*) continue ;;
			*) printf '%s\n' "$d" ;;
		esac
	done | awk '!seen[$0]++'
}

detect_lan_ifaces() {
	detect_zone_ifaces lan "$1"
}

detect_wan_ifaces() {
	tun_skip="$1"
	lan_list="$2"
	detect_zone_ifaces wan "$tun_skip" | while IFS= read -r wd; do
		[ -n "$wd" ] || continue
		is_lan=0
		for ld in $lan_list; do
			if [ "$wd" = "$ld" ]; then
				is_lan=1
				break
			fi
		done
		if [ "$is_lan" = "0" ]; then
			printf '%s\n' "$wd"
		fi
	done
}

format_nft_ifnames() {
	awk '
	NF { items[++n] = $0 }
	END {
		if (n == 1) {
			printf "\"%s\"", items[1]
		} else if (n > 1) {
			printf "{ "
			for (i = 1; i <= n; i++) {
				if (i > 1) printf ", "
				printf "\"%s\"", items[i]
			}
			printf " }"
		}
	}'
}

validate_cidr_v4() {
	printf '%s\n' "$1" | filter_ipv4_cidrs | grep -q .
}

validate_cidr_v6() {
	printf '%s\n' "$1" | filter_ipv6_cidrs | grep -q .
}

fw_start() {
	fw_stop

	ENABLED="$(uci -q get naive-uot.main.enabled || echo 0)"
	[ "$ENABLED" = "1" ] || return 0

	PROXY_MODE="$(uci -q get naive-uot.main.proxy_mode || echo tun)"
	case "$PROXY_MODE" in
		tun|tproxy) ;;
		*) PROXY_MODE="tun" ;;
	esac
	ROUTING_MODE="$(uci -q get naive-uot.main.routing_mode || echo bypass-cn)"
	IPV6="$(uci -q get naive-uot.main.ipv6 || echo 1)"
	if [ "$IPV6" = "1" ]; then
		if [ ! -d /proc/sys/net/ipv6 ] || [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" = "1" ]; then
			IPV6="0"
		fi
	fi
	UDP_ENABLED="$(uci -q get naive-uot.main.udp_enabled || echo 1)"
	KERNEL_CN_BYPASS="$(uci -q get naive-uot.main.kernel_cn_bypass || echo 1)"
	EN_CHNROUTE="$(uci -q get naive-uot.rules.enable_chnroute || echo 1)"
	EN_REMOTE_BLACK="$(uci -q get naive-uot.rules.enable_remote_blacklist || echo 0)"
	EN_REMOTE_BLOCK="$(uci -q get naive-uot.rules.enable_remote_blocklist || echo 0)"
	SO_MARK="$(san_uint "$(uci -q get naive-uot.main.so_mark || echo 255)" 255 0 4294967295)"
	TUN_NAME="$(uci -q get naive-uot.main.tun_name || echo naive0)"
	case "$TUN_NAME" in
		''|*[!A-Za-z0-9._-]*) TUN_NAME="naive0" ;;
	esac
	[ "${#TUN_NAME}" -lt 16 ] || TUN_NAME="naive0"
	TUN_MTU="$(san_uint "$(uci -q get naive-uot.main.tun_mtu || echo 1500)" 1500 576 9000)"
	TPROXY_PORT="$(san_uint "$(uci -q get naive-uot.main.tproxy_port || echo 1082)" 1082 1 65535)"
	HIJACK_DNS="$(uci -q get naive-uot.dns.hijack_lan_dns || echo 1)"
	DNS_MODE="$(uci -q get naive-uot.dns.mode || echo realip)"
	RAW_FAKEIP_V4="$(uci -q get naive-uot.dns.fakeip_v4 || echo 198.18.0.0/15)"
	FAKEIP_V4="$(printf '%s\n' "$RAW_FAKEIP_V4" | filter_ipv4_cidrs | head -n 1 || true)"
	case "$FAKEIP_V4" in
		*/*) ;;
		*) FAKEIP_V4="198.18.0.0/15" ;;
	esac
	RAW_FAKEIP_V6="$(uci -q get naive-uot.dns.fakeip_v6 || echo fc00::/18)"
	FAKEIP_V6="$(printf '%s\n' "$RAW_FAKEIP_V6" | filter_ipv6_cidrs | head -n 1 || true)"
	case "$FAKEIP_V6" in
		*/*) ;;
		*) FAKEIP_V6="fc00::/18" ;;
	esac

	# Direct mode: no transparent interception
	if [ "$ROUTING_MODE" = "direct" ]; then
		return 0
	fi

	mkdir -p "$RUN_DIR"

	# Setup TUN interface & policy routing
	if [ "$PROXY_MODE" = "tun" ]; then
		# Wait briefly for naive-router to create TUN interface
		i=0
		while [ "$i" -lt 25 ] && ! ip link show "$TUN_NAME" >/dev/null 2>&1; do
			sleep 0.2 2>/dev/null || sleep 1
			i=$((i + 1))
		done
		if ! ip link show "$TUN_NAME" >/dev/null 2>&1; then
			logger -t naive-uot -p user.err "TUN interface ${TUN_NAME} not found; aborting firewall setup"
			fw_stop
			return 1
		fi
		ip link set dev "$TUN_NAME" mtu "$TUN_MTU" up 2>/dev/null || true
		ip addr replace 172.19.0.1/30 dev "$TUN_NAME" 2>/dev/null || true
		[ -w "/proc/sys/net/ipv4/conf/${TUN_NAME}/rp_filter" ] && echo 0 > "/proc/sys/net/ipv4/conf/${TUN_NAME}/rp_filter" 2>/dev/null || true
		if ! ip rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" || ! ip route replace default dev "$TUN_NAME" table "$ROUTE_TABLE"; then
			logger -t naive-uot -p user.err "failed to install IPv4 TUN policy route; rolling back"
			fw_stop
			return 1
		fi
		if [ "$IPV6" = "1" ]; then
			[ -w "/proc/sys/net/ipv6/conf/${TUN_NAME}/disable_ipv6" ] && echo 0 > "/proc/sys/net/ipv6/conf/${TUN_NAME}/disable_ipv6" 2>/dev/null || true
			ip -6 addr replace fdfe:dcba:9876::1/126 dev "$TUN_NAME" 2>/dev/null || true
			if ! ip -6 rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" || ! ip -6 route replace default dev "$TUN_NAME" table "$ROUTE_TABLE"; then
				logger -t naive-uot -p user.warn "IPv6 TUN policy route failed; continuing with IPv4 only"
				ip -6 rule del fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" 2>/dev/null || true
				ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null || true
				IPV6="0"
			fi
		fi
	else
		# TProxy policy routing to local loopback delivery
		if ! ip rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" || ! ip route replace local 0.0.0.0/0 dev lo table "$ROUTE_TABLE"; then
			logger -t naive-uot -p user.err "failed to install IPv4 TProxy policy route; rolling back"
			fw_stop
			return 1
		fi
		if [ "$IPV6" = "1" ]; then
			if ! ip -6 rule add pref 200 fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" || ! ip -6 route replace local ::/0 dev lo table "$ROUTE_TABLE"; then
				logger -t naive-uot -p user.warn "IPv6 TProxy policy route failed; continuing with IPv4 only"
				ip -6 rule del fwmark "$PROXY_FWMARK" lookup "$ROUTE_TABLE" 2>/dev/null || true
				ip -6 route flush table "$ROUTE_TABLE" 2>/dev/null || true
				IPV6="0"
			fi
		fi
	fi

	# Detect LAN & WAN interfaces dynamically (supports non-br-lan, multi-LAN, and single-arm gateways)
	LAN_IFACES_LIST="$(detect_lan_ifaces "$TUN_NAME" || true)"
	LAN_IFACES_NFT="$(printf '%s\n' "$LAN_IFACES_LIST" | format_nft_ifnames)"
	WAN_IFACES_NFT="$(detect_wan_ifaces "$TUN_NAME" "$LAN_IFACES_LIST" | format_nft_ifnames)"

	# Determine which L4 protocols to intercept
	INTERCEPT_UDP=0
	if [ "$UDP_ENABLED" = "1" ] || [ "$DNS_MODE" = "fakeip" ]; then
		INTERCEPT_UDP=1
		L4_PROTOS="{ tcp, udp }"
	else
		L4_PROTOS="tcp"
	fi

	# Collect server IPs, LAN ACL IPs, custom proxy/block IPs, and optional kernel CN IP sets
	SERVER_V4="$(extract_ipv4_cidrs "${RUN_DIR}/server_ips.txt")"
	SERVER_V6="$(extract_ipv6_cidrs "${RUN_DIR}/server_ips.txt")"
	LAN_DIRECT_V4="$(extract_ipv4_cidrs "${RUN_DIR}/lan_direct.txt")"
	LAN_DIRECT_V6="$(extract_ipv6_cidrs "${RUN_DIR}/lan_direct.txt")"
	LAN_GLOBAL_V4="$(extract_ipv4_cidrs "${RUN_DIR}/lan_global.txt")"
	LAN_GLOBAL_V6="$(extract_ipv6_cidrs "${RUN_DIR}/lan_global.txt")"

	CUSTOM_PROXY_V4=""
	CUSTOM_PROXY_V6=""
	: > "${RUN_DIR}/_cproxy.tmp"
	for _cf in "${RULES_DIR}/custom_proxy.txt" "${RULES_DIR}/custom_block.txt"; do
		if [ -r "$_cf" ]; then
			cat "$_cf" >> "${RUN_DIR}/_cproxy.tmp" 2>/dev/null || true
			printf '\n' >> "${RUN_DIR}/_cproxy.tmp"
		fi
	done
	if [ "$EN_REMOTE_BLACK" = "1" ] && [ -r "${RULES_DIR}/remote_blacklist.txt" ]; then
		cat "${RULES_DIR}/remote_blacklist.txt" >> "${RUN_DIR}/_cproxy.tmp" 2>/dev/null || true
		printf '\n' >> "${RUN_DIR}/_cproxy.tmp"
	fi
	if [ "$EN_REMOTE_BLOCK" = "1" ] && [ -r "${RULES_DIR}/remote_blocklist.txt" ]; then
		cat "${RULES_DIR}/remote_blocklist.txt" >> "${RUN_DIR}/_cproxy.tmp" 2>/dev/null || true
		printf '\n' >> "${RUN_DIR}/_cproxy.tmp"
	fi
	if [ -s "${RUN_DIR}/_cproxy.tmp" ]; then
		CUSTOM_PROXY_V4="$(extract_ipv4_cidrs "${RUN_DIR}/_cproxy.tmp")"
		CUSTOM_PROXY_V6="$(extract_ipv6_cidrs "${RUN_DIR}/_cproxy.tmp")"
	fi
	rm -f "${RUN_DIR}/_cproxy.tmp"

	USE_KERNEL_CN=0
	CN_V4=""
	CN_V6=""
	if [ "$KERNEL_CN_BYPASS" = "1" ] && [ "$EN_CHNROUTE" = "1" ] && { [ "$ROUTING_MODE" = "bypass-cn" ] || [ "$ROUTING_MODE" = "bypass-cn-ip" ]; }; then
		if [ -s "${RULES_DIR}/chnroute.txt" ]; then
			CN_V4="$(extract_ipv4_cidrs "${RULES_DIR}/chnroute.txt")"
			[ -n "$CN_V4" ] && USE_KERNEL_CN=1
		fi
		if [ "$IPV6" = "1" ] && [ -s "${RULES_DIR}/chnroute6.txt" ]; then
			CN_V6="$(extract_ipv6_cidrs "${RULES_DIR}/chnroute6.txt")"
			[ -n "$CN_V6" ] && USE_KERNEL_CN=1
		fi
	fi

	# Build bypass_v4 (deliberately excludes FakeIP 198.18.0.0/15!)
	BYPASS_V4_ELEMS="0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4"
	[ -n "$SERVER_V4" ] && BYPASS_V4_ELEMS="${BYPASS_V4_ELEMS}, ${SERVER_V4}"

	# Build bypass_v6 (deliberately excludes FakeIP fc00::/18; includes OpenWrt LAN ULA fd00::/8 unless FakeIP uses fd00::/8)
	BYPASS_V6_ELEMS="::/128, ::1/128, fe80::/10, ff00::/8, fdfe:dcba:9876::/126"
	case "$(printf '%s' "$FAKEIP_V6" | tr 'A-F' 'a-f')" in
		fd*) ;;
		*) BYPASS_V6_ELEMS="${BYPASS_V6_ELEMS}, fd00::/8" ;;
	esac
	[ -n "$SERVER_V6" ] && BYPASS_V6_ELEMS="${BYPASS_V6_ELEMS}, ${SERVER_V6}"

	mkdir -p "$RUN_DIR"
	{
		cat <<EOF
table inet naive_uot {
	set bypass_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { ${BYPASS_V4_ELEMS} }
	}
EOF
		if [ "$IPV6" = "1" ]; then
			cat <<EOF

	set bypass_v6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = { ${BYPASS_V6_ELEMS} }
	}
EOF
		fi
		if [ -n "$LAN_DIRECT_V4" ]; then
			cat <<EOF

	set lan_direct_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { ${LAN_DIRECT_V4} }
	}
EOF
		fi
		if [ "$IPV6" = "1" ] && [ -n "$LAN_DIRECT_V6" ]; then
			cat <<EOF

	set lan_direct_v6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = { ${LAN_DIRECT_V6} }
	}
EOF
		fi
		if [ -n "$LAN_GLOBAL_V4" ]; then
			cat <<EOF

	set lan_global_v4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { ${LAN_GLOBAL_V4} }
	}
EOF
		fi
		if [ "$IPV6" = "1" ] && [ -n "$LAN_GLOBAL_V6" ]; then
			cat <<EOF

	set lan_global_v6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = { ${LAN_GLOBAL_V6} }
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
		if [ "$IPV6" = "1" ] && [ -n "$CUSTOM_PROXY_V6" ]; then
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
		if [ "$USE_KERNEL_CN" = "1" ] && [ "$IPV6" = "1" ] && [ -n "$CN_V6" ]; then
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
			echo ""
			echo "	chain dns_hijack {"
			echo "		type nat hook prerouting priority dstnat - 5; policy accept;"
			[ "$PROXY_MODE" = "tun" ] && echo "		iifname \"${TUN_NAME}\" return"
			echo "		meta mark ${SO_MARK} return"
			[ "$IPV6" != "1" ] && echo "		meta nfproto ipv6 return"
			echo "		fib daddr type local return"
			if [ -n "$LAN_IFACES_NFT" ]; then
				echo "		iifname ${LAN_IFACES_NFT} meta l4proto { tcp, udp } th dport 53 redirect to :53"
			else
				echo "		iifname != \"lo\" ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto { tcp, udp } th dport 53 redirect to :53"
			fi
			echo "	}"
		fi

		if [ "$PROXY_MODE" = "tun" ]; then
			echo ""
			echo "	chain prerouting {"
			echo "		type filter hook prerouting priority mangle; policy accept;"
			echo "		iifname \"${TUN_NAME}\" return"
			echo "		iifname \"lo\" return"
			[ -n "$WAN_IFACES_NFT" ] && echo "		iifname ${WAN_IFACES_NFT} return"
			echo "		meta mark ${SO_MARK} return"
			echo "		meta l4proto != ${L4_PROTOS} return"
			echo "		fib daddr type { local, broadcast, multicast, anycast } return"
			if [ "$DNS_MODE" = "fakeip" ]; then
				echo "		ip daddr ${FAKEIP_V4} meta mark set ${PROXY_FWMARK} return"
				[ "$IPV6" = "1" ] && echo "		ip6 daddr ${FAKEIP_V6} meta mark set ${PROXY_FWMARK} return"
			fi
			echo "		ip daddr @bypass_v4 return"
			if [ "$IPV6" = "1" ]; then
				echo "		ip6 daddr @bypass_v6 return"
			else
				echo "		meta nfproto ipv6 return"
			fi
			[ -n "$LAN_DIRECT_V4" ] && echo "		ip saddr @lan_direct_v4 return"
			[ "$IPV6" = "1" ] && [ -n "$LAN_DIRECT_V6" ] && echo "		ip6 saddr @lan_direct_v6 return"
			[ -n "$LAN_GLOBAL_V4" ] && echo "		ip saddr @lan_global_v4 meta mark set ${PROXY_FWMARK} return"
			[ "$IPV6" = "1" ] && [ -n "$LAN_GLOBAL_V6" ] && echo "		ip6 saddr @lan_global_v6 meta mark set ${PROXY_FWMARK} return"
			[ -n "$CUSTOM_PROXY_V4" ] && echo "		ip daddr @custom_proxy_v4 meta mark set ${PROXY_FWMARK} return"
			[ "$IPV6" = "1" ] && [ -n "$CUSTOM_PROXY_V6" ] && echo "		ip6 daddr @custom_proxy_v6 meta mark set ${PROXY_FWMARK} return"
			[ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "		ip daddr @cn_ipv4 return"
			[ "$USE_KERNEL_CN" = "1" ] && [ "$IPV6" = "1" ] && [ -n "$CN_V6" ] && echo "		ip6 daddr @cn_ipv6 return"
			echo "		meta mark set ${PROXY_FWMARK}"
			echo "	}"

			echo ""
			echo "	chain output {"
			echo "		type route hook output priority mangle; policy accept;"
			echo "		oifname \"${TUN_NAME}\" return"
			echo "		oifname \"lo\" return"
			[ -n "$LAN_IFACES_NFT" ] && echo "		oifname ${LAN_IFACES_NFT} return"
			echo "		ct direction reply return"
			echo "		meta mark ${SO_MARK} return"
			echo "		meta l4proto != ${L4_PROTOS} return"
			echo "		fib daddr type { local, broadcast, multicast, anycast } return"
			if [ "$DNS_MODE" = "fakeip" ]; then
				echo "		ip daddr ${FAKEIP_V4} meta mark set ${PROXY_FWMARK} return"
				[ "$IPV6" = "1" ] && echo "		ip6 daddr ${FAKEIP_V6} meta mark set ${PROXY_FWMARK} return"
			fi
			echo "		ip daddr @bypass_v4 return"
			if [ "$IPV6" = "1" ]; then
				echo "		ip6 daddr @bypass_v6 return"
			else
				echo "		meta nfproto ipv6 return"
			fi
			[ -n "$CUSTOM_PROXY_V4" ] && echo "		ip daddr @custom_proxy_v4 meta mark set ${PROXY_FWMARK} return"
			[ "$IPV6" = "1" ] && [ -n "$CUSTOM_PROXY_V6" ] && echo "		ip6 daddr @custom_proxy_v6 meta mark set ${PROXY_FWMARK} return"
			[ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "		ip daddr @cn_ipv4 return"
			[ "$USE_KERNEL_CN" = "1" ] && [ "$IPV6" = "1" ] && [ -n "$CN_V6" ] && echo "		ip6 daddr @cn_ipv6 return"
			echo "		meta mark set ${PROXY_FWMARK}"
			echo "	}"
		else
			# TProxy mode
			echo ""
			echo "	chain prerouting {"
			echo "		type filter hook prerouting priority mangle; policy accept;"
			echo "		meta mark ${SO_MARK} return"
			echo "		meta l4proto != ${L4_PROTOS} return"
			# Loopback packets re-routed from output chain carry PROXY_FWMARK -> deliver directly to TProxy
			echo "		iifname \"lo\" meta mark != ${PROXY_FWMARK} return"
			echo "		iifname \"lo\" meta mark ${PROXY_FWMARK} meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} accept"
			[ "$INTERCEPT_UDP" = "1" ] && echo "		iifname \"lo\" meta mark ${PROXY_FWMARK} meta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} accept"
			if [ "$IPV6" = "1" ]; then
				echo "		iifname \"lo\" meta mark ${PROXY_FWMARK} meta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:${TPROXY_PORT} accept"
				[ "$INTERCEPT_UDP" = "1" ] && echo "		iifname \"lo\" meta mark ${PROXY_FWMARK} meta nfproto ipv6 meta l4proto udp tproxy ip6 to [::1]:${TPROXY_PORT} accept"
			fi
			echo "		iifname \"lo\" return"
			[ -n "$WAN_IFACES_NFT" ] && echo "		iifname ${WAN_IFACES_NFT} return"
			echo "		fib daddr type { local, broadcast, multicast, anycast } return"
			if [ "$DNS_MODE" = "fakeip" ]; then
				echo "		ip daddr ${FAKEIP_V4} meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				[ "$INTERCEPT_UDP" = "1" ] && echo "		ip daddr ${FAKEIP_V4} meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				if [ "$IPV6" = "1" ]; then
					echo "		ip6 daddr ${FAKEIP_V6} meta l4proto tcp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
					[ "$INTERCEPT_UDP" = "1" ] && echo "		ip6 daddr ${FAKEIP_V6} meta l4proto udp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				fi
			fi
			echo "		ip daddr @bypass_v4 return"
			if [ "$IPV6" = "1" ]; then
				echo "		ip6 daddr @bypass_v6 return"
			else
				echo "		meta nfproto ipv6 return"
			fi
			[ -n "$LAN_DIRECT_V4" ] && echo "		ip saddr @lan_direct_v4 return"
			[ "$IPV6" = "1" ] && [ -n "$LAN_DIRECT_V6" ] && echo "		ip6 saddr @lan_direct_v6 return"
			if [ -n "$LAN_GLOBAL_V4" ]; then
				echo "		ip saddr @lan_global_v4 meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				[ "$INTERCEPT_UDP" = "1" ] && echo "		ip saddr @lan_global_v4 meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
			fi
			if [ "$IPV6" = "1" ] && [ -n "$LAN_GLOBAL_V6" ]; then
				echo "		ip6 saddr @lan_global_v6 meta l4proto tcp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				[ "$INTERCEPT_UDP" = "1" ] && echo "		ip6 saddr @lan_global_v6 meta l4proto udp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
			fi
			if [ -n "$CUSTOM_PROXY_V4" ]; then
				echo "		ip daddr @custom_proxy_v4 meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				[ "$INTERCEPT_UDP" = "1" ] && echo "		ip daddr @custom_proxy_v4 meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
			fi
			if [ "$IPV6" = "1" ] && [ -n "$CUSTOM_PROXY_V6" ]; then
				echo "		ip6 daddr @custom_proxy_v6 meta l4proto tcp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				[ "$INTERCEPT_UDP" = "1" ] && echo "		ip6 daddr @custom_proxy_v6 meta l4proto udp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
			fi
			[ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "		ip daddr @cn_ipv4 return"
			[ "$USE_KERNEL_CN" = "1" ] && [ "$IPV6" = "1" ] && [ -n "$CN_V6" ] && echo "		ip6 daddr @cn_ipv6 return"
			echo "		meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
			[ "$INTERCEPT_UDP" = "1" ] && echo "		meta nfproto ipv4 meta l4proto udp tproxy ip to 127.0.0.1:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
			if [ "$IPV6" = "1" ]; then
				echo "		meta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
				[ "$INTERCEPT_UDP" = "1" ] && echo "		meta nfproto ipv6 meta l4proto udp tproxy ip6 to [::1]:${TPROXY_PORT} meta mark set ${PROXY_FWMARK} accept"
			fi
			echo "	}"

			echo ""
			echo "	chain output {"
			echo "		type route hook output priority mangle; policy accept;"
			echo "		oifname \"lo\" return"
			[ -n "$LAN_IFACES_NFT" ] && echo "		oifname ${LAN_IFACES_NFT} return"
			echo "		ct direction reply return"
			echo "		meta mark ${SO_MARK} return"
			echo "		meta l4proto != ${L4_PROTOS} return"
			echo "		fib daddr type { local, broadcast, multicast, anycast } return"
			if [ "$DNS_MODE" = "fakeip" ]; then
				echo "		ip daddr ${FAKEIP_V4} meta mark set ${PROXY_FWMARK} return"
				[ "$IPV6" = "1" ] && echo "		ip6 daddr ${FAKEIP_V6} meta mark set ${PROXY_FWMARK} return"
			fi
			echo "		ip daddr @bypass_v4 return"
			if [ "$IPV6" = "1" ]; then
				echo "		ip6 daddr @bypass_v6 return"
			else
				echo "		meta nfproto ipv6 return"
			fi
			[ -n "$CUSTOM_PROXY_V4" ] && echo "		ip daddr @custom_proxy_v4 meta mark set ${PROXY_FWMARK} return"
			[ "$IPV6" = "1" ] && [ -n "$CUSTOM_PROXY_V6" ] && echo "		ip6 daddr @custom_proxy_v6 meta mark set ${PROXY_FWMARK} return"
			[ "$USE_KERNEL_CN" = "1" ] && [ -n "$CN_V4" ] && echo "		ip daddr @cn_ipv4 return"
			[ "$USE_KERNEL_CN" = "1" ] && [ "$IPV6" = "1" ] && [ -n "$CN_V6" ] && echo "		ip6 daddr @cn_ipv6 return"
			echo "		meta mark set ${PROXY_FWMARK}"
			echo "	}"
		fi
		echo "}"
	} > "${NFT_FILE}.tmp"
	mv -f "${NFT_FILE}.tmp" "$NFT_FILE"

	if ! nft -f "$NFT_FILE"; then
		logger -t naive-uot -p user.err "nftables failed to load ${NFT_FILE}; rolling back firewall rules"
		fw_stop
		return 1
	fi

	if [ "$PROXY_MODE" = "tun" ]; then
		if ! fw4_tun_setup "$TUN_NAME"; then
			logger -t naive-uot -p user.err "failed to apply fw4 TUN allow rules; rolling back firewall rules"
			fw_stop
			return 1
		fi
	else
		if ! fw4_tproxy_setup; then
			logger -t naive-uot -p user.err "failed to apply fw4 TProxy allow rules; rolling back firewall rules"
			fw_stop
			return 1
		fi
	fi
}

case "${1:-}" in
	start)   acquire_lock; fw_start ;;
	stop)    acquire_lock; fw_stop ;;
	restart) acquire_lock; fw_start ;;
	*)       echo "Usage: $0 {start|stop|restart}" >&2; exit 1 ;;
esac
