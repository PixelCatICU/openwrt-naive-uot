#!/bin/sh
# Auto-updater for luci-app-naive-uot:
#   - klzgrad/naiveproxy (`naive`) binary with Flash free-space guard, version check, SHA256 verify & auto-rollback
#   - Whitelist / Blacklist / Routing rule sets with anti-HTML validation, backup & SIGHUP hot-reload
#   - Self-update for naive-router & luci-app-naive-uot (.ipk via opkg OR .apk via apk on OpenWrt 25.x)

set -eu

RULES_DIR="/etc/naive-uot/rules"
META_DIR="/etc/naive-uot/rules/.meta"
LOG_FILE="/tmp/naive-uot-update.log"
TMP_DIR="/tmp/naive-uot-upd.$$"
LOCK_DIR="/var/lock/naive-uot-upd.lock"
PKG_VERSION="1.2.8"

mkdir -p "$RULES_DIR" "$META_DIR" "$TMP_DIR"
trap 'rm -rf "$TMP_DIR"; if [ "$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)" = "$$" ]; then rm -rf "$LOCK_DIR"; fi' EXIT INT TERM

acquire_update_lock() {
	mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
	if ! mkdir "$LOCK_DIR" 2>/dev/null; then
		holder="$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)"
		if [ -n "$holder" ] && kill -0 "$holder" 2>/dev/null; then
			log "WARN: another update is already in progress (PID ${holder}); skipping"
			return 1
		fi
		rm -rf "$LOCK_DIR"
		if ! mkdir "$LOCK_DIR" 2>/dev/null; then
			log "WARN: failed to acquire update lock"
			return 1
		fi
	fi
	printf '%s\n' "$$" > "${LOCK_DIR}/pid"
	return 0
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

is_safe_abs_path() {
	case "$1" in
		/*) ;;
		*) return 1 ;;
	esac
	case "$1" in
		*/|*..*|*[!A-Za-z0-9._/-]*) return 1 ;;
		*) return 0 ;;
	esac
}

json_esc() {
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

trim_log() {
	if [ -f "$LOG_FILE" ]; then
		sz="$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)"
		case "$sz" in
			''|*[!0-9]*) ;;
			*)
				if [ "$sz" -gt 204800 ]; then
					tail -n 200 "$LOG_FILE" > "${LOG_FILE}.tmp" 2>/dev/null && mv -f "${LOG_FILE}.tmp" "$LOG_FILE"
				fi
				;;
		esac
	fi
}

log() {
	trim_log
	printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE"
}

get_github_repo() {
	repo="$(uci -q get naive-uot.update.github_repo || echo 'PixelCatICU/openwrt-naive-uot')"
	if printf '%s\n' "$repo" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
		printf '%s' "$repo"
	else
		printf 'PixelCatICU/openwrt-naive-uot'
	fi
}

get_github_proxy() {
	p="$(uci -q get naive-uot.update.github_proxy || echo '')"
	p="$(printf '%s' "$p" | tr -d ' \t\r\n')"
	case "$p" in
		http://*|https://*)
			case "$p" in
				*/) printf '%s' "$p" ;;
				*)  printf '%s/' "$p" ;;
			esac
			;;
		*) printf '' ;;
	esac
}

apply_mirror() {
	url="$1"
	proxy="$(get_github_proxy)"
	if [ -n "$proxy" ]; then
		case "$url" in
			https://github.com/*|https://raw.githubusercontent.com/*|https://api.github.com/*)
				printf '%s%s' "$proxy" "$url"
				return 0
				;;
		esac
	fi
	printf '%s' "$url"
}

is_router_running() {
	if command -v pidof >/dev/null 2>&1 && pidof naive-router >/dev/null 2>&1; then
		return 0
	fi
	if command -v pgrep >/dev/null 2>&1 && pgrep -x naive-router >/dev/null 2>&1; then
		return 0
	fi
	for _p in /proc/[0-9]*/cmdline; do
		[ -r "$_p" ] || continue
		if tr '\0' ' ' < "$_p" 2>/dev/null | grep -qE '(^|/)naive-router([[:space:]]|$)'; then
			return 0
		fi
	done
	return 1
}

is_naive_running() {
	if command -v pgrep >/dev/null 2>&1 && pgrep -f "/var/etc/naive-uot/naive.json" >/dev/null 2>&1; then
		return 0
	fi
	for _p in /proc/[0-9]*/cmdline; do
		[ -r "$_p" ] || continue
		if tr '\0' ' ' < "$_p" 2>/dev/null | grep -q '/var/etc/naive-uot/naive\.json'; then
			return 0
		fi
	done
	return 1
}

download_file() {
	raw_url="$1"
	dest="$2"
	use_local="$(uci -q get naive-uot.update.use_local_proxy || echo 1)"
	socks_port="$(san_uint "$(uci -q get naive-uot.main.local_socks_port || echo 1080)" 1080 1 65535)"
	mixed_enabled="$(uci -q get naive-uot.main.mixed_enabled || echo 1)"
	mixed_port="$(san_uint "$(uci -q get naive-uot.main.mixed_port || echo 1088)" 1088 1 65535)"
	mirror_url="$(apply_mirror "$raw_url")"

	if command -v curl >/dev/null 2>&1; then
		# 1. Try via local proxy if running and enabled
		if [ "$use_local" = "1" ] && [ "$mixed_enabled" = "1" ] && is_router_running; then
			if curl -fsSL --connect-timeout 12 --max-time 180 --socks5-hostname "127.0.0.1:${mixed_port}" -o "$dest" "$raw_url" 2>/dev/null; then
				return 0
			fi
		fi
		if [ "$use_local" = "1" ] && is_naive_running; then
			if curl -fsSL --connect-timeout 12 --max-time 180 --socks5-hostname "127.0.0.1:${socks_port}" -o "$dest" "$raw_url" 2>/dev/null; then
				return 0
			fi
		fi
		# 2. Try mirror URL (or direct URL)
		if curl -fsSL --connect-timeout 12 --max-time 180 -o "$dest" "$mirror_url" 2>/dev/null; then
			return 0
		fi
		# 3. Fallback to raw URL if mirror differed
		if [ "$mirror_url" != "$raw_url" ]; then
			curl -fsSL --connect-timeout 12 --max-time 180 -o "$dest" "$raw_url" 2>/dev/null
			return $?
		fi
		return 1
	elif command -v uclient-fetch >/dev/null 2>&1; then
		if uclient-fetch -T 30 -O "$dest" "$mirror_url" 2>/dev/null; then
			return 0
		fi
		if [ "$mirror_url" != "$raw_url" ]; then
			uclient-fetch -T 30 -O "$dest" "$raw_url" 2>/dev/null
			return $?
		fi
		return 1
	elif command -v wget >/dev/null 2>&1; then
		if wget -T 30 -O "$dest" "$mirror_url" 2>/dev/null; then
			return 0
		fi
		if [ "$mirror_url" != "$raw_url" ]; then
			wget -T 30 -O "$dest" "$raw_url" 2>/dev/null
			return $?
		fi
		return 1
	else
		return 1
	fi
}

verify_sha256_if_available() {
	rel_json="$1"
	file_path="$2"
	asset_name="$3"

	command -v sha256sum >/dev/null 2>&1 || return 0
	sums_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E '/(SHA256SUMS|sha256sums(\.txt)?)$' | head -n 1 || true)"
	[ -n "$sums_url" ] || return 0

	sums_file="${TMP_DIR}/SHA256SUMS.$$"
	if ! download_file "$sums_url" "$sums_file"; then
		rm -f "$sums_file"
		log "WARN: failed to fetch SHA256SUMS; proceeding without checksum verification"
		return 0
	fi

	expected="$(awk -v target="$asset_name" '
		{
			sub(/\r$/, "")
			f = $2
			sub(/^\*/, "", f)
			sub(/^.*\//, "", f)
			if (f == target && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/) {
				print tolower($1)
				exit
			}
		}' "$sums_file")"
	rm -f "$sums_file"
	[ -n "$expected" ] || return 0

	actual="$(sha256sum "$file_path" 2>/dev/null | awk '{print tolower($1)}')"
	if [ "$actual" != "$expected" ]; then
		log "ERROR: SHA256 mismatch for ${asset_name} (expected ${expected}, got ${actual})"
		return 1
	fi
	log "SHA256 verified for ${asset_name}"
	return 0
}

detect_openwrt_arch() {
	if [ -f /etc/openwrt_release ]; then
		arch="$(sed -n "s/^DISTRIB_ARCH=['\"]*\([^'\"[:space:]]*\)['\"]*.*/\1/p" /etc/openwrt_release 2>/dev/null | tr -d '\r' | head -n 1 || true)"
		if [ -n "$arch" ]; then
			printf '%s' "$arch"
			return 0
		fi
	fi
	if [ -f /etc/os-release ]; then
		arch="$(sed -n "s/^OPENWRT_ARCH=['\"]*\([^'\"[:space:]]*\)['\"]*.*/\1/p" /etc/os-release 2>/dev/null | tr -d '\r' | head -n 1 || true)"
		if [ -n "$arch" ]; then
			printf '%s' "$arch"
			return 0
		fi
	fi
	if [ -r /etc/apk/arch ]; then
		arch="$(tr -d ' \t\r\n' < /etc/apk/arch 2>/dev/null || true)"
		if [ -n "$arch" ]; then
			printf '%s' "$arch"
			return 0
		fi
	fi
	if command -v apk >/dev/null 2>&1; then
		arch="$(apk --print-arch 2>/dev/null | tr -d '\r' | head -n 1 || true)"
		if [ -n "$arch" ]; then
			printf '%s' "$arch"
			return 0
		fi
	fi
	if command -v opkg >/dev/null 2>&1; then
		arch="$(opkg print-architecture 2>/dev/null | awk '$1=="arch" && $2!="all" && $2!="noarch" {a=$2} END{print a}' || true)"
		if [ -n "$arch" ]; then
			printf '%s' "$arch"
			return 0
		fi
	fi
	uname -m
}

check_free_space_kb() {
	target_dir="$1"
	min_kb="$2"
	check_dir="$target_dir"
	while [ ! -d "$check_dir" ] && [ "$check_dir" != "/" ] && [ "$check_dir" != "." ]; do
		check_dir="$(dirname "$check_dir")"
	done
	[ -d "$check_dir" ] || check_dir="/"
	# Use df -Pk with $(NF-2) so long wrapped device lines on BusyBox df always parse Available KB
	avail="$(df -Pk "$check_dir" 2>/dev/null | awk 'NR>1 && NF>=4 { a = $(NF-2) } END { print a + 0 }')"
	[ "${avail:-0}" -ge "$min_kb" ]
}

count_rule_lines() {
	f="$1"
	[ -f "$f" ] || { echo 0; return 0; }
	c="$(grep -Evc '^[[:space:]]*($|#)' "$f" 2>/dev/null || true)"
	case "$c" in
		''|*[!0-9]*) echo 0 ;;
		*) echo "$c" ;;
	esac
}

validate_rule_file() {
	file="$1"
	min_lines="$2"
	[ -s "$file" ] || return 1
	# Reject HTML error pages from broken mirrors / captive portals
	if head -n 20 "$file" | grep -qiE '<!doctype|<html|<head|<title>404|403 Forbidden|502 Bad Gateway'; then
		return 1
	fi
	lines="$(count_rule_lines "$file")"
	[ "$lines" -ge "$min_lines" ]
}

signal_router_reload() {
	if is_router_running; then
		killall -HUP naive-router 2>/dev/null || pkill -HUP -x naive-router 2>/dev/null || true
	fi
}

rule_meta_for() {
	name="$1"
	case "$name" in
		chinalist)        echo "chinalist.txt|url_chinalist|100" ;;
		chnroute)         echo "chnroute.txt|url_chnroute|100" ;;
		chnroute6)        echo "chnroute6.txt|url_chnroute6|50" ;;
		gfwlist)          echo "gfwlist.txt|url_gfwlist|50" ;;
		adblock)          echo "adblock.txt|url_adblock|50" ;;
		remote_whitelist) echo "remote_whitelist.txt|url_remote_whitelist|1" ;;
		remote_blacklist) echo "remote_blacklist.txt|url_remote_blacklist|1" ;;
		remote_blocklist) echo "remote_blocklist.txt|url_remote_blocklist|1" ;;
		*)                return 1 ;;
	esac
}

update_single_rule() {
	name="$1"
	spec="$(rule_meta_for "$name")" || {
		log "ERROR: unknown rule list: $name"
		return 1
	}
	fname="$(printf '%s' "$spec" | cut -d'|' -f1)"
	uci_opt="$(printf '%s' "$spec" | cut -d'|' -f2)"
	min_lines="$(printf '%s' "$spec" | cut -d'|' -f3)"

	url="$(uci -q get "naive-uot.rules.${uci_opt}" || echo '')"
	if [ "$name" = "chnroute6" ]; then
		if [ -z "$url" ] || [ "$url" = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn-ipv6.txt" ]; then
			url="https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"
			log "INFO: auto-migrating chnroute6 URL to ${url}"
			if command -v uci >/dev/null 2>&1; then
				uci set "naive-uot.rules.url_chnroute6=${url}" >/dev/null 2>&1 && uci commit naive-uot >/dev/null 2>&1 || true
			fi
		fi
	fi
	if [ -z "$url" ]; then
		log "SKIP: ${name} has no URL configured"
		return 0
	fi
	case "$url" in
		http://*|https://*) ;;
		*)
			log "ERROR: unsupported URL scheme for ${name}: ${url}"
			return 1
			;;
	esac

	tmp="${TMP_DIR}/${fname}.new"
	rm -f "$tmp"
	log "Downloading rule [${name}] from ${url} ..."
	if ! download_file "$url" "$tmp"; then
		log "ERROR: failed to download ${name}"
		rm -f "$tmp"
		return 1
	fi

	if ! validate_rule_file "$tmp" "$min_lines"; then
		log "ERROR: validation failed for ${name} (HTML error page or fewer than ${min_lines} entries); keeping existing list"
		rm -f "$tmp"
		return 1
	fi

	dest="${RULES_DIR}/${fname}"
	if [ -f "$dest" ]; then
		cp -f "$dest" "${dest}.bak"
	fi
	tr -d '\r' < "$tmp" > "${dest}.tmp" && mv -f "${dest}.tmp" "$dest"
	rm -f "$tmp"
	count="$(count_rule_lines "$dest")"
	date '+%Y-%m-%d %H:%M:%S' > "${META_DIR}/${name}.updated"
	log "SUCCESS: updated ${name} (${count} entries)"

	signal_router_reload
	if [ "$name" = "chnroute" ] || [ "$name" = "chnroute6" ]; then
		if [ "$(uci -q get naive-uot.main.enabled || echo 0)" = "1" ] && [ "$(uci -q get naive-uot.main.kernel_cn_bypass || echo 1)" = "1" ]; then
			/usr/share/naive-uot/firewall.sh restart >/dev/null 2>&1 || true
		fi
	fi
	return 0
}

rollback_single_rule() {
	name="$1"
	spec="$(rule_meta_for "$name")" || return 1
	fname="$(printf '%s' "$spec" | cut -d'|' -f1)"
	dest="${RULES_DIR}/${fname}"
	if [ ! -f "${dest}.bak" ]; then
		log "ERROR: no backup found for ${name}"
		return 1
	fi
	mv -f "${dest}.bak" "$dest"
	date '+%Y-%m-%d %H:%M:%S (rolled back)' > "${META_DIR}/${name}.updated"
	signal_router_reload
	if [ "$name" = "chnroute" ] || [ "$name" = "chnroute6" ]; then
		if [ "$(uci -q get naive-uot.main.enabled || echo 0)" = "1" ] && [ "$(uci -q get naive-uot.main.kernel_cn_bypass || echo 1)" = "1" ]; then
			/usr/share/naive-uot/firewall.sh restart >/dev/null 2>&1 || true
		fi
	fi
	log "SUCCESS: rolled back ${name}"
}

update_all_rules() {
	ok=0
	fail=0
	for spec in \
		"chinalist:enable_chinalist:1" \
		"chnroute:enable_chnroute:1" \
		"chnroute6:enable_chnroute:1" \
		"gfwlist:enable_gfwlist:1" \
		"adblock:enable_adblock:1" \
		"remote_whitelist:enable_remote_whitelist:0" \
		"remote_blacklist:enable_remote_blacklist:0" \
		"remote_blocklist:enable_remote_blocklist:0"
	do
		rname="${spec%%:*}"
		rest="${spec#*:}"
		en_opt="${rest%%:*}"
		en_def="${rest#*:}"
		if [ "$(uci -q get "naive-uot.rules.${en_opt}" || echo "$en_def")" = "1" ]; then
			if update_single_rule "$rname"; then
				ok=$((ok + 1))
			else
				fail=$((fail + 1))
			fi
		fi
	done
	log "Rule batch update finished: ok=${ok}, failed=${fail}"
	[ "$fail" -eq 0 ]
}

extract_tar_xz() {
	archive="$1"
	out_dir="$2"
	if tar -xJf "$archive" -C "$out_dir" 2>/dev/null; then
		return 0
	fi
	if command -v xz >/dev/null 2>&1; then
		xz -dc "$archive" | tar -xf - -C "$out_dir"
		return $?
	fi
	if command -v unxz >/dev/null 2>&1; then
		unxz -c "$archive" | tar -xf - -C "$out_dir"
		return $?
	fi
	if command -v xzcat >/dev/null 2>&1; then
		xzcat "$archive" | tar -xf - -C "$out_dir"
		return $?
	fi
	return 1
}

install_and_verify_naive_bin() {
	new_bin="$1"
	naive_bin="$2"
	source_label="$3"

	chmod 755 "$new_bin"
	if ! raw_ver="$("$new_bin" --version 2>&1)"; then
		err_line="$(printf '%s\n' "$raw_ver" | head -n 1)"
		log "ERROR: downloaded naive binary failed execution test (--version): ${err_line}"
		return 1
	fi
	new_ver="$(printf '%s\n' "$raw_ver" | head -n 1)"
	if [ -z "$new_ver" ]; then
		log "ERROR: downloaded naive binary returned empty --version output"
		return 1
	fi
	log "Verified new binary (${source_label}): ${new_ver}"

	was_enabled="$(uci -q get naive-uot.main.enabled || echo 0)"
	if [ -f "$naive_bin" ] && [ -x "$naive_bin" ]; then
		if ! cp -f "$naive_bin" "${naive_bin}.bak"; then
			rm -f "${naive_bin}.bak"
			log "ERROR: failed to back up existing naive binary in $(dirname "$naive_bin")"
			return 1
		fi
	fi

	# Stage in target directory first so rename(2) is atomic and avoids ETXTBSY across filesystems
	if ! cp -f "$new_bin" "${naive_bin}.new"; then
		rm -f "${naive_bin}.new" "${naive_bin}.bak"
		log "ERROR: failed to stage new naive binary in $(dirname "$naive_bin")"
		return 1
	fi
	chmod 755 "${naive_bin}.new"
	mv -f "${naive_bin}.new" "$naive_bin"

	if [ "$was_enabled" = "1" ]; then
		log "Restarting naive-uot to verify new naive binary..."
		/etc/init.d/naive-uot restart >/dev/null 2>&1 || true
		up=0
		tries=0
		while [ "$tries" -lt 10 ]; do
			sleep 1
			if is_naive_running; then
				# Re-check after a short settle to ensure it did not crash immediately
				sleep 2
				if is_naive_running; then
					up=1
					break
				fi
			fi
			tries=$((tries + 1))
		done
		if [ "$up" != "1" ]; then
			log "ERROR: naive failed to start after upgrade; rolling back to backup!"
			if [ -x "${naive_bin}.bak" ]; then
				mv -f "${naive_bin}.bak" "$naive_bin"
				/etc/init.d/naive-uot restart >/dev/null 2>&1 || true
			fi
			return 1
		fi
	fi
	# Remove backup after successful verification so router Flash is not permanently consumed
	rm -f "${naive_bin}.bak"
	log "SUCCESS: naive updated via ${source_label} to ${new_ver}"
	return 0
}

try_synced_naive_fallback() {
	arch="$1"
	arch_base="$2"
	naive_bin="$3"
	target_tag="${4:-}"
	repo="$(get_github_repo)"
	sync_json="${TMP_DIR}/naive_sync_release.json"

	sync_tag="naive-latest"
	[ -n "$target_tag" ] && sync_tag="naive-${target_tag}"
	if ! download_file "https://api.github.com/repos/${repo}/releases/tags/${sync_tag}" "$sync_json" 2>/dev/null; then
		rm -f "$sync_json"
		return 1
	fi

	# Prefer .ipk (extractable with BusyBox tar -xzf, zero xz/opkg dependencies)
	# Match exact arch first, then arch_base_generic, then arch_base fallback
	ipk_url=""
	for pat in \
		"naiveproxy_.*_${arch}\.ipk$" \
		"naiveproxy_.*_${arch_base}_generic\.ipk$" \
		"naiveproxy_.*_${arch_base}.*\.ipk$"
	do
		ipk_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$sync_json" | cut -d'"' -f4 | grep -E "$pat" | head -n 1 || true)"
		[ -n "$ipk_url" ] && break
	done
	if [ -n "$ipk_url" ]; then
		ipk_name="$(basename "$ipk_url")"
		log "Using synced naiveproxy IPK fallback: ${ipk_name}"
		ipk_file="${TMP_DIR}/naiveproxy.ipk"
		extract_dir="${TMP_DIR}/naive_extract"
		rm -rf "$ipk_file" "$extract_dir"
		mkdir -p "$extract_dir"
		if ! download_file "$ipk_url" "$ipk_file"; then
			log "ERROR: download failed for synced fallback ${ipk_name}"
			rm -rf "$ipk_file" "$extract_dir" "$sync_json"
			return 1
		fi
		if ! verify_sha256_if_available "$sync_json" "$ipk_file" "$ipk_name"; then
			rm -rf "$ipk_file" "$extract_dir" "$sync_json"
			return 1
		fi
		if ! tar -xzf "$ipk_file" -C "$extract_dir" ./data.tar.gz 2>/dev/null && ! tar -xzf "$ipk_file" -C "$extract_dir" data.tar.gz 2>/dev/null; then
			log "ERROR: failed to extract data.tar.gz from ${ipk_name}"
			rm -rf "$ipk_file" "$extract_dir" "$sync_json"
			return 1
		fi
		if ! tar -xzf "${extract_dir}/data.tar.gz" -C "$extract_dir" 2>/dev/null; then
			log "ERROR: failed to unpack payload from ${ipk_name}"
			rm -rf "$ipk_file" "$extract_dir" "$sync_json"
			return 1
		fi
		new_bin="$(find "$extract_dir" -type f -name naive | head -n 1 || true)"
		if [ -n "$new_bin" ]; then
			rc=0
			install_and_verify_naive_bin "$new_bin" "$naive_bin" "${sync_tag} IPK" || rc=$?
			rm -rf "$ipk_file" "$extract_dir" "$sync_json"
			return "$rc"
		fi
		rm -rf "$ipk_file" "$extract_dir"
	fi

	# Secondary fallback: synced OpenWrt .apk when apk CLI is installed
	if command -v apk >/dev/null 2>&1; then
		apk_url=""
		for pat in \
			"naiveproxy_.*_${arch}\.apk$" \
			"naiveproxy_.*_${arch_base}_generic\.apk$" \
			"naiveproxy_.*_${arch_base}.*\.apk$"
		do
			apk_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$sync_json" | cut -d'"' -f4 | grep -E "$pat" | head -n 1 || true)"
			[ -n "$apk_url" ] && break
		done
		if [ -n "$apk_url" ]; then
			apk_name="$(basename "$apk_url")"
			log "Using synced naiveproxy APK fallback: ${apk_name}"
			apk_file="${TMP_DIR}/naiveproxy.apk"
			extract_dir="${TMP_DIR}/naive_extract"
			rm -rf "$apk_file" "$extract_dir"
			mkdir -p "$extract_dir"
			if ! download_file "$apk_url" "$apk_file"; then
				log "ERROR: download failed for synced fallback ${apk_name}"
				rm -rf "$apk_file" "$extract_dir" "$sync_json"
				return 1
			fi
			if ! verify_sha256_if_available "$sync_json" "$apk_file" "$apk_name"; then
				rm -rf "$apk_file" "$extract_dir" "$sync_json"
				return 1
			fi
			if ! apk --allow-untrusted extract --no-chown --destination "$extract_dir" "$apk_file" 2>/dev/null; then
				log "ERROR: failed to extract payload from ${apk_name}"
				rm -rf "$apk_file" "$extract_dir" "$sync_json"
				return 1
			fi
			new_bin="$(find "$extract_dir" -type f -name naive | head -n 1 || true)"
			if [ -n "$new_bin" ]; then
				rc=0
				install_and_verify_naive_bin "$new_bin" "$naive_bin" "${sync_tag} APK" || rc=$?
				rm -rf "$apk_file" "$extract_dir" "$sync_json"
				return "$rc"
			fi
			rm -rf "$apk_file" "$extract_dir"
		fi
	fi

	rm -f "$sync_json"
	return 1
}

update_naive_core() {
	target_tag="${1:-}"
	if [ -n "$target_tag" ]; then
		case "$target_tag" in
			*[!A-Za-z0-9._-]*)
				log "ERROR: invalid release tag: ${target_tag}"
				return 1
				;;
		esac
	fi

	naive_bin="$(uci -q get naive-uot.main.naive_bin || true)"
	[ -n "$naive_bin" ] || naive_bin="/usr/bin/naive"
	if ! is_safe_abs_path "$naive_bin"; then
		log "ERROR: invalid naive_bin path: ${naive_bin}"
		return 1
	fi
	bin_dir="$(dirname "$naive_bin")"

	# Check free space BEFORE creating directories (check_free_space_kb walks up existing ancestors)
	if ! check_free_space_kb "$bin_dir" 18432; then
		log "ERROR: insufficient free space in ${bin_dir} (need >= 18MB). Tip: set naive_bin to /tmp/naive or USB storage."
		return 1
	fi
	mkdir -p "$bin_dir"

	rel_json="${TMP_DIR}/naive_release.json"
	if [ -n "$target_tag" ]; then
		api_url="https://api.github.com/repos/klzgrad/naiveproxy/releases/tags/${target_tag}"
	else
		api_url="https://api.github.com/repos/klzgrad/naiveproxy/releases/latest"
	fi

	log "Checking klzgrad/naiveproxy releases..."
	if ! download_file "$api_url" "$rel_json"; then
		log "ERROR: failed to query klzgrad/naiveproxy GitHub API"
		return 1
	fi

	arch="$(detect_openwrt_arch)"
	arch_base="$(printf '%s' "$arch" | sed 's/_.*//')"
	log "Detected OpenWrt architecture: ${arch}"

	# Prefer exact arch static tarball, then dynamic tarball, then generic family fallback
	asset_url=""
	for pat in \
		"openwrt-${arch}-static\.tar\.xz" \
		"openwrt-${arch}\.tar\.xz" \
		"openwrt-${arch_base}_generic-static\.tar\.xz" \
		"openwrt-${arch_base}_generic\.tar\.xz" \
		"openwrt-${arch_base}\.tar\.xz"
	do
		asset_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E "$pat" | head -n 1 || true)"
		[ -n "$asset_url" ] && break
	done

	if [ -z "$asset_url" ]; then
		if try_synced_naive_fallback "$arch" "$arch_base" "$naive_bin" "$target_tag"; then
			rm -f "$rel_json"
			return 0
		fi
		rm -f "$rel_json"
		log "ERROR: no matching klzgrad/naiveproxy OpenWrt release asset found for arch '${arch}'"
		return 1
	fi

	asset_name="$(basename "$asset_url")"
	tarball="${TMP_DIR}/naive.tar.xz"
	extract_dir="${TMP_DIR}/naive_extract"
	rm -rf "$tarball" "$extract_dir"
	mkdir -p "$extract_dir"

	log "Downloading ${asset_name} ..."
	if ! download_file "$asset_url" "$tarball"; then
		log "ERROR: download failed for $asset_url"
		rm -rf "$tarball" "$extract_dir" "$rel_json"
		return 1
	fi

	if ! verify_sha256_if_available "$rel_json" "$tarball" "$asset_name"; then
		rm -rf "$tarball" "$extract_dir" "$rel_json"
		return 1
	fi

	if ! extract_tar_xz "$tarball" "$extract_dir"; then
		log "WARN: failed to extract .tar.xz (no xz support); trying synced naive fallback..."
		rm -rf "$tarball" "$extract_dir"
		if try_synced_naive_fallback "$arch" "$arch_base" "$naive_bin" "$target_tag"; then
			rm -f "$rel_json"
			return 0
		fi
		rm -f "$rel_json"
		log "ERROR: failed to extract .tar.xz (install xz or tar with xz support)"
		return 1
	fi

	new_bin="$(find "$extract_dir" -type f -name naive | head -n 1 || true)"
	if [ -z "$new_bin" ]; then
		log "ERROR: extracted archive does not contain 'naive' binary"
		rm -rf "$tarball" "$extract_dir" "$rel_json"
		return 1
	fi

	rc=0
	install_and_verify_naive_bin "$new_bin" "$naive_bin" "klzgrad/naiveproxy" || rc=$?
	rm -rf "$tarball" "$extract_dir" "$rel_json"
	return "$rc"
}

update_pkg_self() {
	repo="$(get_github_repo)"
	rel_json="${TMP_DIR}/pkg_release.json"
	log "Checking ${repo} latest release..."
	if ! download_file "https://api.github.com/repos/${repo}/releases/latest" "$rel_json"; then
		log "ERROR: failed to query ${repo} releases"
		return 1
	fi

	arch="$(detect_openwrt_arch)"
	if command -v apk >/dev/null 2>&1 && { ! command -v opkg >/dev/null 2>&1 || [ -f /lib/apk/db/installed ]; }; then
		pkg_ext="apk"
	else
		pkg_ext="ipk"
	fi

	arch_base="$(printf '%s' "$arch" | sed 's/_.*//')"
	router_url=""
	for pat in \
		"naive-router_.*_${arch}\.${pkg_ext}$" \
		"naive-router_.*_${arch_base}_generic\.${pkg_ext}$" \
		"naive-router_.*_${arch_base}.*\.${pkg_ext}$"
	do
		router_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E "$pat" | head -n 1 || true)"
		[ -n "$router_url" ] && break
	done
	luci_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E "luci-app-naive-uot_.*_(all|noarch)\.${pkg_ext}$" | head -n 1 || true)"

	if [ -z "$router_url" ] && [ -z "$luci_url" ]; then
		rm -f "$rel_json"
		log "ERROR: no matching .${pkg_ext} release packages found for arch ${arch}"
		return 1
	fi

	router_file=""
	luci_file=""
	if [ -n "$router_url" ]; then
		pkg_name="$(basename "$router_url")"
		router_file="${TMP_DIR}/${pkg_name}"
		log "Downloading ${pkg_name}..."
		if ! download_file "$router_url" "$router_file"; then
			log "ERROR: failed to download ${pkg_name}"
			rm -f "$router_file" "$rel_json"
			return 1
		fi
		if ! verify_sha256_if_available "$rel_json" "$router_file" "$pkg_name"; then
			rm -f "$router_file" "$rel_json"
			return 1
		fi
	fi

	if [ -n "$luci_url" ]; then
		pkg_name="$(basename "$luci_url")"
		luci_file="${TMP_DIR}/${pkg_name}"
		log "Downloading ${pkg_name}..."
		if ! download_file "$luci_url" "$luci_file"; then
			log "ERROR: failed to download ${pkg_name}"
			rm -f "$router_file" "$luci_file" "$rel_json"
			return 1
		fi
		if ! verify_sha256_if_available "$rel_json" "$luci_file" "$pkg_name"; then
			rm -f "$router_file" "$luci_file" "$rel_json"
			return 1
		fi
	fi

	if [ "$pkg_ext" = "apk" ]; then
		set --
		[ -n "$router_file" ] && set -- "$@" "$router_file"
		[ -n "$luci_file" ] && set -- "$@" "$luci_file"
		if ! apk add --allow-untrusted "$@"; then
			log "ERROR: apk failed to install update packages"
			rm -f "$router_file" "$luci_file" "$rel_json"
			return 1
		fi
	else
		for f in "$router_file" "$luci_file"; do
			[ -n "$f" ] || continue
			pkg_name="$(basename "$f")"
			if ! opkg install --force-reinstall "$f"; then
				log "ERROR: opkg failed to install ${pkg_name}"
				rm -f "$router_file" "$luci_file" "$rel_json"
				return 1
			fi
		done
	fi

	rm -f "$router_file" "$luci_file" "$rel_json"
	if [ "$(uci -q get naive-uot.main.enabled || echo 0)" = "1" ]; then
		/etc/init.d/naive-uot enable >/dev/null 2>&1 || true
		/etc/init.d/naive-uot restart >/dev/null 2>&1 || true
	fi
	log "SUCCESS: package self-update complete"
}

check_versions_json() {
	naive_bin="$(uci -q get naive-uot.main.naive_bin || true)"
	[ -n "$naive_bin" ] || naive_bin="/usr/bin/naive"
	repo="$(get_github_repo)"
	naive_local="not installed"
	if is_safe_abs_path "$naive_bin" && [ -f "$naive_bin" ] && [ -x "$naive_bin" ]; then
		if raw_v="$("$naive_bin" --version 2>&1)"; then
			naive_local="$(printf '%s\n' "$raw_v" | head -n 1)"
			[ -n "$naive_local" ] || naive_local="unknown"
		else
			naive_local="invalid binary"
		fi
	fi
	router_local="not installed"
	if command -v naive-router >/dev/null 2>&1; then
		if raw_rv="$(naive-router --version 2>&1)"; then
			router_local="$(printf '%s\n' "$raw_rv" | head -n 1)"
			[ -n "$router_local" ] || router_local="unknown"
		else
			router_local="invalid binary"
		fi
	fi
	arch="$(detect_openwrt_arch)"

	naive_latest="unknown"
	if download_file "https://api.github.com/repos/klzgrad/naiveproxy/releases/latest" "${TMP_DIR}/v_naive.json" 2>/dev/null; then
		v="$(grep -oE '"tag_name":[[:space:]]*"[^"]+"' "${TMP_DIR}/v_naive.json" | head -n 1 | cut -d'"' -f4 || true)"
		[ -n "$v" ] && naive_latest="$v"
	fi
	rm -f "${TMP_DIR}/v_naive.json"

	pkg_latest="unknown"
	if download_file "https://api.github.com/repos/${repo}/releases/latest" "${TMP_DIR}/v_pkg.json" 2>/dev/null; then
		v="$(grep -oE '"tag_name":[[:space:]]*"[^"]+"' "${TMP_DIR}/v_pkg.json" | head -n 1 | cut -d'"' -f4 || true)"
		[ -n "$v" ] && pkg_latest="$v"
	fi
	rm -f "${TMP_DIR}/v_pkg.json"

	printf '{"arch":"%s","naive_local":"%s","naive_latest":"%s","router_local":"%s","pkg_local":"%s","pkg_latest":"%s"}\n' \
		"$(json_esc "$arch")" \
		"$(json_esc "$naive_local")" \
		"$(json_esc "$naive_latest")" \
		"$(json_esc "$router_local")" \
		"$(json_esc "$PKG_VERSION")" \
		"$(json_esc "$pkg_latest")"
}

run_cron() {
	log "=== Scheduled auto-update started ==="
	if [ "$(uci -q get naive-uot.update.auto_update_rules || echo 1)" = "1" ]; then
		update_all_rules || true
	fi
	if [ "$(uci -q get naive-uot.update.auto_update_naive || echo 0)" = "1" ]; then
		update_naive_core || true
	fi
	if [ "$(uci -q get naive-uot.update.auto_update_pkg || echo 0)" = "1" ]; then
		update_pkg_self || true
	fi
	log "=== Scheduled auto-update finished ==="
}

case "${1:-}" in
	update_naive)  acquire_update_lock || exit 1; update_naive_core "${2:-}" ;;
	update_rules)  acquire_update_lock || exit 1; update_all_rules ;;
	update_rule)   acquire_update_lock || exit 1; update_single_rule "${2:-}" ;;
	rollback_rule) acquire_update_lock || exit 1; rollback_single_rule "${2:-}" ;;
	update_pkg)    acquire_update_lock || exit 1; update_pkg_self ;;
	check)         check_versions_json ;;
	cron)          acquire_update_lock || exit 0; run_cron ;;
	*)
		echo "Usage: $0 {update_naive [tag]|update_rules|update_rule <name>|rollback_rule <name>|update_pkg|check|cron}" >&2
		exit 1
		;;
esac
