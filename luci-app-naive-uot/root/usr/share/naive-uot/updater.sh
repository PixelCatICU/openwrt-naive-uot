#!/bin/sh
# Auto-updater for luci-app-naive-uot:
#   - klzgrad/naiveproxy (`naive`) binary with Flash free-space guard, version check & auto-rollback
#   - Whitelist / Blacklist / Routing rule sets with anti-HTML validation, backup & SIGHUP hot-reload
#   - Self-update for naive-router & luci-app-naive-uot (.ipk via opkg OR .apk via apk on OpenWrt 25.x)

set -eu

RULES_DIR="/etc/naive-uot/rules"
META_DIR="/etc/naive-uot/rules/.meta"
LOG_FILE="/tmp/naive-uot-update.log"
TMP_DIR="/tmp/naive-uot-upd"
PKG_VERSION="1.0.0"

mkdir -p "$RULES_DIR" "$META_DIR" "$TMP_DIR"

log() {
	printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE"
}

get_github_proxy() {
	p="$(uci -q get naive-uot.update.github_proxy || echo '')"
	case "$p" in
		*/) printf '%s' "$p" ;;
		"") printf '' ;;
		*)  printf '%s/' "$p" ;;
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

download_file() {
	raw_url="$1"
	dest="$2"
	use_local="$(uci -q get naive-uot.update.use_local_proxy || echo 1)"
	socks_port="$(uci -q get naive-uot.main.local_socks_port || echo 1080)"
	mixed_port="$(uci -q get naive-uot.main.mixed_port || echo 1088)"
	mirror_url="$(apply_mirror "$raw_url")"

	if command -v curl >/dev/null 2>&1; then
		# 1. Try via local proxy if running and enabled
		if [ "$use_local" = "1" ] && pgrep -f "naive-router" >/dev/null 2>&1; then
			if curl -fsSL --connect-timeout 10 --max-time 90 --socks5-hostname "127.0.0.1:${mixed_port}" -o "$dest" "$raw_url" 2>/dev/null; then
				return 0
			fi
		fi
		if [ "$use_local" = "1" ] && pgrep -f "/var/etc/naive-uot/naive.json" >/dev/null 2>&1; then
			if curl -fsSL --connect-timeout 10 --max-time 90 --socks5-hostname "127.0.0.1:${socks_port}" -o "$dest" "$raw_url" 2>/dev/null; then
				return 0
			fi
		fi
		# 2. Try mirror URL (or direct URL)
		if curl -fsSL --connect-timeout 10 --max-time 90 -o "$dest" "$mirror_url" 2>/dev/null; then
			return 0
		fi
		# 3. Fallback to raw URL if mirror differed
		if [ "$mirror_url" != "$raw_url" ]; then
			curl -fsSL --connect-timeout 10 --max-time 90 -o "$dest" "$raw_url"
			return $?
		fi
		return 1
	elif command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -T 30 -O "$dest" "$mirror_url"
	else
		wget -T 30 -O "$dest" "$mirror_url"
	fi
}

detect_openwrt_arch() {
	if [ -f /etc/openwrt_release ]; then
		arch="$(sed -n "s/^DISTRIB_ARCH=['\"]*\([^'\"]*\)['\"]*/\1/p" /etc/openwrt_release | head -n 1)"
		if [ -n "$arch" ]; then
			printf '%s' "$arch"
			return 0
		fi
	fi
	if command -v opkg >/dev/null 2>&1; then
		arch="$(opkg print-architecture | awk '$1=="arch" && $2!="all" && $2!="noarch" {a=$2} END{print a}')"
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
	avail="$(df -k "$target_dir" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
	[ "${avail:-0}" -ge "$min_kb" ]
}

validate_rule_file() {
	file="$1"
	min_lines="$2"
	[ -s "$file" ] || return 1
	# Reject HTML error pages from broken mirrors / captive portals
	if head -n 20 "$file" | grep -qiE '<!doctype|<html|<head|<title>404|403 Forbidden|502 Bad Gateway'; then
		return 1
	fi
	lines="$(grep -vc '^[[:space:]]*$' "$file" 2>/dev/null || echo 0)"
	[ "$lines" -ge "$min_lines" ]
}

signal_router_reload() {
	if pgrep -x naive-router >/dev/null 2>&1; then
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
	if [ -z "$url" ]; then
		log "SKIP: ${name} has no URL configured"
		return 0
	fi

	tmp="${TMP_DIR}/${fname}.new"
	rm -f "$tmp"
	log "Downloading rule [${name}] from ${url} ..."
	if ! download_file "$url" "$tmp"; then
		log "ERROR: failed to download ${name}"
		rm -f "$tmp"
		return 1
	fi

	if ! validate_rule_file "$tmp" "$min_lines"; then
		log "ERROR: validation failed for ${name} (HTML error page or fewer than ${min_lines} lines); keeping existing list"
		rm -f "$tmp"
		return 1
	fi

	dest="${RULES_DIR}/${fname}"
	if [ -f "$dest" ]; then
		cp -f "$dest" "${dest}.bak"
	fi
	mv -f "$tmp" "$dest"
	count="$(grep -vc '^[[:space:]]*$\|^[[:space:]]*#' "$dest" 2>/dev/null || echo 0)"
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
	log "SUCCESS: rolled back ${name}"
}

update_all_rules() {
	ok=0
	fail=0
	for pair in \
		"chinalist:enable_chinalist" \
		"chnroute:enable_chnroute" \
		"chnroute6:enable_chnroute" \
		"gfwlist:enable_gfwlist" \
		"adblock:enable_adblock" \
		"remote_whitelist:enable_remote_whitelist" \
		"remote_blacklist:enable_remote_blacklist" \
		"remote_blocklist:enable_remote_blocklist"
	do
		rname="${pair%%:*}"
		en_opt="${pair#*:}"
		if [ "$(uci -q get "naive-uot.rules.${en_opt}" || echo 0)" = "1" ]; then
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

update_naive_core() {
	target_tag="${1:-}"
	naive_bin="$(uci -q get naive-uot.main.naive_bin || echo /usr/bin/naive)"
	bin_dir="$(dirname "$naive_bin")"
	mkdir -p "$bin_dir"

	if ! check_free_space_kb "$bin_dir" 18432; then
		log "ERROR: insufficient free space in ${bin_dir} (need >= 18MB). Tip: set naive_bin to /tmp/naive or USB storage."
		return 1
	fi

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
	log "Detected OpenWrt architecture: ${arch}"

	# Prefer exact arch static tarball, then dynamic tarball, then generic family fallback
	asset_url=""
	for pat in \
		"openwrt-${arch}-static\.tar\.xz" \
		"openwrt-${arch}\.tar\.xz" \
		"openwrt-$(printf '%s' "$arch" | sed 's/_.*//')_generic-static\.tar\.xz" \
		"openwrt-$(printf '%s' "$arch" | sed 's/_.*//')\.tar\.xz"
	do
		asset_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E "$pat" | head -n 1 || true)"
		[ -n "$asset_url" ] && break
	done

	if [ -z "$asset_url" ]; then
		# Fallback: check PixelCatICU/openwrt-naive-uot synced `naive-latest` release (.ipk, no xz needed!)
		repo="$(uci -q get naive-uot.update.github_repo || echo 'PixelCatICU/openwrt-naive-uot')"
		sync_json="${TMP_DIR}/naive_sync_release.json"
		if download_file "https://api.github.com/repos/${repo}/releases/tags/naive-latest" "$sync_json" 2>/dev/null; then
			ipk_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$sync_json" | cut -d'"' -f4 | grep -E "naiveproxy_.*_${arch}\.ipk$" | head -n 1 || true)"
			if [ -z "$ipk_url" ]; then
				arch_base="$(printf '%s' "$arch" | sed 's/_.*//')"
				ipk_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$sync_json" | cut -d'"' -f4 | grep -E "naiveproxy_.*_${arch_base}.*\.ipk$" | head -n 1 || true)"
			fi
			if [ -n "$ipk_url" ]; then
				log "Using synced naiveproxy IPK fallback: $(basename "$ipk_url")"
				ipk_file="${TMP_DIR}/naiveproxy.ipk"
				extract_dir="${TMP_DIR}/naive_extract"
				rm -rf "$ipk_file" "$extract_dir"
				mkdir -p "$extract_dir"
				download_file "$ipk_url" "$ipk_file"
				tar -xzf "$ipk_file" -C "$extract_dir" ./data.tar.gz 2>/dev/null || tar -xzf "$ipk_file" -C "$extract_dir" data.tar.gz
				tar -xzf "${extract_dir}/data.tar.gz" -C "$extract_dir"
				new_bin="$(find "$extract_dir" -type f -name naive | head -n 1 || true)"
				if [ -n "$new_bin" ]; then
					chmod 755 "$new_bin"
					new_ver="$("$new_bin" --version 2>&1 | head -n 1 || true)"
					if [ -n "$new_ver" ]; then
						was_enabled="$(uci -q get naive-uot.main.enabled || echo 0)"
						[ -x "$naive_bin" ] && cp -f "$naive_bin" "${naive_bin}.bak"
						mv -f "$new_bin" "$naive_bin"
						rm -rf "$ipk_file" "$extract_dir" "$sync_json" "$rel_json"
						[ "$was_enabled" = "1" ] && /etc/init.d/naive-uot restart >/dev/null 2>&1 || true
						log "SUCCESS: naive synced from naive-latest IPK (${new_ver})"
						return 0
					fi
				fi
			fi
		fi
		log "ERROR: no matching klzgrad/naiveproxy OpenWrt release asset found for arch '${arch}'"
		return 1
	fi

	tarball="${TMP_DIR}/naive.tar.xz"
	extract_dir="${TMP_DIR}/naive_extract"
	rm -rf "$tarball" "$extract_dir"
	mkdir -p "$extract_dir"

	log "Downloading $(basename "$asset_url") ..."
	if ! download_file "$asset_url" "$tarball"; then
		log "ERROR: download failed for $asset_url"
		return 1
	fi

	if ! tar -xJf "$tarball" -C "$extract_dir" 2>/dev/null; then
		if command -v xz >/dev/null 2>&1; then
			xz -dc "$tarball" | tar -xf - -C "$extract_dir"
		else
			log "ERROR: failed to extract .tar.xz (install xz-utils or tar with xz support)"
			return 1
		fi
	fi

	new_bin="$(find "$extract_dir" -type f -name naive | head -n 1 || true)"
	if [ -z "$new_bin" ]; then
		log "ERROR: extracted archive does not contain 'naive' binary"
		return 1
	fi
	chmod 755 "$new_bin"

	new_ver="$("$new_bin" --version 2>&1 | head -n 1 || true)"
	if [ -z "$new_ver" ]; then
		log "ERROR: downloaded naive binary failed execution test (--version)"
		return 1
	fi
	log "Verified new binary: ${new_ver}"

	was_enabled="$(uci -q get naive-uot.main.enabled || echo 0)"
	if [ -x "$naive_bin" ]; then
		cp -f "$naive_bin" "${naive_bin}.bak"
	fi
	mv -f "$new_bin" "$naive_bin"
	rm -rf "$tarball" "$extract_dir" "$rel_json"

	if [ "$was_enabled" = "1" ]; then
		log "Restarting naive-uot to verify new naive binary..."
		/etc/init.d/naive-uot restart >/dev/null 2>&1 || true
		sleep 3
		if ! pgrep -f "/var/etc/naive-uot/naive.json" >/dev/null 2>&1; then
			log "ERROR: naive failed to start after upgrade; rolling back to backup!"
			if [ -x "${naive_bin}.bak" ]; then
				mv -f "${naive_bin}.bak" "$naive_bin"
				/etc/init.d/naive-uot restart >/dev/null 2>&1 || true
			fi
			return 1
		fi
	fi
	log "SUCCESS: naive updated to ${new_ver}"
}

update_pkg_self() {
	repo="$(uci -q get naive-uot.update.github_repo || echo 'PixelCatICU/openwrt-naive-uot')"
	rel_json="${TMP_DIR}/pkg_release.json"
	log "Checking ${repo} latest release..."
	if ! download_file "https://api.github.com/repos/${repo}/releases/latest" "$rel_json"; then
		log "ERROR: failed to query ${repo} releases"
		return 1
	fi

	arch="$(detect_openwrt_arch)"
	if command -v apk >/dev/null 2>&1 && ! command -v opkg >/dev/null 2>&1; then
		pkg_ext="apk"
	else
		pkg_ext="ipk"
	fi

	router_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E "naive-router_.*_${arch}\.${pkg_ext}$" | head -n 1 || true)"
	if [ -z "$router_url" ]; then
		# Fallback to generic arch family (e.g. aarch64_cortex-a53 -> aarch64)
		arch_base="$(printf '%s' "$arch" | sed 's/_.*//')"
		router_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E "naive-router_.*_${arch_base}.*\.${pkg_ext}$" | head -n 1 || true)"
	fi
	luci_url="$(grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' "$rel_json" | cut -d'"' -f4 | grep -E "luci-app-naive-uot_.*_all\.${pkg_ext}$" | head -n 1 || true)"

	if [ -z "$router_url" ] && [ -z "$luci_url" ]; then
		log "ERROR: no matching .${pkg_ext} release packages found for arch ${arch}"
		return 1
	fi

	if [ -n "$router_url" ]; then
		f="${TMP_DIR}/$(basename "$router_url")"
		log "Downloading $(basename "$router_url")..."
		download_file "$router_url" "$f"
		if [ "$pkg_ext" = "apk" ]; then
			apk add --allow-untrusted "$f"
		else
			opkg install --force-reinstall "$f"
		fi
		rm -f "$f"
	fi

	if [ -n "$luci_url" ]; then
		f="${TMP_DIR}/$(basename "$luci_url")"
		log "Downloading $(basename "$luci_url")..."
		download_file "$luci_url" "$f"
		if [ "$pkg_ext" = "apk" ]; then
			apk add --allow-untrusted "$f"
		else
			opkg install --force-reinstall "$f"
		fi
		rm -f "$f"
	fi

	rm -f "$rel_json"
	if [ "$(uci -q get naive-uot.main.enabled || echo 0)" = "1" ]; then
		/etc/init.d/naive-uot restart >/dev/null 2>&1 || true
	fi
	log "SUCCESS: package self-update complete"
}

check_versions_json() {
	naive_bin="$(uci -q get naive-uot.main.naive_bin || echo /usr/bin/naive)"
	repo="$(uci -q get naive-uot.update.github_repo || echo 'PixelCatICU/openwrt-naive-uot')"
	naive_local="not installed"
	[ -x "$naive_bin" ] && naive_local="$("$naive_bin" --version 2>&1 | head -n 1 || echo unknown)"
	router_local="$(naive-router --version 2>&1 | head -n 1 || echo 'not installed')"
	arch="$(detect_openwrt_arch)"

	naive_latest="unknown"
	if download_file "https://api.github.com/repos/klzgrad/naiveproxy/releases/latest" "${TMP_DIR}/v_naive.json" 2>/dev/null; then
		naive_latest="$(grep -oE '"tag_name":[[:space:]]*"[^"]+"' "${TMP_DIR}/v_naive.json" | head -n 1 | cut -d'"' -f4 || echo unknown)"
	fi
	pkg_latest="unknown"
	if download_file "https://api.github.com/repos/${repo}/releases/latest" "${TMP_DIR}/v_pkg.json" 2>/dev/null; then
		pkg_latest="$(grep -oE '"tag_name":[[:space:]]*"[^"]+"' "${TMP_DIR}/v_pkg.json" | head -n 1 | cut -d'"' -f4 || echo unknown)"
	fi

	printf '{"arch":"%s","naive_local":"%s","naive_latest":"%s","router_local":"%s","pkg_local":"%s","pkg_latest":"%s"}\n' \
		"$arch" "$naive_local" "$naive_latest" "$router_local" "$PKG_VERSION" "$pkg_latest"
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
	update_naive)  update_naive_core "${2:-}" ;;
	update_rules)  update_all_rules ;;
	update_rule)   update_single_rule "${2:-}" ;;
	rollback_rule) rollback_single_rule "${2:-}" ;;
	update_pkg)    update_pkg_self ;;
	check)         check_versions_json ;;
	cron)          run_cron ;;
	*)
		echo "Usage: $0 {update_naive [tag]|update_rules|update_rule <name>|rollback_rule <name>|update_pkg|check|cron}" >&2
		exit 1
		;;
esac
