#!/usr/bin/env bash
# End-to-end runtime test for luci-app-naive-uot/root/usr/share/naive-uot/gen_config.sh
# Guards against:
#   - `set -u` incompatibilities with OpenWrt /lib/functions.sh & /lib/config/uci.sh
#   - `set -e` exits when nslookup / neighbor lookups return empty
#   - invalid JSON / non-0600 naive.json / broken router.json schema

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GEN_SCRIPT="${ROOT_DIR}/luci-app-naive-uot/root/usr/share/naive-uot/gen_config.sh"
NAIVE_ROUTER_BIN="${NAIVE_ROUTER_BIN:-${ROOT_DIR}/naive-router/target/debug/naive-router}"

if [ ! -x "$NAIVE_ROUTER_BIN" ]; then
	echo "==> Building debug naive-router for config validation..."
	(cd "${ROOT_DIR}/naive-router" && cargo build)
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

MOCK_BIN="${WORK_DIR}/bin"
RUN_DIR="${WORK_DIR}/run"
RULES_DIR="${WORK_DIR}/rules"
FUNCTIONS_SH="${WORK_DIR}/functions.sh"
mkdir -p "$MOCK_BIN" "$RUN_DIR" "$RULES_DIR"

# Realistic OpenWrt /lib/functions.sh stub that expands intentionally unset globals
cat > "$FUNCTIONS_SH" <<'EOF'
config_load() {
	[ -n "$IPKG_INSTROOT" ] && return 0
	for _v in $CONFIG_LIST_STATE; do :; done
	[ -n "$NO_CALLBACK" ] || :
	return 0
}

config_foreach() {
	_fn="$1"
	_type="$2"
	if [ "$_type" = "lan_device" ]; then
		"$_fn" "dev_empty"
	fi
	return 0
}
EOF

# Mock uci simulating user's TPE node + one empty MAC-only lan_device
cat > "${MOCK_BIN}/uci" <<'EOF'
#!/bin/sh
if [ "$1" = "-q" ]; then shift; fi
if [ "$1" != "get" ]; then exit 1; fi
key="$2"
case "$key" in
	naive-uot.main.enabled) echo "1" ;;
	naive-uot.main.active_node) echo "tpe" ;;
	naive-uot.main.backup_node) echo "" ;;
	naive-uot.main.failover_enabled) echo "0" ;;
	naive-uot.main.proxy_mode) echo "tun" ;;
	naive-uot.main.routing_mode) echo "bypass-cn" ;;
	naive-uot.main.ipv6) echo "1" ;;
	naive-uot.main.udp_enabled) echo "1" ;;
	naive-uot.main.uot_version) echo "2" ;;
	naive-uot.main.block_quic_udp443) echo "1" ;;
	naive-uot.tpe) echo "node" ;;
	naive-uot.tpe.remark) echo "TPE" ;;
	naive-uot.tpe.protocol) echo "https" ;;
	naive-uot.tpe.server) echo "litv.vlist.cyou" ;;
	naive-uot.tpe.port) echo "443" ;;
	naive-uot.tpe.username) echo "demo" ;;
	naive-uot.tpe.password) echo 's3cr3t!@' ;;
	naive-uot.tpe.padding) echo "1" ;;
	naive-uot.tpe.uot_version) echo "0" ;;
	naive-uot.dev_empty.mac) echo "00:11:22:33:44:55" ;;
	naive-uot.dev_empty.policy) echo "direct" ;;
	*) exit 1 ;;
esac
EOF
chmod 755 "${MOCK_BIN}/uci"

# Mock nslookup that returns empty output (tests empty DNS resolution under set -e)
cat > "${MOCK_BIN}/nslookup" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 755 "${MOCK_BIN}/nslookup"

# Mock ip neigh that returns empty output (tests empty MAC neighbor lookup under set -e)
cat > "${MOCK_BIN}/ip" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "${MOCK_BIN}/ip"

# Ensure unset variables stay unset
unset IPKG_INSTROOT CONFIG_LIST_STATE NO_CALLBACK || true

PATH="${MOCK_BIN}:${PATH}" \
RUN_DIR="$RUN_DIR" \
RULES_DIR="$RULES_DIR" \
FUNCTIONS_SH="$FUNCTIONS_SH" \
sh "$GEN_SCRIPT"

python3 - "$RUN_DIR" <<'PY'
import json, os, stat, sys

run_dir = sys.argv[1]
naive_path = os.path.join(run_dir, "naive.json")
router_path = os.path.join(run_dir, "router.json")

assert os.path.isfile(naive_path), "naive.json missing"
assert os.path.isfile(router_path), "router.json missing"

mode = stat.S_IMODE(os.stat(naive_path).st_mode)
assert mode == 0o600, f"expected naive.json mode 0600, got {oct(mode)}"

with open(naive_path, encoding="utf-8") as f:
    naive = json.load(f)
assert naive["listen"] == "socks://127.0.0.1:1080", naive
assert naive["proxy"] == "https://demo:s3cr3t%21%40@litv.vlist.cyou:443", naive

with open(router_path, encoding="utf-8") as f:
    router = json.load(f)
assert router["uot_version"] == 0, f"expected node uot_version 0, got {router['uot_version']}"
assert router["proxy_mode"] == "tun", router
assert router["routing_mode"] == "bypass-cn", router
assert router["upstream"]["server_domains"] == ["litv.vlist.cyou"], router["upstream"]
print("JSON & permission checks OK")
PY

"$NAIVE_ROUTER_BIN" check -c "${RUN_DIR}/router.json"
echo "Test 1 (basic TPE + unset OpenWrt globals + empty DNS/neigh) OK"

# --- Test 2: Failover primary+backup, IPv6, special chars, invalid static IP, cross-family FakeIP, empty DNS lists, refresh-server-ips ---
WORK2="${WORK_DIR}/case2"
MOCK2="${WORK2}/bin"
RUN2="${WORK2}/run"
RULES2="${WORK2}/rules"
mkdir -p "$MOCK2" "$RUN2" "$RULES2"

cat > "${MOCK2}/uci" <<'EOF'
#!/bin/sh
if [ "$1" = "-q" ]; then shift; fi
if [ "$1" != "get" ]; then exit 1; fi
case "$2" in
	naive-uot.main.enabled) echo "1" ;;
	naive-uot.main.active_node) echo "pri" ;;
	naive-uot.main.backup_node) echo "bak" ;;
	naive-uot.main.failover_enabled) echo "1" ;;
	naive-uot.main.proxy_mode) echo "tun" ;;
	naive-uot.main.routing_mode) echo "bypass-cn" ;;
	naive-uot.main.ipv6) echo "1" ;;
	naive-uot.main.udp_enabled) echo "1" ;;
	naive-uot.main.uot_version) echo "2" ;;
	naive-uot.main.local_socks_port) echo "1080" ;;
	naive-uot.main.backup_socks_port) echo "1080" ;;
	naive-uot.main.tun_name) echo "this_tun_name_is_too_long_for_linux" ;;
	naive-uot.main.probe_host) echo "bad host with spaces" ;;
	naive-uot.dns.mode) echo "fakeip" ;;
	naive-uot.dns.fakeip_v4) echo "fc00::/18" ;;
	naive-uot.dns.fakeip_v6) echo "198.18.0.0/15" ;;
	naive-uot.dns.cn_servers) echo "" ;;
	naive-uot.dns.remote_servers) echo "" ;;
	naive-uot.pri) echo "node" ;;
	naive-uot.pri.protocol) echo "https" ;;
	naive-uot.pri.server) echo "primary.example.com" ;;
	naive-uot.pri.port) echo "443" ;;
	naive-uot.pri.username) printf '%s\n' 'u:s@e/r' ;;
	naive-uot.pri.password) printf '%s\n' 'p"a\s s%#?' ;;
	naive-uot.pri.padding) echo "0" ;;
	naive-uot.pri.host_resolver_ip) echo "not-a-valid-ip" ;;
	naive-uot.pri.extra_headers) printf '%s\n' 'X-Test: "a\b"' ;;
	naive-uot.pri.no_post_quantum) echo "1" ;;
	naive-uot.bak) echo "node" ;;
	naive-uot.bak.protocol) echo "quic" ;;
	naive-uot.bak.server) echo "[2001:db8::443]" ;;
	naive-uot.bak.port) echo "8443" ;;
	naive-uot.bak.username) echo "bakuser" ;;
	naive-uot.bak.password) echo "bakpass" ;;
	naive-uot.bak.padding) echo "1" ;;
	naive-uot.dev_empty.ip) echo "192.168.50.0/24" ;;
	naive-uot.dev_empty.policy) echo "direct" ;;
	*) exit 1 ;;
esac
EOF
chmod 755 "${MOCK2}/uci"

cat > "${MOCK2}/nslookup" <<'EOF'
#!/bin/sh
cat <<'OUT'
Server:		223.5.5.5
Address:	223.5.5.5:53

Name:      primary.example.com
Address 1: 203.0.113.10
Address 2: 2001:db8::10
Address 3: :1:2:3:4:5:6:7:8
OUT
EOF
chmod 755 "${MOCK2}/nslookup"

cat > "${MOCK2}/ip" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "${MOCK2}/ip"

PATH="${MOCK2}:${PATH}" \
RUN_DIR="$RUN2" \
RULES_DIR="$RULES2" \
FUNCTIONS_SH="$FUNCTIONS_SH" \
sh "$GEN_SCRIPT"

python3 - "$RUN2" <<'PY'
import json, os, stat, sys

run_dir = sys.argv[1]
naive_path = os.path.join(run_dir, "naive.json")
router_path = os.path.join(run_dir, "router.json")

assert stat.S_IMODE(os.stat(naive_path).st_mode) == 0o600
with open(naive_path, encoding="utf-8") as f:
    naive = json.load(f)
assert naive["listen"] == ["socks://127.0.0.1:1080", "socks://127.0.0.1:1081"], naive
assert naive["proxy"][0] == "https://u%3As%40e%2Fr:p%22a%5Cs%20s%25%23%3F@primary.example.com:443?padding=0", naive["proxy"]
assert naive["proxy"][1] == "quic://bakuser:bakpass@[2001:db8::443]:8443", naive["proxy"]
assert "host-resolver-rules" not in naive, naive
assert naive["extra-headers"] == 'X-Test: "a\\b"', naive
assert naive["no-post-quantum"] is True, naive

with open(router_path, encoding="utf-8") as f:
    router = json.load(f)
assert router["tun"]["name"] == "naive0", router["tun"]
assert router["upstream"]["probe_host"] == "www.gstatic.com", router["upstream"]
assert router["upstream"]["backup_socks"] == "127.0.0.1:1081", router["upstream"]
assert router["upstream"]["failover_enabled"] is True, router["upstream"]
assert router["upstream"]["server_ips"] == ["2001:db8::10", "2001:db8::443", "203.0.113.10"], router["upstream"]["server_ips"]
assert router["upstream"]["server_domains"] == ["primary.example.com"], router["upstream"]["server_domains"]
assert router["dns"]["fakeip_v4"] == "198.18.0.0/15", router["dns"]
assert router["dns"]["fakeip_v6"] == "fc00::/18", router["dns"]
assert len(router["dns"]["cn_servers"]) >= 1, router["dns"]
assert len(router["dns"]["remote_servers"]) >= 1, router["dns"]
assert any(r["ip"] == "192.168.50.0/24" and r["policy"] == "direct" for r in router["lan_acl"]["rules"]), router["lan_acl"]
PY

"$NAIVE_ROUTER_BIN" check -c "${RUN2}/router.json"

# Verify --refresh-server-ips updates on new DNS result and preserves existing on failure
cat > "${MOCK2}/nslookup" <<'EOF'
#!/bin/sh
cat <<'OUT'
Server:		223.5.5.5
Address:	223.5.5.5:53

Name:      primary.example.com
Address 1: 203.0.113.99
OUT
EOF
chmod 755 "${MOCK2}/nslookup"

PATH="${MOCK2}:${PATH}" RUN_DIR="$RUN2" RULES_DIR="$RULES2" FUNCTIONS_SH="$FUNCTIONS_SH" \
	sh "$GEN_SCRIPT" --refresh-server-ips
grep -qx '203.0.113.99' "${RUN2}/server_ips.txt"
grep -qx '2001:db8::443' "${RUN2}/server_ips.txt"

cat > "${MOCK2}/nslookup" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 755 "${MOCK2}/nslookup"
PATH="${MOCK2}:${PATH}" RUN_DIR="$RUN2" RULES_DIR="$RULES2" FUNCTIONS_SH="$FUNCTIONS_SH" \
	sh "$GEN_SCRIPT" --refresh-server-ips
# Partial DNS failure (primary fails while backup IPv6 literal succeeds) must preserve primary bypass IP
grep -qx '203.0.113.99' "${RUN2}/server_ips.txt"
grep -qx '2001:db8::443' "${RUN2}/server_ips.txt"
echo "Test 2 (failover + IPv6 + escaping + sanitization + refresh-server-ips) OK"

# --- Test 3: firewall.sh regression tests (WAN exclusion, ct direction reply, FakeIP comment injection, enable_chnroute=0, TProxy fw4) ---
FW_SCRIPT="${ROOT_DIR}/luci-app-naive-uot/root/usr/share/naive-uot/firewall.sh"
WORK3="${WORK_DIR}/case3"
MOCK3="${WORK3}/bin"
RUN3="${WORK3}/run"
RULES3="${WORK3}/rules"
FW4_PRE="${WORK3}/fw4-pre"
LOCK3="${WORK3}/fw.lock"
mkdir -p "$MOCK3" "$RUN3" "$RULES3" "$FW4_PRE"

printf '1.1.1.1' > "${RULES3}/custom_proxy.txt" # deliberately no trailing newline
printf '8.8.4.4\n' > "${RULES3}/custom_block.txt"
printf '114.114.114.0/24\n' > "${RULES3}/chnroute.txt"
printf '203.0.113.10\n:1:2:3:4:5:6:7:8\n0.0.0.0/0\n' > "${RUN3}/server_ips.txt"

cat > "${MOCK3}/uci" <<'EOF'
#!/bin/sh
if [ "$1" = "-q" ]; then shift; fi
if [ "$1" != "get" ]; then exit 1; fi
case "$2" in
	naive-uot.main.enabled) echo "1" ;;
	naive-uot.main.proxy_mode) echo "${MOCK_PROXY_MODE:-tun}" ;;
	naive-uot.main.routing_mode) echo "bypass-cn" ;;
	naive-uot.main.ipv6) echo "0" ;;
	naive-uot.main.udp_enabled) echo "1" ;;
	naive-uot.main.kernel_cn_bypass) echo "1" ;;
	naive-uot.rules.enable_chnroute) echo "0" ;;
	naive-uot.dns.mode) echo "fakeip" ;;
	naive-uot.dns.hijack_lan_dns) echo "1" ;;
	naive-uot.dns.fakeip_v4) echo "198.18.0.0/15 # injected comment" ;;
	firewall.@zone[0].name) echo "lan" ;;
	firewall.@zone[0].network) echo "lan" ;;
	firewall.@zone[1].name) echo "wan" ;;
	firewall.@zone[1].network) echo "wan" ;;
	firewall.@zone[1].masq) echo "1" ;;
	*) exit 1 ;;
esac
EOF
chmod 755 "${MOCK3}/uci"

cat > "${MOCK3}/ubus" <<'EOF'
#!/bin/sh
case "$2" in
	network.interface.lan)
		printf '{"device":"eth0","l3_device":"br-lan"}\n'
		;;
	network.interface.wan)
		printf '{"device":"eth1","l3_device":"pppoe-wan"}\n'
		;;
	*) exit 1 ;;
esac
EOF
chmod 755 "${MOCK3}/ubus"

cat > "${MOCK3}/ip" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "${MOCK3}/ip"

cat > "${MOCK3}/nft" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "${MOCK3}/nft"

cat > "${MOCK3}/logger" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "${MOCK3}/logger"

PATH="${MOCK3}:${PATH}" RUN_DIR="$RUN3" RULES_DIR="$RULES3" FW4_NFT_PRE_DIR="$FW4_PRE" LOCK_DIR="$LOCK3" \
	MOCK_PROXY_MODE=tun sh "$FW_SCRIPT" start

python3 - "$RUN3/naive_uot.nft" "$FW4_PRE" <<'PY'
import os, sys

nft_path, fw4_pre = sys.argv[1], sys.argv[2]
with open(nft_path, encoding="utf-8") as f:
    txt = f.read()

assert "# injected" not in txt, "FakeIP comment injection leaked into nftables!"
assert "ip daddr 198.18.0.0/15 meta mark set 0x100 return" in txt, txt
assert 'iifname "pppoe-wan" return' in txt, "WAN l3_device exclusion missing in prerouting!"
assert "ct direction reply return" in txt, "ct direction reply return missing in output!"
assert "fib daddr type local return" in txt, "fib daddr type local return missing in dns_hijack!"
assert "meta nfproto ipv6 return" in txt, "IPv6 return missing when ipv6=0!"
assert "1.1.1.1" in txt and "8.8.4.4" in txt, "custom_proxy/custom_block join failed!"
assert "set cn_ipv4" not in txt, "cn_ipv4 emitted despite enable_chnroute=0!"
assert ":1:2:3:4:5:6:7:8" not in txt and "0.0.0.0/0" not in txt, "invalid IP/CIDR leaked into nft!"
assert os.path.isfile(os.path.join(fw4_pre, "forward", "90-naive-uot.nft"))
assert os.path.isfile(os.path.join(fw4_pre, "input", "90-naive-uot.nft"))
assert os.path.isfile(os.path.join(fw4_pre, "output", "90-naive-uot.nft"))
PY

# Switch to TProxy mode and verify fw4 input drop-in + lo return
PATH="${MOCK3}:${PATH}" RUN_DIR="$RUN3" RULES_DIR="$RULES3" FW4_NFT_PRE_DIR="$FW4_PRE" LOCK_DIR="$LOCK3" \
	MOCK_PROXY_MODE=tproxy sh "$FW_SCRIPT" restart

python3 - "$RUN3/naive_uot.nft" "$FW4_PRE" <<'PY'
import os, sys

nft_path, fw4_pre = sys.argv[1], sys.argv[2]
with open(nft_path, encoding="utf-8") as f:
    txt = f.read()

assert 'iifname "lo" return' in txt, "TProxy lo fallthrough guard missing!"
assert 'iifname "pppoe-wan" return' in txt, "TProxy WAN exclusion missing!"
assert "ct direction reply return" in txt, "TProxy output ct direction reply return missing!"
assert not os.path.exists(os.path.join(fw4_pre, "forward", "90-naive-uot.nft"))
assert not os.path.exists(os.path.join(fw4_pre, "output", "90-naive-uot.nft"))
with open(os.path.join(fw4_pre, "input", "90-naive-uot.nft"), encoding="utf-8") as f:
    inp = f.read()
assert 'meta mark 0x100 accept comment "naive-uot-tun"' in inp, inp
PY

PATH="${MOCK3}:${PATH}" RUN_DIR="$RUN3" RULES_DIR="$RULES3" FW4_NFT_PRE_DIR="$FW4_PRE" LOCK_DIR="$LOCK3" \
	sh "$FW_SCRIPT" stop
[ ! -e "${FW4_PRE}/input/90-naive-uot.nft" ]
[ ! -e "$LOCK3" ]
echo "Test 3 (firewall.sh TUN/TProxy/WAN/ct-reply/FakeIP/fw4 cleanup) OK"
echo "gen_config.sh end-to-end test OK"
