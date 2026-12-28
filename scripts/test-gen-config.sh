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
echo "gen_config.sh end-to-end test OK"
