#!/usr/bin/env bash
# Deterministic OpenWrt .ipk builder (macOS & Linux compatible, zero AppleDouble contamination).
# Cross-compiles Rust naive-router static musl binaries and packages both:
#   - luci-app-naive-uot_<ver>_all.ipk
#   - naive-router_<ver>_<openwrt_arch>.ipk

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${VERSION:-1.2.8-1}"
SKIP_BUILD="${SKIP_BUILD:-0}"

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

mkdir -p "$DIST_DIR"
rm -f "${DIST_DIR}"/*.ipk "${DIST_DIR}/SHA256SUMS"

# Ensure executables have proper mode bits in repo
for f in \
	"${ROOT_DIR}/luci-app-naive-uot/root/etc/init.d/naive-uot" \
	"${ROOT_DIR}/luci-app-naive-uot/root/etc/hotplug.d/iface/95-naive-uot" \
	"${ROOT_DIR}/luci-app-naive-uot/root/usr/share/naive-uot/gen_config.sh" \
	"${ROOT_DIR}/luci-app-naive-uot/root/usr/share/naive-uot/firewall.sh" \
	"${ROOT_DIR}/luci-app-naive-uot/root/usr/share/naive-uot/updater.sh" \
	"${ROOT_DIR}/luci-app-naive-uot/root/usr/libexec/rpcd/luci.naive-uot"
do
	[ -f "$f" ] && chmod 755 "$f"
done

# 1. Cross-compile Rust naive-router for Linux musl targets unless SKIP_BUILD=1
if [ "$SKIP_BUILD" != "1" ]; then
	cd "${ROOT_DIR}/naive-router"
	for tgt in \
		x86_64-unknown-linux-musl \
		aarch64-unknown-linux-musl \
		armv7-unknown-linux-musleabihf \
		riscv64gc-unknown-linux-musl
	do
		echo "==> Building naive-router for ${tgt}..."
		rustup target add "$tgt" >/dev/null 2>&1 || true
		RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
			cargo build --release --target "$tgt"
	done
fi

# 2. Package deterministic .ipk archives via Python tarfile (POSIX ustar, uid=0/gid=0)
python3 - "$ROOT_DIR" "$DIST_DIR" "$VERSION" <<'PYEOF'
import gzip
import io
import os
import sys
import tarfile
import hashlib

root_dir, dist_dir, version = sys.argv[1], sys.argv[2], sys.argv[3]
FIXED_MTIME = 1735689600

def make_tar_gz(entries):
    """entries: list of (arcname, bytes_or_None_for_dir, mode)"""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=FIXED_MTIME) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for arcname, data, mode in entries:
                ti = tarfile.TarInfo(name=arcname)
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mtime = FIXED_MTIME
                if data is None:
                    ti.type = tarfile.DIRTYPE
                    ti.mode = mode
                    ti.size = 0
                    tf.addfile(ti)
                else:
                    ti.type = tarfile.REGTYPE
                    ti.mode = mode
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()

def write_ipk(out_path, control_files, data_entries):
    control_tar = make_tar_gz(control_files)
    data_tar = make_tar_gz(data_entries)
    debian_bin = b"2.0\n"
    ipk_bytes = make_tar_gz([
        ("./debian-binary", debian_bin, 0o644),
        ("./data.tar.gz", data_tar, 0o644),
        ("./control.tar.gz", control_tar, 0o644),
    ])
    with open(out_path, "wb") as f:
        f.write(ipk_bytes)
    sha = hashlib.sha256(ipk_bytes).hexdigest()
    print(f"Built {os.path.basename(out_path)} ({len(ipk_bytes)//1024} KiB) sha256={sha[:16]}...")
    return os.path.basename(out_path), sha

checksums = []

# --- A. Build luci-app-naive-uot_<ver>_all.ipk ---
luci_entries = []
seen_dirs = set()

def add_dir(rel_path):
    parts = rel_path.strip("/").split("/")
    cur = "."
    for p in parts:
        if not p:
            continue
        cur = f"{cur}/{p}"
        if cur not in seen_dirs:
            seen_dirs.add(cur)
            luci_entries.append((cur, None, 0o755))

def collect_tree(src_root, dst_prefix):
    for dirpath, dirnames, filenames in os.walk(src_root):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, src_root)
        target_dir = dst_prefix if rel_dir == "." else os.path.join(dst_prefix, rel_dir)
        add_dir(target_dir)
        for fn in filenames:
            if fn.startswith(".") or fn == ".DS_Store":
                continue
            full = os.path.join(dirpath, fn)
            st = os.stat(full)
            arc = "./" + os.path.join(target_dir.lstrip("/"), fn)
            force_exec = (
                arc.startswith("./etc/init.d/")
                or arc.startswith("./etc/hotplug.d/")
                or arc.startswith("./usr/libexec/rpcd/")
                or (arc.startswith("./usr/share/naive-uot/") and fn.endswith(".sh"))
            )
            mode = 0o755 if (force_exec or (st.st_mode & 0o111)) else 0o644
            with open(full, "rb") as f:
                data = f.read()
            luci_entries.append((arc, data, mode))

collect_tree(os.path.join(root_dir, "luci-app-naive-uot", "root"), "/")
collect_tree(os.path.join(root_dir, "luci-app-naive-uot", "htdocs"), "/www")

# Seed empty custom rule files so conffiles exist cleanly
add_dir("/etc/naive-uot/rules")
for cf, header in [
    ("custom_direct.txt", "# Local Direct Whitelist (domains / full: / keyword: / IPv4 & IPv6 CIDR)\n"),
    ("custom_proxy.txt", "# Local Proxy Blacklist (forced proxy domains / IPv4 & IPv6 CIDR)\n"),
    ("custom_block.txt", "# Local Blocklist (blocked domains / IPv4 & IPv6 CIDR)\n"),
]:
    luci_entries.append((f"./etc/naive-uot/rules/{cf}", header.encode(), 0o644))

installed_size_luci = sum(len(d) for _, d, _ in luci_entries if d is not None) // 1024 + 1
luci_control = f"""Package: luci-app-naive-uot
Version: {version}
Depends: libc, luci-base, naive-router, kmod-tun, ip-full, curl, tar
Section: luci
Architecture: all
Installed-Size: {installed_size_luci}
Maintainer: PixelCatICU <PixelCatICU@users.noreply.github.com>
Description: Modern LuCI JS UI for NaiveProxy + UoT (klzgrad/naiveproxy + Rust naive-router, zero sing-box).
 Supports master switch, 6 routing modes, TUN/TProxy dual modes, Split DNS/FakeIP, whitelist/blacklist auto-updates.
""".encode()

luci_conffiles = b"""/etc/config/naive-uot
/etc/naive-uot/rules/custom_direct.txt
/etc/naive-uot/rules/custom_proxy.txt
/etc/naive-uot/rules/custom_block.txt
"""

luci_preinst = b"""#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
[ -L /usr/libexec/rpcd/luci.naive-uot ] && rm -f /usr/libexec/rpcd/luci.naive-uot
exit 0
"""

luci_postinst = b"""#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
if [ "$(uci -q get naive-uot.dns.listen_port 2>/dev/null || true)" = "5353" ]; then
	uci set naive-uot.dns.listen_port='5335' && uci commit naive-uot 2>/dev/null || true
fi
touch /www/luci-static/resources/naive-uot/rpc.js /www/luci-static/resources/view/naive-uot/* 2>/dev/null || true
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/ 2>/dev/null || true
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
"""

luci_prerm = b"""#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
[ "${1:-}" = "upgrade" ] && exit 0
/etc/init.d/naive-uot stop >/dev/null 2>&1 || true
/etc/init.d/naive-uot disable >/dev/null 2>&1 || true
rm -f /usr/share/nftables.d/chain-pre/forward/90-naive-uot.nft /usr/share/nftables.d/chain-pre/input/90-naive-uot.nft /usr/share/nftables.d/chain-pre/output/90-naive-uot.nft 2>/dev/null || true
sed -i '/naive-uot\\/updater\\.sh/d' /etc/crontabs/root 2>/dev/null || true
/etc/init.d/cron reload >/dev/null 2>&1 || true
exit 0
"""

name, sha = write_ipk(
    os.path.join(dist_dir, f"luci-app-naive-uot_{version}_all.ipk"),
    [
        ("./control", luci_control, 0o644),
        ("./conffiles", luci_conffiles, 0o644),
        ("./preinst", luci_preinst, 0o755),
        ("./postinst", luci_postinst, 0o755),
        ("./prerm", luci_prerm, 0o755),
    ],
    luci_entries,
)
checksums.append((name, sha))

# --- B. Build naive-router_<ver>_<openwrt_arch>.ipk for each compiled Rust target ---
arch_matrix = [
    ("x86_64-unknown-linux-musl", ["x86_64"]),
    ("aarch64-unknown-linux-musl", ["aarch64_generic", "aarch64_cortex-a53", "aarch64_cortex-a72", "aarch64_cortex-a76"]),
    ("armv7-unknown-linux-musleabihf", ["arm_cortex-a7_neon-vfpv4", "arm_cortex-a9_vfpv3-d16"]),
    ("riscv64gc-unknown-linux-musl", ["riscv64_riscv64"]),
]

router_pkgs_built = 0
for rust_target, owrt_arches in arch_matrix:
    bin_path = os.path.join(root_dir, "naive-router", "target", rust_target, "release", "naive-router")
    if not os.path.isfile(bin_path):
        print(f"WARNING: Skipping missing binary: {bin_path}", file=sys.stderr)
        continue
    with open(bin_path, "rb") as f:
        bin_data = f.read()
    size_kb = len(bin_data) // 1024 + 1
    for owrt_arch in owrt_arches:
        ctrl = f"""Package: naive-router
Version: {version}
Depends: libc, kmod-tun
Section: net
Architecture: {owrt_arch}
Installed-Size: {size_kb}
Maintainer: PixelCatICU <PixelCatICU@users.noreply.github.com>
Description: Pure-Rust transparent proxy router (TUN/TProxy, Split DNS, FakeIP, SagerNet UoT v1/v2) for klzgrad/naiveproxy.
""".encode()
        data = [
            ("./usr", None, 0o755),
            ("./usr/bin", None, 0o755),
            ("./usr/bin/naive-router", bin_data, 0o755),
        ]
        name, sha = write_ipk(
            os.path.join(dist_dir, f"naive-router_{version}_{owrt_arch}.ipk"),
            [("./control", ctrl, 0o644)],
            data,
        )
        checksums.append((name, sha))
        router_pkgs_built += 1

if router_pkgs_built == 0:
    print("ERROR: No naive-router binaries were found to package!", file=sys.stderr)
    sys.exit(1)

all_checksums = []
for fn in sorted(os.listdir(dist_dir)):
    if not fn.endswith((".ipk", ".apk")):
        continue
    full = os.path.join(dist_dir, fn)
    if not os.path.isfile(full):
        continue
    h = hashlib.sha256()
    with open(full, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    all_checksums.append((fn, h.hexdigest()))

with open(os.path.join(dist_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
    for name, sha in all_checksums:
        f.write(f"{sha}  {name}\n")
print(f"Wrote {len(all_checksums)} package checksums ({len(checksums)} IPKs built) to {dist_dir}/SHA256SUMS")
PYEOF
