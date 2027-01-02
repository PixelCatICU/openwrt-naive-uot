#!/usr/bin/env bash
# OpenWrt 25.12+ / Snapshot .apk (apk-tools v3 ADB format) builder & verifier.
# Packages both:
#   - luci-app-naive-uot_<apk_ver>_all.apk   (internal ADB arch: noarch)
#   - naive-router_<apk_ver>_<openwrt_arch>.apk

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
VERSION="${VERSION:-1.2.7-1}"
APK_BIN="${APK_BIN:-$(command -v apk || echo /tmp/apk-tools-host/bin/apk)}"
SKIP_BUILD="${SKIP_BUILD:-1}"

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

if [ ! -x "$APK_BIN" ]; then
	echo "ERROR: apk-tools v3 binary not found or not executable: ${APK_BIN}" >&2
	echo "Tip: run scripts/install-apk-tools.sh first or set APK_BIN=/path/to/apk" >&2
	exit 1
fi
if ! "$APK_BIN" --version 2>/dev/null | grep -q '^apk-tools 3\.'; then
	echo "ERROR: ${APK_BIN} is not apk-tools v3 ($("$APK_BIN" --version 2>&1 || true))" >&2
	exit 1
fi
if ! ("$APK_BIN" mkpkg 2>&1 || true) | grep -qi 'required info field'; then
	echo "ERROR: ${APK_BIN} does not support 'mkpkg' applet" >&2
	exit 1
fi
if ! command -v fakeroot >/dev/null 2>&1; then
	echo "ERROR: fakeroot is required to pack root-owned OpenWrt .apk files" >&2
	exit 1
fi

mkdir -p "$DIST_DIR"
rm -f "${DIST_DIR}"/*.apk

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

# 1. Cross-compile Rust naive-router for Linux musl targets when SKIP_BUILD=0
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

# 2. Build & verify apk-tools v3 ADB packages via Python + fakeroot
python3 - "$ROOT_DIR" "$DIST_DIR" "$VERSION" "$APK_BIN" <<'PYEOF'
import hashlib
import os
import re
import shlex
import subprocess
import sys
import tempfile

root_dir, dist_dir, raw_version, apk_bin = sys.argv[1:5]
FIXED_MTIME = 1735689600
MAINTAINER = "PixelCatICU <PixelCatICU@users.noreply.github.com>"
REPO_URL = "https://github.com/PixelCatICU/openwrt-naive-uot"


def normalize_apk_version(ver: str) -> str:
    v = ver.strip()
    if v.startswith("v"):
        v = v[1:]
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)*-r[0-9]+", v):
        return v
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)-([0-9]+)", v)
    if m:
        return f"{m.group(1)}-r{m.group(2)}"
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", v):
        return f"{v}-r1"
    raise ValueError(f"Unsupported version format for OpenWrt apk: {ver!r}")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_file(path: str, data: bytes, mode: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)
    os.utime(path, (FIXED_MTIME, FIXED_MTIME))


def copy_tree(src_root: str, stage_root: str, dst_prefix: str) -> None:
    for dirpath, dirnames, filenames in os.walk(src_root):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, src_root)
        target_rel = dst_prefix.lstrip("/") if rel_dir == "." else os.path.join(dst_prefix.lstrip("/"), rel_dir)
        dst_dir = os.path.join(stage_root, target_rel)
        os.makedirs(dst_dir, exist_ok=True)
        os.chmod(dst_dir, 0o755)
        for fn in filenames:
            if fn.startswith(".") or fn == ".DS_Store":
                continue
            src_file = os.path.join(dirpath, fn)
            st = os.stat(src_file)
            arc = "/" + os.path.join(target_rel, fn).replace(os.sep, "/")
            force_exec = (
                arc.startswith("/etc/init.d/")
                or arc.startswith("/etc/hotplug.d/")
                or arc.startswith("/usr/libexec/rpcd/")
                or (arc.startswith("/usr/share/naive-uot/") and fn.endswith(".sh"))
            )
            mode = 0o755 if (force_exec or (st.st_mode & 0o111)) else 0o644
            with open(src_file, "rb") as f:
                data = f.read()
            write_file(os.path.join(dst_dir, fn), data, mode)


def collect_file_list(stage_root: str) -> list[str]:
    paths = []
    for dirpath, dirnames, filenames in os.walk(stage_root):
        dirnames.sort()
        filenames.sort()
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, stage_root).replace(os.sep, "/")
            paths.append("/" + rel)
    paths.sort()
    return paths


def normalize_mtimes(stage_root: str) -> None:
    for dirpath, dirnames, filenames in os.walk(stage_root, topdown=False):
        for fn in filenames:
            os.utime(os.path.join(dirpath, fn), (FIXED_MTIME, FIXED_MTIME), follow_symlinks=False)
        for dn in dirnames:
            os.utime(os.path.join(dirpath, dn), (FIXED_MTIME, FIXED_MTIME), follow_symlinks=False)
    os.utime(stage_root, (FIXED_MTIME, FIXED_MTIME))


def run_mkpkg(stage_root: str, out_path: str, info_fields: list[str], scripts: dict[str, str]) -> None:
    normalize_mtimes(stage_root)
    cmd = [apk_bin, "mkpkg"]
    for field in info_fields:
        cmd.extend(["--info", field])
    for script_name, script_path in scripts.items():
        cmd.extend(["--script", f"{script_name}:{script_path}"])
    cmd.extend(["--files", stage_root, "--output", out_path])

    # Run chown and apk mkpkg inside the SAME fakeroot invocation so root:root ownership persists in ADB
    inner = (
        f"chown -R 0:0 {shlex.quote(stage_root)} && "
        f"SOURCE_DATE_EPOCH={FIXED_MTIME} "
        + " ".join(shlex.quote(c) for c in cmd)
    )
    res = subprocess.run(["fakeroot", "sh", "-c", inner], capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(res.stdout)
        sys.stderr.write(res.stderr)
        raise RuntimeError(f"apk mkpkg failed for {out_path} (exit {res.returncode})")


def verify_apk(
    apk_path: str,
    expected_name: str,
    expected_ver: str,
    expected_arch: str,
    expected_depends: str,
    expected_scripts: list[str],
    expected_files: dict[str, str],
) -> None:
    dump = subprocess.run([apk_bin, "adbdump", apk_path], capture_output=True, text=True)
    if dump.returncode != 0:
        sys.stderr.write(dump.stdout)
        sys.stderr.write(dump.stderr)
        raise RuntimeError(f"apk adbdump failed for {apk_path}")
    text = dump.stdout

    def require_field(key: str, val: str) -> None:
        pat = rf"(?m)^\s*{re.escape(key)}:\s*['\"]?{re.escape(val)}['\"]?\s*$"
        if not re.search(pat, text):
            raise RuntimeError(f"{os.path.basename(apk_path)}: missing expected {key}: {val}\nDump:\n{text[:2000]}")

    require_field("name", expected_name)
    require_field("version", expected_ver)
    require_field("arch", expected_arch)

    for dep in expected_depends.split():
        if not re.search(rf"(?m)(?:-\s+{re.escape(dep)}\s*$|\bdepends:.*\b{re.escape(dep)}\b)", text):
            raise RuntimeError(f"{os.path.basename(apk_path)}: missing dependency {dep!r}\nDump:\n{text[:2000]}")

    for sc in expected_scripts:
        if f"{sc}:" not in text:
            raise RuntimeError(f"{os.path.basename(apk_path)}: missing script {sc!r}\nDump:\n{text[:2000]}")

    users = re.findall(r"\buser:\s*['\"]?([^'\",\s}]+)['\"]?", text)
    groups = re.findall(r"\bgroup:\s*['\"]?([^'\",\s}]+)['\"]?", text)
    bad_users = [u for u in users if u != "root"]
    bad_groups = [g for g in groups if g != "root"]
    if bad_users or bad_groups:
        raise RuntimeError(f"{os.path.basename(apk_path)}: non-root ownership found: users={bad_users} groups={bad_groups}")

    with tempfile.TemporaryDirectory() as verify_dir:
        ext = subprocess.run(
            [apk_bin, "--allow-untrusted", "extract", "--no-chown", "--destination", verify_dir, apk_path],
            capture_output=True,
            text=True,
        )
        if ext.returncode != 0:
            sys.stderr.write(ext.stdout)
            sys.stderr.write(ext.stderr)
            raise RuntimeError(f"apk extract failed for {apk_path}")
        for rel_path, expected_sha in expected_files.items():
            full = os.path.join(verify_dir, rel_path.lstrip("/"))
            if not os.path.isfile(full):
                raise RuntimeError(f"{os.path.basename(apk_path)}: extracted file missing: {rel_path}")
            actual_sha = sha256_file(full)
            if actual_sha != expected_sha:
                raise RuntimeError(
                    f"{os.path.basename(apk_path)}: SHA256 mismatch on {rel_path} "
                    f"(expected {expected_sha}, got {actual_sha})"
                )


apk_ver = normalize_apk_version(raw_version)
print(f"==> Packaging OpenWrt APK v3 archives (version={apk_ver})...")

apks_built = 0

with tempfile.TemporaryDirectory() as work_dir:
    # --- A. Build luci-app-naive-uot_<apk_ver>_all.apk (internal arch: noarch) ---
    luci_stage = os.path.join(work_dir, "luci-stage")
    os.makedirs(luci_stage, exist_ok=True)
    copy_tree(os.path.join(root_dir, "luci-app-naive-uot", "root"), luci_stage, "/")
    copy_tree(os.path.join(root_dir, "luci-app-naive-uot", "htdocs"), luci_stage, "/www")

    for cf, header in [
        ("custom_direct.txt", "# Local Direct Whitelist (domains / full: / keyword: / IPv4 & IPv6 CIDR)\n"),
        ("custom_proxy.txt", "# Local Proxy Blacklist (forced proxy domains / IPv4 & IPv6 CIDR)\n"),
        ("custom_block.txt", "# Local Blocklist (blocked domains / IPv4 & IPv6 CIDR)\n"),
    ]:
        write_file(os.path.join(luci_stage, "etc", "naive-uot", "rules", cf), header.encode("utf-8"), 0o644)

    luci_pkg_meta = os.path.join(luci_stage, "lib", "apk", "packages")
    luci_file_list = collect_file_list(luci_stage)
    write_file(
        os.path.join(luci_pkg_meta, "luci-app-naive-uot.list"),
        ("\n".join(luci_file_list) + "\n").encode("utf-8"),
        0o644,
    )

    conffiles = [
        "/etc/config/naive-uot",
        "/etc/naive-uot/rules/custom_direct.txt",
        "/etc/naive-uot/rules/custom_proxy.txt",
        "/etc/naive-uot/rules/custom_block.txt",
    ]
    write_file(
        os.path.join(luci_pkg_meta, "luci-app-naive-uot.conffiles"),
        ("\n".join(conffiles) + "\n").encode("utf-8"),
        0o644,
    )
    conffiles_static_lines = []
    for cf in conffiles:
        full = os.path.join(luci_stage, cf.lstrip("/"))
        if os.path.isfile(full):
            conffiles_static_lines.append(f"{cf} {sha256_file(full)}")
    write_file(
        os.path.join(luci_pkg_meta, "luci-app-naive-uot.conffiles_static"),
        ("\n".join(conffiles_static_lines) + "\n").encode("utf-8"),
        0o644,
    )

    script_dir = os.path.join(work_dir, "luci-scripts")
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
/etc/init.d/naive-uot stop >/dev/null 2>&1 || true
/etc/init.d/naive-uot disable >/dev/null 2>&1 || true
rm -f /usr/share/nftables.d/chain-pre/forward/90-naive-uot.nft /usr/share/nftables.d/chain-pre/input/90-naive-uot.nft /usr/share/nftables.d/chain-pre/output/90-naive-uot.nft 2>/dev/null || true
sed -i '/naive-uot\\/updater\\.sh/d' /etc/crontabs/root 2>/dev/null || true
/etc/init.d/cron reload >/dev/null 2>&1 || true
exit 0
"""
    pre_install_path = os.path.join(script_dir, "pre-install")
    pre_upgrade_path = os.path.join(script_dir, "pre-upgrade")
    post_install_path = os.path.join(script_dir, "post-install")
    post_upgrade_path = os.path.join(script_dir, "post-upgrade")
    pre_deinstall_path = os.path.join(script_dir, "pre-deinstall")
    write_file(pre_install_path, luci_preinst, 0o755)
    write_file(pre_upgrade_path, luci_preinst, 0o755)
    write_file(post_install_path, luci_postinst, 0o755)
    write_file(post_upgrade_path, luci_postinst, 0o755)
    write_file(pre_deinstall_path, luci_prerm, 0o755)

    luci_depends = "libc luci-base naive-router kmod-tun ip-full curl tar"
    luci_out = os.path.join(dist_dir, f"luci-app-naive-uot_{apk_ver}_all.apk")
    run_mkpkg(
        luci_stage,
        luci_out,
        [
            "name:luci-app-naive-uot",
            f"version:{apk_ver}",
            "tags:openwrt:section=luci",
            "description:Modern LuCI JS UI for NaiveProxy + UoT (klzgrad/naiveproxy + Rust naive-router, zero sing-box).",
            "arch:noarch",
            "license:Apache-2.0",
            "origin:luci-app-naive-uot",
            f"url:{REPO_URL}",
            f"maintainer:{MAINTAINER}",
            f"depends:{luci_depends}",
        ],
        {
            "pre-install": pre_install_path,
            "pre-upgrade": pre_upgrade_path,
            "post-install": post_install_path,
            "post-upgrade": post_upgrade_path,
            "pre-deinstall": pre_deinstall_path,
        },
    )
    verify_apk(
        luci_out,
        expected_name="luci-app-naive-uot",
        expected_ver=apk_ver,
        expected_arch="noarch",
        expected_depends=luci_depends,
        expected_scripts=["pre-install", "pre-upgrade", "post-install", "post-upgrade", "pre-deinstall"],
        expected_files={
            "etc/init.d/naive-uot": sha256_file(os.path.join(luci_stage, "etc/init.d/naive-uot")),
            "etc/config/naive-uot": sha256_file(os.path.join(luci_stage, "etc/config/naive-uot")),
            "lib/apk/packages/luci-app-naive-uot.conffiles": sha256_file(
                os.path.join(luci_pkg_meta, "luci-app-naive-uot.conffiles")
            ),
            "usr/libexec/rpcd/luci.naive-uot": sha256_file(
                os.path.join(luci_stage, "usr/libexec/rpcd/luci.naive-uot")
            ),
            "usr/share/naive-uot/updater.sh": sha256_file(
                os.path.join(luci_stage, "usr/share/naive-uot/updater.sh")
            ),
        },
    )
    print(
        f"Built & verified {os.path.basename(luci_out)} "
        f"({os.path.getsize(luci_out)//1024} KiB) sha256={sha256_file(luci_out)[:16]}..."
    )
    apks_built += 1

    # --- B. Build naive-router_<apk_ver>_<openwrt_arch>.apk for each compiled Rust target ---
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
        bin_sha = hashlib.sha256(bin_data).hexdigest()

        router_stage = os.path.join(work_dir, f"router-{rust_target}")
        os.makedirs(router_stage, exist_ok=True)
        write_file(os.path.join(router_stage, "usr", "bin", "naive-router"), bin_data, 0o755)
        write_file(
            os.path.join(router_stage, "lib", "apk", "packages", "naive-router.list"),
            b"/usr/bin/naive-router\n",
            0o644,
        )

        router_depends = "libc kmod-tun"
        for owrt_arch in owrt_arches:
            out_path = os.path.join(dist_dir, f"naive-router_{apk_ver}_{owrt_arch}.apk")
            run_mkpkg(
                router_stage,
                out_path,
                [
                    "name:naive-router",
                    f"version:{apk_ver}",
                    "tags:openwrt:section=net",
                    "description:Pure-Rust transparent proxy router (TUN/TProxy, Split DNS, FakeIP, SagerNet UoT v1/v2) for klzgrad/naiveproxy.",
                    f"arch:{owrt_arch}",
                    "license:Apache-2.0",
                    "origin:naive-router",
                    f"url:{REPO_URL}",
                    f"maintainer:{MAINTAINER}",
                    f"depends:{router_depends}",
                ],
                {},
            )
            verify_apk(
                out_path,
                expected_name="naive-router",
                expected_ver=apk_ver,
                expected_arch=owrt_arch,
                expected_depends=router_depends,
                expected_scripts=[],
                expected_files={"usr/bin/naive-router": bin_sha},
            )
            print(
                f"Built & verified {os.path.basename(out_path)} "
                f"({os.path.getsize(out_path)//1024} KiB) sha256={sha256_file(out_path)[:16]}..."
            )
            router_pkgs_built += 1
            apks_built += 1

    if router_pkgs_built == 0:
        print("ERROR: No naive-router binaries were found to package!", file=sys.stderr)
        sys.exit(1)

# 3. Regenerate unified SHA256SUMS over all .ipk and .apk files in dist/
all_checksums = []
for fn in sorted(os.listdir(dist_dir)):
    if not fn.endswith((".ipk", ".apk")):
        continue
    full = os.path.join(dist_dir, fn)
    if os.path.isfile(full):
        all_checksums.append((fn, sha256_file(full)))

with open(os.path.join(dist_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
    for name, sha in all_checksums:
        f.write(f"{sha}  {name}\n")

print(f"Wrote {len(all_checksums)} package checksums ({apks_built} APKs built) to {dist_dir}/SHA256SUMS")
PYEOF
