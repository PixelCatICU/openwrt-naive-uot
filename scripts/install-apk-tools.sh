#!/usr/bin/env bash
# Build or reuse OpenWrt-compatible apk-tools v3 host binary with `mkpkg` support.

set -euo pipefail

APK_TOOLS_REV="${APK_TOOLS_REV:-ad83904cb7ce27acf3e132846026e6d148f32727}"
APK_TOOLS_VER="${APK_TOOLS_VER:-3.0.10_git20261208}"
APK_BIN="${APK_BIN:-/tmp/apk-tools-host/bin/apk}"

verify_apk_bin() {
	local bin="$1"
	[ -x "$bin" ] || return 1
	"$bin" --version 2>/dev/null | grep -q '^apk-tools 3\.' || return 1
	("$bin" mkpkg 2>&1 || true) | grep -qi 'required info field' || return 1
	return 0
}

if verify_apk_bin "$APK_BIN"; then
	echo "Reusing cached apk-tools v3: ${APK_BIN} ($("$APK_BIN" --version 2>/dev/null))"
	exit 0
fi

for cmd in curl tar meson ninja pkg-config; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "ERROR: required build tool not found: ${cmd}" >&2
		exit 1
	fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

TARBALL="${WORK_DIR}/apk-tools.tar.gz"
URL="https://gitlab.alpinelinux.org/alpine/apk-tools/-/archive/${APK_TOOLS_REV}/apk-tools-${APK_TOOLS_REV}.tar.gz"
SRC_DIR="${WORK_DIR}/apk-tools-${APK_TOOLS_REV}"

echo "==> Downloading apk-tools v3 (${APK_TOOLS_REV})..."
if curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors -o "$TARBALL" "$URL"; then
	tar -xzf "$TARBALL" -C "$WORK_DIR"
else
	echo "WARN: tarball download failed; falling back to shallow git fetch..." >&2
	if ! command -v git >/dev/null 2>&1; then
		echo "ERROR: git not found for fallback download" >&2
		exit 1
	fi
	mkdir -p "$SRC_DIR"
	(
		cd "$SRC_DIR"
		git init -q
		git remote add origin "https://gitlab.alpinelinux.org/alpine/apk-tools.git"
		git fetch --depth 1 origin "$APK_TOOLS_REV"
		git checkout -q FETCH_HEAD
	)
fi

if [ ! -d "$SRC_DIR" ] || [ ! -f "${SRC_DIR}/meson.build" ]; then
	echo "ERROR: apk-tools source directory incomplete: ${SRC_DIR}" >&2
	exit 1
fi

echo "==> Building apk-tools v3 host binary (${APK_TOOLS_VER})..."
(
	cd "$SRC_DIR"
	VERSION="$APK_TOOLS_VER" meson setup build \
		-Ddocs=disabled \
		-Dhelp=disabled \
		-Dlua=disabled \
		-Dpython=disabled \
		-Dtests=disabled \
		-Dzstd=disabled \
		-Durl_backend=wget \
		-Dcrypto_backend=openssl \
		-Ddefault_library=static
	ninja -C build src/apk
)

mkdir -p "$(dirname "$APK_BIN")"
install -m 755 "${SRC_DIR}/build/src/apk" "$APK_BIN"

if ! verify_apk_bin "$APK_BIN"; then
	echo "ERROR: built apk binary failed v3/mkpkg verification: ${APK_BIN}" >&2
	exit 1
fi

echo "Installed apk-tools v3 to ${APK_BIN} ($("$APK_BIN" --version 2>/dev/null))"
