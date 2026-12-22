include $(TOPDIR)/rules.mk

PKG_NAME:=naive-router
PKG_VERSION:=1.0.3
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=PixelCatICU <PixelCatICU@users.noreply.github.com>

include $(INCLUDE_DIR)/package.mk

define Package/naive-router
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=Lightweight pure-Rust transparent proxy router for NaiveProxy + UoT v1/v2
  URL:=https://github.com/PixelCatICU/openwrt-naive-uot
  DEPENDS:=+kmod-tun
endef

define Package/naive-router/description
  Pure-Rust transparent proxy daemon (TUN via smoltcp, TProxy, Split DNS, FakeIP,
  SagerNet UoT v1/v2, 6 routing modes) pairing with klzgrad/naiveproxy and
  PixelCatICU/forwardproxy without sing-box.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
	true
endef

define Build/Compile
	cd $(CURDIR)/../../naive-router && \
	if [ -n "$(CARGO_BUILD_TARGET)" ]; then \
		RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
		cargo build --release --locked --target "$(CARGO_BUILD_TARGET)"; \
	else \
		cargo build --release --locked; \
	fi
endef

define Package/naive-router/install
	$(INSTALL_DIR) $(1)/usr/bin
	if [ -n "$(CARGO_BUILD_TARGET)" ]; then \
		$(INSTALL_BIN) $(CURDIR)/../../naive-router/target/$(CARGO_BUILD_TARGET)/release/naive-router $(1)/usr/bin/naive-router; \
	else \
		$(INSTALL_BIN) $(CURDIR)/../../naive-router/target/release/naive-router $(1)/usr/bin/naive-router; \
	fi
endef

$(eval $(call BuildPackage,naive-router))
