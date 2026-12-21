include $(TOPDIR)/rules.mk

PKG_NAME:=naive-router
PKG_VERSION:=1.0.0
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

define Build/Compile
	cd $(CURDIR)/../../naive-router && \
	cargo build --release --locked
endef

define Package/naive-router/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(CURDIR)/../../naive-router/target/release/naive-router $(1)/usr/bin/naive-router
endef

$(eval $(call BuildPackage,naive-router))
