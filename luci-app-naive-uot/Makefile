include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-naive-uot
PKG_VERSION:=1.0.3
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=PixelCatICU <PixelCatICU@users.noreply.github.com>

LUCI_TITLE:=LuCI support for NaiveProxy + UoT (Rust router + klzgrad/naiveproxy)
LUCI_DEPENDS:=+luci-base +naive-router +kmod-tun +kmod-nft-tproxy +ip-full +curl +tar +xz
LUCI_PKGARCH:=all

define Package/$(PKG_NAME)/conffiles
/etc/config/naive-uot
/etc/naive-uot/rules/custom_direct.txt
/etc/naive-uot/rules/custom_proxy.txt
/etc/naive-uot/rules/custom_block.txt
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
