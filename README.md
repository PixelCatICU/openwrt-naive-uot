# OpenWrt NaiveProxy + UoT (`luci-app-naive-uot`)

[![Build & Release IPK & APK](https://github.com/PixelCatICU/openwrt-naive-uot/actions/workflows/release.yml/badge.svg)](https://github.com/PixelCatICU/openwrt-naive-uot/actions/workflows/release.yml)
[![Sync klzgrad/naiveproxy](https://github.com/PixelCatICU/openwrt-naive-uot/actions/workflows/sync-naive.yml/badge.svg)](https://github.com/PixelCatICU/openwrt-naive-uot/actions/workflows/sync-naive.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

面向 **OpenWrt / ImmortalWrt**（同时提供 **OpenWrt 23.05 / 24.10 `.ipk` (`opkg`)** 与 **OpenWrt 25.12+ / Snapshot `.apk` (`apk-tools v3`)** 安装包，`firewall4 / nftables` + 现代 LuCI JS 界面）的纯 Rust 透明代理与分流管理套件，专为配套服务端 **[`PixelCatICU/forwardproxy`](https://github.com/PixelCatICU/forwardproxy)**（Caddy NaïveProxy + SagerNet UoT v1/v2 + sing-quic BBRv1）设计。

**完全不依赖 `sing-box`**：上游传输直接调用官方 [`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy) 原版 Chromium 网络栈，透明路由、TUN/TProxy、SagerNet UoT v1/v2 封装、双模式分流 DNS 与 6 大分流策略均由自研 **纯 Rust (`naive-router`)** 核心驱动（静态编译仅 **860 KB – 1.0 MB**，零动态库依赖、无 GC 停顿）。

---

## 界面预览

采用 U60 工业硬件遥测设计语言，内置 **Warm Obsidian 暗色** 与 **Warm Matte Paper 亮色** 双主题自适应切换（实时 32×8 点阵吞吐曲线、6 段 LED 信号条、左色条状态仪表条与等宽数值排版）：

### 桌面端总览（暗色主题）
![OpenWrt LuCI 暗色桌面总览](docs/screenshots/luci-desktop-overview.png)

### 移动端三屏联动（总览 / 节点与分流 / 日志与更新）
![OpenWrt LuCI 移动端三屏展示](docs/screenshots/luci-mobile-showcase.png)

### 桌面端总览（亮色主题）
![OpenWrt LuCI 亮色桌面总览](docs/screenshots/luci-light-overview.png)

---

## 系统架构

```mermaid
flowchart LR
    LAN["局域网 / 本机流量"] --> NFT["firewall4 / nftables\n大陆 IP 内核线速绕过"]
    NFT -->|"TUN (默认) / TProxy"| RUST["naive-router (纯 Rust ~900KB)\n分流引擎 + Split DNS + UoT v2/v1"]
    RUST -->|"TCP & UoT v2/v1 (SOCKS5)"| NAIVE["klzgrad/naiveproxy\n(Chromium HTTP/2 & HTTP/3 + Padding)"]
    NAIVE --> VPS["PixelCatICU/forwardproxy (VPS)"]
```

## 核心特性

| 模块 | 说明 |
| :--- | :--- |
| **整体总开关（Master Switch）** | 总览页与基本设置同步的一键总控开关；关闭时彻底停服、清空 `table inet naive_uot` 防火墙表与策略路由并自动恢复系统原始 `dnsmasq` 配置，毫秒级恢复局域网原生直连 |
| **零 `sing-box` 纯 Rust 核心** | 静态 `musl` ELF 仅 **860 KB – 1.0 MB**（支持 `x86_64` / `aarch64` / `armv7` / `riscv64`），直接通过 `klzgrad/naiveproxy` 本地 SOCKS5 承载 **SagerNet UoT v2 (`sp.v2.udp-over-tcp.arpa`) 与 UoT v1** 全功能 UDP 代理 |
| **TUN + TProxy 双模式** | 默认 **TUN 模式**（内嵌 `smoltcp` 纯 Rust IPv4/IPv6 协议栈，TCP/UDP 全兼容）；可选 **TProxy 模式**（Linux `IP_TRANSPARENT`，零虚拟网卡开销） |
| **大陆 IP 内核线速绕过** | 绕过大陆模式下自动将 `chnroute`/`chnroute6` 载入 `nftables` 内核集合，国内大流量线速直出零用户态拷贝；优先放行全局设备 ACL 与自定义强制代理 IP，全局模式自动禁用 |
| **6 大分流模式** | **绕过大陆 (`bypass-cn`)**、**全局上网 (`global`)**、**仅代理外网 / GFWList (`proxy-foreign`)**、**仅绕过大陆 IP (`bypass-cn-ip`)**、**纯自定义规则 (`custom`)**、**仅本地代理口 (`direct`)**，总览页一键切换 |
| **完整黑白名单与订阅更新** | 支持 `chinalist` / `chnroute` / `chnroute6` / `gfwlist` / `adblock` 与自定义远程白/黑/屏蔽订阅 URL + 本地在线编辑 + 局域网设备 IP/MAC ACL；更新带防 HTML 损坏校验、备份一键回滚与 `SIGHUP` 热重载（不断网） |
| **双模式分流 DNS + 双栈 IPv6** | 保留 `dnsmasq` 负责 `.lan` / DHCP 解析，默认 **Real-IP**（无污染远程解析 + 缓存），一键可切 **FakeIP (`198.18.0.0/15`)** 且出站严格反查还原防服务端 SSRF 拦截；默认 IPv4+IPv6 双栈全代理，提供「禁用代理 AAAA」与「默认拦截代理 UDP 443 (QUIC)」开关 |
| **单 `naive` 进程主备故障转移** | 利用 `naive` 单进程多端口映射，主节点连续探活失败自动切备用节点、恢复后自动回切，无需双开 Chromium 进程 |
| **`klzgrad/naiveproxy` 自动追新同步** | 仓库内置每周自动追新流水线（[`sync-naive.yml`](.github/workflows/sync-naive.yml)），自动同步上游 `klzgrad/naiveproxy` 最新版至 `NAIVE_VERSION` 并打包各架构 `naiveproxy_*.ipk` 与 `naiveproxy_*.apk` 发布到 [`naive-latest`](https://github.com/PixelCatICU/openwrt-naive-uot/releases/tag/naive-latest)；路由器端支持一键/定时自动更新与失败自动回滚 |

---

## 快速安装

### 1. 准备服务端（VPS）
推荐使用配套服务端 **[`PixelCatICU/forwardproxy`](https://github.com/PixelCatICU/forwardproxy)** 一键部署 NaïveProxy + UoT v1/v2，部署完成后执行 `--export-config` 获取 `naive+https://...` 节点链接。

### 2. 安装 OpenWrt 插件与路由核心
从本仓库 [Releases](https://github.com/PixelCatICU/openwrt-naive-uot/releases) 下载对应架构的 `naive-router` 与通用 `luci-app-naive-uot` 安装包（可选一并从 [`naive-latest`](https://github.com/PixelCatICU/openwrt-naive-uot/releases/tag/naive-latest) 下载 `naiveproxy` 内核包离线安装，或在 LuCI 界面一键在线拉取）：

**OpenWrt 25.12+ / Snapshot (`apk`)**：

```sh
apk update
apk add --allow-untrusted /tmp/naive-router_*.apk /tmp/luci-app-naive-uot_*_all.apk
# 可选：离线安装已同步好的 naiveproxy 内核包（也可直接在 LuCI「自动更新」页一键安装）
apk add --allow-untrusted /tmp/naiveproxy_*.apk
```

**OpenWrt 23.05 / 24.10 (`opkg`)**：

```sh
opkg update
opkg install /tmp/naive-router_*.ipk /tmp/luci-app-naive-uot_*_all.ipk
# 可选：离线安装已同步好的 naiveproxy 内核包（也可直接在 LuCI「自动更新」页一键安装）
opkg install /tmp/naiveproxy_*.ipk
```

### 3. LuCI 界面向导
登录 OpenWrt LuCI → **服务 → Naive UoT**：
1. **自动更新**：若未离线安装 `naiveproxy` 内核包，点击 **一键安装 / 更新 naive 内核**，再点击 **一键更新全部黑白名单**；
2. **节点管理**：点击 **一键导入** 粘贴 `PixelCatICU/forwardproxy` 导出的 `naive+https://...` 链接或 JSON（也可手动填写），点击测速确认连通；
3. **总览**：点击顶部 **开启总开关（启用透明代理）**，可随时一键切换 **绕过大陆 / 全局上网 / 仅代理外网** 并执行国内直连、外网 TCP、外网 UDP (UoT) 三项连通性检测。

---

## 自动同步更新 `klzgrad/naiveproxy` 机制

- **云端自动追新**：[`.github/workflows/sync-naive.yml`](.github/workflows/sync-naive.yml) 每周一凌晨自动检查 [`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy/releases/latest) 新版本（也支持在 Actions 页手动触发或指定任意历史 Tag）：
  - 更新仓库根目录 [`NAIVE_VERSION`](NAIVE_VERSION)；
  - 将官方各 OpenWrt 架构包重新封装为开箱即用的 `naiveproxy_<ver>_<arch>.ipk` 与 `naiveproxy_<ver>_<arch>.apk` + `SHA256SUMS`；
  - 同步发布到滚动标签 [`naive-latest`](https://github.com/PixelCatICU/openwrt-naive-uot/releases/tag/naive-latest) 与归档标签 `naive-<tag>`。
- **路由器端自动更新**：在 LuCI **自动更新** 页勾选「定时自动更新 naive 内核」或点击一键更新，优先从上游拉取并支持自动回退至 `naive-latest` `.ipk` / `.apk` 源；更新前校验 Flash 剩余空间（支持设置 `/tmp/naive` 内存盘模式），替换后自动验活，启动失败自动回滚 `.bak`。

---

## 本地编译与测试

```bash
# 运行 Rust 单元与端到端 UoT / 分流 / DNS / 嗅探集成测试
cd naive-router && cargo test -- --nocapture

# 一键交叉编译 4 大架构 musl 静态二进制并打包全部 .ipk 到 dist/
cd .. && ./scripts/build-ipk.sh

# （Linux / CI）构建 OpenWrt apk-tools v3 并打包校验全部 .apk 到 dist/
./scripts/install-apk-tools.sh
SKIP_BUILD=1 ./scripts/build-apk.sh
```

## 相关项目与致谢

- 配套 VPS 服务端：[`PixelCatICU/forwardproxy`](https://github.com/PixelCatICU/forwardproxy)（Caddy NaïveProxy + SagerNet UoT v1/v2 + sing-quic BBRv1）
- 配套全平台客户端：[`PixelCatICU/naive-uot-client`](https://github.com/PixelCatICU/naive-uot-client)（Android / macOS / Windows / Linux，Slint 原生零 WebView + 同源纯 Rust 核心）
- 上游传输内核：[`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy)
- UoT 协议规范：[`SagerNet/sing`](https://github.com/SagerNet/sing/tree/main/common/uot)
- License：[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)
