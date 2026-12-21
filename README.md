# OpenWrt NaiveProxy + UoT (`luci-app-naive-uot`)

专为 [`PixelCatICU/forwardproxy`](https://github.com/PixelCatICU/forwardproxy)（Caddy NaïveProxy + SagerNet UoT v1/v2 + sing-quic BBRv1）打造的 OpenWrt / ImmortalWrt 透明代理与分流插件套件。

**完全不依赖 `sing-box`**：上游直接使用官方 [`klzgrad/naiveproxy`](https://github.com/klzgrad/naiveproxy) 原版 Chromium 网络栈，透明路由、TUN/TProxy、SagerNet UoT v1/v2 封装、分流 DNS 与 6 大分流策略均由自研 **纯 Rust (`naive-router`)** 核心驱动（静态编译仅 **~900 KB**，无 GC 停顿、极低内存占用）。

## 核心特性

- **整体总开关（Master Switch）**：总览页与基本设置同步的一键启停开关；关闭时自动停止进程、清空 `table inet naive_uot` 防火墙表与策略路由并完整恢复系统 `dnsmasq` 原生直连。
- **零 `sing-box` 纯 Rust 核心 (`naive-router`)**：
  - 静态 `musl` ELF 二进制仅 **860 KB – 1.0 MB**（无外部动态库依赖）；
  - 通过 `klzgrad/naiveproxy` 本地 SOCKS5 隧道直接承载 **SagerNet UoT v2 (`sp.v2.udp-over-tcp.arpa`) 与 UoT v1 (`sp.udp-over-tcp.arpa`)**，实现完整 TCP + UDP 透明代理；
  - 严格反查还原 FakeIP (`198.18.0.0/15`)，杜绝触碰服务端 `PixelCatICU/forwardproxy` 的 UDP SSRF 防护。
- **TUN（默认）+ TProxy（可选）双透明代理模式**：
  - **TUN 模式**：内嵌 `smoltcp` 纯 Rust TCP/IP 协议栈，原生全双栈支持 TCP + UDP（IPv4/IPv6）；
  - **TProxy 模式**：Linux `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` 零虚拟网卡开销模式。
- **大陆 IP 内核级 `nftables` 线速绕过（默认开启）**：在绕过大陆模式下将 `chnroute` / `chnroute6` 载入 `firewall4 / nftables` 集合，国内大流量直接内核态直出；严格优先放行自定义代理 IP 与全局设备 ACL，全局模式自动禁用。
- **6 大分流模式 + 完整黑白名单体系**：
  - 支持 **绕过大陆 (`bypass-cn`)**、**全局上网 (`global`)**、**仅代理外网 / GFWList (`proxy-foreign`)**、**仅绕过大陆 IP (`bypass-cn-ip`)**、**纯自定义规则 (`custom`)**、**仅本地代理口 (`direct`)**；
  - 支持大陆域名白名单 (`chinalist`)、大陆 IPv4/v6 白名单 (`chnroute`/`chnroute6`)、GFWList 代理黑名单、广告屏蔽黑名单 (`adblock`)、用户自定义远程白/黑/屏蔽订阅 URL 以及本地在线编辑；
  - 全部规则更新内置防 HTML 错误页校验、备份一键回滚与 `SIGHUP` 热重载（**更新不断网**）；
  - 支持局域网设备 ACL（按 IP / MAC 独立指定永远直连或强制全局代理）。
- **双模式分流 DNS + 双栈 IPv6**：
  - 保留 OpenWrt `dnsmasq` 负责局域网 `:53` 与 `.lan` DHCP 解析，默认 **Real-IP**（经隧道无污染解析 + 内存缓存），界面可一键切换 **FakeIP**；
  - 默认双栈 IPv4 + IPv6 全透明代理，附带「禁用代理域名 AAAA」开关防无 IPv6 VPS 黑洞，以及默认「拦截代理外网 UDP 443」避免 QUIC-over-TCP 拥塞。
- **单 `naive` 进程主备自动故障转移**：利用 `naive` 单进程多 `--listen`/`--proxy` 映射，主节点连续探活失败自动切备、恢复后自动回切，无需双开 Chromium 进程。
- **全自动更新与回滚**：支持一键 / Cron 定时更新 **`klzgrad/naiveproxy` 内核**（含 Flash 剩余空间保护、版本自检与启动失败自动回滚）、**全部白/黑名单规则** 与 **插件本体（自动兼容 `opkg .ipk` 与 OpenWrt 25.x `apk`）**。

## 快速安装

1. 从 [Releases](https://github.com/PixelCatICU/openwrt-naive-uot/releases) 下载匹配路由器 CPU 架构的 `naive-router_<ver>_<arch>.ipk` 与 `luci-app-naive-uot_<ver>_all.ipk`。
2. 上传至 OpenWrt `/tmp/` 目录后安装：
   ```sh
   opkg update
   opkg install /tmp/naive-router_*.ipk /tmp/luci-app-naive-uot_*_all.ipk
   ```
3. 登录 LuCI → **服务 → NaiveProxy UoT**：
   - 在 **自动更新** 页点击 **一键安装 / 更新 naive 内核** 与 **一键更新全部黑白名单**；
   - 在 **节点管理** 页手动填写节点或粘贴 `PixelCatICU/forwardproxy` 导出的 `naive+https://...` 链接；
   - 在 **总览** 页点击 **开启总开关** 即可使用！

## 本地构建 `.ipk`

```bash
chmod +x scripts/build-ipk.sh
./scripts/build-ipk.sh
ls -lh dist/
```

## License

Apache License 2.0
