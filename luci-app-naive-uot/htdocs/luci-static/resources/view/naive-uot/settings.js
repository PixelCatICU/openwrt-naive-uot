'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require naive-uot.rpc as naiveRpc';

return view.extend({
	load: function() {
		return uci.load('naive-uot');
	},

	render: function() {
		var m, s, o;

		m = new form.Map('naive-uot', _('基本设置与透明代理模式'),
			_('配置整体开关、TUN/TProxy 双模式、6 大分流策略、主备故障自动转移、双模式分流 DNS 与硬件兼容选项。'));

		// 1. Main Section
		s = m.section(form.NamedSection, 'main', 'main', _('核心与透明代理设置'));

		o = s.option(form.Flag, 'enabled', _('整体总开关'));
		o.rmempty = false;
		o.description = _('开启后自动启动代理与透明防火墙规则；关闭后立即清空防火墙/路由并恢复 dnsmasq 原生直连。');

		o = s.option(form.ListValue, 'active_node', _('主用节点'));
		o.value('', _('-- 请选择主节点 --'));
		uci.sections('naive-uot', 'node', function(sec) {
			o.value(sec['.name'], (sec.remark || sec.server) + ' (' + (sec.server || '') + ':' + (sec.port || 443) + ')');
		});

		o = s.option(form.Flag, 'failover_enabled', _('开启主备节点自动故障转移'));
		o.default = '0';
		o.description = _('利用单 naive 进程多端口映射，主节点连续 3 次探活失败自动切至备用节点，恢复后自动回切，内存几乎不增加。');

		o = s.option(form.ListValue, 'backup_node', _('备用节点（故障转移）'));
		o.depends('failover_enabled', '1');
		o.value('', _('-- 无备用节点 --'));
		uci.sections('naive-uot', 'node', function(sec) {
			o.value(sec['.name'], (sec.remark || sec.server) + ' (' + (sec.server || '') + ':' + (sec.port || 443) + ')');
		});

		o = s.option(form.ListValue, 'proxy_mode', _('透明代理模式'));
		o.value('tun', _('TUN 虚拟网卡模式（默认推荐：TCP/UDP 全兼容、配置最稳）'));
		o.value('tproxy', _('TProxy 模式（零虚拟网卡开销，适合低性能硬路由）'));
		o.default = 'tun';

		o = s.option(form.ListValue, 'routing_mode', _('分流模式'));
		o.value('bypass-cn', _('绕过大陆 (Bypass CN — 默认推荐)'));
		o.value('proxy-foreign', _('仅代理外网 (GFWList)'));
		o.value('global', _('全局上网 (Global)'));
		o.value('bypass-cn-ip', _('仅绕过大陆 IP (纯 IP 分流)'));
		o.value('custom', _('纯自定义规则 (未命中默认直连)'));
		o.value('direct', _('仅本地代理口 (透明代理全部直连)'));
		o.default = 'bypass-cn';

		o = s.option(form.Flag, 'kernel_cn_bypass', _('大陆 IP 内核级 nftables 线速绕过'));
		o.default = '1';
		o.description = _('在绕过大陆模式下将 chnroute 载入 nftables 内核集合，国内大流量直接内核态直出不经过用户态；全局模式自动禁用。');

		o = s.option(form.Flag, 'ipv6', _('启用 IPv4 + IPv6 双栈全透明代理'));
		o.default = '1';
		o.description = _('配合 chnroute6 实现大陆 IPv6 直连、外网 IPv6 代理；若 VPS 无 IPv6 出口，可在下方开启“禁用代理域名 AAAA”。');

		o = s.option(form.Flag, 'udp_enabled', _('启用 UDP 代理 (UoT)'));
		o.default = '1';

		o = s.option(form.ListValue, 'uot_version', _('默认 UoT 协议版本'));
		o.depends('udp_enabled', '1');
		o.value('2', _('UoT v2 (sp.v2.udp-over-tcp.arpa — 推荐)'));
		o.value('1', _('UoT v1 (sp.udp-over-tcp.arpa — 兼容)'));
		o.default = '2';

		o = s.option(form.Flag, 'block_quic_udp443', _('拦截代理外网 UDP 443 (QUIC 降级 HTTP/2)'));
		o.default = '1';
		o.description = _('默认推荐开启：避免浏览器 HTTP/3 在 UoT 中形成 QUIC-over-TCP 双重拥塞；游戏/语音/DNS 等其他 UDP 正常走 UoT v2。');

		// 2. DNS Section
		s = m.section(form.NamedSection, 'dns', 'dns', _('分流 DNS 设置'));

		o = s.option(form.Flag, 'enabled', _('启用内置分流 DNS'));
		o.default = '1';
		o.description = _('保留 dnsmasq 作为局域网 53 入口（不影响 DHCP/.lan 解析），自动将上游指向 naive-router。');

		o = s.option(form.ListValue, 'mode', _('代理域名解析模式'));
		o.value('realip', _('Real-IP 模式（默认推荐：经隧道无污染解析+缓存，零兼容坑）'));
		o.value('fakeip', _('FakeIP 模式（198.18.0.0/15，首包零延迟，出站自动反查防 SSRF 拦截）'));
		o.default = 'realip';

		o = s.option(form.Value, 'cn_servers', _('国内直连上游 DNS（空格分隔）'));
		o.default = '223.5.5.5:53 119.29.29.29:53';

		o = s.option(form.Value, 'remote_servers', _('海外无污染远程 DNS（经 naive 隧道）'));
		o.default = '1.1.1.1:53 8.8.8.8:53';

		o = s.option(form.Flag, 'hijack_lan_dns', _('劫持局域网强制 53 端口 DNS'));
		o.default = '1';
		o.description = _('防止内网设备写死 8.8.8.8 或 114.114.114.114 导致 DNS 泄漏或污染。');

		o = s.option(form.Flag, 'filter_proxy_aaaa', _('禁用代理域名 AAAA (IPv6) 解析'));
		o.default = '0';
		o.description = _('当 VPS 无 IPv6 出口或 IPv6 线路慢时开启，强制代理外网走 IPv4 彻底避免 IPv6 黑洞卡顿（不影响国内原生 IPv6）。');

		o = s.option(form.Flag, 'adblock_enabled', _('DNS 层广告拦截 (返回 NXDOMAIN)'));
		o.default = '1';

		// 3. Hardware & Ports
		s = m.section(form.NamedSection, 'main', 'main', _('硬件性能与端口高级设置'));

		o = s.option(form.Flag, 'low_mem_mode', _('低内存硬路由兼容模式'));
		o.default = '0';
		o.description = _('128MB/256MB 内存硬路由可开启：锁定 Rust 单线程并缩小每连接缓冲区。');

		o = s.option(form.Value, 'naive_bin', _('naive 内核路径'));
		o.default = '/usr/bin/naive';
		o.description = _('Flash 空间紧张的路由器可改为 /tmp/naive（内存盘）或 U 盘挂载路径。');

		o = s.option(form.Flag, 'mixed_enabled', _('启用局域网 SOCKS5 / HTTP 混合代理端口'));
		o.default = '1';

		o = s.option(form.Value, 'mixed_port', _('局域网混合代理端口'));
		o.depends('mixed_enabled', '1');
		o.datatype = 'port';
		o.default = '1088';

		o = s.option(form.Value, 'tun_mtu', _('TUN 网卡 MTU'));
		o.datatype = 'range(576,9000)';
		o.default = '1500';

		o = s.option(form.Value, 'tproxy_port', _('TProxy 监听端口'));
		o.datatype = 'port';
		o.default = '1082';

		return m.render().then(function(el) {
			var backupBar = E('div', { 'class': 'cbi-section', 'style': 'padding:12px;margin-top:14px;' }, [
				E('h3', {}, _('配置备份与迁移')),
				E('button', {
					'class': 'btn cbi-button-action',
					'click': function() {
						return naiveRpc.backupExport().then(function(res) {
							var blob = new Blob([res.uci || ''], { type: 'text/plain;charset=utf-8' });
							var a = document.createElement('a');
							a.href = URL.createObjectURL(blob);
							a.download = 'naive-uot-backup.uci';
							a.click();
						});
					}
				}, _('导出 UCI 配置备份')),
				' ',
				E('button', {
					'class': 'btn cbi-button-neutral',
					'click': function() {
						var ta = E('textarea', { 'style': 'width:100%;min-height:180px;font-family:monospace;' });
						ui.showModal(_('恢复 UCI 配置备份'), [
							E('p', {}, _('粘贴此前导出的 naive-uot-backup.uci 内容：')),
							ta,
							E('div', { 'class': 'right', 'style': 'margin-top:10px;' }, [
								E('button', { 'class': 'btn', 'click': ui.hideModal }, _('取消')),
								' ',
								E('button', {
									'class': 'btn cbi-button-positive',
									'click': function() {
										return naiveRpc.backupImport(ta.value).then(function(r) {
											ui.hideModal();
											if (r && r.ok) {
												ui.addNotification(null, E('p', _('配置恢复成功！')), 'info');
												window.location.reload();
											}
										});
									}
								}, _('恢复并保存'))
							])
						]);
					}
				}, _('导入配置恢复'))
			]);
			el.appendChild(backupBar);
			return el;
		});
	}
});
