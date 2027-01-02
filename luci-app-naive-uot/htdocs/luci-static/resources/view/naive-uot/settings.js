'use strict';
'require view';
'require dom';
'require form';
'require uci';
'require ui';
'require naive-uot.rpc as naiveRpc';

var textNode = function(str) {
	return (naiveRpc && typeof naiveRpc.textNode === 'function')
		? naiveRpc.textNode(str)
		: document.createTextNode(str == null ? '' : String(str));
};

return view.extend({
	load: function() {
		naiveRpc.ensureStyles();
		return uci.load('naive-uot');
	},

	render: function() {
		var self = this;
		naiveRpc.ensureStyles();

		var m, s, o, activeOpt;

		m = new form.Map('naive-uot', _('基本设置与透明代理模式'),
			_('配置整体开关、TUN/TProxy 双模式、6 大分流策略、主备故障自动转移、双模式分流 DNS 与硬件兼容选项。'));

		// 1. Main Section (single NamedSection with tabs to avoid duplicate section ID conflict)
		s = m.section(form.NamedSection, 'main', 'main', _('核心与透明代理设置'));
		s.tab('general', _('核心与透明代理'));
		s.tab('advanced', _('硬件性能与端口高级设置'));

		o = s.taboption('general', form.Flag, 'enabled', _('整体总开关'));
		o.rmempty = false;
		o.description = _('开启后自动启动代理与透明防火墙规则；关闭后立即清空防火墙/路由并恢复 dnsmasq 原生直连。');

		activeOpt = s.taboption('general', form.ListValue, 'active_node', _('主用节点'));
		activeOpt.value('', _('-- 请选择主节点 --'));
		uci.sections('naive-uot', 'node', function(sec) {
			activeOpt.value(sec['.name'], (sec.remark || sec.server || sec['.name']) + ' (' + (sec.server || '') + ':' + (sec.port || 443) + ')');
		});

		o = s.taboption('general', form.Flag, 'failover_enabled', _('开启主备节点自动故障转移'));
		o.default = '0';
		o.description = _('利用单 naive 进程多端口映射，主节点连续 3 次探活失败自动切至备用节点，恢复后自动回切，内存几乎不增加。');

		o = s.taboption('general', form.ListValue, 'backup_node', _('备用节点（故障转移）'));
		o.depends('failover_enabled', '1');
		o.value('', _('-- 无备用节点 --'));
		uci.sections('naive-uot', 'node', function(sec) {
			o.value(sec['.name'], (sec.remark || sec.server || sec['.name']) + ' (' + (sec.server || '') + ':' + (sec.port || 443) + ')');
		});
		o.validate = function(section_id, value) {
			var formActive = activeOpt.formvalue(section_id);
			var curActive = (formActive !== undefined && formActive !== null)
				? formActive
				: (uci.get('naive-uot', 'main', 'active_node') || '');
			if (value && curActive && value === curActive) {
				return _('备用节点不能与主用节点相同');
			}
			return true;
		};

		o = s.taboption('general', form.ListValue, 'proxy_mode', _('透明代理模式'));
		o.value('tun', _('TUN 虚拟网卡模式（默认推荐：TCP/UDP 全兼容、配置最稳）'));
		o.value('tproxy', _('TProxy 模式（零虚拟网卡开销，适合低性能硬路由）'));
		o.default = 'tun';

		o = s.taboption('general', form.ListValue, 'routing_mode', _('分流模式'));
		o.value('bypass-cn', _('绕过大陆 (Bypass CN — 默认推荐)'));
		o.value('proxy-foreign', _('仅代理外网 (GFWList)'));
		o.value('global', _('全局上网 (Global)'));
		o.value('bypass-cn-ip', _('仅绕过大陆 IP (纯 IP 分流)'));
		o.value('custom', _('纯自定义规则 (未命中默认直连)'));
		o.value('direct', _('仅本地代理口 (透明代理全部直连)'));
		o.default = 'bypass-cn';

		o = s.taboption('general', form.Flag, 'kernel_cn_bypass', _('大陆 IP 内核级 nftables 线速绕过'));
		o.default = '1';
		o.description = _('在绕过大陆模式下将 chnroute 载入 nftables 内核集合，国内大流量直接内核态直出不经过用户态；全局模式自动禁用。');

		o = s.taboption('general', form.Flag, 'ipv6', _('启用 IPv4 + IPv6 双栈全透明代理'));
		o.default = '1';
		o.description = _('配合 chnroute6 实现大陆 IPv6 直连、外网 IPv6 代理；若 VPS 无 IPv6 出口，可在下方开启“禁用代理域名 AAAA”。');

		o = s.taboption('general', form.Flag, 'udp_enabled', _('启用 UDP 代理 (UoT)'));
		o.default = '1';

		o = s.taboption('general', form.ListValue, 'uot_version', _('默认 UoT 协议版本'));
		o.depends('udp_enabled', '1');
		o.value('2', _('UoT v2 (sp.v2.udp-over-tcp.arpa — 推荐)'));
		o.value('1', _('UoT v1 (sp.udp-over-tcp.arpa — 兼容)'));
		o.default = '2';

		o = s.taboption('general', form.Flag, 'block_quic_udp443', _('拦截代理外网 UDP 443 (QUIC 降级 HTTP/2)'));
		o.default = '1';
		o.description = _('默认推荐开启：避免浏览器 HTTP/3 在 UoT 中形成 QUIC-over-TCP 双重拥塞；游戏/语音/DNS 等其他 UDP 正常走 UoT v2。');

		// Advanced Tab on the same 'main' NamedSection
		o = s.taboption('advanced', form.Flag, 'low_mem_mode', _('低内存硬路由兼容模式'));
		o.default = '0';
		o.description = _('128MB/256MB 内存硬路由可开启：锁定 Rust 单线程并缩小每连接缓冲区。');

		o = s.taboption('advanced', form.Value, 'naive_bin', _('naive 内核路径'));
		o.default = '/usr/bin/naive';
		o.description = _('Flash 空间紧张的路由器可改为 /tmp/naive（内存盘）或 U 盘挂载路径。');
		o.validate = function(section_id, value) {
			var v = (value || '').trim();
			if (!v || v.charAt(0) !== '/' || v === '/' || /[\s\r\n]/.test(value || '')) {
				return _('naive 内核路径必须是以 / 开头的有效绝对路径且不能包含空白字符');
			}
			return true;
		};

		o = s.taboption('advanced', form.Flag, 'mixed_enabled', _('启用局域网 SOCKS5 / HTTP 混合代理端口'));
		o.default = '1';

		o = s.taboption('advanced', form.Value, 'mixed_port', _('局域网混合代理端口'));
		o.depends('mixed_enabled', '1');
		o.datatype = 'range(1,65535)';
		o.default = '1088';

		o = s.taboption('advanced', form.Value, 'tun_mtu', _('TUN 网卡 MTU'));
		o.datatype = 'range(576,9000)';
		o.default = '1500';

		o = s.taboption('advanced', form.Value, 'tproxy_port', _('TProxy 监听端口'));
		o.datatype = 'range(1,65535)';
		o.default = '1082';

		// 2. DNS Section
		s = m.section(form.NamedSection, 'dns', 'dns', _('分流 DNS 设置'));

		o = s.option(form.Flag, 'enabled', _('启用内置分流 DNS'));
		o.default = '1';
		o.description = _('保留 dnsmasq 作为局域网 53 入口（不影响 DHCP/.lan 解析），自动将上游指向 naive-router。');

		o = s.option(form.ListValue, 'mode', _('代理域名解析模式'));
		o.value('realip', _('Real-IP 模式（默认推荐：经隧道无污染解析+缓存，零兼容坑）'));
		o.value('fakeip', _('FakeIP 模式（198.18.0.0/15，首包零延迟，出站自动反查防 SSRF 拦截）'));
		o.default = 'realip';

		o = s.option(form.Value, 'listen_port', _('内置分流 DNS 监听端口'));
		o.depends('enabled', '1');
		o.datatype = 'range(1,65535)';
		o.default = '5335';
		o.rmempty = false;
		o.description = _('dnsmasq 上游指向 127.0.0.1:<端口>，默认 5335（避免与 avahi-daemon / umdns 占用的 mDNS 5353 端口冲突）。');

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

		var summaryRowHost = E('div', { 'class': 'sr-inset-strip' });
		var renderSummary = function() {
			var enabled = (uci.get('naive-uot', 'main', 'enabled') === '1');
			var proxyMode = (uci.get('naive-uot', 'main', 'proxy_mode') || 'tun').toUpperCase();
			var routingMode = uci.get('naive-uot', 'main', 'routing_mode') || 'bypass-cn';
			var dnsMode = uci.get('naive-uot', 'dns', 'mode') || 'realip';
			var udpEnabled = (uci.get('naive-uot', 'main', 'udp_enabled') !== '0');
			var activeNodeId = uci.get('naive-uot', 'main', 'active_node') || '';
			var nodeUot = activeNodeId ? uci.get('naive-uot', activeNodeId, 'uot_version') : '';
			var uotVer = (nodeUot !== undefined && nodeUot !== null && nodeUot !== '')
				? String(nodeUot)
				: (uci.get('naive-uot', 'main', 'uot_version') || '2');
			var effectiveUdp = udpEnabled && uotVer !== '0';
			var failover = (uci.get('naive-uot', 'main', 'failover_enabled') === '1');

			summaryRowHost.className = 'sr-inset-strip' + (enabled ? ' is-connected' : '');
			var items = [
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-dot sr-dot-sm ' + (enabled ? 'is-green' : '') }),
					E('span', { 'class': 'sr-inset-k' }, _('总开关')),
					E('span', { 'class': 'sr-inset-v' }, enabled ? 'ON' : 'OFF')
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, _('模式')),
					E('span', { 'class': 'sr-inset-v' }, textNode(proxyMode))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, _('分流')),
					E('span', { 'class': 'sr-inset-v' }, textNode(naiveRpc.modeShortLabels[routingMode] || routingMode))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, 'DNS'),
					E('span', { 'class': 'sr-inset-v' }, dnsMode === 'fakeip' ? 'FakeIP' : 'Real-IP')
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, 'UoT'),
					E('span', { 'class': 'sr-inset-v' }, textNode(effectiveUdp ? ('v' + uotVer) : 'OFF'))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, _('容灾')),
					E('span', { 'class': 'sr-inset-v' }, failover ? 'ON' : 'OFF')
				])
			];
			dom.content(summaryRowHost, items);
		};

		var origSave = m.save;
		m.save = function() {
			return Promise.resolve(origSave.apply(this, arguments)).then(function(res) {
				renderSummary();
				return res;
			});
		};
		var origReset = m.reset;
		m.reset = function() {
			return Promise.resolve(origReset.apply(this, arguments)).then(function(res) {
				renderSummary();
				return res;
			});
		};

		return m.render().then(function(el) {
			el.classList.add('sr-page');

			renderSummary();
			var topHeader = E('div', { 'class': 'sr-header' }, [
				E('div', {}, [
					E('h2', { 'class': 'sr-header-title' }, [
						E('span', { 'class': 'sr-header-title-mono' }, 'NAIVE UOT'),
						E('span', { 'class': 'sr-badge sr-badge-blue' }, 'SETTINGS')
					]),
					E('div', { 'class': 'sr-header-sub' },
						_('配置整体开关、TUN/TProxy 双模式、6 大分流策略、主备故障自动转移、双模式分流 DNS 与硬件兼容选项。'))
				])
			]);

			var summaryCard = E('div', { 'class': 'sr-card sr-card-pad' }, [summaryRowHost]);

			var oldH2 = el.querySelector(':scope > h2');
			var oldDescr = el.querySelector(':scope > .cbi-map-descr');
			if (oldH2) oldH2.parentNode.replaceChild(topHeader, oldH2);
			else el.insertBefore(topHeader, el.firstChild);
			if (oldDescr) oldDescr.parentNode.removeChild(oldDescr);

			var sections = el.querySelectorAll(':scope > .cbi-section');
			var sectionIdxLabels = ['[01]', '[02]'];
			for (var si = 0; si < sectionIdxLabels.length && si < sections.length; si++) {
				var secTitle = sections[si].querySelector(':scope > h3, :scope > legend');
				if (secTitle && !secTitle.querySelector('.sr-idx')) {
					secTitle.insertBefore(textNode(' '), secTitle.firstChild);
					secTitle.insertBefore(E('span', { 'class': 'sr-idx' }, sectionIdxLabels[si]), secTitle.firstChild);
				}
			}

			var backupBar = E('div', { 'class': 'sr-card' }, [
				E('div', { 'class': 'sr-row' }, [
					E('div', {}, [
						E('div', { 'class': 'sr-row-label' }, [
							E('span', { 'class': 'sr-idx' }, '[03]'),
							E('span', {}, _('配置备份与迁移'))
						]),
						E('div', { 'class': 'sr-row-sub' }, _('导出或恢复完整 /etc/config/naive-uot UCI 配置文件'))
					]),
					E('div', { 'class': 'sr-row-right' }, [
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-primary sr-btn-sm',
							'click': ui.createHandlerFn(self, function() {
								return naiveRpc.backupExport().then(function(res) {
									var text = (res && res.uci) || '';
									if (!text) {
										ui.addNotification(null, E('p', _('导出配置为空，请检查服务配置。')), 'warning');
										return;
									}
									var blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
									var url = URL.createObjectURL(blob);
									var a = document.createElement('a');
									a.href = url;
									a.download = 'naive-uot-backup.uci';
									document.body.appendChild(a);
									a.click();
									document.body.removeChild(a);
									setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
								}).catch(function(err) {
									ui.addNotification(null, E('p', {}, textNode(_('导出配置备份失败：') + naiveRpc.errorMessage(err))), 'error');
								});
							})
						}, _('导出 UCI 配置备份')),
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-ghost sr-btn-sm',
							'click': function() {
								var ta = E('textarea', {
									'class': 'sr-textarea',
									'style': 'min-height:180px;'
								});
								ui.showModal(_('恢复 UCI 配置备份'), [
									E('div', { 'class': 'sr-page sr-modal-body' }, [
										E('div', { 'class': 'sr-modal-kicker' }, '[RESTORE] /etc/config/naive-uot'),
										E('p', { 'class': 'sr-muted', 'style': 'margin:0 0 10px;' },
											_('粘贴此前导出的 naive-uot-backup.uci 内容：')),
										ta,
										E('div', { 'class': 'sr-btn-row', 'style': 'justify-content:flex-end;' }, [
											E('button', {
												'type': 'button',
												'class': 'sr-btn sr-btn-ghost sr-btn-sm',
												'click': ui.hideModal
											}, _('取消')),
											E('button', {
												'type': 'button',
												'class': 'sr-btn sr-btn-primary sr-btn-sm',
												'click': ui.createHandlerFn(self, function() {
													var val = ta.value.trim();
													if (!val) {
														ui.addNotification(null, E('p', _('请先粘贴 UCI 备份内容。')), 'warning');
														return;
													}
													return naiveRpc.backupImport(val).then(function(r) {
														ui.hideModal();
														if (r && r.ok) {
															ui.addNotification(null, E('p', {}, textNode(_('配置恢复成功！'))), 'info');
															window.location.reload();
														} else {
															ui.addNotification(null, E('p', {}, textNode(_('配置恢复失败：') + ((r && r.error) || _('格式无效')))), 'error');
														}
													}).catch(function(err) {
														ui.hideModal();
														ui.addNotification(null, E('p', {}, textNode(_('配置恢复失败：') + naiveRpc.errorMessage(err))), 'error');
													});
												})
											}, _('恢复并保存'))
										])
									])
								]);
							}
						}, _('导入配置恢复'))
					])
				])
			]);

			el.insertBefore(summaryCard, sections[0] || null);
			el.appendChild(backupBar);
			return el;
		});
	}
});
