'use strict';
'require view';
'require dom';
'require poll';
'require ui';
'require naive-uot.rpc as naiveRpc';

return view.extend({
	load: function() {
		return naiveRpc.status().catch(function() {
			return {};
		});
	},

	renderStatusNodes: function(st) {
		var api = st.router_api || {};
		var rules = api.rules || {};
		var up = api.upstream || {};
		var dnsMode = api.dns_mode || st.dns_mode || 'realip';
		var uotVer = (api.uot_version !== undefined) ? api.uot_version : st.uot_version;

		var badge = function(ok, yesText, noText) {
			return E('span', {
				'style': 'display:inline-block;padding:2px 10px;border-radius:12px;font-weight:600;font-size:12px;color:#fff;background:' +
					(ok ? '#2e9e49' : '#c93b3b')
			}, ok ? yesText : noText);
		};

		return E('div', { 'class': 'table', 'id': 'naive-status-grid' }, [
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left', 'style': 'width:28%' }, _('整体运行状态')),
				E('div', { 'class': 'td left' }, [
					badge(st.enabled, _('总开关：已开启'), _('总开关：已关闭')),
					' ',
					badge(st.naive_running, _('Naive 内核运行中'), _('Naive 未运行')),
					' ',
					badge(st.router_running, _('Rust 路由运行中'), _('Rust 路由未运行'))
				])
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('当前活跃节点')),
				E('div', { 'class': 'td left' }, [
					E('strong', {}, st.active_remark || _('未选择节点')),
					up.active_role ? E('span', { 'style': 'margin-left:8px;opacity:0.75' },
						'[' + (up.active_role === 'backup' ? _('已自动切换至备用节点') : _('主节点在线')) + ']') : ''
				])
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('透明代理 / 分流 / DNS')),
				E('div', { 'class': 'td left' },
					(st.proxy_mode || 'tun').toUpperCase() + '  |  ' +
					(naiveRpc.modeLabels[st.routing_mode] || st.routing_mode || 'bypass-cn') + '  |  ' +
					'DNS: ' + (dnsMode === 'fakeip' ? 'FakeIP' : 'Real-IP') + '  |  ' +
					'UoT: ' + (uotVer ? ('v' + uotVer) : _('关闭')))
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('累计流量 / 活跃连接 / 时长')),
				E('div', { 'class': 'td left' },
					'↑ ' + naiveRpc.formatBytes(api.tx_bytes) + '   ↓ ' + naiveRpc.formatBytes(api.rx_bytes) +
					'   |   TCP: ' + (api.active_tcp || 0) + ' / UDP: ' + (api.active_udp || 0) +
					'   |   ' + _('运行时长: ') + naiveRpc.formatDuration(api.uptime_secs))
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('已加载规则统计')),
				E('div', { 'class': 'td left' },
					_('大陆域名: ') + (rules.chinalist_domains || 0) +
					'  |  ' + _('大陆 IPv4/v6: ') + (rules.chnroute_v4 || 0) + '/' + (rules.chnroute_v6 || 0) +
					'  |  GFWList: ' + (rules.gfwlist_domains || 0) +
					'  |  ' + _('广告拦截: ') + (rules.adblock_domains || 0))
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('核心版本')),
				E('div', { 'class': 'td left' },
					'naive: ' + (st.naive_version || _('未安装')) + '   |   router: ' + (st.router_version || _('未安装')))
			])
		]);
	},

	render: function(st) {
		var self = this;
		var currentState = st || {};
		var statusHost = E('div', {}, [this.renderStatusNodes(currentState)]);
		var modeContainer = E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;margin-top:8px;' });
		var masterBtn;

		var renderModeButtons = function(activeMode) {
			var btns = Object.keys(naiveRpc.modeLabels).map(function(key) {
				var isCurrent = (activeMode === key);
				return E('button', {
					'class': 'btn ' + (isCurrent ? 'cbi-button-action' : 'cbi-button-neutral'),
					'style': isCurrent ? 'font-weight:700;' : '',
					'click': ui.createHandlerFn(self, function() {
						return naiveRpc.setMode(key).then(function(res) {
							if (res && res.ok === false) {
								ui.addNotification(null, E('p', _('切换分流模式失败：') + (res.error || '')), 'warning');
								return;
							}
							ui.addNotification(null, E('p', _('分流模式已切换为：') + naiveRpc.modeLabels[key]), 'info');
							return naiveRpc.status().then(refreshUI);
						}).catch(function(err) {
							ui.addNotification(null, E('p', _('切换分流模式失败：') + naiveRpc.errorMessage(err)), 'error');
						});
					})
				}, naiveRpc.modeLabels[key]);
			});
			dom.content(modeContainer, btns);
		};

		var refreshUI = function(newSt) {
			currentState = newSt || {};
			dom.content(statusHost, self.renderStatusNodes(currentState));
			if (masterBtn) {
				masterBtn.className = 'btn ' + (currentState.enabled ? 'cbi-button-negative' : 'cbi-button-positive');
				masterBtn.textContent = currentState.enabled ? _('关闭总开关（恢复原生直连）') : _('开启总开关（启用透明代理）');
			}
			renderModeButtons(currentState.routing_mode || 'bypass-cn');
		};

		masterBtn = E('button', {
			'class': 'btn ' + (currentState.enabled ? 'cbi-button-negative' : 'cbi-button-positive'),
			'style': 'font-size:15px;padding:8px 22px;font-weight:700;',
			'click': ui.createHandlerFn(this, function() {
				var target = currentState.enabled ? 0 : 1;
				if (target === 1 && !currentState.naive_exists) {
					ui.addNotification(null, E('p', _('尚未安装 naive 内核，请先前往「自动更新」页面一键下载对应架构的 naive 二进制。')), 'warning');
					return;
				}
				if (target === 1 && !currentState.active_node) {
					ui.addNotification(null, E('p', _('尚未选择活跃节点，请先前往「节点管理」添加并启用节点。')), 'warning');
					return;
				}
				return naiveRpc.toggle(target).then(function(res) {
					if (res && res.ok === false) {
						ui.addNotification(null, E('p', _('操作失败：') + (res.error || '')), 'warning');
						return;
					}
					ui.addNotification(null, E('p', target ? _('总开关已开启，正在启动代理服务...') : _('总开关已关闭，防火墙与 DNS 已恢复原生直连。')), 'info');
					return naiveRpc.status().then(refreshUI);
				}).catch(function(err) {
					ui.addNotification(null, E('p', _('切换总开关失败：') + naiveRpc.errorMessage(err)), 'error');
				});
			})
		}, currentState.enabled ? _('关闭总开关（恢复原生直连）') : _('开启总开关（启用透明代理）'));

		renderModeButtons(currentState.routing_mode || 'bypass-cn');

		var probeBox = E('div', { 'style': 'margin-top:10px;display:flex;gap:14px;flex-wrap:wrap;' }, [
			E('span', { 'style': 'opacity:0.7' }, _('点击下方按钮执行国内直连 / 国外 TCP / 国外 UDP (UoT) 三项实测'))
		]);

		var pollFn = function() {
			if (!statusHost.isConnected) {
				poll.remove(pollFn);
				return;
			}
			return naiveRpc.status().then(refreshUI).catch(function() {});
		};
		poll.add(pollFn, 3);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('NaiveProxy + UoT 透明代理总览')),
			E('div', { 'class': 'cbi-map-descr' },
				_('基于官方 klzgrad/naiveproxy + 自研纯 Rust 路由分流核心（零 sing-box 依赖），原生适配 PixelCatICU/forwardproxy UoT v1/v2 服务端。')),

			E('div', { 'class': 'cbi-section', 'style': 'padding:14px;' }, [
				E('h3', {}, _('整体总开关与快捷控制')),
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:10px;align-items:center;' }, [
					masterBtn,
					E('button', {
						'class': 'btn cbi-button-action',
						'click': ui.createHandlerFn(this, function() {
							return naiveRpc.action('restart').then(function(res) {
								if (res && res.ok === false) {
									ui.addNotification(null, E('p', _('重启服务失败：') + (res.error || '')), 'warning');
									return;
								}
								ui.addNotification(null, E('p', _('正在重启服务...')), 'info');
							}).catch(function(err) {
								ui.addNotification(null, E('p', _('重启服务失败：') + naiveRpc.errorMessage(err)), 'error');
							});
						})
					}, _('重启服务')),
					E('button', {
						'class': 'btn cbi-button-neutral',
						'click': ui.createHandlerFn(this, function() {
							return naiveRpc.action('reload_rules').then(function(res) {
								if (res && res.ok) {
									ui.addNotification(null, E('p', _('已热重载全部黑白名单规则（不断网）。')), 'info');
									return naiveRpc.status().then(refreshUI);
								}
								ui.addNotification(null, E('p', _('热重载失败：') + ((res && res.error) || _('服务未运行'))), 'warning');
							}).catch(function(err) {
								ui.addNotification(null, E('p', _('热重载规则失败：') + naiveRpc.errorMessage(err)), 'error');
							});
						})
					}, _('热重载规则'))
				]),
				E('div', { 'style': 'margin-top:14px;' }, [
					E('div', { 'style': 'font-weight:600;margin-bottom:4px;' }, _('快捷切换分流模式：')),
					modeContainer
				])
			]),

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('实时状态与流量统计')),
				statusHost
			]),

			E('div', { 'class': 'cbi-section', 'style': 'padding:14px;' }, [
				E('h3', {}, _('三项实时连通性检测')),
				E('button', {
					'class': 'btn cbi-button-action',
					'click': ui.createHandlerFn(this, function() {
						dom.content(probeBox, E('span', {}, _('正在并发检测国内直连 / 外网 TCP / 外网 UDP UoT...')));
						return naiveRpc.probe().then(function(res) {
							res = res || {};
							var mk = function(title, item) {
								var ok = !!(item && item.ok);
								return E('div', {
									'style': 'padding:8px 14px;border-radius:6px;border:1px solid ' + (ok ? '#2e9e49' : '#c93b3b')
								}, [
									E('strong', {}, title + ': '),
									E('span', { 'style': 'color:' + (ok ? '#2e9e49' : '#c93b3b') + ';font-weight:700' },
										ok ? (_('正常 ') + item.latency_ms + ' ms') : (_('失败: ') + ((item && item.detail) || 'N/A')))
								]);
							};
							dom.content(probeBox, [
								mk(_('国内直连'), res.direct_cn),
								mk(_('外网代理 TCP'), res.proxy_tcp),
								mk(_('外网代理 UDP (UoT)'), res.proxy_uot)
							]);
						}).catch(function(err) {
							dom.content(probeBox, E('span', { 'style': 'color:#c93b3b;font-weight:700;' },
								_('连通性测试请求失败：') + naiveRpc.errorMessage(err)));
						});
					})
				}, _('开始连通性测试')),
				probeBox
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
