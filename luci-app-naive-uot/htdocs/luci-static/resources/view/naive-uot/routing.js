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
		return Promise.all([
			uci.load('naive-uot'),
			naiveRpc.status().catch(function() { return {}; }),
			naiveRpc.getCustomRules().catch(function() { return {}; })
		]);
	},

	render: function(results) {
		var self = this;
		naiveRpc.ensureStyles();

		var st = results[1] || {};
		var customRules = results[2] || {};

		var ruleDefs = [
			{ key: 'chinalist', label: _('大陆直连域名白名单 (chinalist)') },
			{ key: 'chnroute', label: _('大陆直连 IPv4 白名单 (chnroute)') },
			{ key: 'chnroute6', label: _('大陆直连 IPv6 白名单 (chnroute6)') },
			{ key: 'gfwlist', label: _('外网代理黑名单 (GFWList / Proxy List)') },
			{ key: 'adblock', label: _('广告/恶意域名屏蔽黑名单 (AdBlock)') },
			{ key: 'remote_whitelist', label: _('自定义远程白名单订阅 (强制直连)') },
			{ key: 'remote_blacklist', label: _('自定义远程代理黑名单订阅 (强制代理)') },
			{ key: 'remote_blocklist', label: _('自定义远程屏蔽黑名单订阅 (强制拦截)') }
		];

		var tableHost = E('div');
		var rulesSummaryHost = E('div', { 'class': 'sr-inset-strip' });
		var renderRuleTable;
		var trackedRuleOpts = [];

		var formatNum = function(n) {
			return String(Math.max(0, Number(n) || 0)).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
		};

		var mkLedBars = function(lines) {
			var n = Number(lines) || 0;
			var lit = 0;
			if (n > 100000) lit = 6;
			else if (n > 20000) lit = 5;
			else if (n > 5000) lit = 4;
			else if (n > 500) lit = 3;
			else if (n > 50) lit = 2;
			else if (n > 0) lit = 1;
			var ticks = [];
			for (var i = 0; i < 6; i++) {
				ticks.push(E('span', {
					'class': 'sr-led-tick' + (i < lit ? ' is-on-green' : '')
				}));
			}
			return E('span', { 'class': 'sr-led-bars', 'aria-hidden': 'true' }, ticks);
		};

		var hasUnsavedRuleFormEdits = function() {
			for (var i = 0; i < trackedRuleOpts.length; i++) {
				var item = trackedRuleOpts[i];
				var cur = item.opt.formvalue('rules');
				if (cur === undefined || cur === null) continue;
				var saved = uci.get('naive-uot', 'rules', item.key);
				if (saved === undefined || saved === null) saved = item.defVal;
				if (String(cur) !== String(saved)) return true;
			}
			return false;
		};

		var warnUnsavedUrlChanges = function() {
			var notify = function() {
				ui.addNotification(null, E('p', {}, textNode(_('提示：检测到有未保存的订阅 URL 更改，本次更新将使用已保存的 URL；如需生效新 URL，请先点击页面底部「保存并应用」。'))), 'warning');
			};
			if (hasUnsavedRuleFormEdits()) {
				notify();
				return;
			}
			Promise.resolve(uci.changes()).then(function(ch) {
				if (ch && ch['naive-uot'] && ch['naive-uot'].length > 0) {
					notify();
				}
			}).catch(function() {});
		};

		var refreshRuleMeta = function() {
			return naiveRpc.status().then(function(newSt) {
				renderRuleTable((newSt && newSt.rules_meta) || {});
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, textNode(_('刷新规则状态失败：') + naiveRpc.errorMessage(err))), 'error');
			});
		};

		renderRuleTable = function(meta) {
			var total = 0;
			var activeCount = 0;
			var backupCount = 0;
			var rows = ruleDefs.map(function(def) {
				var info = meta[def.key] || { lines: 0, updated: 'never', has_backup: false };
				var lines = Number(info.lines) || 0;
				total += lines;
				if (lines > 0) activeCount++;
				if (info.has_backup) backupCount++;

				return E('div', { 'class': 'sr-row' }, [
					E('div', { 'style': 'min-width:0;flex:1 1 auto;' }, [
						E('div', { 'class': 'sr-row-label' }, def.label),
						E('div', { 'class': 'sr-row-sub sr-mono' }, textNode(_('上次更新: ') + (info.updated || 'never')))
					]),
					E('div', { 'class': 'sr-row-right' }, [
						E('span', { 'class': 'sr-node-lat-group' }, [
							mkLedBars(lines),
							E('span', {
								'class': 'sr-badge ' + (lines > 0 ? 'sr-badge-green' : 'sr-badge-neutral')
							}, formatNum(lines) + _(' 条'))
						]),
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-primary sr-btn-sm',
							'click': ui.createHandlerFn(self, function() {
								warnUnsavedUrlChanges();
								return naiveRpc.update('rule', def.key).then(function(r) {
									if (r && r.ok === false) {
										ui.addNotification(null, E('p', {}, textNode(_('触发更新失败：') + (r.error || ''))), 'warning');
										return;
									}
									ui.addNotification(null, E('p', {}, textNode(_('已触发更新：') + def.label + _('，完成后自动热重载不断网。'))), 'info');
								}).catch(function(err) {
									ui.addNotification(null, E('p', {}, textNode(_('触发更新失败：') + naiveRpc.errorMessage(err))), 'error');
								});
							})
						}, _('立即更新')),
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-ghost sr-btn-sm',
							'disabled': !info.has_backup ? 'disabled' : null,
							'click': ui.createHandlerFn(self, function() {
								return naiveRpc.update('rollback_rule', def.key).then(function(r) {
									if (r && r.ok) {
										ui.addNotification(null, E('p', {}, textNode(_('已回滚上一版规则并热重载。'))), 'info');
										return refreshRuleMeta();
									}
									ui.addNotification(null, E('p', {}, textNode((r && r.error) || _('没有可回滚的备份。'))), 'warning');
								}).catch(function(err) {
									ui.addNotification(null, E('p', {}, textNode(_('规则回滚失败：') + naiveRpc.errorMessage(err))), 'error');
								});
							})
						}, _('回滚'))
					])
				]);
			});

			rulesSummaryHost.className = 'sr-inset-strip' + (total > 0 ? ' is-connected' : '');
			dom.content(rulesSummaryHost, [
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-dot sr-dot-sm ' + (total > 0 ? 'is-green' : '') }),
					E('span', { 'class': 'sr-inset-k' }, _('规则总量')),
					E('span', { 'class': 'sr-inset-v' }, formatNum(total) + _(' 条'))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, _('已载入列表')),
					E('span', { 'class': 'sr-inset-v' }, activeCount + ' / ' + ruleDefs.length)
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, _('可回滚备份')),
					E('span', { 'class': 'sr-inset-v' }, String(backupCount))
				])
			]);
			dom.content(tableHost, rows);
		};

		renderRuleTable(st.rules_meta || {});

		// Local Custom Whitelist / Blacklist Editor (assign .value directly to avoid LuCI E() HTML parsing)
		var taDirect = E('textarea', {
			'class': 'sr-textarea',
			'placeholder': '# 每行一条：支持域名后缀、full:精确域名、keyword:关键词、IPv4/IPv6 CIDR\n# 示例:\ncompany-intranet.com\n114.114.114.114/32'
		});
		taDirect.value = customRules.direct || '';

		var taProxy = E('textarea', {
			'class': 'sr-textarea',
			'placeholder': '# 强制走代理的黑名单（优先级高于大陆白名单与内核绕过）\n# 示例:\nopenai.com\nclaude.ai\n1.1.1.1/32'
		});
		taProxy.value = customRules.proxy || '';

		var taBlock = E('textarea', {
			'class': 'sr-textarea',
			'style': 'min-height:90px;',
			'placeholder': '# 强制屏蔽的域名或 IP（DNS 返回 NXDOMAIN，连接直接丢弃）\n# 示例:\ntracking.example.com'
		});
		taBlock.value = customRules.block || '';

		// UCI Map for Remote Rule Subscription URLs + LAN Device ACL
		var m = new form.Map('naive-uot', _('分流规则、黑白名单与局域网设备控制'),
			_('优先级链：① 代理节点防环路与局域网段 → ② 局域网设备 ACL → ③ 屏蔽/广告黑名单 → ④ 直连白名单 → ⑤ 代理黑名单 → ⑥ 主分流模式。'));

		var s = m.section(form.NamedSection, 'rules', 'rules', _('远程白名单 / 黑名单订阅源设置'));
		var addRuleOpt = function(enKey, urlKey, title, urlDesc) {
			var defEn = enKey.indexOf('remote_') === -1 ? '1' : '0';
			var o = s.option(form.Flag, enKey, _('启用 ') + title);
			o.default = defEn;
			o.rmempty = false;
			trackedRuleOpts.push({ key: enKey, opt: o, defVal: defEn });
			var u = s.option(form.Value, urlKey, title + _(' 订阅 URL'));
			u.depends(enKey, '1');
			if (urlDesc) u.description = urlDesc;
			trackedRuleOpts.push({ key: urlKey, opt: u, defVal: '' });
		};
		addRuleOpt('enable_chinalist', 'url_chinalist', _('大陆域名白名单'));
		var enCn = s.option(form.Flag, 'enable_chnroute', _('启用大陆 IPv4/IPv6 白名单 (chnroute)'));
		enCn.default = '1';
		enCn.rmempty = false;
		trackedRuleOpts.push({ key: 'enable_chnroute', opt: enCn, defVal: '1' });
		var uCn4 = s.option(form.Value, 'url_chnroute', _('大陆 IPv4 白名单 URL'));
		uCn4.depends('enable_chnroute', '1');
		trackedRuleOpts.push({ key: 'url_chnroute', opt: uCn4, defVal: '' });
		var uCn6 = s.option(form.Value, 'url_chnroute6', _('大陆 IPv6 白名单 URL'));
		uCn6.depends('enable_chnroute', '1');
		trackedRuleOpts.push({ key: 'url_chnroute6', opt: uCn6, defVal: '' });

		addRuleOpt('enable_gfwlist', 'url_gfwlist', _('外网代理黑名单 (GFWList)'));
		addRuleOpt('enable_adblock', 'url_adblock', _('广告屏蔽黑名单 (AdBlock)'));
		addRuleOpt('enable_remote_whitelist', 'url_remote_whitelist', _('自定义远程直连白名单'), _('每行支持域名、full:、keyword: 或 IP/CIDR'));
		addRuleOpt('enable_remote_blacklist', 'url_remote_blacklist', _('自定义远程代理黑名单'), _('强制走代理的远程订阅列表'));
		addRuleOpt('enable_remote_blocklist', 'url_remote_blocklist', _('自定义远程屏蔽黑名单'), _('强制拦截的远程订阅列表'));

		var acl = m.section(form.NamedSection, 'lan_acl', 'lan_acl', _('局域网设备访问控制 (LAN ACL)'));
		var oDef = acl.option(form.ListValue, 'default_policy', _('未匹配设备的默认策略'));
		oDef.value('default', _('跟随主分流模式（默认）'));
		oDef.value('whitelist-only', _('仅下方列表中的设备允许代理（其余设备全部直连）'));
		oDef.default = 'default';

		var devs = m.section(form.GridSection, 'lan_device', _('指定局域网设备规则'));
		devs.addremove = true;
		devs.anonymous = true;

		var o;
		o = devs.option(form.Value, 'remark', _('设备备注'));
		o.placeholder = 'AppleTV / NAS / 手机';

		o = devs.option(form.Value, 'ip', _('局域网 IP / CIDR（可选，优先于 MAC）'));
		o.datatype = 'or(ipaddr,cidr)';
		o.placeholder = '192.168.1.50';

		o = devs.option(form.Value, 'mac', _('MAC 地址（可选）'));
		o.datatype = 'macaddr';
		o.placeholder = 'AA:BB:CC:DD:EE:FF';

		o = devs.option(form.ListValue, 'policy', _('独立分流策略'));
		o.value('direct', _('白名单设备：永远直连（不走代理）'));
		o.value('global', _('黑名单设备：强制全局上网'));
		o.value('bypass-cn', _('绕过大陆'));
		o.value('proxy-foreign', _('仅代理外网 (GFWList)'));
		o.default = 'direct';

		return m.render().then(function(mapEl) {
			mapEl.classList.add('sr-page');

			var topHeader = E('div', { 'class': 'sr-header' }, [
				E('div', {}, [
					E('h2', { 'class': 'sr-header-title' }, [
						E('span', { 'class': 'sr-header-title-mono' }, 'NAIVE UOT'),
						E('span', { 'class': 'sr-badge sr-badge-blue' }, 'ROUTING')
					]),
					E('div', { 'class': 'sr-header-sub' },
						_('优先级链：① 代理节点防环路与局域网段 → ② 局域网设备 ACL → ③ 屏蔽/广告黑名单 → ④ 直连白名单 → ⑤ 代理黑名单 → ⑥ 主分流模式。'))
				])
			]);

			var oldH2 = mapEl.querySelector(':scope > h2');
			var oldDescr = mapEl.querySelector(':scope > .cbi-map-descr');
			if (oldH2) oldH2.parentNode.replaceChild(topHeader, oldH2);
			else mapEl.insertBefore(topHeader, mapEl.firstChild);
			if (oldDescr) oldDescr.parentNode.removeChild(oldDescr);

			var sections = mapEl.querySelectorAll(':scope > .cbi-section');
			var sectionIdxLabels = ['[02]', '[03]', '[04]'];
			for (var si = 0; si < sectionIdxLabels.length && si < sections.length; si++) {
				var secTitle = sections[si].querySelector(':scope > h3, :scope > legend');
				if (secTitle && !secTitle.querySelector('.sr-idx')) {
					secTitle.insertBefore(textNode(' '), secTitle.firstChild);
					secTitle.insertBefore(E('span', { 'class': 'sr-idx' }, sectionIdxLabels[si]), secTitle.firstChild);
				}
			}

			var listCard = E('div', { 'class': 'sr-card' }, [
				E('div', { 'class': 'sr-row sr-row-head' }, [
					E('div', { 'class': 'sr-row-label', 'style': 'flex-wrap:wrap;' }, [
						E('span', { 'class': 'sr-idx' }, '[01]'),
						E('span', {}, _('远程黑白名单状态与独立更新'))
					]),
					E('div', { 'class': 'sr-row-right' }, [
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-ghost sr-btn-sm',
							'click': ui.createHandlerFn(self, refreshRuleMeta)
						}, _('刷新状态')),
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-success sr-btn-sm',
							'click': ui.createHandlerFn(self, function() {
								warnUnsavedUrlChanges();
								return naiveRpc.update('rules', '').then(function(r) {
									if (r && r.ok === false) {
										ui.addNotification(null, E('p', {}, textNode(_('启动批量更新失败：') + (r.error || ''))), 'warning');
										return;
									}
									ui.addNotification(null, E('p', {}, textNode(_('已启动全部已启用白名单/黑名单的批量更新（可在“自动更新”或“日志”页查看进度）。'))), 'info');
								}).catch(function(err) {
									ui.addNotification(null, E('p', {}, textNode(_('启动批量更新失败：') + naiveRpc.errorMessage(err))), 'error');
								});
							})
						}, _('一键更新全部黑白名单'))
					])
				]),
				E('div', { 'class': 'sr-card-pad', 'style': 'border-bottom:1px solid var(--sr-hairline);' }, [
					rulesSummaryHost
				]),
				tableHost
			]);

			var customCard = E('div', { 'class': 'sr-card sr-card-pad' }, [
				E('div', { 'class': 'sr-row-label', 'style': 'margin-bottom:10px;' }, [
					E('span', { 'class': 'sr-idx' }, '[05]'),
					E('span', {}, _('本地手动白名单 / 黑名单')),
					E('span', { 'class': 'sr-badge sr-badge-green' }, _('保存后热重载，不断网'))
				]),
				E('div', { 'class': 'sr-field-head' }, [
					E('span', { 'class': 'sr-badge sr-badge-green' }, _('直连')),
					E('span', {}, _('本地直连白名单（强制直连域名 / IP）'))
				]),
				taDirect,
				E('div', { 'class': 'sr-field-head' }, [
					E('span', { 'class': 'sr-badge sr-badge-blue' }, _('代理')),
					E('span', {}, _('本地代理黑名单（强制代理域名 / IP）'))
				]),
				taProxy,
				E('div', { 'class': 'sr-field-head' }, [
					E('span', { 'class': 'sr-badge sr-badge-red' }, _('屏蔽')),
					E('span', {}, _('本地屏蔽黑名单（拦截域名 / IP）'))
				]),
				taBlock,
				E('div', { 'class': 'sr-btn-row' }, [
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-primary',
						'click': ui.createHandlerFn(self, function() {
							return naiveRpc.saveCustomRules(taDirect.value, taProxy.value, taBlock.value).then(function(r) {
								if (r && r.ok) {
									ui.addNotification(null, E('p', {}, textNode(_('本地黑白名单已保存并热重载生效！'))), 'info');
								} else {
									ui.addNotification(null, E('p', {}, textNode(_('保存本地黑白名单失败：') + ((r && r.error) || ''))), 'warning');
								}
							}).catch(function(err) {
								ui.addNotification(null, E('p', {}, textNode(_('保存本地黑白名单失败：') + naiveRpc.errorMessage(err))), 'error');
							});
						})
					}, _('保存本地黑白名单并热重载'))
				])
			]);

			mapEl.insertBefore(listCard, sections[0] || null);
			mapEl.appendChild(customCard);
			return mapEl;
		});
	}
});
