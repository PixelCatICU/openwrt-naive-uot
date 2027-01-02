'use strict';
'require view';
'require dom';
'require form';
'require uci';
'require poll';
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
			naiveRpc.logs('update').catch(function() { return { log: '' }; })
		]);
	},

	render: function(results) {
		var self = this;
		naiveRpc.ensureStyles();

		var st = results[1] || {};
		var initLog = (results[2] && results[2].log) || '';
		var lastNaiveVer = st.naive_version || '';
		var lastRouterVer = st.router_version || '';
		var triggerTimer = null;

		var isValidVersion = function(ver) {
			return !!(ver && ver !== 'not installed' && ver !== 'invalid binary');
		};

		var vNaiveBadge = E('span', {
			'class': 'sr-badge ' + (st.naive_exists ? 'sr-badge-green' : 'sr-badge-red')
		}, textNode(st.naive_version || _('未安装')));
		var vRouterBadge = E('span', {
			'class': 'sr-badge ' + (isValidVersion(st.router_version) ? 'sr-badge-blue' : 'sr-badge-red')
		}, textNode(st.router_version || _('未安装')));
		var vPkgBadge = E('span', {
			'class': 'sr-badge sr-badge-neutral'
		}, _('v1.2.8 · 点击“检查最新版本”获取远端版本'));
		var verStripHost = E('div', { 'class': 'sr-inset-strip' });
		var lastNaiveOk = !!st.naive_exists;
		var lastRouterOk = isValidVersion(st.router_version);
		var lastPkgText = 'v1.2.8';

		var renderVerStrip = function() {
			verStripHost.className = 'sr-inset-strip' + ((lastNaiveOk && lastRouterOk) ? ' is-connected' : ' is-amber');
			dom.content(verStripHost, [
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-dot sr-dot-sm ' + (lastNaiveOk ? 'is-green' : 'is-red') }),
					E('span', { 'class': 'sr-inset-k' }, 'NAIVE'),
					E('span', { 'class': 'sr-inset-v' }, textNode(lastNaiveVer || _('未安装')))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-dot sr-dot-sm ' + (lastRouterOk ? 'is-green' : 'is-red') }),
					E('span', { 'class': 'sr-inset-k' }, 'ROUTER'),
					E('span', { 'class': 'sr-inset-v' }, textNode(lastRouterVer || _('未安装')))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-dot sr-dot-sm is-green' }),
					E('span', { 'class': 'sr-inset-k' }, 'PKG'),
					E('span', { 'class': 'sr-inset-v' }, textNode(lastPkgText))
				])
			]);
		};
		renderVerStrip();

		var logPre = E('pre', {
			'class': 'sr-log-box'
		});
		logPre.textContent = initLog || _('暂无更新日志');

		var lastLogText = logPre.textContent;
		var everConnected = false;
		var fetchUpdateLog = function() {
			if (logPre.isConnected) {
				everConnected = true;
			} else if (everConnected) {
				if (triggerTimer) {
					window.clearTimeout(triggerTimer);
					triggerTimer = null;
				}
				poll.remove(fetchUpdateLog);
				return;
			} else {
				return;
			}
			return naiveRpc.logs('update').then(function(res) {
				if (!logPre.isConnected) return;
				if (res && typeof res.log === 'string') {
					var next = res.log || _('暂无更新日志');
					if (next !== lastLogText) {
						var nearBottom = (logPre.scrollHeight - logPre.scrollTop - logPre.clientHeight) < 40;
						lastLogText = next;
						logPre.textContent = next;
						if (nearBottom) {
							logPre.scrollTop = logPre.scrollHeight;
						}
						if (/SUCCESS:/i.test(next)) {
							naiveRpc.status().then(function(newSt) {
								if (!logPre.isConnected || !newSt) return;
								if ((newSt.naive_version || '') !== lastNaiveVer) {
									lastNaiveVer = newSt.naive_version || '';
									lastNaiveOk = !!newSt.naive_exists;
									vNaiveBadge.className = 'sr-badge ' + (newSt.naive_exists ? 'sr-badge-green' : 'sr-badge-red');
									vNaiveBadge.textContent = newSt.naive_version || _('未安装');
									renderVerStrip();
								}
								if ((newSt.router_version || '') !== lastRouterVer) {
									lastRouterVer = newSt.router_version || '';
									lastRouterOk = isValidVersion(newSt.router_version);
									vRouterBadge.className = 'sr-badge ' + (lastRouterOk ? 'sr-badge-blue' : 'sr-badge-red');
									vRouterBadge.textContent = newSt.router_version || _('未安装');
									renderVerStrip();
								}
							}).catch(function() {});
						}
					}
				}
			}).catch(function() {});
		};

		poll.add(fetchUpdateLog, 3);

		var m = new form.Map('naive-uot', _('自动更新与定时任务'),
			_('支持一键或按 Cron 计划自动更新 klzgrad/naiveproxy 内核（含 Flash 空间保护与失败自动回滚）、全部白/黑名单规则集，以及插件本体（自动适配 opkg .ipk 与 OpenWrt 25.x apk）。'));

		var s = m.section(form.NamedSection, 'update', 'update', _('更新源与定时计划'));

		var o;
		o = s.option(form.Value, 'github_repo', _('插件自更新 GitHub 仓库'));
		o.default = 'PixelCatICU/openwrt-naive-uot';
		o.validate = function(section_id, value) {
			if (!value || !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(value.trim())) {
				return _('请输入合法的 owner/repo 格式，例如 PixelCatICU/openwrt-naive-uot');
			}
			return true;
		};

		o = s.option(form.Value, 'github_proxy', _('GitHub 镜像加速前缀（可选）'));
		o.placeholder = 'https://gh-proxy.com/';
		o.description = _('直连 GitHub 缓慢且本地代理未启动时，可填写镜像加速前缀。');
		o.validate = function(section_id, value) {
			if (!value || !value.trim()) return true;
			if (!/^https?:\/\/\S+$/.test(value.trim())) {
				return _('镜像前缀必须以 http:// 或 https:// 开头');
			}
			return true;
		};

		o = s.option(form.Flag, 'use_local_proxy', _('优先经本地已运行的代理通道下载更新'));
		o.default = '1';

		o = s.option(form.Flag, 'auto_update_rules', _('定时自动更新白名单 / 黑名单规则集'));
		o.default = '1';

		o = s.option(form.Flag, 'auto_update_naive', _('定时自动更新 naive 内核'));
		o.default = '0';

		o = s.option(form.Flag, 'auto_update_pkg', _('定时自动检查升级插件本体 (.ipk / .apk)'));
		o.default = '0';

		o = s.option(form.Value, 'cron_schedule', _('Cron 定时表达式'));
		o.default = '0 4 * * *';
		o.description = _('例如 "0 4 * * *" 表示每天凌晨 4:00；"0 4 * * 1" 表示每周一凌晨 4:00。');
		o.validate = function(section_id, value) {
			if (/[\r\n]/.test(value || '')) {
				return _('Cron 表达式不能包含换行符');
			}
			var parts = (value || '').trim().split(/\s+/);
			if (parts.length !== 5) {
				return _('Cron 表达式必须包含 5 个字段（分 时 日 月 周）');
			}
			for (var i = 0; i < 5; i++) {
				if (!/^[0-9*,\/-]+$/.test(parts[i])) {
					return _('Cron 字段包含非法字符：') + parts[i];
				}
			}
			return true;
		};

		return m.render().then(function(mapEl) {
			mapEl.classList.add('sr-page');

			var triggerUpdate = function(target, okMsg) {
				return naiveRpc.update(target, '').then(function(r) {
					if (r && r.ok === false) {
						ui.addNotification(null, E('p', {}, textNode(_('启动更新失败：') + (r.error || ''))), 'warning');
						return;
					}
					ui.addNotification(null, E('p', {}, textNode(okMsg)), 'info');
					if (triggerTimer) window.clearTimeout(triggerTimer);
					triggerTimer = window.setTimeout(function() {
						triggerTimer = null;
						fetchUpdateLog();
					}, 500);
				}).catch(function(err) {
					ui.addNotification(null, E('p', {}, textNode(_('启动更新失败：') + naiveRpc.errorMessage(err))), 'error');
				});
			};

			var topHeader = E('div', { 'class': 'sr-header' }, [
				E('div', {}, [
					E('h2', { 'class': 'sr-header-title' }, [
						E('span', { 'class': 'sr-header-title-mono' }, 'NAIVE UOT'),
						E('span', { 'class': 'sr-badge sr-badge-blue' }, 'UPDATE')
					]),
					E('div', { 'class': 'sr-header-sub' },
						_('支持一键或按 Cron 计划自动更新 klzgrad/naiveproxy 内核（含 Flash 空间保护与失败自动回滚）、全部白/黑名单规则集，以及插件本体（自动适配 opkg .ipk 与 OpenWrt 25.x apk）。'))
				])
			]);

			var oldH2 = mapEl.querySelector(':scope > h2');
			var oldDescr = mapEl.querySelector(':scope > .cbi-map-descr');
			if (oldH2) oldH2.parentNode.replaceChild(topHeader, oldH2);
			else mapEl.insertBefore(topHeader, mapEl.firstChild);
			if (oldDescr) oldDescr.parentNode.removeChild(oldDescr);

			var firstSection = mapEl.querySelector(':scope > .cbi-section');
			if (firstSection) {
				var secTitle = firstSection.querySelector(':scope > h3, :scope > legend');
				if (secTitle && !secTitle.querySelector('.sr-idx')) {
					secTitle.insertBefore(textNode(' '), secTitle.firstChild);
					secTitle.insertBefore(E('span', { 'class': 'sr-idx' }, '[02]'), secTitle.firstChild);
				}
			}

			var actionPanel = E('div', { 'class': 'sr-card' }, [
				E('div', { 'class': 'sr-row sr-row-head' }, [
					E('div', { 'class': 'sr-row-label' }, [
						E('span', { 'class': 'sr-idx' }, '[01]'),
						E('span', {}, _('当前版本与手动立即更新'))
					]),
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-ghost sr-btn-sm',
						'click': ui.createHandlerFn(self, function() {
							ui.addNotification(null, E('p', {}, textNode(_('正在检查 GitHub 最新版本...'))), 'info');
							return naiveRpc.update('check', '').then(function(v) {
								if (!v || v.ok === false) {
									ui.addNotification(null, E('p', {}, textNode(_('版本检查失败：') + ((v && v.error) || ''))), 'warning');
									return;
								}
								lastNaiveVer = v.naive_local || '';
								lastRouterVer = v.router_local || '';
								lastNaiveOk = isValidVersion(v.naive_local);
								lastRouterOk = isValidVersion(v.router_local);
								lastPkgText = 'v' + (v.pkg_local || '1.2.8');
								vNaiveBadge.className = 'sr-badge ' + (lastNaiveOk ? 'sr-badge-green' : 'sr-badge-red');
								vNaiveBadge.textContent = (v.naive_local || '-') + '  →  ' + _('最新: ') + (v.naive_latest || 'unknown');
								vRouterBadge.className = 'sr-badge ' + (lastRouterOk ? 'sr-badge-blue' : 'sr-badge-red');
								vRouterBadge.textContent = v.router_local || '-';
								vPkgBadge.className = 'sr-badge sr-badge-blue';
								vPkgBadge.textContent = _('架构: ') + (v.arch || '-') + '  |  v' + (v.pkg_local || '1.2.8') + '  →  ' + _('最新: ') + (v.pkg_latest || 'unknown');
								renderVerStrip();
							}).catch(function(err) {
								ui.addNotification(null, E('p', {}, textNode(_('版本检查失败：') + naiveRpc.errorMessage(err))), 'error');
							});
						})
					}, _('检查最新版本'))
				]),
				E('div', { 'class': 'sr-card-pad', 'style': 'border-bottom:1px solid var(--sr-hairline);' }, [
					verStripHost
				]),
				E('div', { 'class': 'sr-row' }, [
					E('div', { 'class': 'sr-row-label' }, _('klzgrad/naiveproxy 内核')),
					vNaiveBadge
				]),
				E('div', { 'class': 'sr-row' }, [
					E('div', { 'class': 'sr-row-label' }, _('Rust naive-router 路由核心')),
					vRouterBadge
				]),
				E('div', { 'class': 'sr-row' }, [
					E('div', { 'class': 'sr-row-label' }, _('OpenWrt 系统架构 / 插件本体')),
					vPkgBadge
				]),
				E('div', { 'class': 'sr-row' }, [
					E('div', { 'class': 'sr-btn-row', 'style': 'margin-top:0;' }, [
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-success sr-btn-sm',
							'click': ui.createHandlerFn(self, function() {
								return triggerUpdate('naive', _('已开始下载并校验 klzgrad/naiveproxy 最新内核，请关注下方实时日志。'));
							})
						}, _('一键安装 / 更新 naive 内核')),
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-primary sr-btn-sm',
							'click': ui.createHandlerFn(self, function() {
								return triggerUpdate('rules', _('已开始更新全部白/黑名单规则集，完成后将热重载不断网。'));
							})
						}, _('一键更新全部黑白名单')),
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-ghost sr-btn-sm',
							'click': ui.createHandlerFn(self, function() {
								return triggerUpdate('pkg', _('已开始从 GitHub Releases 检查并升级插件本体...'));
							})
						}, _('在线升级插件本体 (.ipk / .apk)'))
					])
				])
			]);

			var logSection = E('div', { 'class': 'sr-card' }, [
				E('div', { 'class': 'sr-row sr-row-head' }, [
					E('div', { 'class': 'sr-row-label' }, [
						E('span', { 'class': 'sr-idx' }, '[03]'),
						E('span', {}, _('实时更新进度日志'))
					]),
					E('span', { 'class': 'sr-badge sr-badge-green' }, [
						E('span', { 'class': 'sr-dot sr-dot-sm is-green' }),
						textNode('LIVE · 3s')
					])
				]),
				E('div', { 'class': 'sr-card-pad' }, [logPre])
			]);

			mapEl.insertBefore(actionPanel, firstSection || null);
			mapEl.appendChild(logSection);
			return mapEl;
		});
	}
});
