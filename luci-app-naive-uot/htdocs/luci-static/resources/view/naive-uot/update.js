'use strict';
'require view';
'require form';
'require uci';
'require poll';
'require ui';
'require naive-uot.rpc as naiveRpc';

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('naive-uot'),
			naiveRpc.status().catch(function() { return {}; }),
			naiveRpc.logs('update').catch(function() { return { log: '' }; })
		]);
	},

	render: function(results) {
		var self = this;
		var st = results[1] || {};
		var initLog = (results[2] && results[2].log) || '';

		var vNaiveEl = E('div', { 'class': 'td left' }, st.naive_version || _('未安装'));
		var vRouterEl = E('div', { 'class': 'td left' }, st.router_version || _('未安装'));
		var vPkgEl = E('div', { 'class': 'td left' }, _('点击“检查最新版本”获取远端版本'));

		var verBox = E('div', { 'class': 'table' }, [
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left', 'style': 'width:28%' }, _('klzgrad/naiveproxy 内核')),
				vNaiveEl
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('Rust naive-router 路由核心')),
				vRouterEl
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('OpenWrt 系统架构 / 插件本体')),
				vPkgEl
			])
		]);

		var logPre = E('pre', {
			'style': 'max-height:260px;overflow:auto;background:#111;color:#d6f5d6;padding:10px;border-radius:6px;font-size:12px;'
		}, initLog || _('暂无更新日志'));

		var lastLogText = initLog;
		var fetchUpdateLog = function() {
			if (!logPre.isConnected) {
				poll.remove(fetchUpdateLog);
				return;
			}
			return naiveRpc.logs('update').then(function(res) {
				if (res && typeof res.log === 'string') {
					var next = res.log || _('暂无更新日志');
					if (next !== lastLogText) {
						var nearBottom = (logPre.scrollHeight - logPre.scrollTop - logPre.clientHeight) < 40;
						lastLogText = next;
						logPre.textContent = next;
						if (nearBottom) {
							logPre.scrollTop = logPre.scrollHeight;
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
			var triggerUpdate = function(target, okMsg) {
				return naiveRpc.update(target, '').then(function(r) {
					if (r && r.ok === false) {
						ui.addNotification(null, E('p', _('启动更新失败：') + (r.error || '')), 'warning');
						return;
					}
					ui.addNotification(null, E('p', okMsg), 'info');
					setTimeout(fetchUpdateLog, 500);
				}).catch(function(err) {
					ui.addNotification(null, E('p', _('启动更新失败：') + naiveRpc.errorMessage(err)), 'error');
				});
			};

			var actionPanel = E('div', { 'class': 'cbi-section', 'style': 'padding:14px;margin-bottom:14px;' }, [
				E('h3', {}, _('当前版本与手动立即更新')),
				verBox,
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:10px;margin-top:12px;' }, [
					E('button', {
						'class': 'btn cbi-button-neutral',
						'click': ui.createHandlerFn(self, function() {
							ui.addNotification(null, E('p', _('正在检查 GitHub 最新版本...')), 'info');
							return naiveRpc.update('check', '').then(function(v) {
								if (!v || v.ok === false) {
									ui.addNotification(null, E('p', _('版本检查失败：') + ((v && v.error) || '')), 'warning');
									return;
								}
								vNaiveEl.textContent = (v.naive_local || '-') + '  →  ' + _('最新: ') + (v.naive_latest || 'unknown');
								vRouterEl.textContent = v.router_local || '-';
								vPkgEl.textContent = _('架构: ') + (v.arch || '-') + '  |  v' + (v.pkg_local || '1.0.1') + '  →  ' + _('最新: ') + (v.pkg_latest || 'unknown');
							}).catch(function(err) {
								ui.addNotification(null, E('p', _('版本检查失败：') + naiveRpc.errorMessage(err)), 'error');
							});
						})
					}, _('检查最新版本')),
					E('button', {
						'class': 'btn cbi-button-positive',
						'click': ui.createHandlerFn(self, function() {
							return triggerUpdate('naive', _('已开始下载并校验 klzgrad/naiveproxy 最新内核，请关注下方实时日志。'));
						})
					}, _('一键安装 / 更新 naive 内核')),
					E('button', {
						'class': 'btn cbi-button-action',
						'click': ui.createHandlerFn(self, function() {
							return triggerUpdate('rules', _('已开始更新全部白/黑名单规则集，完成后将热重载不断网。'));
						})
					}, _('一键更新全部黑白名单')),
					E('button', {
						'class': 'btn cbi-button-action',
						'click': ui.createHandlerFn(self, function() {
							return triggerUpdate('pkg', _('已开始从 GitHub Releases 检查并升级插件本体...'));
						})
					}, _('在线升级插件本体 (.ipk / .apk)'))
				])
			]);

			var logSection = E('div', { 'class': 'cbi-section', 'style': 'padding:14px;margin-top:14px;' }, [
				E('h3', {}, _('实时更新进度日志')),
				logPre
			]);

			mapEl.insertBefore(actionPanel, mapEl.children[2] || null);
			mapEl.appendChild(logSection);
			return mapEl;
		});
	}
});
