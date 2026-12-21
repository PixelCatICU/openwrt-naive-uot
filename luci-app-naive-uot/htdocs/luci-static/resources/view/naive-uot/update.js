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
			naiveRpc.status(),
			naiveRpc.logs('update')
		]);
	},

	render: function(results) {
		var st = results[1] || {};
		var initLog = (results[2] && results[2].log) || '';

		var verBox = E('div', { 'class': 'table' }, [
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left', 'style': 'width:28%' }, _('klzgrad/naiveproxy 内核')),
				E('div', { 'class': 'td left', 'id': 'v-naive' }, st.naive_version || _('未安装'))
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('Rust naive-router 路由核心')),
				E('div', { 'class': 'td left', 'id': 'v-router' }, st.router_version || _('未安装'))
			]),
			E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td left' }, _('OpenWrt 系统架构 / 插件本体')),
				E('div', { 'class': 'td left', 'id': 'v-pkg' }, _('点击“检查最新版本”获取远端版本'))
			])
		]);

		var logPre = E('pre', {
			'style': 'max-height:260px;overflow:auto;background:#111;color:#d6f5d6;padding:10px;border-radius:6px;font-size:12px;'
		}, initLog || _('暂无更新日志'));

		poll.add(function() {
			return naiveRpc.logs('update').then(function(res) {
				if (res && typeof res.log === 'string') {
					logPre.textContent = res.log || _('暂无更新日志');
				}
			});
		}, 3);

		var m = new form.Map('naive-uot', _('自动更新与定时任务'),
			_('支持一键或按 Cron 计划自动更新 klzgrad/naiveproxy 内核（含 Flash 空间保护与失败自动回滚）、全部白/黑名单规则集，以及插件本体（自动适配 opkg .ipk 与 OpenWrt 25.x apk）。'));

		var s = m.section(form.NamedSection, 'update', 'update', _('更新源与定时计划'));

		var o;
		o = s.option(form.Value, 'github_repo', _('插件自更新 GitHub 仓库'));
		o.default = 'PixelCatICU/openwrt-naive-uot';

		o = s.option(form.Value, 'github_proxy', _('GitHub 镜像加速前缀（可选）'));
		o.placeholder = 'https://gh-proxy.com/';
		o.description = _('直连 GitHub 缓慢且本地代理未启动时，可填写镜像加速前缀。');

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

		return m.render().then(function(mapEl) {
			var actionPanel = E('div', { 'class': 'cbi-section', 'style': 'padding:14px;margin-bottom:14px;' }, [
				E('h3', {}, _('当前版本与手动立即更新')),
				verBox,
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:10px;margin-top:12px;' }, [
					E('button', {
						'class': 'btn cbi-button-neutral',
						'click': function() {
							ui.addNotification(null, E('p', _('正在检查 GitHub 最新版本...')), 'info');
							return naiveRpc.update('check', '').then(function(v) {
								if (!v) return;
								var elN = document.getElementById('v-naive');
								var elP = document.getElementById('v-pkg');
								if (elN) elN.textContent = (v.naive_local || '-') + '  →  ' + _('最新: ') + (v.naive_latest || 'unknown');
								if (elP) elP.textContent = _('架构: ') + (v.arch || '-') + '  |  v' + (v.pkg_local || '1.0.0') + '  →  ' + _('最新: ') + (v.pkg_latest || 'unknown');
							});
						}
					}, _('检查最新版本')),
					E('button', {
						'class': 'btn cbi-button-positive',
						'click': function() {
							return naiveRpc.update('naive', '').then(function() {
								ui.addNotification(null, E('p', _('已开始下载并校验 klzgrad/naiveproxy 最新内核，请关注下方实时日志。')), 'info');
							});
						}
					}, _('一键安装 / 更新 naive 内核')),
					E('button', {
						'class': 'btn cbi-button-action',
						'click': function() {
							return naiveRpc.update('rules', '').then(function() {
								ui.addNotification(null, E('p', _('已开始更新全部白/黑名单规则集，完成后将热重载不断网。')), 'info');
							});
						}
					}, _('一键更新全部黑白名单')),
					E('button', {
						'class': 'btn cbi-button-action',
						'click': function() {
							return naiveRpc.update('pkg', '').then(function() {
								ui.addNotification(null, E('p', _('已开始从 GitHub Releases 检查并升级插件本体...')), 'info');
							});
						}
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
