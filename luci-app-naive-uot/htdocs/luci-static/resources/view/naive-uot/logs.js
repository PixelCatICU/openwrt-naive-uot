'use strict';
'require view';
'require poll';
'require ui';
'require naive-uot.rpc as naiveRpc';

return view.extend({
	load: function() {
		return naiveRpc.logs('router');
	},

	render: function(initial) {
		var currentSrc = 'router';
		var pre = E('pre', {
			'style': 'min-height:360px;max-height:600px;overflow:auto;background:#111;color:#e6e6e6;padding:12px;border-radius:6px;font-size:12px;line-height:1.45;'
		}, (initial && initial.log) || _('暂无日志'));

		var fetchLog = function() {
			return naiveRpc.logs(currentSrc).then(function(res) {
				if (res && typeof res.log === 'string') {
					pre.textContent = res.log || _('暂无日志');
					pre.scrollTop = pre.scrollHeight;
				}
			});
		};

		poll.add(fetchLog, 3);

		var mkTab = function(src, label) {
			return E('button', {
				'class': 'btn cbi-button-neutral',
				'click': function() {
					currentSrc = src;
					fetchLog();
				}
			}, label);
		};

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('实时运行日志与诊断')),
			E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;' }, [
				mkTab('router', _('Rust 路由与系统日志')),
				mkTab('naive', _('Naive 内核日志')),
				mkTab('update', _('自动更新日志')),
				E('button', {
					'class': 'btn cbi-button-negative',
					'click': function() {
						return naiveRpc.logs('clear').then(function() {
							ui.addNotification(null, E('p', _('日志文件已清空。')), 'info');
							fetchLog();
						});
					}
				}, _('清空日志'))
			]),
			pre
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
