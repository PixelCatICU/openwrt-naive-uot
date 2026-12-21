'use strict';
'require view';
'require poll';
'require ui';
'require naive-uot.rpc as naiveRpc';

return view.extend({
	load: function() {
		return naiveRpc.logs('router').catch(function() {
			return { log: '' };
		});
	},

	render: function(initial) {
		var self = this;
		var currentSrc = 'router';
		var tabBtns = {};
		var pollFn;
		var pre = E('pre', {
			'style': 'min-height:360px;max-height:600px;overflow:auto;background:#111;color:#e6e6e6;padding:12px;border-radius:6px;font-size:12px;line-height:1.45;'
		}, (initial && initial.log) || _('暂无日志'));

		var updateTabStyles = function() {
			Object.keys(tabBtns).forEach(function(k) {
				var active = (k === currentSrc);
				tabBtns[k].className = 'btn ' + (active ? 'cbi-button-action' : 'cbi-button-neutral');
				tabBtns[k].style.fontWeight = active ? '700' : '';
			});
		};

		var fetchLog = function(forceScroll) {
			if (!pre.isConnected) {
				poll.remove(pollFn);
				return;
			}
			var reqSrc = currentSrc;
			return naiveRpc.logs(reqSrc).then(function(res) {
				if (reqSrc !== currentSrc) return;
				if (res && typeof res.log === 'string') {
					var nearBottom = forceScroll || (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 40;
					pre.textContent = res.log || _('暂无日志');
					if (nearBottom) {
						pre.scrollTop = pre.scrollHeight;
					}
				}
			}).catch(function() {});
		};

		pollFn = function() {
			return fetchLog(false);
		};
		poll.add(pollFn, 3);

		var mkTab = function(src, label) {
			var btn = E('button', {
				'class': 'btn ' + (src === currentSrc ? 'cbi-button-action' : 'cbi-button-neutral'),
				'style': src === currentSrc ? 'font-weight:700;' : '',
				'click': function() {
					currentSrc = src;
					updateTabStyles();
					fetchLog(true);
				}
			}, label);
			tabBtns[src] = btn;
			return btn;
		};

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('实时运行日志与诊断')),
			E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;' }, [
				mkTab('router', _('Rust 路由与系统日志')),
				mkTab('naive', _('Naive 内核日志')),
				mkTab('update', _('自动更新日志')),
				E('button', {
					'class': 'btn cbi-button-negative',
					'click': ui.createHandlerFn(self, function() {
						return naiveRpc.clearLogs().then(function(r) {
							if (r && r.ok === false) {
								ui.addNotification(null, E('p', _('清空日志失败：') + (r.error || '')), 'warning');
								return;
							}
							ui.addNotification(null, E('p', _('日志文件已清空。')), 'info');
							return fetchLog(true);
						}).catch(function(err) {
							ui.addNotification(null, E('p', _('清空日志失败：') + naiveRpc.errorMessage(err)), 'error');
						});
					})
				}, _('清空日志'))
			]),
			pre
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
