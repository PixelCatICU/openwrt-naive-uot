'use strict';
'require view';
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
		return naiveRpc.logs('router').catch(function() {
			return { log: '' };
		});
	},

	render: function(initial) {
		var self = this;
		naiveRpc.ensureStyles();

		var currentSrc = 'router';
		var tabBtns = {};
		var pollFn;
		var pre = E('pre', {
			'class': 'sr-log-box sr-log-tall'
		});
		pre.textContent = (initial && initial.log) || _('暂无日志');
		var lastLogText = pre.textContent;

		var updateTabStyles = function() {
			Object.keys(tabBtns).forEach(function(k) {
				var active = (k === currentSrc);
				tabBtns[k].className = 'sr-seg-btn' + (active ? ' is-active' : '');
				tabBtns[k].setAttribute('aria-selected', active ? 'true' : 'false');
			});
		};

		var everConnected = false;
		var fetchLog = function(forceScroll) {
			if (pre.isConnected) {
				everConnected = true;
			} else if (everConnected) {
				poll.remove(pollFn);
				return;
			} else {
				return;
			}
			var reqSrc = currentSrc;
			return naiveRpc.logs(reqSrc).then(function(res) {
				if (!pre.isConnected || reqSrc !== currentSrc) return;
				if (res && typeof res.log === 'string') {
					var next = res.log || _('暂无日志');
					if (next !== lastLogText) {
						var nearBottom = forceScroll || (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 40;
						lastLogText = next;
						pre.textContent = next;
						if (nearBottom) {
							pre.scrollTop = pre.scrollHeight;
						}
					} else if (forceScroll) {
						pre.scrollTop = pre.scrollHeight;
					}
				}
			}).catch(function(err) {
				if (!pre.isConnected || reqSrc !== currentSrc) return;
				if (forceScroll) {
					var msg = _('加载日志失败：') + naiveRpc.errorMessage(err);
					lastLogText = msg;
					pre.textContent = msg;
				}
			});
		};

		pollFn = function() {
			return fetchLog(false);
		};
		poll.add(pollFn, 3);

		var mkTab = function(src, label) {
			var active = (src === currentSrc);
			var btn = E('button', {
				'type': 'button',
				'role': 'tab',
				'class': 'sr-seg-btn' + (active ? ' is-active' : ''),
				'aria-selected': active ? 'true' : 'false',
				'click': function() {
					if (currentSrc === src) {
						fetchLog(true);
						return;
					}
					currentSrc = src;
					lastLogText = null;
					pre.textContent = _('加载中...');
					updateTabStyles();
					fetchLog(true);
				}
			}, label);
			tabBtns[src] = btn;
			return btn;
		};

		return E('div', { 'class': 'cbi-map sr-page' }, [
			E('div', { 'class': 'sr-header' }, [
				E('div', {}, [
					E('h2', { 'class': 'sr-header-title' }, [
						E('span', { 'class': 'sr-header-title-mono' }, 'NAIVE UOT'),
						E('span', { 'class': 'sr-badge sr-badge-blue' }, 'LOGS')
					]),
					E('div', { 'class': 'sr-header-sub' }, _('查看 Rust 路由、Naive 内核与自动更新实时输出'))
				]),
				E('span', { 'class': 'sr-badge sr-badge-green' }, [
					E('span', { 'class': 'sr-dot sr-dot-sm is-green' }),
					textNode('LIVE · 3s')
				])
			]),
			E('div', { 'class': 'sr-section-bar' }, [
				E('span', { 'class': 'sr-section-title' }, [
					E('span', { 'class': 'sr-idx' }, '[01]'),
					E('span', {}, _('实时运行日志与诊断'))
				])
			]),
			E('div', { 'class': 'sr-card' }, [
				E('div', { 'class': 'sr-row sr-row-head' }, [
					E('div', { 'class': 'sr-seg', 'role': 'tablist' }, [
						mkTab('router', _('Rust 路由与系统日志')),
						mkTab('naive', _('Naive 内核日志')),
						mkTab('update', _('自动更新日志'))
					]),
					E('div', { 'class': 'sr-row-right' }, [
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-danger sr-btn-sm',
							'click': ui.createHandlerFn(self, function() {
								return naiveRpc.clearLogs().then(function(r) {
									if (r && r.ok === false) {
										ui.addNotification(null, E('p', {}, textNode(_('清空日志失败：') + (r.error || ''))), 'warning');
										return;
									}
									ui.addNotification(null, E('p', {}, textNode(_('日志文件已清空。'))), 'info');
									lastLogText = null;
									return fetchLog(true);
								}).catch(function(err) {
									ui.addNotification(null, E('p', {}, textNode(_('清空日志失败：') + naiveRpc.errorMessage(err))), 'error');
								});
							})
						}, _('清空日志'))
					])
				]),
				E('div', { 'class': 'sr-card-pad' }, [pre])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
