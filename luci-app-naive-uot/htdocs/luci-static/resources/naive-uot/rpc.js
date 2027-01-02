'use strict';
'require baseclass';
'require rpc';

return baseclass.extend({
	status: rpc.declare({
		object: 'luci.naive-uot',
		method: 'status'
	}),

	toggle: rpc.declare({
		object: 'luci.naive-uot',
		method: 'toggle',
		params: ['enabled']
	}),

	setMode: rpc.declare({
		object: 'luci.naive-uot',
		method: 'set_mode',
		params: ['routing_mode']
	}),

	action: rpc.declare({
		object: 'luci.naive-uot',
		method: 'action',
		params: ['cmd']
	}),

	probe: rpc.declare({
		object: 'luci.naive-uot',
		method: 'probe'
	}),

	testNode: rpc.declare({
		object: 'luci.naive-uot',
		method: 'test_node',
		params: ['section']
	}),

	importNodes: rpc.declare({
		object: 'luci.naive-uot',
		method: 'import_nodes',
		params: ['text']
	}),

	getCustomRules: rpc.declare({
		object: 'luci.naive-uot',
		method: 'get_custom_rules'
	}),

	saveCustomRules: rpc.declare({
		object: 'luci.naive-uot',
		method: 'save_custom_rules',
		params: ['direct', 'proxy', 'block']
	}),

	update: rpc.declare({
		object: 'luci.naive-uot',
		method: 'update',
		params: ['target', 'name']
	}),

	logs: rpc.declare({
		object: 'luci.naive-uot',
		method: 'logs',
		params: ['source']
	}),

	clearLogs: rpc.declare({
		object: 'luci.naive-uot',
		method: 'clear_logs'
	}),

	backupExport: rpc.declare({
		object: 'luci.naive-uot',
		method: 'backup_export'
	}),

	backupImport: rpc.declare({
		object: 'luci.naive-uot',
		method: 'backup_import',
		params: ['data']
	}),

	ensureStyles: function() {
		if (typeof document === 'undefined' || !document.head) return;
		var id = 'naive-uot-shadowrocket-css';
		if (document.getElementById(id)) return;
		var href = '/luci-static/resources/view/naive-uot/shadowrocket.css';
		if (typeof L !== 'undefined' && typeof L.resource === 'function') {
			href = L.resource('view/naive-uot/shadowrocket.css');
		}
		var link = document.createElement('link');
		link.id = id;
		link.rel = 'stylesheet';
		link.type = 'text/css';
		link.href = href;
		document.head.appendChild(link);
	},

	latencyClass: function(ok, ms) {
		if (!ok) return 'sr-badge-red';
		var n = Number(ms);
		if (!isFinite(n) || n < 0) return 'sr-badge-red';
		if (n < 150) return 'sr-badge-green';
		if (n < 350) return 'sr-badge-amber';
		return 'sr-badge-red';
	},

	latencyButtonClass: function(ok, ms) {
		if (!ok) return 'sr-lat-red';
		var n = Number(ms);
		if (!isFinite(n) || n < 0) return 'sr-lat-red';
		if (n < 150) return 'sr-lat-green';
		if (n < 350) return 'sr-lat-amber';
		return 'sr-lat-red';
	},

	runBounded: function(items, limit, worker, shouldContinue) {
		var list = Array.isArray(items) ? items.slice() : [];
		var maxConc = Math.max(1, Math.min(Number(limit) || 2, list.length || 1));
		var nextIdx = 0;

		var runWorker = function() {
			if (typeof shouldContinue === 'function' && !shouldContinue()) {
				return Promise.resolve();
			}
			if (nextIdx >= list.length) {
				return Promise.resolve();
			}
			var current = list[nextIdx++];
			return Promise.resolve().then(function() {
				return worker(current);
			}).catch(function() {
				// Errors are handled per-item by worker; keep draining queue safely.
			}).then(runWorker);
		};

		var workers = [];
		for (var i = 0; i < maxConc; i++) {
			workers.push(runWorker());
		}
		return Promise.all(workers);
	},

	formatBytes: function(bytes) {
		var n = Math.max(0, Number(bytes) || 0);
		var units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
		var i = 0;
		while (n >= 1024 && i < units.length - 1) {
			n /= 1024;
			i++;
		}
		return (i === 0 ? n.toFixed(0) : n.toFixed(2)) + ' ' + units[i];
	},

	formatSpeedParts: function(bytesPerSec) {
		var n = Math.max(0, Number(bytesPerSec) || 0);
		if (n < 1024 * 1024) {
			var kb = n / 1024;
			return {
				value: kb < 100 ? kb.toFixed(2) : kb.toFixed(1),
				unit: 'KB/s'
			};
		}
		if (n < 1024 * 1024 * 1024) {
			var mb = n / (1024 * 1024);
			return {
				value: mb < 100 ? mb.toFixed(2) : mb.toFixed(1),
				unit: 'MB/s'
			};
		}
		return {
			value: (n / (1024 * 1024 * 1024)).toFixed(2),
			unit: 'GB/s'
		};
	},

	formatDuration: function(secs) {
		var s = Math.max(0, Math.floor(Number(secs) || 0));
		var d = Math.floor(s / 86400);
		var h = Math.floor((s % 86400) / 3600);
		var m = Math.floor((s % 3600) / 60);
		var r = s % 60;
		var parts = [];
		if (d > 0) parts.push(d + 'd');
		if (h > 0 || parts.length) parts.push(h + 'h');
		if (m > 0 || parts.length) parts.push(m + 'm');
		parts.push(r + 's');
		return parts.join(' ');
	},

	errorMessage: function(err) {
		if (!err) return _('未知错误');
		if (typeof err === 'string') return err;
		return err.message || String(err);
	},

	textNode: function(str) {
		return document.createTextNode(str == null ? '' : String(str));
	},

	modeOrder: [
		'bypass-cn',
		'proxy-foreign',
		'global',
		'bypass-cn-ip',
		'custom',
		'direct'
	],

	modeShortLabels: {
		'bypass-cn': _('绕过大陆'),
		'proxy-foreign': _('仅代理外网'),
		'global': _('全局上网'),
		'bypass-cn-ip': _('绕过大陆 IP'),
		'custom': _('自定义规则'),
		'direct': _('直连模式')
	},

	modeLabels: {
		'bypass-cn': _('绕过大陆 (Bypass CN)'),
		'proxy-foreign': _('仅代理外网 (GFWList)'),
		'global': _('全局上网 (Global)'),
		'bypass-cn-ip': _('仅绕过大陆 IP'),
		'custom': _('纯自定义规则'),
		'direct': _('仅本地代理口 (直连)')
	}
});
