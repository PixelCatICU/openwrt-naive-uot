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

	modeLabels: {
		'bypass-cn': _('绕过大陆 (Bypass CN)'),
		'proxy-foreign': _('仅代理外网 (GFWList)'),
		'global': _('全局上网 (Global)'),
		'bypass-cn-ip': _('仅绕过大陆 IP'),
		'custom': _('纯自定义规则'),
		'direct': _('仅本地代理口 (直连)')
	}
});
