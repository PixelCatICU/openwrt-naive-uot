'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require naive-uot.rpc as naiveRpc';

return view.extend({
	load: function() {
		return uci.load('naive-uot');
	},

	showImportModal: function() {
		var textarea = E('textarea', {
			'style': 'width:100%;min-height:160px;font-family:monospace;',
			'placeholder': 'naive+https://USER:PASS@proxy.example.com:443?padding=1#Naive-UoT\n' +
				'或直接粘贴 PixelCatICU/forwardproxy --export-config 导出的 JSON 片段'
		});

		ui.showModal(_('批量导入节点（URI / JSON）'), [
			E('p', {}, _('支持每行一条 naive+https:// 或 naive+quic:// 链接，也支持直接粘贴 PixelCatICU/forwardproxy 导出的 JSON 配置块。')),
			textarea,
			E('div', { 'class': 'right', 'style': 'margin-top:12px;' }, [
				E('button', {
					'class': 'btn',
					'click': ui.hideModal
				}, _('取消')),
				' ',
				E('button', {
					'class': 'btn cbi-button-positive',
					'click': ui.createHandlerFn(this, function() {
						var text = textarea.value.trim();
						if (!text) {
							ui.addNotification(null, E('p', _('请先粘贴节点链接或 JSON 配置。')), 'warning');
							return;
						}
						return naiveRpc.importNodes(text).then(function(res) {
							ui.hideModal();
							if (res && res.ok && res.imported > 0) {
								ui.addNotification(null, E('p', _('成功导入 ') + res.imported + _(' 个节点！')), 'info');
								window.location.reload();
							} else {
								ui.addNotification(null, E('p', ((res && res.error) || _('未能解析出有效节点，请检查链接或 JSON 格式。'))), 'warning');
							}
						}).catch(function(err) {
							ui.hideModal();
							ui.addNotification(null, E('p', _('导入节点失败：') + naiveRpc.errorMessage(err)), 'error');
						});
					})
				}, _('导入并保存'))
			])
		]);
	},

	render: function() {
		var self = this;
		var m, s, o;
		var activeSec = uci.get('naive-uot', 'main', 'active_node') || '';
		var backupSec = uci.get('naive-uot', 'main', 'backup_node') || '';

		var setBtnLabel = function(btn, text) {
			if (!btn) return;
			if (btn.tagName === 'INPUT') {
				btn.value = text;
			} else {
				btn.textContent = text;
			}
		};

		m = new form.Map('naive-uot', _('节点管理'),
			_('支持手动添加/编辑 NaiveProxy + UoT 节点，或一键导入 PixelCatICU/forwardproxy 导出的链接与 JSON。'));

		s = m.section(form.GridSection, 'node', _('已配置节点列表'));
		s.addremove = true;
		s.anonymous = true;
		s.nodescriptions = true;
		s.modaltitle = function(section_id) {
			return _('编辑节点: ') + (uci.get('naive-uot', section_id, 'remark') || section_id);
		};
		s.handleRemove = function(section_id, ev) {
			if (uci.get('naive-uot', 'main', 'active_node') === section_id) {
				uci.set('naive-uot', 'main', 'active_node', '');
			}
			if (uci.get('naive-uot', 'main', 'backup_node') === section_id) {
				uci.set('naive-uot', 'main', 'backup_node', '');
			}
			return form.GridSection.prototype.handleRemove.apply(this, arguments);
		};

		o = s.option(form.DummyValue, '_role', _('状态'));
		o.modalonly = false;
		o.cfgvalue = function(sec) {
			if (sec === activeSec) return _('主节点');
			if (sec === backupSec) return _('备用节点');
			return _('闲置');
		};
		o.textvalue = function(sec) {
			if (sec === activeSec) {
				return E('span', { 'style': 'color:#2e9e49;font-weight:700;' }, '● ' + _('主节点'));
			}
			if (sec === backupSec) {
				return E('span', { 'style': 'color:#d9822b;font-weight:700;' }, '◎ ' + _('备用节点'));
			}
			return E('span', { 'style': 'opacity:0.5;' }, _('闲置'));
		};

		o = s.option(form.Value, 'remark', _('节点备注'));
		o.rmempty = false;
		o.placeholder = 'HK-Naive-UoT';

		o = s.option(form.ListValue, 'protocol', _('传输协议'));
		o.value('https', 'HTTPS (HTTP/2 — 推荐稳定)');
		o.value('quic', 'QUIC (HTTP/3)');
		o.default = 'https';

		o = s.option(form.Value, 'server', _('服务器域名 / IP'));
		o.rmempty = false;
		o.placeholder = 'proxy.example.com';
		o.validate = function(section_id, value) {
			if (!value || !value.trim()) return _('服务器地址不能为空');
			if (/[\s\r\n]/.test(value)) return _('服务器地址不能包含空白字符');
			return true;
		};

		o = s.option(form.Value, 'port', _('端口'));
		o.datatype = 'port';
		o.default = '443';
		o.rmempty = false;

		o = s.option(form.Value, 'username', _('用户名'));
		o.modalonly = true;

		o = s.option(form.Value, 'password', _('密码'));
		o.password = true;
		o.modalonly = true;

		o = s.option(form.ListValue, 'uot_version', _('UDP Over TCP (UoT)'));
		o.value('2', _('UoT v2 (sp.v2.udp-over-tcp.arpa — 推荐)'));
		o.value('1', _('UoT v1 (sp.udp-over-tcp.arpa — 兼容)'));
		o.value('0', _('关闭 UDP 转发'));
		o.default = '2';

		o = s.option(form.Flag, 'padding', _('启用 Naive Padding 长度填充'));
		o.default = '1';
		o.modalonly = true;

		o = s.option(form.Value, 'insecure_concurrency', _('隧道并发数 (insecure-concurrency)'));
		o.datatype = 'range(1,8)';
		o.default = '1';
		o.modalonly = true;
		o.description = _('默认 1 最隐蔽；高丢包线路可设为 2（不建议超过 4）。');

		o = s.option(form.Value, 'host_resolver_ip', _('静态解析 IP（可选）'));
		o.datatype = 'ipaddr';
		o.modalonly = true;
		o.description = _('填写后通过 --host-resolver-rules 强制将服务器域名指向该 IP，免 DNS 解析。');

		o = s.option(form.Value, 'extra_headers', _('附加 HTTP 请求头（可选）'));
		o.modalonly = true;

		o = s.option(form.Flag, 'no_post_quantum', _('禁用后量子密钥交换 (--no-post-quantum)'));
		o.default = '0';
		o.modalonly = true;

		o = s.option(form.Button, '_use', _('主节点'));
		o.modalonly = false;
		o.inputtitle = _('设为主节点');
		o.inputstyle = 'action';
		o.onclick = function(ev, sec) {
			uci.set('naive-uot', 'main', 'active_node', sec);
			if (uci.get('naive-uot', 'main', 'backup_node') === sec) {
				uci.set('naive-uot', 'main', 'backup_node', '');
			}
			var isEnabled = (uci.get('naive-uot', 'main', 'enabled') === '1');
			return uci.save().then(function() {
				return uci.apply();
			}).then(function() {
				if (isEnabled) {
					return naiveRpc.action('restart');
				}
			}).then(function() {
				ui.addNotification(null, E('p', isEnabled ? _('已切换活跃主节点并重载服务。') : _('已设为主节点（总开关关闭，未自动启动）。')), 'info');
				window.location.reload();
			}).catch(function(err) {
				ui.addNotification(null, E('p', _('切换主节点失败：') + naiveRpc.errorMessage(err)), 'error');
			});
		};

		o = s.option(form.Button, '_backup', _('备用节点'));
		o.modalonly = false;
		o.inputtitle = _('设为备用');
		o.inputstyle = 'neutral';
		o.renderWidget = function(section_id, option_index, cfgvalue) {
			var origTitle = this.inputtitle;
			this.inputtitle = (section_id === backupSec) ? _('取消备用') : _('设为备用');
			var el = form.Button.prototype.renderWidget.call(this, section_id, option_index, cfgvalue);
			this.inputtitle = origTitle;
			return el;
		};
		o.onclick = function(ev, sec) {
			if (sec === uci.get('naive-uot', 'main', 'active_node')) {
				ui.addNotification(null, E('p', _('当前节点已是主节点，请选择其他节点作为备用节点。')), 'warning');
				return;
			}
			var nextBackup = (uci.get('naive-uot', 'main', 'backup_node') === sec) ? '' : sec;
			uci.set('naive-uot', 'main', 'backup_node', nextBackup);
			var shouldRestart = (uci.get('naive-uot', 'main', 'enabled') === '1') &&
				(uci.get('naive-uot', 'main', 'failover_enabled') === '1');
			return uci.save().then(function() {
				return uci.apply();
			}).then(function() {
				if (shouldRestart) {
					return naiveRpc.action('restart');
				}
			}).then(function() {
				ui.addNotification(null, E('p', nextBackup ? _('已设为故障转移备用节点。') : _('已取消备用节点设置。')), 'info');
				window.location.reload();
			}).catch(function(err) {
				ui.addNotification(null, E('p', _('更新备用节点失败：') + naiveRpc.errorMessage(err)), 'error');
			});
		};

		o = s.option(form.Button, '_test', _('测速'));
		o.modalonly = false;
		o.inputtitle = _('延迟测速');
		o.onclick = function(ev, sec) {
			var btn = ev.currentTarget;
			btn.disabled = true;
			setBtnLabel(btn, _('测速中...'));
			return naiveRpc.testNode(sec).then(function(res) {
				btn.disabled = false;
				if (res && res.ok) {
					setBtnLabel(btn, res.latency_ms + ' ms');
				} else {
					setBtnLabel(btn, _('失败'));
					ui.addNotification(null, E('p', _('节点测速失败：') + ((res && res.detail) || 'timeout')), 'warning');
				}
			}).catch(function(err) {
				btn.disabled = false;
				setBtnLabel(btn, _('失败'));
				ui.addNotification(null, E('p', _('节点测速请求失败：') + naiveRpc.errorMessage(err)), 'error');
			});
		};

		return m.render().then(function(nodeEl) {
			var toolbar = E('div', { 'style': 'margin-bottom:12px;' }, [
				E('button', {
					'class': 'btn cbi-button-add',
					'click': ui.createHandlerFn(self, self.showImportModal)
				}, _('一键导入 naive+https:// 链接 / JSON'))
			]);
			nodeEl.insertBefore(toolbar, nodeEl.children[2] || null);
			return nodeEl;
		});
	}
});
