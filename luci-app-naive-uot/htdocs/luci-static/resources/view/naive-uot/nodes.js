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
		return uci.load('naive-uot');
	},

	showImportModal: function() {
		var textarea = E('textarea', {
			'class': 'sr-textarea',
			'style': 'min-height:160px;',
			'placeholder': 'naive+https://USER:PASS@proxy.example.com:443?padding=1#Naive-UoT\n' +
				'或直接粘贴 PixelCatICU/forwardproxy --export-config 导出的 JSON 片段'
		});

		ui.showModal(_('批量导入节点（URI / JSON）'), [
			E('div', { 'class': 'sr-page sr-modal-body' }, [
				E('div', { 'class': 'sr-modal-kicker' }, '[IMPORT] naive+https / naive+quic · JSON'),
				E('p', { 'class': 'sr-muted', 'style': 'margin:0 0 10px;' },
					_('支持每行一条 naive+https:// 或 naive+quic:// 链接，也支持直接粘贴 PixelCatICU/forwardproxy 导出的 JSON 配置块。')),
				textarea,
				E('div', { 'class': 'sr-btn-row', 'style': 'justify-content:flex-end;' }, [
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-ghost sr-btn-sm',
						'click': ui.hideModal
					}, _('取消')),
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-primary sr-btn-sm',
						'click': ui.createHandlerFn(this, function() {
							var text = textarea.value.trim();
							if (!text) {
								ui.addNotification(null, E('p', _('请先粘贴节点链接或 JSON 配置。')), 'warning');
								return;
							}
							return naiveRpc.importNodes(text).then(function(res) {
								ui.hideModal();
								if (res && res.ok && res.imported > 0) {
									ui.addNotification(null, E('p', {}, textNode(_('成功导入 ') + res.imported + _(' 个节点！'))), 'info');
									window.location.reload();
								} else {
									ui.addNotification(null, E('p', {}, textNode((res && res.error) || _('未能解析出有效节点，请检查链接或 JSON 格式。'))), 'warning');
								}
							}).catch(function(err) {
								ui.hideModal();
								ui.addNotification(null, E('p', {}, textNode(_('导入节点失败：') + naiveRpc.errorMessage(err))), 'error');
							});
						})
					}, _('导入并保存'))
				])
			])
		]);
	},

	render: function() {
		var self = this;
		naiveRpc.ensureStyles();

		var m, s, o;
		var summaryHost = E('div', { 'class': 'sr-inset-strip' });

		var getActiveSec = function() {
			return uci.get('naive-uot', 'main', 'active_node') || '';
		};

		var getBackupSec = function() {
			return uci.get('naive-uot', 'main', 'backup_node') || '';
		};

		var renderSummary = function() {
			var activeSec = getActiveSec();
			var backupSec = getBackupSec();
			var nodeCount = 0;
			var activeRemark = '';
			var backupRemark = '';

			uci.sections('naive-uot', 'node', function(sec) {
				nodeCount++;
				var label = sec.remark || sec.server || sec['.name'];
				if (sec['.name'] === activeSec) activeRemark = label;
				if (sec['.name'] === backupSec) backupRemark = label;
			});

			summaryHost.className = 'sr-inset-strip' + (activeRemark ? ' is-connected' : (nodeCount > 0 ? ' is-amber' : ''));
			var summaryItems = [
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-dot sr-dot-sm ' + (activeRemark ? 'is-green' : (nodeCount > 0 ? 'is-amber' : '')) }),
					E('span', { 'class': 'sr-inset-k' }, _('节点总数')),
					E('span', { 'class': 'sr-inset-v' }, String(nodeCount))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, _('主用节点')),
					E('span', { 'class': 'sr-inset-v' }, textNode(activeRemark || _('未选择')))
				]),
				E('span', { 'class': 'sr-inset-item' }, [
					E('span', { 'class': 'sr-inset-k' }, _('备用节点')),
					E('span', { 'class': 'sr-inset-v' }, textNode(backupRemark || _('未设置')))
				])
			];
			dom.content(summaryHost, summaryItems);
		};

		var setBtnLabel = function(btn, text) {
			if (!btn) return;
			if (btn.tagName === 'INPUT') {
				btn.value = text;
			} else {
				btn.textContent = text;
			}
		};

		var clearLatencyClasses = function(btn) {
			if (!btn || !btn.classList) return;
			btn.classList.remove('sr-lat-green', 'sr-lat-amber', 'sr-lat-red');
		};

		var routeUrl = function(path) {
			if (typeof L !== 'undefined' && typeof L.url === 'function') {
				return L.url(path);
			}
			return '#';
		};

		m = new form.Map('naive-uot', _('节点管理'),
			_('支持手动添加/编辑 NaiveProxy + UoT 节点，或一键导入 PixelCatICU/forwardproxy 导出的链接与 JSON。'));

		s = m.section(form.GridSection, 'node', _('已配置节点列表'));
		s.addremove = true;
		s.anonymous = true;
		s.nodescriptions = true;
		s.modaltitle = function(section_id) {
			return textNode(_('编辑节点: ') + (uci.get('naive-uot', section_id, 'remark') || section_id));
		};
		s.handleRemove = function(section_id, ev) {
			if (getActiveSec() === section_id) {
				uci.set('naive-uot', 'main', 'active_node', '');
			}
			if (getBackupSec() === section_id) {
				uci.set('naive-uot', 'main', 'backup_node', '');
			}
			return Promise.resolve(form.GridSection.prototype.handleRemove.apply(this, arguments)).then(function(res) {
				renderSummary();
				return res;
			});
		};
		var origRenderContents = s.renderContents;
		s.renderContents = function() {
			return Promise.resolve(origRenderContents.apply(this, arguments)).then(function(res) {
				renderSummary();
				return res;
			});
		};

		o = s.option(form.DummyValue, '_role', _('状态'));
		o.modalonly = false;
		o.cfgvalue = function(sec) {
			if (sec === getActiveSec()) return _('主节点');
			if (sec === getBackupSec()) return _('备用节点');
			return _('闲置');
		};
		o.textvalue = function(sec) {
			if (sec === getActiveSec()) {
				return E('span', { 'class': 'sr-badge sr-badge-blue' }, '● ' + _('主节点'));
			}
			if (sec === getBackupSec()) {
				return E('span', { 'class': 'sr-badge sr-badge-amber' }, '◎ ' + _('备用节点'));
			}
			return E('span', { 'class': 'sr-badge sr-badge-neutral' }, _('闲置'));
		};

		o = s.option(form.Value, 'remark', _('节点备注'));
		o.rmempty = false;
		o.placeholder = 'HK-Naive-UoT';

		o = s.option(form.ListValue, 'protocol', _('传输协议'));
		o.value('https', 'HTTPS (HTTP/2 — 推荐稳定)');
		o.value('quic', 'QUIC (HTTP/3)');
		o.default = 'https';
		o.textvalue = function(sec) {
			var v = (uci.get('naive-uot', sec, 'protocol') || 'https').toLowerCase();
			return E('span', {
				'class': 'sr-badge ' + (v === 'quic' ? 'sr-badge-amber' : 'sr-badge-blue')
			}, v === 'quic' ? 'QUIC' : 'HTTPS');
		};

		o = s.option(form.Value, 'server', _('服务器域名 / IP'));
		o.rmempty = false;
		o.placeholder = 'proxy.example.com';
		o.validate = function(section_id, value) {
			if (!value || !value.trim()) return _('服务器地址不能为空');
			if (/[\s\r\n]/.test(value)) return _('服务器地址不能包含空白字符');
			return true;
		};

		o = s.option(form.Value, 'port', _('端口'));
		o.datatype = 'range(1,65535)';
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
		o.rmempty = false;
		o.textvalue = function(sec) {
			var raw = uci.get('naive-uot', sec, 'uot_version');
			var v = (raw !== undefined && raw !== null && raw !== '') ? String(raw) : '2';
			if (v === '2') return E('span', { 'class': 'sr-badge sr-badge-green' }, 'UoT v2');
			if (v === '1') return E('span', { 'class': 'sr-badge sr-badge-blue' }, 'UoT v1');
			return E('span', { 'class': 'sr-badge sr-badge-neutral' }, _('关闭'));
		};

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
			if (sec === getActiveSec()) {
				ui.addNotification(null, E('p', {}, textNode(_('当前节点已是主节点。'))), 'info');
				return;
			}
			uci.set('naive-uot', 'main', 'active_node', sec);
			if (getBackupSec() === sec) {
				uci.set('naive-uot', 'main', 'backup_node', '');
			}
			var isEnabled = (uci.get('naive-uot', 'main', 'enabled') === '1');
			return uci.save().then(function() {
				return uci.apply();
			}).then(function() {
				if (isEnabled) {
					return naiveRpc.action('restart').then(function(res) {
						if (res && res.ok === false) {
							throw new Error(res.error || _('重启服务失败'));
						}
					});
				}
			}).then(function() {
				ui.addNotification(null, E('p', {}, textNode(isEnabled ? _('已切换活跃主节点并重载服务。') : _('已设为主节点（总开关关闭，未自动启动）。'))), 'info');
				window.location.reload();
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, textNode(_('切换主节点失败：') + naiveRpc.errorMessage(err))), 'error');
				uci.unload('naive-uot');
				return uci.load('naive-uot').then(renderSummary).catch(function() {});
			});
		};

		o = s.option(form.Button, '_backup', _('备用节点'));
		o.modalonly = false;
		o.inputtitle = _('设为备用');
		o.inputstyle = 'neutral';
		o.renderWidget = function(section_id, option_index, cfgvalue) {
			var origTitle = this.inputtitle;
			this.inputtitle = (section_id === getBackupSec()) ? _('取消备用') : _('设为备用');
			var el = form.Button.prototype.renderWidget.call(this, section_id, option_index, cfgvalue);
			this.inputtitle = origTitle;
			return el;
		};
		o.onclick = function(ev, sec) {
			if (sec === getActiveSec()) {
				ui.addNotification(null, E('p', {}, textNode(_('当前节点已是主节点，请选择其他节点作为备用节点。'))), 'warning');
				return;
			}
			var nextBackup = (getBackupSec() === sec) ? '' : sec;
			uci.set('naive-uot', 'main', 'backup_node', nextBackup);
			var shouldRestart = (uci.get('naive-uot', 'main', 'enabled') === '1') &&
				(uci.get('naive-uot', 'main', 'failover_enabled') === '1');
			return uci.save().then(function() {
				return uci.apply();
			}).then(function() {
				if (shouldRestart) {
					return naiveRpc.action('restart').then(function(res) {
						if (res && res.ok === false) {
							throw new Error(res.error || _('重启服务失败'));
						}
					});
				}
			}).then(function() {
				ui.addNotification(null, E('p', {}, textNode(nextBackup ? _('已设为故障转移备用节点。') : _('已取消备用节点设置。'))), 'info');
				window.location.reload();
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, textNode(_('更新备用节点失败：') + naiveRpc.errorMessage(err))), 'error');
				uci.unload('naive-uot');
				return uci.load('naive-uot').then(renderSummary).catch(function() {});
			});
		};

		o = s.option(form.Button, '_test', _('测速'));
		o.modalonly = false;
		o.inputtitle = _('延迟测速');
		o.onclick = function(ev, sec) {
			var btn = ev && (ev.currentTarget || ev.target);
			if (btn) {
				btn.disabled = true;
				clearLatencyClasses(btn);
				setBtnLabel(btn, _('测速中...'));
			}
			return naiveRpc.testNode(sec).then(function(res) {
				if (btn) {
					btn.disabled = false;
					clearLatencyClasses(btn);
				}
				if (res && res.ok) {
					if (btn) {
						btn.classList.add(naiveRpc.latencyButtonClass(true, res.latency_ms));
						setBtnLabel(btn, res.latency_ms + ' ms');
					}
				} else {
					if (btn) {
						btn.classList.add('sr-lat-red');
						setBtnLabel(btn, _('超时'));
					}
					ui.addNotification(null, E('p', {}, textNode(_('节点测速失败：') + ((res && res.detail) || 'timeout'))), 'warning');
				}
			}).catch(function(err) {
				if (btn) {
					btn.disabled = false;
					clearLatencyClasses(btn);
					btn.classList.add('sr-lat-red');
					setBtnLabel(btn, _('超时'));
				}
				ui.addNotification(null, E('p', {}, textNode(_('节点测速请求失败：') + naiveRpc.errorMessage(err))), 'error');
			});
		};

		var origSave = m.save;
		m.save = function() {
			return Promise.resolve(origSave.apply(this, arguments)).then(function(res) {
				renderSummary();
				return res;
			});
		};
		var origReset = m.reset;
		m.reset = function() {
			return Promise.resolve(origReset.apply(this, arguments)).then(function(res) {
				renderSummary();
				return res;
			});
		};

		return m.render().then(function(nodeEl) {
			nodeEl.classList.add('sr-page');

			var inlineTa = E('textarea', {
				'class': 'sr-textarea',
				'style': 'min-height:110px;',
				'placeholder': 'naive+https://USER:PASS@proxy.example.com:443?padding=1#Naive-UoT\n' +
					'支持每行一条 naive+https:// / naive+quic:// 链接，或直接粘贴 PixelCatICU/forwardproxy JSON'
			});

			var importPanel = E('div', { 'class': 'sr-card sr-card-pad', 'style': 'display:none;' }, [
				E('div', { 'class': 'sr-field-head' }, [
					E('span', { 'class': 'sr-idx' }, '[01]'),
					E('span', {}, _('批量导入节点（URI / JSON）')),
					E('span', { 'class': 'sr-badge sr-badge-blue' }, 'naive+https / quic')
				]),
				E('div', { 'class': 'sr-muted', 'style': 'margin-bottom:8px;' },
					_('支持每行一条链接或 PixelCatICU/forwardproxy --export-config 导出的 JSON，自动识别端口与 UoT 参数。')),
				inlineTa,
				E('div', { 'class': 'sr-btn-row' }, [
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-primary sr-btn-sm',
						'click': ui.createHandlerFn(self, function() {
							var text = inlineTa.value.trim();
							if (!text) {
								ui.addNotification(null, E('p', _('请先粘贴节点链接或 JSON 配置。')), 'warning');
								return;
							}
							return naiveRpc.importNodes(text).then(function(res) {
								if (res && res.ok && res.imported > 0) {
									ui.addNotification(null, E('p', {}, textNode(_('成功导入 ') + res.imported + _(' 个节点！'))), 'info');
									window.location.reload();
								} else {
									ui.addNotification(null, E('p', {}, textNode((res && res.error) || _('未能解析出有效节点，请检查链接或 JSON 格式。'))), 'warning');
								}
							}).catch(function(err) {
								ui.addNotification(null, E('p', {}, textNode(_('导入节点失败：') + naiveRpc.errorMessage(err))), 'error');
							});
						})
					}, _('导入并保存')),
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-ghost sr-btn-sm',
						'click': function() {
							importPanel.style.display = 'none';
						}
					}, _('收起'))
				])
			]);

			renderSummary();

			var topHeader = E('div', { 'class': 'sr-header' }, [
				E('div', {}, [
					E('h2', { 'class': 'sr-header-title' }, [
						E('span', { 'class': 'sr-header-title-mono' }, 'NAIVE UOT'),
						E('span', { 'class': 'sr-badge sr-badge-blue' }, 'NODES')
					]),
					E('div', { 'class': 'sr-header-sub' },
						_('支持手动添加/编辑 NaiveProxy + UoT 节点，或一键导入 PixelCatICU/forwardproxy 导出的链接与 JSON。'))
				]),
				E('div', { 'class': 'sr-header-actions' }, [
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-primary sr-btn-sm',
						'click': function() {
							var open = (importPanel.style.display === 'none');
							importPanel.style.display = open ? 'block' : 'none';
							if (open) inlineTa.focus();
						}
					}, _('批量导入 URI / JSON')),
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-ghost sr-btn-sm',
						'click': ui.createHandlerFn(self, self.showImportModal)
					}, _('弹窗导入')),
					E('a', {
						'class': 'sr-btn sr-btn-ghost sr-btn-sm',
						'href': routeUrl('admin/services/naive-uot/overview')
					}, _('返回总览 →'))
				])
			]);

			var summaryCard = E('div', { 'class': 'sr-card sr-card-pad' }, [summaryHost]);

			var oldH2 = nodeEl.querySelector(':scope > h2');
			var oldDescr = nodeEl.querySelector(':scope > .cbi-map-descr');
			if (oldH2) oldH2.parentNode.replaceChild(topHeader, oldH2);
			else nodeEl.insertBefore(topHeader, nodeEl.firstChild);
			if (oldDescr) oldDescr.parentNode.removeChild(oldDescr);

			var firstSection = nodeEl.querySelector(':scope > .cbi-section');
			if (firstSection) {
				var secTitle = firstSection.querySelector(':scope > h3, :scope > legend');
				if (secTitle && !secTitle.querySelector('.sr-idx')) {
					secTitle.insertBefore(textNode(' '), secTitle.firstChild);
					secTitle.insertBefore(E('span', { 'class': 'sr-idx' }, '[02]'), secTitle.firstChild);
				}
			}

			var anchor = firstSection || null;
			nodeEl.insertBefore(summaryCard, anchor);
			nodeEl.insertBefore(importPanel, anchor);
			return nodeEl;
		});
	}
});
