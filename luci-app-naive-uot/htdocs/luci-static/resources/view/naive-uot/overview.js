'use strict';
'require view';
'require dom';
'require poll';
'require uci';
'require ui';
'require naive-uot.rpc as naiveRpc';

return view.extend({
	load: function() {
		naiveRpc.ensureStyles();
		return Promise.all([
			naiveRpc.status().catch(function() { return {}; }),
			uci.load('naive-uot').catch(function() { return null; })
		]);
	},

	render: function(results) {
		var self = this;
		naiveRpc.ensureStyles();

		var currentState = (results && results[0]) || {};
		var nodeLatency = {};
		var probeState = { running: false, error: null, data: null };
		var isToggling = false;
		var isSwitchingNode = false;
		var isBatchTesting = false;
		var batchProgressText = '';
		var lastRenderedMode = null;
		var lastNodeListKey = null;
		var lastVersionKey = null;

		var routeUrl = function(path) {
			if (typeof L !== 'undefined' && typeof L.url === 'function') {
				return L.url(path);
			}
			return '#';
		};

		var getNodes = function() {
			var list = [];
			var defaultUot = '2';
			try {
				var g = uci.get('naive-uot', 'main', 'uot_version');
				if (g !== undefined && g !== null && g !== '') defaultUot = String(g);
			} catch (e) {}
			try {
				uci.sections('naive-uot', 'node', function(sec) {
					list.push({
						id: sec['.name'],
						remark: sec.remark || sec.server || sec['.name'],
						server: sec.server || '',
						port: sec.port || '443',
						protocol: (sec.protocol || 'https').toLowerCase(),
						uot_version: (sec.uot_version !== undefined && sec.uot_version !== null && sec.uot_version !== '') ? String(sec.uot_version) : defaultUot
					});
				});
			} catch (e) {}
			return list;
		};

		var getBackupNodeId = function() {
			try {
				return uci.get('naive-uot', 'main', 'backup_node') || '';
			} catch (e) {
				return '';
			}
		};

		var isFailoverEnabled = function() {
			try {
				return uci.get('naive-uot', 'main', 'failover_enabled') === '1';
			} catch (e) {
				return false;
			}
		};

		var isLowMemMode = function() {
			try {
				return uci.get('naive-uot', 'main', 'low_mem_mode') === '1';
			} catch (e) {
				return false;
			}
		};

		// Persistent interactive controls so 3s polls never drop user clicks
		var heroStatusHost = E('div', { 'class': 'sr-hero-status' });
		var heroNodeHost = E('div', { 'class': 'sr-hero-node' });
		var heroMetaHost = E('div', { 'class': 'sr-hero-meta' });
		var switchHintEl = E('span', { 'class': 'sr-switch-hint' });
		var switchBtn = E('button', {
			'type': 'button',
			'role': 'switch',
			'aria-checked': 'false',
			'class': 'sr-switch',
			'click': function() {
				if (isToggling) return;
				var target = currentState.enabled ? 0 : 1;
				if (target === 1 && !currentState.naive_exists) {
					ui.addNotification(null, E('p', _('尚未安装 naive 内核，请先前往「自动更新」页面一键下载对应架构的 naive 二进制。')), 'warning');
					return;
				}
				if (target === 1 && !currentState.active_node) {
					ui.addNotification(null, E('p', _('尚未选择活跃节点，请先在下方选择或前往「节点管理」添加节点。')), 'warning');
					return;
				}
				isToggling = true;
				renderHero();
				naiveRpc.toggle(target).then(function(res) {
					if (res && res.ok === false) {
						ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('操作失败：') + (res.error || ''))), 'warning');
						return;
					}
					ui.addNotification(null, E('p', {}, naiveRpc.textNode(target ? _('总开关已开启，正在启动透明代理服务...') : _('总开关已关闭，防火墙与 DNS 已恢复原生直连。'))), 'info');
					if (target === 1) scheduleStatusRefresh(1800);
					return naiveRpc.status().then(function(newSt) {
						currentState = newSt || {};
					}).catch(function() {});
				}).catch(function(err) {
					ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('切换总开关失败：') + naiveRpc.errorMessage(err))), 'error');
				}).then(function() {
					isToggling = false;
					if (rootEl && rootEl.isConnected) refreshAll(true);
				});
			}
		});

		var heroCardEl = E('div', { 'class': 'sr-card sr-hero' }, [
			E('div', { 'class': 'sr-hero-left' }, [
				heroStatusHost,
				heroNodeHost,
				heroMetaHost
			]),
			E('div', { 'class': 'sr-hero-right' }, [
				switchBtn,
				switchHintEl
			])
		]);

		var modeBadgeHost = E('span');
		var modePillsHost = E('div', { 'class': 'sr-pills' });
		var connectivitySubHost = E('div', { 'class': 'sr-row-sub' });
		var batchTestBtn;
		var probeOnlyBtn;
		var probeStripHost = E('div', { 'class': 'sr-probe-strip' });
		var nodeCountHost = E('span');
		var nodeListHost = E('div', { 'class': 'sr-card' });
		var statGridHost = E('div', { 'class': 'sr-stat-grid' });
		var versionStripHost = E('div', { 'class': 'sr-card' });
		var rootEl;
		var refreshTimer = null;

		var scheduleStatusRefresh = function(delayMs) {
			if (refreshTimer) {
				window.clearTimeout(refreshTimer);
			}
			refreshTimer = window.setTimeout(function() {
				refreshTimer = null;
				if (!rootEl || !rootEl.isConnected) return;
				naiveRpc.status().then(function(newSt) {
					if (!rootEl || !rootEl.isConnected) return;
					currentState = newSt || {};
					refreshAll(false);
				}).catch(function() {});
			}, delayMs);
		};

		var renderHero = function() {
			var st = currentState || {};
			var api = st.router_api || {};
			var up = api.upstream || {};
			var enabled = !!st.enabled;
			var fullRun = enabled && !!st.naive_running && !!st.router_running;
			var degraded = enabled && (!st.naive_running || !st.router_running);

			heroCardEl.className = 'sr-card sr-hero' + (fullRun ? ' is-connected' : (degraded ? ' is-degraded' : ''));
			var dotClass = fullRun ? 'sr-dot is-green' : (degraded ? 'sr-dot is-amber' : 'sr-dot');
			var statusTitle = fullRun ? _('已连接') : (degraded ? _('连接中 / 服务异常') : _('未连接'));

			var activeNodeObj = null;
			var allNodes = getNodes();
			for (var i = 0; i < allNodes.length; i++) {
				if (allNodes[i].id === st.active_node) {
					activeNodeObj = allNodes[i];
					break;
				}
			}

			var statusBadges = [
				E('span', { 'class': dotClass }),
				E('span', { 'class': 'sr-hero-state' }, statusTitle),
				E('span', {
					'class': 'sr-badge ' + (st.naive_running ? 'sr-badge-green' : (enabled ? 'sr-badge-red' : 'sr-badge-neutral'))
				}, st.naive_running ? _('Naive 运行中') : _('Naive 未运行')),
				E('span', {
					'class': 'sr-badge ' + (st.router_running ? 'sr-badge-green' : (enabled ? 'sr-badge-red' : 'sr-badge-neutral'))
				}, st.router_running ? _('Router 运行中') : _('Router 未运行'))
			];

			if (up.active_role === 'backup') {
				statusBadges.push(E('span', { 'class': 'sr-badge sr-badge-amber' }, _('备用节点接管')));
			}

			var nodeLineChildren = [
				E('span', {}, naiveRpc.textNode(st.active_remark || (activeNodeObj && activeNodeObj.remark) || _('未选择节点')))
			];
			if (activeNodeObj) {
				nodeLineChildren.push(E('span', {
					'class': 'sr-badge ' + (activeNodeObj.protocol === 'quic' ? 'sr-badge-amber' : 'sr-badge-blue')
				}, activeNodeObj.protocol === 'quic' ? 'QUIC' : 'HTTPS'));
				var effectiveUot = (api.uot_version !== undefined)
					? Number(api.uot_version)
					: ((st.uot_version !== undefined) ? Number(st.uot_version) : Number(activeNodeObj.uot_version));
				if (effectiveUot === 2 || effectiveUot === 1) {
					nodeLineChildren.push(E('span', { 'class': 'sr-badge sr-badge-green' }, 'UoT v' + effectiveUot));
				}
				nodeLineChildren.push(E('span', { 'class': 'sr-muted sr-mono' }, naiveRpc.textNode(activeNodeObj.server + ':' + activeNodeObj.port)));
			}

			dom.content(heroStatusHost, statusBadges);
			dom.content(heroNodeHost, nodeLineChildren);
			heroMetaHost.textContent =
				'↑ ' + naiveRpc.formatBytes(api.tx_bytes) +
				'   ↓ ' + naiveRpc.formatBytes(api.rx_bytes) +
				'   ·   ' + _('运行时长 ') + naiveRpc.formatDuration(api.uptime_secs);

			switchBtn.className = 'sr-switch' + (enabled ? ' is-on' : '') + (isToggling ? ' is-busy' : '');
			switchBtn.disabled = isToggling;
			switchBtn.setAttribute('aria-checked', enabled ? 'true' : 'false');
			switchBtn.setAttribute('aria-label', enabled ? _('关闭代理总开关') : _('开启代理总开关'));
			switchHintEl.textContent = isToggling ? _('切换中...') : (enabled ? _('总开关已开启') : _('总开关已关闭'));
		};

		var renderRoutingRow = function(force) {
			var activeMode = (currentState && currentState.routing_mode) || 'bypass-cn';
			if (!force && activeMode === lastRenderedMode) return;
			lastRenderedMode = activeMode;

			dom.content(modeBadgeHost, E('span', { 'class': 'sr-badge sr-badge-blue' },
				naiveRpc.textNode(naiveRpc.modeLabels[activeMode] || activeMode)));

			var pills = naiveRpc.modeOrder.map(function(key) {
				var isCurrent = (activeMode === key);
				return E('button', {
					'type': 'button',
					'class': 'sr-pill' + (isCurrent ? ' is-active' : ''),
					'title': naiveRpc.modeLabels[key] || key,
					'click': ui.createHandlerFn(self, function() {
						return naiveRpc.setMode(key).then(function(res) {
							if (res && res.ok === false) {
								ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('切换分流模式失败：') + (res.error || ''))), 'warning');
								return;
							}
							ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('分流模式已切换为：') + (naiveRpc.modeLabels[key] || key))), 'info');
							scheduleStatusRefresh(1800);
							return naiveRpc.status().then(function(newSt) {
								if (!rootEl || !rootEl.isConnected) return;
								currentState = newSt || {};
								refreshAll(true);
							}).catch(function() {});
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('切换分流模式失败：') + naiveRpc.errorMessage(err))), 'error');
						});
					})
				}, naiveRpc.modeShortLabels[key] || key);
			});
			dom.content(modePillsHost, pills);
		};

		var renderProbeStrip = function() {
			connectivitySubHost.textContent = batchProgressText ||
				_('一键批量测速所有本地节点（限制并发保护路由器内存），并实时检测国内直连 / 外网 TCP / UoT');

			if (batchTestBtn) {
				batchTestBtn.disabled = isBatchTesting;
				batchTestBtn.textContent = isBatchTesting ? _('批量测速中...') : _('全部节点测速');
			}
			if (probeOnlyBtn) {
				probeOnlyBtn.disabled = probeState.running;
				probeOnlyBtn.textContent = probeState.running ? _('探测中...') : _('三向探测');
			}

			var mkChip = function(label, item) {
				var badgeEl;
				if (probeState.running) {
					badgeEl = E('span', { 'class': 'sr-badge sr-badge-neutral' }, _('探测中...'));
				} else if (probeState.error) {
					badgeEl = E('span', { 'class': 'sr-badge sr-badge-red', 'title': probeState.error }, _('请求失败'));
				} else if (!probeState.data) {
					badgeEl = E('span', { 'class': 'sr-badge sr-badge-neutral' }, _('未测'));
				} else if (item && item.ok) {
					badgeEl = E('span', {
						'class': 'sr-badge ' + naiveRpc.latencyClass(true, item.latency_ms)
					}, item.latency_ms + ' ms');
				} else {
					var detail = (item && item.detail) || 'timeout';
					badgeEl = E('span', {
						'class': 'sr-badge sr-badge-red',
						'title': detail
					}, _('超时'));
				}

				return E('div', { 'class': 'sr-probe-chip' }, [
					E('span', { 'class': 'sr-probe-name' }, label),
					badgeEl
				]);
			};

			var d = probeState.data || {};
			dom.content(probeStripHost, [
				mkChip(_('国内直连'), d.direct_cn),
				mkChip(_('外网 TCP'), d.proxy_tcp),
				mkChip(_('外网 UDP (UoT)'), d.proxy_uot)
			]);
		};

		var runProbe = function() {
			if (probeState.running) return Promise.resolve();
			probeState = { running: true, error: null, data: probeState.data };
			renderProbeStrip();
			return naiveRpc.probe().then(function(res) {
				probeState = { running: false, error: null, data: res || {} };
				renderProbeStrip();
			}).catch(function(err) {
				probeState = { running: false, error: naiveRpc.errorMessage(err), data: null };
				renderProbeStrip();
			});
		};

		var testSingleNode = function(secId) {
			var cur = nodeLatency[secId];
			if (cur && cur.state === 'testing') return Promise.resolve();
			nodeLatency[secId] = { state: 'testing', ms: 0, detail: '' };
			renderNodeList(true);
			return naiveRpc.testNode(secId).then(function(res) {
				if (res && res.ok) {
					nodeLatency[secId] = { state: 'ok', ms: Number(res.latency_ms) || 0, detail: 'OK' };
				} else {
					nodeLatency[secId] = { state: 'fail', ms: 0, detail: (res && res.detail) || 'timeout' };
				}
				renderNodeList(true);
			}).catch(function(err) {
				nodeLatency[secId] = { state: 'fail', ms: 0, detail: naiveRpc.errorMessage(err) };
				renderNodeList(true);
			});
		};

		var runBatchConnectivityTest = function() {
			if (isBatchTesting) return Promise.resolve();
			var nodes = getNodes();
			isBatchTesting = true;
			var total = nodes.length;
			var done = 0;

			if (total === 0) {
				batchProgressText = _('未配置节点，正在执行三向连通探测...');
				renderProbeStrip();
				return runProbe().then(function() {
					isBatchTesting = false;
					batchProgressText = '';
					renderProbeStrip();
				});
			}

			var concurrency = isLowMemMode() ? 1 : 2;
			batchProgressText = _('正在测速本地节点 (0/') + total + _(')，并发上限 ') + concurrency + '...';
			renderProbeStrip();

			return naiveRpc.runBounded(nodes, concurrency, function(node) {
				return testSingleNode(node.id).then(function() {
					done++;
					batchProgressText = _('正在测速本地节点 (') + done + '/' + total + ')...';
					renderProbeStrip();
				});
			}, function() {
				return !!(rootEl && rootEl.isConnected);
			}).then(function() {
				if (rootEl && rootEl.isConnected && currentState && currentState.router_running) {
					batchProgressText = _('节点测速完成，正在执行三向连通探测...');
					renderProbeStrip();
					return runProbe();
				}
			}).then(function() {
				isBatchTesting = false;
				batchProgressText = '';
				renderProbeStrip();
			});
		};

		var switchActiveNode = function(node) {
			if (isSwitchingNode) return;
			var curActive = (currentState && typeof currentState.active_node === 'string')
				? currentState.active_node
				: (uci.get('naive-uot', 'main', 'active_node') || '');
			if (curActive === node.id) {
				ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('当前已选中主节点：') + node.remark)), 'info');
				return;
			}
			isSwitchingNode = true;
			uci.set('naive-uot', 'main', 'active_node', node.id);
			if (uci.get('naive-uot', 'main', 'backup_node') === node.id) {
				uci.set('naive-uot', 'main', 'backup_node', '');
			}
			var isEnabled = (currentState && typeof currentState.enabled === 'boolean')
				? currentState.enabled
				: (uci.get('naive-uot', 'main', 'enabled') === '1');
			uci.save().then(function() {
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
				ui.addNotification(null, E('p', {}, naiveRpc.textNode(isEnabled
					? (_('已切换主节点为「') + node.remark + _('」并重载代理服务。'))
					: (_('已将「') + node.remark + _('」设为主节点（总开关关闭，未自动启动）。')))), 'info');
				if (isEnabled) scheduleStatusRefresh(1800);
				return naiveRpc.status().then(function(newSt) {
					currentState = newSt || {};
				}).catch(function() {});
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('切换主节点失败：') + naiveRpc.errorMessage(err))), 'error');
				uci.unload('naive-uot');
				return uci.load('naive-uot').catch(function() {});
			}).then(function() {
				isSwitchingNode = false;
				if (rootEl && rootEl.isConnected) refreshAll(true);
			});
		};

		var renderNodeList = function(force) {
			var nodes = getNodes();
			var activeId = (currentState && currentState.active_node) || '';
			var backupId = getBackupNodeId();
			var key = activeId + '|' + backupId + '|' + nodes.length;
			if (!force && key === lastNodeListKey) return;
			lastNodeListKey = key;

			dom.content(nodeCountHost, E('span', { 'class': 'sr-badge sr-badge-neutral' },
				String(nodes.length) + _(' 个节点')));

			if (nodes.length === 0) {
				dom.content(nodeListHost, E('div', { 'class': 'sr-empty' }, [
					E('div', {}, _('尚未配置任何 NaiveProxy 节点。点击下方按钮快速添加或批量导入。')),
					E('div', { 'class': 'sr-empty-actions' }, [
						E('a', {
							'class': 'sr-btn sr-btn-primary',
							'href': routeUrl('admin/services/naive-uot/nodes')
						}, _('前往节点管理添加 / 导入'))
					])
				]));
				return;
			}

			var rows = nodes.map(function(node) {
				var isActive = (node.id === activeId);
				var isBackup = (!isActive && node.id === backupId);
				var lat = nodeLatency[node.id] || { state: 'idle', ms: 0, detail: '' };

				var latBadge;
				if (lat.state === 'testing') {
					latBadge = E('span', { 'class': 'sr-badge sr-badge-neutral' }, _('测速中...'));
				} else if (lat.state === 'ok') {
					latBadge = E('span', {
						'class': 'sr-badge ' + naiveRpc.latencyClass(true, lat.ms)
					}, lat.ms + ' ms');
				} else if (lat.state === 'fail') {
					latBadge = E('span', {
						'class': 'sr-badge sr-badge-red',
						'title': lat.detail || 'timeout'
					}, _('超时'));
				} else {
					latBadge = E('span', { 'class': 'sr-badge sr-badge-neutral' }, _('未测'));
				}

				var badges = [
					E('span', { 'class': 'sr-node-name' }, naiveRpc.textNode(node.remark)),
					E('span', {
						'class': 'sr-badge ' + (node.protocol === 'quic' ? 'sr-badge-amber' : 'sr-badge-blue')
					}, node.protocol === 'quic' ? 'QUIC' : 'HTTPS'),
					E('span', {
						'class': 'sr-badge ' + (node.uot_version === '2' ? 'sr-badge-green' : (node.uot_version === '1' ? 'sr-badge-blue' : 'sr-badge-neutral'))
					}, node.uot_version === '0' ? _('无 UDP') : ('UoT v' + node.uot_version))
				];

				if (isActive) {
					badges.push(E('span', { 'class': 'sr-badge sr-badge-blue' }, _('主用')));
				} else if (isBackup) {
					badges.push(E('span', { 'class': 'sr-badge sr-badge-amber' }, _('备用')));
				}

				return E('div', {
					'class': 'sr-row sr-row-clickable' + (isActive ? ' sr-row-active' : ''),
					'role': 'button',
					'tabindex': '0',
					'aria-pressed': isActive ? 'true' : 'false',
					'click': function() {
						switchActiveNode(node);
					},
					'keydown': function(ev) {
						if (ev.key === 'Enter' || ev.key === ' ') {
							ev.preventDefault();
							switchActiveNode(node);
						}
					}
				}, [
					E('div', { 'class': 'sr-node-main' }, [
						E('span', { 'class': 'sr-radio' + (isActive ? ' is-active' : '') }),
						E('div', { 'class': 'sr-node-info' }, [
							E('div', { 'class': 'sr-node-title-line' }, badges),
							E('div', { 'class': 'sr-node-endpoint' }, naiveRpc.textNode((node.server || '-') + ':' + node.port))
						])
					]),
					E('div', { 'class': 'sr-row-right' }, [
						latBadge,
						E('button', {
							'type': 'button',
							'class': 'sr-btn sr-btn-ghost sr-btn-sm',
							'disabled': lat.state === 'testing' ? 'disabled' : null,
							'click': function(ev) {
								ev.stopPropagation();
								testSingleNode(node.id);
							}
						}, lat.state === 'testing' ? '...' : _('测速'))
					])
				]);
			});

			dom.content(nodeListHost, rows);
		};

		var reloadRulesBtn = E('button', {
			'type': 'button',
			'class': 'sr-btn sr-btn-ghost sr-btn-sm',
			'click': ui.createHandlerFn(self, function() {
				return naiveRpc.action('reload_rules').then(function(res) {
					if (res && res.ok) {
						ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('已热重载全部黑白名单规则（不断网）。'))), 'info');
						return naiveRpc.status().then(function(newSt) {
							if (!rootEl || !rootEl.isConnected) return;
							currentState = newSt || {};
							refreshAll(true);
						}).catch(function() {});
					}
					ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('热重载失败：') + ((res && res.error) || _('服务未运行')))), 'warning');
				}).catch(function(err) {
					ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('热重载规则失败：') + naiveRpc.errorMessage(err))), 'error');
				});
			})
		}, _('热重载规则'));

		var txValEl = E('div', { 'class': 'sr-stat-value' });
		var rxSubEl = E('div', { 'class': 'sr-stat-sub' });
		var connValEl = E('div', { 'class': 'sr-stat-value' });
		var uptimeSubEl = E('div', { 'class': 'sr-stat-sub' });
		var failoverBadgeEl = E('span', { 'class': 'sr-badge sr-badge-neutral' });
		var proxyModeValEl = E('div', { 'class': 'sr-stat-value' });
		var uotSubEl = E('div', { 'class': 'sr-stat-sub' });
		var ruleCountValEl = E('div', { 'class': 'sr-stat-value' });
		var ruleDetailSubEl = E('div', { 'class': 'sr-stat-sub' });

		dom.content(statGridHost, [
			E('div', { 'class': 'sr-stat-tile' }, [
				E('div', { 'class': 'sr-stat-head' }, [
					E('span', { 'class': 'sr-stat-label' }, _('累计流量')),
					E('span', { 'class': 'sr-badge sr-badge-blue' }, _('实时'))
				]),
				txValEl,
				rxSubEl
			]),
			E('div', { 'class': 'sr-stat-tile' }, [
				E('div', { 'class': 'sr-stat-head' }, [
					E('span', { 'class': 'sr-stat-label' }, _('活跃连接 / 运行时长'))
				]),
				connValEl,
				uptimeSubEl
			]),
			E('div', { 'class': 'sr-stat-tile' }, [
				E('div', { 'class': 'sr-stat-head' }, [
					E('span', { 'class': 'sr-stat-label' }, _('透明代理 / 容灾')),
					failoverBadgeEl
				]),
				proxyModeValEl,
				uotSubEl
			]),
			E('div', { 'class': 'sr-stat-tile' }, [
				E('div', { 'class': 'sr-stat-head' }, [
					E('span', { 'class': 'sr-stat-label' }, _('已加载规则')),
					reloadRulesBtn
				]),
				ruleCountValEl,
				ruleDetailSubEl
			])
		]);

		var renderStats = function() {
			var st = currentState || {};
			var api = st.router_api || {};
			var rules = api.rules || {};
			var up = api.upstream || {};
			var dnsMode = api.dns_mode || st.dns_mode || 'realip';
			var uotVer = (api.uot_version !== undefined) ? api.uot_version : st.uot_version;
			var proxyMode = (st.proxy_mode || 'tun').toUpperCase();

			var failoverText = _('单节点模式');
			var failoverBadgeClass = 'sr-badge-neutral';
			if (up.active_role === 'backup') {
				failoverText = _('已切至备用节点');
				failoverBadgeClass = 'sr-badge-amber';
			} else if (up.active_role === 'primary') {
				failoverText = _('主节点在线');
				failoverBadgeClass = 'sr-badge-green';
			} else if (isFailoverEnabled()) {
				failoverText = _('主备容灾已启用');
				failoverBadgeClass = 'sr-badge-blue';
			}

			var extraBlock = Math.max(0, (rules.block_domains || 0) - (rules.adblock_domains || 0));
			var customRulesCount = (rules.direct_domains || 0) +
				(rules.direct_ips || 0) +
				(rules.proxy_domains || 0) +
				(rules.proxy_ips || 0) +
				extraBlock +
				(rules.block_ips || 0);
			var totalRules = (rules.chinalist_domains || 0) +
				(rules.chnroute_v4 || 0) +
				(rules.chnroute_v6 || 0) +
				(rules.gfwlist_domains || 0) +
				(rules.adblock_domains || 0) +
				customRulesCount;

			txValEl.textContent = '↑ ' + naiveRpc.formatBytes(api.tx_bytes);
			rxSubEl.textContent = '↓ ' + naiveRpc.formatBytes(api.rx_bytes);
			connValEl.textContent = 'TCP ' + (api.active_tcp || 0) + '  /  UDP ' + (api.active_udp || 0);
			uptimeSubEl.textContent = _('已运行 ') + naiveRpc.formatDuration(api.uptime_secs);
			failoverBadgeEl.className = 'sr-badge ' + failoverBadgeClass;
			failoverBadgeEl.textContent = failoverText;
			proxyModeValEl.textContent = proxyMode + ' · ' + (dnsMode === 'fakeip' ? 'FakeIP' : 'Real-IP');
			uotSubEl.textContent = 'UoT: ' + (uotVer ? ('v' + uotVer) : _('关闭'));
			ruleCountValEl.textContent = String(totalRules) + _(' 条');
			ruleDetailSubEl.textContent =
				_('大陆 ') + (rules.chinalist_domains || 0) +
				' · IP ' + (rules.chnroute_v4 || 0) + '/' + (rules.chnroute_v6 || 0) +
				' · GFW ' + (rules.gfwlist_domains || 0) +
				' · 广告 ' + (rules.adblock_domains || 0) +
				(customRulesCount > 0 ? (' · ' + _('自定义 ') + customRulesCount) : '');
		};

		var renderVersions = function(force) {
			var st = currentState || {};
			var key = String(!!st.naive_exists) + '|' + (st.naive_version || '') + '|' + (st.router_version || '');
			if (!force && key === lastVersionKey) return;
			lastVersionKey = key;

			dom.content(versionStripHost, E('div', { 'class': 'sr-row' }, [
				E('div', { 'class': 'sr-row-label', 'style': 'flex-wrap:wrap;' }, [
					E('span', {}, _('内核版本')),
					E('span', { 'class': 'sr-badge ' + (st.naive_exists ? 'sr-badge-green' : 'sr-badge-red') },
						naiveRpc.textNode('naive: ' + (st.naive_version || _('未安装')))),
					E('span', { 'class': 'sr-badge sr-badge-neutral' },
						naiveRpc.textNode('router: ' + (st.router_version || _('未安装'))))
				]),
				E('div', { 'class': 'sr-row-right' }, [
					E('a', {
						'class': 'sr-link',
						'href': routeUrl('admin/services/naive-uot/update')
					}, _('检查更新 / 安装内核 →'))
				])
			]));
		};

		var refreshAll = function(force) {
			renderHero();
			renderRoutingRow(force);
			if (force) renderProbeStrip();
			renderNodeList(force);
			renderStats();
			renderVersions(force);
		};

		batchTestBtn = E('button', {
			'type': 'button',
			'class': 'sr-btn sr-btn-primary sr-btn-sm',
			'click': function() {
				runBatchConnectivityTest();
			}
		}, _('全部节点测速'));

		probeOnlyBtn = E('button', {
			'type': 'button',
			'class': 'sr-btn sr-btn-ghost sr-btn-sm',
			'click': function() {
				runProbe();
			}
		}, _('三向探测'));

		var groupedControlCard = E('div', { 'class': 'sr-card' }, [
			E('div', { 'class': 'sr-row sr-row-stack' }, [
				E('div', { 'class': 'sr-row-top' }, [
					E('div', { 'class': 'sr-row-label' }, _('全局路由')),
					modeBadgeHost
				]),
				modePillsHost
			]),
			E('div', { 'class': 'sr-row sr-row-stack' }, [
				E('div', { 'class': 'sr-row-top' }, [
					E('div', {}, [
						E('div', { 'class': 'sr-row-label' }, _('连通性测试')),
						connectivitySubHost
					]),
					E('div', { 'class': 'sr-row-right' }, [
						batchTestBtn,
						probeOnlyBtn
					])
				]),
				probeStripHost
			])
		]);

		rootEl = E('div', { 'class': 'cbi-map sr-page' }, [
			E('div', { 'class': 'sr-header' }, [
				E('div', {}, [
					E('h2', { 'class': 'sr-header-title' }, [
						E('span', {}, _('Naive UoT')),
						E('span', { 'class': 'sr-badge sr-badge-blue' }, 'OpenWrt')
					]),
					E('div', { 'class': 'sr-header-sub' },
						_('klzgrad/naiveproxy + 自研纯 Rust 路由分流核心 · 原生 UoT v1/v2'))
				]),
				E('div', { 'class': 'sr-header-actions' }, [
					E('button', {
						'type': 'button',
						'class': 'sr-btn sr-btn-ghost sr-btn-sm',
						'click': ui.createHandlerFn(self, function() {
							return naiveRpc.action('restart').then(function(res) {
								if (res && res.ok === false) {
									ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('重启服务失败：') + (res.error || ''))), 'warning');
									return;
								}
								ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('正在重启服务...'))), 'info');
								scheduleStatusRefresh(1800);
							}).catch(function(err) {
								ui.addNotification(null, E('p', {}, naiveRpc.textNode(_('重启服务失败：') + naiveRpc.errorMessage(err))), 'error');
							});
						})
					}, _('重启服务')),
					E('a', {
						'class': 'sr-btn sr-btn-ghost sr-btn-sm',
						'href': routeUrl('admin/services/naive-uot/settings')
					}, _('基本设置'))
				])
			]),

			heroCardEl,
			groupedControlCard,

			E('div', { 'class': 'sr-section-bar' }, [
				E('div', { 'style': 'display:flex;align-items:center;gap:8px;' }, [
					E('span', { 'class': 'sr-section-title' }, _('本地节点')),
					nodeCountHost
				]),
				E('a', {
					'class': 'sr-link',
					'href': routeUrl('admin/services/naive-uot/nodes')
				}, _('节点管理 / 批量导入 →'))
			]),
			nodeListHost,

			E('div', { 'class': 'sr-section-bar' }, [
				E('span', { 'class': 'sr-section-title' }, _('实时遥测与规则统计'))
			]),
			statGridHost,
			versionStripHost
		]);

		refreshAll(true);

		var everConnected = false;
		var pollFn = function() {
			if (rootEl.isConnected) {
				everConnected = true;
			} else if (everConnected) {
				if (refreshTimer) {
					window.clearTimeout(refreshTimer);
					refreshTimer = null;
				}
				poll.remove(pollFn);
				return;
			} else {
				return;
			}
			return naiveRpc.status().then(function(newSt) {
				if (!rootEl.isConnected) return;
				currentState = newSt || {};
				refreshAll(false);
			}).catch(function() {});
		};
		poll.add(pollFn, 3);

		return rootEl;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
