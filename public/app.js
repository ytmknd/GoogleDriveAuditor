const state = {
  csrfToken: null,
  config: null,
  currentAudit: null,
  pollTimer: null,
  pollGeneration: 0,
  leaseTimer: null,
  selectedFile: null,
  filePage: 1,
  filePages: 1,
  fileFilters: { query: '', category: 'all', risk: 'all', exposure: 'all', sort: 'risk' },
  searchTimer: null,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const icons = {
  folder: '<svg viewBox="0 0 24 24"><path d="M3.5 6h6l2 2h9v11h-17z"/></svg>',
  document: '<svg viewBox="0 0 24 24"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5M9 12h6M9 16h5"/></svg>',
  spreadsheet: '<svg viewBox="0 0 24 24"><path d="M5 3h14v18H5zM5 9h14M10 9v12M5 14h14"/></svg>',
  presentation: '<svg viewBox="0 0 24 24"><path d="M4 4h16v12H4zM12 16v5M8 21h8"/><path d="m8 12 3-3 2 2 3-3"/></svg>',
  pdf: '<svg viewBox="0 0 24 24"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h4"/></svg>',
  image: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m4 17 5-5 3 3 2-2 6 5"/></svg>',
  archive: '<svg viewBox="0 0 24 24"><path d="M5 4h14v16H5zM5 9h14M10 4v5M14 4v5"/><path d="M10 13h4v3h-4z"/></svg>',
  shortcut: '<svg viewBox="0 0 24 24"><path d="M14 5h5v5M19 5l-8 8"/><path d="M18 13v6H5V6h6"/></svg>',
  text: '<svg viewBox="0 0 24 24"><path d="M6 3h8l4 4v14H6z"/><path d="M9 12h6M9 16h6"/></svg>',
  video: '<svg viewBox="0 0 24 24"><rect x="3" y="5" width="14" height="14" rx="2"/><path d="m17 10 4-2v8l-4-2z"/></svg>',
  audio: '<svg viewBox="0 0 24 24"><path d="M9 18V6l10-2v12"/><circle cx="6" cy="18" r="3"/><circle cx="16" cy="16" r="3"/></svg>',
  google: '<svg viewBox="0 0 24 24"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5"/></svg>',
  other: '<svg viewBox="0 0 24 24"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v5h5"/></svg>',
  alert: '<svg viewBox="0 0 24 24"><path d="M12 3 2.8 20h18.4L12 3Z"/><path d="M12 9v5M12 17h.01"/></svg>',
  check: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/></svg>',
  eye: '<svg viewBox="0 0 24 24"><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.5"/></svg>',
  report: '<svg viewBox="0 0 24 24"><path d="M5 3h14v18H5z"/><path d="M9 8h6M9 12h6M9 16h4"/></svg>',
  access: '<svg viewBox="0 0 24 24"><path d="M12 3 20 6v6c0 5.2-3.4 8.3-8 10-4.6-1.7-8-4.8-8-10V6l8-3Z"/><path d="m8.8 12 2.1 2.1 4.6-4.6"/></svg>',
  arrow: '<svg viewBox="0 0 24 24"><path d="m9 18 6-6-6-6"/></svg>',
};

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

function formatDate(value, includeTime = true) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('ja-JP', includeTime
    ? { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }
    : { year: 'numeric', month: '2-digit', day: '2-digit' }).format(date);
}

function formatBytes(value) {
  const bytes = Number(value || 0);
  if (!bytes) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const index = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const number = bytes / (1024 ** index);
  return `${number.toLocaleString('ja-JP', { maximumFractionDigits: index ? 1 : 0 })} ${units[index]}`;
}

function truncateId(value) {
  const text = String(value || '');
  return text.length > 24 ? `${text.slice(0, 10)}…${text.slice(-8)}` : text;
}

function labelRisk(value) {
  return { critical: '重大', high: '高', medium: '中', low: '低', none: '検出なし' }[value] || value;
}

function labelExposure(value) {
  return { public: '一般公開', external: '外部共有', domain: 'ドメイン', restricted: '制限付き' }[value] || value;
}

function labelRole(value) {
  return { organizer: 'Manager', fileOrganizer: 'Content manager', writer: 'Contributor', commenter: 'Commenter', reader: 'Viewer', owner: 'Owner' }[value] || value || '—';
}

function labelType(value) {
  return { user: 'ユーザー', group: 'グループ', domain: 'ドメイン', anyone: '全員' }[value] || value || '—';
}

function auditSourceType(audit = state.currentAudit) {
  return audit?.input?.sourceType || audit?.sourceType || 'sharedDrive';
}

function auditTarget(audit) {
  return auditSourceType(audit) === 'myDrive' ? audit.userEmail || audit.input?.userEmail : audit.driveId || audit.input?.driveId;
}

async function api(url, options = {}) {
  const method = options.method || 'GET';
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) headers.set('Content-Type', 'application/json');
  if (!['GET', 'HEAD'].includes(method.toUpperCase()) && state.csrfToken) headers.set('X-CSRF-Token', state.csrfToken);
  const response = await fetch(url, { ...options, method, headers, credentials: 'same-origin' });
  if (response.status === 204) return null;
  const contentType = response.headers.get('content-type') || '';
  const payload = contentType.includes('application/json') ? await response.json() : await response.text();
  if (!response.ok) {
    const error = new Error(payload?.error?.message || `HTTP ${response.status}`);
    error.code = payload?.error?.code || 'REQUEST_FAILED';
    error.status = response.status;
    if (response.status === 401 && !url.endsWith('/login')) showLogin();
    throw error;
  }
  return payload;
}

function toast(title, message = '', kind = 'info') {
  const region = $('#toast-region');
  const item = document.createElement('div');
  item.className = `toast ${kind}`;
  item.innerHTML = `${kind === 'error' ? icons.alert : icons.check}<div><strong>${escapeHtml(title)}</strong>${message ? `<p>${escapeHtml(message)}</p>` : ''}</div><button type="button" aria-label="通知を閉じる">×</button>`;
  $('button', item).addEventListener('click', () => item.remove());
  region.append(item);
  setTimeout(() => item.remove(), 6500);
}

function showLogin() {
  stopPolling();
  clearInterval(state.leaseTimer);
  state.csrfToken = null;
  state.currentAudit = null;
  $('#app-shell').hidden = true;
  $('#login-view').hidden = false;
  $('#password').focus();
}

async function enterApp(session) {
  state.csrfToken = session.csrfToken;
  state.config = await api('/api/config');
  $('#login-view').hidden = true;
  $('#app-shell').hidden = false;
  applyConfig();
  await refreshAudits();
}

function applyConfig() {
  const config = state.config;
  $('#admin-email').textContent = config.impersonatedAdmin;
  $('#sidebar-provider').textContent = config.demoMode ? 'Demo data provider' : 'Google Drive API v3';
  $('#guide-provider').textContent = config.demoMode ? 'Mock / デモ' : 'Google Drive API v3';
  $('#guide-domain').textContent = config.primaryDomain || '未設定';
  $('#guide-user-domains').textContent = (config.auditableUserDomains || []).join(', ') || '未設定';
  $('#guide-temp-access').textContent = config.temporaryManagerAccessAllowed ? '有効' : '無効';
  $('#guide-max-files').textContent = `${config.maxAuditFiles.toLocaleString('ja-JP')}件`;
  $('#guide-preview-limit').textContent = formatBytes(config.maxPreviewBytes);
  $('#guide-scopes').textContent = config.temporaryManagerAccessAllowed
    ? 'https://www.googleapis.com/auth/drive.readonly, https://www.googleapis.com/auth/drive'
    : 'https://www.googleapis.com/auth/drive.readonly';

  const completeInput = $('input[value="complete"]');
  const completeCard = $('#complete-mode-card');
  completeInput.disabled = !config.temporaryManagerAccessAllowed;
  completeCard.classList.toggle('disabled', !config.temporaryManagerAccessAllowed);
  if (!config.temporaryManagerAccessAllowed) completeCard.title = 'サーバー設定で無効です';

  const leaseSelect = $('#lease-minutes');
  for (const option of leaseSelect.options) {
    option.disabled = Number(option.value) > config.temporaryAccessMaxMinutes;
    option.selected = Number(option.value) === config.temporaryAccessDefaultMinutes;
  }
  if (![...leaseSelect.options].some((option) => option.selected && !option.disabled)) {
    [...leaseSelect.options].find((option) => !option.disabled).selected = true;
  }
  if (config.sampleDriveId && !$('#drive-id').value) {
    $('#drive-id').value = config.sampleDriveId;
    $('#clear-drive-id').hidden = false;
  }
  if (config.sampleUserEmail && !$('#user-email').value) $('#user-email').value = config.sampleUserEmail;
}

function switchView(viewId) {
  $$('.content-view').forEach((view) => {
    const active = view.id === viewId;
    view.hidden = !active;
    view.classList.toggle('active-view', active);
  });
  $$('.nav-item[data-view]').forEach((button) => button.classList.toggle('active', button.dataset.view === viewId));
  const labels = { 'audit-view': 'ドライブ監査', 'history-view': '監査履歴', 'events-view': '操作証跡', 'guide-view': '設定ガイド' };
  $('#current-section').textContent = labels[viewId] || '';
  $('.sidebar').classList.remove('mobile-open');
  if (viewId === 'history-view') loadHistory();
  if (viewId === 'events-view') loadEvents();
}

async function refreshAudits() {
  try {
    const result = await api('/api/audits');
    renderRecent(result.items || []);
    renderHistory(result.items || []);
  } catch (error) {
    toast('監査履歴を取得できませんでした', error.message, 'error');
  }
}

function renderRecent(items) {
  const container = $('#recent-audits');
  const recent = items.slice(0, 3);
  if (!recent.length) {
    container.innerHTML = '<div class="empty-inline">まだ監査履歴はありません。</div>';
    return;
  }
  container.innerHTML = recent.map((audit) => `
    <button class="recent-item" type="button" data-audit-id="${escapeHtml(audit.id)}">
      <span class="recent-icon">${auditSourceType(audit) === 'myDrive' ? icons.access : icons.folder}</span>
      <span><strong>${escapeHtml(audit.driveName || truncateId(auditTarget(audit)))}</strong><small>${auditSourceType(audit) === 'myDrive' ? 'マイドライブ' : '共有ドライブ'} · ${formatDate(audit.createdAt)} · ${escapeHtml(statusLabel(audit.status))}</small></span>
      <span class="recent-score">${audit.riskScore ?? '—'}</span>
    </button>`).join('');
  $$('[data-audit-id]', container).forEach((button) => button.addEventListener('click', () => openAudit(button.dataset.auditId)));
}

function statusLabel(status) {
  return { queued: '待機中', scanning: '監査中', complete: '完了', failed: '失敗', access_required: '権限が必要' }[status] || status;
}

function renderHistory(items) {
  const body = $('#history-body');
  $('#history-empty').hidden = items.length > 0;
  body.innerHTML = items.map((audit) => `
    <tr>
      <td>${formatDate(audit.createdAt)}</td>
      <td><div class="history-drive"><strong>${escapeHtml(audit.driveName || '名称取得前')}</strong><small>${auditSourceType(audit) === 'myDrive' ? 'マイドライブ · ' : '共有ドライブ · '}${escapeHtml(auditTarget(audit))}</small></div></td>
      <td><span class="status-chip ${escapeHtml(audit.status)}">${escapeHtml(statusLabel(audit.status))}</span></td>
      <td>${audit.itemCount?.toLocaleString('ja-JP') ?? '—'}</td>
      <td><strong>${audit.riskScore ?? '—'}</strong></td>
      <td><button class="row-action" type="button" data-open-audit="${escapeHtml(audit.id)}" aria-label="監査を開く">${icons.arrow}</button></td>
    </tr>`).join('');
  $$('[data-open-audit]', body).forEach((button) => button.addEventListener('click', () => openAudit(button.dataset.openAudit)));
}

async function loadHistory() {
  await refreshAudits();
}

async function openAudit(auditId) {
  try {
    const audit = await api(`/api/audits/${encodeURIComponent(auditId)}`);
    state.currentAudit = audit;
    switchView('audit-view');
    if (audit.status === 'complete') renderAudit(audit);
    else if (['failed', 'access_required'].includes(audit.status)) renderAuditError(audit);
    else {
      showProgress(audit);
      pollAudit(audit.id);
    }
  } catch (error) {
    toast('監査結果を開けませんでした', error.message, 'error');
  }
}

function updateModeCards() {
  const selected = $('input[name="auditMode"]:checked')?.value || 'standard';
  $$('[data-mode-card]').forEach((card) => card.classList.toggle('selected', card.dataset.modeCard === selected));
  $('#temporary-access-options').hidden = selected !== 'complete';
}

function updateTargetType() {
  const sourceType = $('input[name="sourceType"]:checked')?.value || 'sharedDrive';
  $$('[data-target-card]').forEach((card) => card.classList.toggle('selected', card.dataset.targetCard === sourceType));
  const myDrive = sourceType === 'myDrive';
  $('#shared-drive-fields').hidden = myDrive;
  $('#my-drive-fields').hidden = !myDrive;
  $('#shared-drive-mode-section').hidden = myDrive;
  $('#my-drive-scope-note').hidden = !myDrive;
  $('#drive-id').required = !myDrive;
  $('#user-email').required = myDrive;
  if (myDrive) {
    $('input[name="auditMode"][value="standard"]').checked = true;
    $('#temporary-ack').checked = false;
  }
  updateModeCards();
}

async function startAudit(event) {
  event.preventDefault();
  const sourceType = $('input[name="sourceType"]:checked')?.value || 'sharedDrive';
  const driveId = $('#drive-id').value.trim();
  const userEmail = $('#user-email').value.trim();
  const completeAudit = sourceType === 'sharedDrive' && $('input[name="auditMode"]:checked')?.value === 'complete';
  if (completeAudit && !$('#temporary-ack').checked) {
    toast('確認が必要です', '一時 Manager 権限に関する確認欄を選択してください。', 'error');
    $('#temporary-ack').focus();
    return;
  }

  const button = $('#start-audit-button');
  button.disabled = true;
  try {
    const audit = await api('/api/audits', {
      method: 'POST',
      body: JSON.stringify({
        sourceType,
        driveId: sourceType === 'sharedDrive' ? driveId : undefined,
        userEmail: sourceType === 'myDrive' ? userEmail : undefined,
        completeAudit,
        leaseMinutes: Number($('#lease-minutes').value),
        acknowledgeTemporaryManagerAccess: completeAudit,
      }),
    });
    state.currentAudit = audit;
    showProgress(audit);
    pollAudit(audit.id);
    refreshAudits();
  } catch (error) {
    toast('監査を開始できませんでした', error.message, 'error');
  } finally {
    button.disabled = false;
  }
}

function showOnlyAuditPanel(panel) {
  ['#audit-start-panel', '#audit-progress-panel', '#audit-error-panel', '#audit-result-panel'].forEach((selector) => {
    $(selector).hidden = selector !== panel;
  });
}

function showProgress(audit) {
  showOnlyAuditPanel('#audit-progress-panel');
  $('#progress-title').textContent = auditSourceType(audit) === 'myDrive'
    ? `${audit.input.userEmail} のマイドライブを検査しています`
    : '共有ドライブを検査しています';
  updateProgress(audit);
}

function updateProgress(audit) {
  const progress = audit.progress || {};
  const stageValues = { queued: 5, drive: 14, permissions: 31, files: Math.min(92, 48 + Math.log10((progress.filesScanned || 0) + 1) * 11), complete: 100, failed: 100 };
  $('#audit-progress').value = stageValues[progress.stage] ?? 10;
  $('#progress-message').textContent = progress.message || '監査を実行しています';
  const order = ['drive', 'permissions', 'files', 'complete'];
  const activeIndex = Math.max(0, order.indexOf(progress.stage));
  $$('.progress-stages span').forEach((span, index) => span.classList.toggle('active', index <= activeIndex));
}

function stopPolling() {
  state.pollGeneration += 1;
  clearTimeout(state.pollTimer);
  state.pollTimer = null;
}

function pollAudit(auditId) {
  stopPolling();
  const generation = state.pollGeneration;
  const tick = async () => {
    if (generation !== state.pollGeneration) return;
    try {
      const audit = await api(`/api/audits/${encodeURIComponent(auditId)}`);
      if (generation !== state.pollGeneration) return;
      state.currentAudit = audit;
      if (audit.status === 'complete') {
        stopPolling();
        renderAudit(audit);
        refreshAudits();
        return;
      }
      if (['failed', 'access_required'].includes(audit.status)) {
        stopPolling();
        renderAuditError(audit);
        refreshAudits();
        return;
      }
      updateProgress(audit);
      state.pollTimer = setTimeout(tick, 850);
    } catch (error) {
      stopPolling();
      toast('監査状態を確認できませんでした', error.message, 'error');
    }
  };
  tick();
}

function renderAuditError(audit) {
  showOnlyAuditPanel('#audit-error-panel');
  const accessMessage = audit.status === 'access_required'
    ? auditSourceType(audit) === 'myDrive'
      ? '対象ユーザーとして委任できません。ユーザーの状態、許可ドメイン、ドメイン全体の委任、Drive 読み取りスコープを確認してください。'
      : '監査者がこの共有ドライブの内容を閲覧できません。既存の Manager 権限を使用するか、設定で許可されていれば完全監査モードを選択してください。'
    : audit.error?.message;
  $('#audit-error-message').textContent = accessMessage || '監査処理でエラーが発生しました。';
  $('#audit-error-code').textContent = audit.error?.code || 'AUDIT_FAILED';
}

function scoreLabel(score) {
  if (score >= 90) return '良好';
  if (score >= 75) return '概ね良好';
  if (score >= 60) return '要確認';
  if (score >= 40) return '改善が必要';
  return '重大な改善が必要';
}

function renderAudit(audit) {
  showOnlyAuditPanel('#audit-result-panel');
  state.currentAudit = audit;
  state.filePage = 1;
  const summary = audit.summary;
  const myDrive = auditSourceType(audit) === 'myDrive';
  const target = myDrive ? audit.input.userEmail : audit.input.driveId;
  $('#result-drive-name').textContent = audit.drive?.name || (myDrive ? 'マイドライブ' : '共有ドライブ');
  $('#result-drive-id').textContent = myDrive ? target : truncateId(target);
  $('#result-drive-id').title = target;
  $('#result-generated-at').textContent = `監査完了 ${formatDate(summary.generatedAt)}`;
  $('#export-json').href = `/api/audits/${audit.id}/report.json`;
  $('#export-csv').href = `/api/audits/${audit.id}/report.csv`;
  $('#risk-score').textContent = summary.riskScore;
  $('#risk-grade-label').textContent = `${summary.riskGrade} · ${scoreLabel(summary.riskScore)}`;
  const circumference = 2 * Math.PI * 48;
  $('#score-ring-value').setAttribute('stroke-dashoffset', String(circumference * (1 - summary.riskScore / 100)));
  $('#metric-items').textContent = summary.itemCount.toLocaleString('ja-JP');
  $('#metric-file-folder').textContent = `${summary.fileCount.toLocaleString('ja-JP')}ファイル · ${summary.folderCount.toLocaleString('ja-JP')}フォルダ`;
  $('#metric-high-risk').textContent = ((summary.severityCounts.critical || 0) + (summary.severityCounts.high || 0)).toLocaleString('ja-JP');
  $('#metric-external-label').textContent = myDrive ? '外部共有先' : '外部メンバー';
  $('#metric-external').textContent = (summary.externalPrincipalCount ?? summary.externalMemberCount).toLocaleString('ja-JP');
  $('#metric-managers').textContent = myDrive
    ? `共有先 ${(summary.sharedPrincipalCount ?? audit.members.length).toLocaleString('ja-JP')}件`
    : `Manager ${summary.managerCount.toLocaleString('ja-JP')}名`;
  $('#tab-file-count').textContent = summary.itemCount.toLocaleString('ja-JP');
  $('#tab-member-count').textContent = audit.members.length.toLocaleString('ja-JP');
  $('#members-tab-label').textContent = myDrive ? '共有先と監査範囲' : 'メンバーと設定';
  renderCoverage(audit.coverage);
  renderLease(audit.accessLease);
  renderFindings(audit.findings);
  renderExposure(summary.exposureCounts || {});
  renderAuditMeta(audit);
  renderMembers(audit);
  selectResultTab('overview-panel');
  loadFiles();
}

function renderCoverage(coverage) {
  const complete = coverage.level === 'complete' && !coverage.truncated && !coverage.incompleteSearch;
  $('#coverage-strip').classList.toggle('limited', !complete);
  $('#coverage-title').textContent = complete ? '完全カバレッジ' : 'カバレッジに注意が必要';
  $('#coverage-note').textContent = coverage.notes + (coverage.truncated ? ` 最大${coverage.maxFiles.toLocaleString('ja-JP')}件で打ち切られました。` : '');
  $('#coverage-badge').textContent = complete ? 'COMPLETE' : 'LIMITED';
}

function renderLease(lease) {
  clearInterval(state.leaseTimer);
  const banner = $('#lease-banner');
  if (!lease?.active) {
    banner.hidden = true;
    return;
  }
  banner.hidden = false;
  banner.classList.toggle('cleanup-failed', Boolean(lease.cleanupFailed));
  const title = $('strong', banner.querySelector('div:nth-child(2)'));
  const description = $('p', banner.querySelector('div:nth-child(2)'));
  if (lease.cleanupFailed) {
    title.textContent = '一時 Manager アクセスの自動解除に失敗しました';
    description.textContent = '管理コンソールで権限を確認し、再解除してください。';
    $('#revoke-access').textContent = '解除を再試行';
  } else {
    title.textContent = '一時 Manager アクセスが有効です';
    description.textContent = '本文確認が完了したら、期限を待たずに解除してください。';
    $('#revoke-access').textContent = '今すぐ解除';
  }
  let refreshedAfterExpiry = false;
  const update = async () => {
    const remaining = Math.max(0, Date.parse(lease.expiresAt) - Date.now());
    const minutes = Math.floor(remaining / 60_000);
    const seconds = Math.floor((remaining % 60_000) / 1000);
    $('#lease-countdown').textContent = remaining > 0
      ? `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`
      : '解除処理中';
    if (!remaining && !refreshedAfterExpiry) {
      refreshedAfterExpiry = true;
      setTimeout(async () => {
        try {
          const updated = await api(`/api/audits/${state.currentAudit.id}`);
          state.currentAudit = updated;
          renderLease(updated.accessLease);
          if (!updated.accessLease?.active) toast('一時 Manager アクセスを解除しました');
        } catch {}
      }, 1200);
    }
  };
  update();
  state.leaseTimer = setInterval(update, 1000);
}

function renderFindings(findings) {
  $('#finding-count').textContent = findings.length;
  const container = $('#findings-list');
  if (!findings.length) {
    container.innerHTML = `<div class="no-findings">${icons.check}<strong>優先対応が必要な項目はありません</strong><p>現在のルールでは重大な共有リスクを検出しませんでした。</p></div>`;
    return;
  }
  container.innerHTML = findings.map((finding) => `
    <article class="finding-item">
      <span class="severity-mark ${escapeHtml(finding.severity)}">${finding.severity === 'low' ? icons.eye : icons.alert}</span>
      <div><h3>${escapeHtml(finding.title)}</h3><p>${escapeHtml(finding.description)}</p><span class="finding-recommendation">対処: ${escapeHtml(finding.recommendation)}</span></div>
      <span class="finding-count">${Number(finding.count).toLocaleString('ja-JP')}</span>
    </article>`).join('');
}

function renderExposure(counts) {
  const labels = [['public', '一般公開'], ['external', '外部共有'], ['domain', 'ドメイン'], ['restricted', '制限付き']];
  const total = Object.values(counts).reduce((sum, count) => sum + Number(count || 0), 0) || 1;
  $('#exposure-chart').innerHTML = labels.map(([key, label]) => {
    const count = Number(counts[key] || 0);
    const bucket = Math.min(100, Math.round((count / total) * 10) * 10);
    return `<div class="exposure-row"><span>${label}</span><div class="mini-bar"><i class="${key} bar-${bucket}"></i></div><strong>${count.toLocaleString('ja-JP')}</strong></div>`;
  }).join('');
}

function renderAuditMeta(audit) {
  const myDrive = auditSourceType(audit) === 'myDrive';
  $('#audit-meta').innerHTML = `
    <div><dt>監査 ID</dt><dd title="${escapeHtml(audit.id)}">${escapeHtml(truncateId(audit.id))}</dd></div>
    <div><dt>監査対象</dt><dd>${myDrive ? 'ユーザーのマイドライブ' : '共有ドライブ'}</dd></div>
    <div><dt>監査モード</dt><dd>${myDrive ? '所有ファイル監査（読み取り専用）' : audit.input.completeAudit ? '完全監査' : '標準監査'}</dd></div>
    <div><dt>総データ量</dt><dd>${formatBytes(audit.summary.totalBytes)}</dd></div>
    <div><dt>最終更新</dt><dd>${formatDate(audit.summary.lastModifiedAt, false)}</dd></div>
    ${myDrive
      ? `<div><dt>対象ユーザー</dt><dd>${escapeHtml(audit.input.userEmail)}</dd></div>`
      : `<div><dt>ドライブ作成</dt><dd>${formatDate(audit.drive?.createdTime, false)}</dd></div>`}
    <div><dt>結果保持期限</dt><dd>${formatDate(audit.expiresAt)}</dd></div>`;
}

function renderMembers(audit) {
  const members = audit.members || [];
  const restrictions = audit.drive?.restrictions || {};
  const myDrive = auditSourceType(audit) === 'myDrive';
  $('#member-count').textContent = members.length;
  $('#members-empty').hidden = members.length > 0;
  $('#members-heading').textContent = myDrive ? 'ファイルの共有先' : '共有ドライブ メンバー';
  $('#members-description').textContent = myDrive ? '所有ファイルに設定された共有権限を重複排除しています。' : 'ルートに設定された権限です。';
  $('#restrictions-heading').textContent = myDrive ? '監査範囲' : 'ドライブ制限';
  $('#restrictions-description').textContent = myDrive ? '今回の取得条件' : '現在のポリシー設定';
  const trustedDomains = state.config.trustedDomains || [state.config.primaryDomain];
  $('#members-body').innerHTML = members.map((member) => {
    const identifier = member.emailAddress || member.domain || member.displayName || member.type;
    const permissionDomain = member.emailAddress?.toLowerCase().split('@')[1] || member.domain?.toLowerCase();
    const external = member.type !== 'anyone' && Boolean(permissionDomain && !trustedDomains.includes(permissionDomain));
    const initial = (member.displayName || identifier || '?').slice(0, 1).toUpperCase();
    const status = member.deleted ? '削除済み' : member.type === 'anyone' ? '一般公開' : external ? '外部' : '組織内';
    return `<tr><td><div class="member-cell"><span class="member-avatar">${escapeHtml(initial)}</span><span><strong>${escapeHtml(member.displayName || identifier)}</strong><small>${escapeHtml(identifier)}</small></span></div></td><td>${escapeHtml(labelType(member.type))}</td><td><strong>${escapeHtml(labelRole(member.role))}</strong>${myDrive ? `<small class="role-scope">${Number(member.fileCount || 0).toLocaleString('ja-JP')}項目</small>` : ''}</td><td><span class="pill ${member.type === 'anyone' ? 'public' : external ? 'external' : 'restricted'}">${status}</span></td></tr>`;
  }).join('');

  if (myDrive) {
    const settings = [
      ['委任対象ユーザー', audit.input.userEmail],
      ['所有者フィルター', '適用'],
      ['共有アイテム／共有ドライブ', '除外'],
      ['ゴミ箱', '除外'],
      ['OAuth アクセス', '読み取り専用'],
    ];
    $('#restrictions-list').innerHTML = settings.map(([label, value]) => `
      <div class="setting-row"><span>${escapeHtml(label)}</span><span class="setting-value on">${escapeHtml(value)}</span></div>`).join('');
  } else {
    const settings = [
      ['組織外ユーザーのみ', restrictions.domainUsersOnly, true],
      ['ドライブ メンバーのみ', restrictions.driveMembersOnly, true],
      ['ダウンロード制限', restrictions.copyRequiresWriterPermission || Boolean(restrictions.downloadRestriction), false],
      ['管理者による制限管理', restrictions.adminManagedRestrictions, false],
      ['フォルダ共有は Manager のみ', restrictions.sharingFoldersRequiresOrganizerPermission, false],
    ];
    $('#restrictions-list').innerHTML = settings.map(([label, enabled, warnWhenOff]) => `
      <div class="setting-row"><span>${escapeHtml(label)}</span><span class="setting-value ${enabled ? 'on' : `off ${warnWhenOff ? 'warning' : ''}`}">${enabled ? '有効' : '無効'}</span></div>`).join('');
  }
}

function selectResultTab(panelId) {
  $$('.result-tab').forEach((tab) => tab.classList.toggle('active', tab.dataset.resultTab === panelId));
  $$('.result-tab-panel').forEach((panel) => {
    const active = panel.id === panelId;
    panel.hidden = !active;
    panel.classList.toggle('active', active);
  });
  if (panelId === 'files-panel') loadFiles();
}

async function loadFiles() {
  const audit = state.currentAudit;
  if (!audit?.id || audit.status !== 'complete') return;
  const params = new URLSearchParams({
    page: String(state.filePage),
    pageSize: '50',
    ...state.fileFilters,
  });
  try {
    const result = await api(`/api/audits/${audit.id}/files?${params}`);
    state.filePages = result.pagination.pages;
    renderFiles(result);
  } catch (error) {
    toast('ファイル一覧を取得できませんでした', error.message, 'error');
  }
}

function renderFiles(result) {
  const body = $('#files-body');
  $('#files-empty').hidden = result.items.length > 0;
  body.innerHTML = result.items.map((file) => `
    <tr>
      <td><div class="file-name-cell"><span class="file-icon ${escapeHtml(file.category)}">${icons[file.category] || icons.other}</span><span><strong>${escapeHtml(file.name)}</strong><small title="${escapeHtml(file.path)}">${escapeHtml(file.parentPath || 'ドライブ直下')}</small></span></div></td>
      <td><span class="pill ${escapeHtml(file.exposure)}">${escapeHtml(labelExposure(file.exposure))}</span></td>
      <td><span class="pill ${escapeHtml(file.riskLevel)}">${escapeHtml(labelRisk(file.riskLevel))}</span></td>
      <td>${formatDate(file.modifiedTime, false)}</td>
      <td class="right">${file.category === 'folder' ? '—' : formatBytes(file.size || file.quotaBytesUsed)}</td>
      <td><button class="row-action" type="button" data-file-id="${escapeHtml(file.id)}" aria-label="${escapeHtml(file.name)}の詳細を開く">${icons.arrow}</button></td>
    </tr>`).join('');
  $$('[data-file-id]', body).forEach((button) => button.addEventListener('click', () => openFile(button.dataset.fileId)));
  const { page, pages, pageSize, total } = result.pagination;
  const from = total ? (page - 1) * pageSize + 1 : 0;
  const to = Math.min(total, page * pageSize);
  $('#files-range').textContent = `${from.toLocaleString('ja-JP')}–${to.toLocaleString('ja-JP')} / ${total.toLocaleString('ja-JP')}件`;
  $('#page-label').textContent = `${page.toLocaleString('ja-JP')} / ${pages.toLocaleString('ja-JP')}`;
  $('#previous-page').disabled = page <= 1;
  $('#next-page').disabled = page >= pages;
}

function resetFileFilters() {
  state.filePage = 1;
  state.fileFilters = { query: '', category: 'all', risk: 'all', exposure: 'all', sort: 'risk' };
  $('#file-search').value = '';
  $('#category-filter').value = 'all';
  $('#risk-filter').value = 'all';
  $('#exposure-filter').value = 'all';
  $('#sort-files').value = 'risk';
}

async function openFile(fileId) {
  try {
    const result = await api(`/api/audits/${state.currentAudit.id}/files/${encodeURIComponent(fileId)}`);
    state.selectedFile = result.file;
    renderDrawer(result.file);
    $('#drawer-backdrop').hidden = false;
    $('#file-drawer').setAttribute('aria-hidden', 'false');
    requestAnimationFrame(() => $('#file-drawer').classList.add('open'));
    setTimeout(() => $('#close-drawer').focus(), 220);
  } catch (error) {
    toast('ファイル詳細を取得できませんでした', error.message, 'error');
  }
}

function renderDrawer(file) {
  $('#drawer-title').textContent = file.name;
  $('#drawer-path').textContent = file.parentPath || 'ドライブ直下';
  $('#drawer-file-icon').className = `file-icon large ${file.category}`;
  $('#drawer-file-icon').innerHTML = icons[file.category] || icons.other;
  $('#drawer-badges').innerHTML = `<span class="pill ${escapeHtml(file.exposure)}">${escapeHtml(labelExposure(file.exposure))}</span><span class="pill ${escapeHtml(file.riskLevel)}">リスク: ${escapeHtml(labelRisk(file.riskLevel))}</span>`;

  const risk = $('#drawer-risk');
  if (file.riskReasons?.length) {
    risk.innerHTML = `<div class="risk-callout">${icons.alert}<div><strong>${file.riskReasons.map((item) => escapeHtml(item.label)).join(' / ')}</strong><p>共有範囲と業務上の必要性を確認してください。</p></div></div>`;
  } else {
    risk.innerHTML = `<div class="risk-callout none">${icons.check}<div><strong>現在のルールでリスク検出なし</strong><p>内容の機密性や業務上の妥当性は別途確認してください。</p></div></div>`;
  }
  const metadata = [
    ['ファイル形式', file.mimeType], ['分類', file.category], ['サイズ', formatBytes(file.size || file.quotaBytesUsed)], ['更新日時', formatDate(file.modifiedTime)],
    ['作成日時', formatDate(file.createdTime)], ['最終更新者', file.lastModifyingUser?.emailAddress || file.lastModifyingUser?.displayName || '—'],
    ['バージョン', file.version || '—'], ['ファイル ID', truncateId(file.id)],
  ];
  $('#drawer-metadata').innerHTML = metadata.map(([label, value]) => `<div><dt>${escapeHtml(label)}</dt><dd title="${escapeHtml(value)}">${escapeHtml(value)}</dd></div>`).join('');
  $('#drawer-hash').textContent = file.sha256Checksum || file.md5Checksum || 'ハッシュ値なし（Google Workspace 形式など）';
  renderDrawerPermissions(file.permissions || []);
  resetPreview(file);
  selectDrawerTab('drawer-overview');
}

function renderDrawerPermissions(permissions) {
  const container = $('#drawer-permission-list');
  if (!permissions.length) {
    container.innerHTML = '<div class="empty-inline">個別の権限情報は返されませんでした。親フォルダから継承されている可能性があります。</div>';
    return;
  }
  container.innerHTML = permissions.map((permission) => {
    const identifier = permission.emailAddress || permission.domain || (permission.type === 'anyone' ? 'リンクを知っている全員' : permission.displayName) || '不明';
    const initial = identifier.slice(0, 1).toUpperCase();
    const inherited = permission.permissionDetails?.some((detail) => detail.inherited);
    return `<div class="permission-item"><span class="member-avatar">${escapeHtml(initial)}</span><span><strong>${escapeHtml(identifier)}</strong><small>${escapeHtml(labelType(permission.type))}${inherited ? ' · 継承' : ' · 直接'}</small></span><span class="status-chip">${escapeHtml(labelRole(permission.role))}</span></div>`;
  }).join('');
}

function resetPreview(file) {
  $('#preview-gate').hidden = false;
  $('#preview-loading').hidden = true;
  $('#preview-result').hidden = true;
  $('#preview-result').replaceChildren();
  const loadButton = $('#load-preview');
  const download = $('#download-file');
  const isFolder = file.category === 'folder';
  loadButton.disabled = isFolder || file.capabilities?.canDownload === false;
  loadButton.textContent = isFolder ? 'フォルダは本文なし' : file.capabilities?.canDownload === false ? 'ダウンロード制限あり' : '本文を読み込む';
  download.href = isFolder ? '#' : `/api/audits/${state.currentAudit.id}/files/${file.id}/content?download=1`;
  download.setAttribute('aria-disabled', isFolder ? 'true' : 'false');
}

function selectDrawerTab(panelId) {
  $$('.drawer-tab').forEach((tab) => tab.classList.toggle('active', tab.dataset.drawerTab === panelId));
  $$('.drawer-panel').forEach((panel) => {
    const active = panel.id === panelId;
    panel.hidden = !active;
    panel.classList.toggle('active', active);
  });
}

async function loadPreview() {
  const file = state.selectedFile;
  if (!file) return;
  $('#preview-gate').hidden = true;
  $('#preview-result').hidden = true;
  $('#preview-loading').hidden = false;
  try {
    const preview = await api(`/api/audits/${state.currentAudit.id}/files/${file.id}/preview`);
    renderPreview(preview, file);
  } catch (error) {
    renderPreviewError(error.message);
  } finally {
    $('#preview-loading').hidden = true;
    $('#preview-result').hidden = false;
  }
}

function renderPreview(preview, file) {
  const container = $('#preview-result');
  container.replaceChildren();
  if (preview.kind === 'text') {
    const pre = document.createElement('pre');
    pre.textContent = preview.text || '(空のファイル)';
    container.append(pre);
    if (preview.truncated) {
      const note = document.createElement('div');
      note.className = 'preview-truncated';
      note.textContent = '安全上の上限に達したため、先頭部分のみ表示しています。';
      container.append(note);
    }
    return;
  }
  if (preview.kind === 'image') {
    const image = document.createElement('img');
    image.src = preview.rawUrl;
    image.alt = `${file.name} のプレビュー`;
    container.append(image);
    return;
  }
  if (preview.kind === 'pdf') {
    const frame = document.createElement('iframe');
    frame.src = preview.rawUrl;
    frame.title = `${file.name} のPDFプレビュー`;
    container.append(frame);
    return;
  }
  renderPreviewMessage(preview.message || 'この形式はプレビューできません。');
}

function renderPreviewMessage(message) {
  const container = $('#preview-result');
  container.innerHTML = `<div class="preview-message">${icons.eye}<strong>ブラウザ内プレビュー非対応</strong><p>${escapeHtml(message)}</p></div>`;
}

function renderPreviewError(message) {
  const container = $('#preview-result');
  container.innerHTML = `<div class="preview-message">${icons.alert}<strong>本文を取得できませんでした</strong><p>${escapeHtml(message)}</p></div>`;
}

function closeDrawer() {
  $('#file-drawer').classList.remove('open');
  $('#file-drawer').setAttribute('aria-hidden', 'true');
  setTimeout(() => { $('#drawer-backdrop').hidden = true; }, 230);
  state.selectedFile = null;
}

async function revokeAccess() {
  if (!state.currentAudit?.accessLease?.active) return;
  if (!window.confirm('一時 Manager アクセスを今すぐ解除しますか？\n解除後は限定アクセス フォルダの本文を開けない場合があります。')) return;
  const button = $('#revoke-access');
  button.disabled = true;
  try {
    const result = await api(`/api/audits/${state.currentAudit.id}/access`, { method: 'DELETE' });
    state.currentAudit.accessLease = result.accessLease;
    renderLease(result.accessLease);
    toast('一時 Manager アクセスを解除しました');
  } catch (error) {
    toast('一時アクセスを解除できませんでした', error.message, 'error');
    const updated = await api(`/api/audits/${state.currentAudit.id}`).catch(() => null);
    if (updated) {
      state.currentAudit = updated;
      renderLease(updated.accessLease);
    }
  } finally {
    button.disabled = false;
  }
}

function showAuditStart() {
  stopPolling();
  clearInterval(state.leaseTimer);
  resetFileFilters();
  state.currentAudit = null;
  showOnlyAuditPanel('#audit-start-panel');
  (($('input[name="sourceType"]:checked')?.value === 'myDrive') ? $('#user-email') : $('#drive-id')).focus();
  refreshAudits();
}

async function loadEvents() {
  try {
    const result = await api('/api/events?limit=200');
    const items = result.items || [];
    $('#events-empty').hidden = items.length > 0;
    $('#events-list').innerHTML = items.map(renderEvent).join('');
  } catch (error) {
    toast('操作証跡を取得できませんでした', error.message, 'error');
  }
}

function eventInfo(event) {
  if (event.outcome === 'failure') return { title: '操作に失敗', kind: 'failure', icon: icons.alert };
  if (event.event.includes('preview') || event.event.includes('download') || event.event.includes('inline')) return { title: event.event.includes('download') ? 'ファイルをダウンロード' : 'ファイル本文を表示', kind: 'content', icon: icons.eye };
  if (event.event.includes('report')) return { title: '監査レポートを出力', kind: 'report', icon: icons.report };
  if (event.event.includes('temporary_access.granted')) return { title: '一時 Manager アクセスを付与', kind: 'access', icon: icons.access };
  if (event.event.includes('temporary_access.revoked') || event.event.includes('recovered')) return { title: '一時 Manager アクセスを解除', kind: 'access', icon: icons.access };
  if (event.event === 'audit.started') return { title: event.sourceType === 'myDrive' ? 'マイドライブ監査を開始' : '共有ドライブ監査を開始', kind: 'access', icon: icons.access };
  if (event.event === 'audit.completed') return { title: event.sourceType === 'myDrive' ? 'マイドライブ監査が完了' : '共有ドライブ監査が完了', kind: 'report', icon: icons.check };
  return { title: event.event, kind: 'access', icon: icons.report };
}

function renderEvent(event) {
  const info = eventInfo(event);
  const identifiers = [event.subjectEmail && `user:${event.subjectEmail}`, event.driveId && `drive:${truncateId(event.driveId)}`, event.fileId && `file:${truncateId(event.fileId)}`, event.requestId && `req:${truncateId(event.requestId)}`].filter(Boolean).join(' · ');
  return `<article class="event-item"><span class="event-icon ${info.kind}">${info.icon}</span><div><strong>${escapeHtml(info.title)}</strong><p>${escapeHtml(identifiers || event.detail || '—')}</p></div><time datetime="${escapeHtml(event.timestamp)}">${formatDate(event.timestamp)}</time></article>`;
}

function wireEvents() {
  $('#login-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = $('#login-button');
    const errorBox = $('#login-error');
    button.disabled = true;
    errorBox.hidden = true;
    try {
      const session = await api('/api/login', { method: 'POST', body: JSON.stringify({ password: $('#password').value }) });
      $('#password').value = '';
      await enterApp(session);
    } catch (error) {
      errorBox.textContent = error.message;
      errorBox.hidden = false;
    } finally {
      button.disabled = false;
    }
  });
  $('#toggle-password').addEventListener('click', () => {
    const input = $('#password');
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    $('#toggle-password').setAttribute('aria-label', show ? 'パスワードを隠す' : 'パスワードを表示');
  });
  $('#logout-button').addEventListener('click', async () => {
    try { await api('/api/logout', { method: 'POST' }); } catch {}
    showLogin();
  });
  $$('.nav-item[data-view]').forEach((button) => button.addEventListener('click', () => switchView(button.dataset.view)));
  $$('[data-view-link]').forEach((button) => button.addEventListener('click', () => switchView(button.dataset.viewLink)));
  $('#mobile-menu').addEventListener('click', () => $('.sidebar').classList.toggle('mobile-open'));
  $('#audit-form').addEventListener('submit', startAudit);
  $$('input[name="sourceType"]').forEach((input) => input.addEventListener('change', updateTargetType));
  $$('input[name="auditMode"]').forEach((input) => input.addEventListener('change', updateModeCards));
  $('#drive-id').addEventListener('input', (event) => { $('#clear-drive-id').hidden = !event.target.value; });
  $('#clear-drive-id').addEventListener('click', () => { $('#drive-id').value = ''; $('#clear-drive-id').hidden = true; $('#drive-id').focus(); });
  $('#retry-audit').addEventListener('click', showAuditStart);
  $('#back-to-new-audit').addEventListener('click', showAuditStart);
  $('#new-audit-button').addEventListener('click', showAuditStart);
  $('#revoke-access').addEventListener('click', revokeAccess);
  $$('.result-tab').forEach((tab) => tab.addEventListener('click', () => selectResultTab(tab.dataset.resultTab)));
  $$('.drawer-tab').forEach((tab) => tab.addEventListener('click', () => selectDrawerTab(tab.dataset.drawerTab)));
  $('#close-drawer').addEventListener('click', closeDrawer);
  $('#drawer-backdrop').addEventListener('click', closeDrawer);
  $('#load-preview').addEventListener('click', loadPreview);
  $('#download-file').addEventListener('click', (event) => {
    if (event.currentTarget.getAttribute('aria-disabled') === 'true') event.preventDefault();
  });
  $('#refresh-events').addEventListener('click', loadEvents);
  $('#file-search').addEventListener('input', (event) => {
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(() => {
      state.fileFilters.query = event.target.value;
      state.filePage = 1;
      loadFiles();
    }, 280);
  });
  [['#category-filter', 'category'], ['#risk-filter', 'risk'], ['#exposure-filter', 'exposure'], ['#sort-files', 'sort']].forEach(([selector, key]) => {
    $(selector).addEventListener('change', (event) => {
      state.fileFilters[key] = event.target.value;
      state.filePage = 1;
      loadFiles();
    });
  });
  $('#previous-page').addEventListener('click', () => { if (state.filePage > 1) { state.filePage -= 1; loadFiles(); } });
  $('#next-page').addEventListener('click', () => { if (state.filePage < state.filePages) { state.filePage += 1; loadFiles(); } });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && $('#file-drawer').classList.contains('open')) closeDrawer();
  });
}

async function init() {
  wireEvents();
  updateTargetType();
  updateModeCards();
  try {
    const session = await api('/api/session');
    if (session.authenticated) await enterApp(session);
    else showLogin();
  } catch (error) {
    showLogin();
    $('#login-error').textContent = 'サーバーへ接続できません。起動状態を確認してください。';
    $('#login-error').hidden = false;
  }
}

init();
