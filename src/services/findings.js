const FOLDER_MIME = 'application/vnd.google-apps.folder';
const GOOGLE_PREFIX = 'application/vnd.google-apps.';
const RISK_ORDER = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };

function emailDomain(email) {
  return String(email || '').toLowerCase().split('@')[1] || '';
}

function isExternalPermission(permission, trustedDomains) {
  if (permission.type === 'anyone') return false;
  if (permission.type === 'domain') return !trustedDomains.includes(String(permission.domain || '').toLowerCase());
  if (permission.type === 'user' || permission.type === 'group') {
    const domain = emailDomain(permission.emailAddress);
    return Boolean(domain && !trustedDomains.includes(domain));
  }
  return false;
}

export function categoryForMime(mimeType = '', name = '') {
  const lowerName = name.toLowerCase();
  if (mimeType === FOLDER_MIME) return 'folder';
  if (mimeType === 'application/vnd.google-apps.document') return 'document';
  if (mimeType === 'application/vnd.google-apps.spreadsheet') return 'spreadsheet';
  if (mimeType === 'application/vnd.google-apps.presentation') return 'presentation';
  if (mimeType === 'application/vnd.google-apps.shortcut') return 'shortcut';
  if (mimeType.startsWith(GOOGLE_PREFIX)) return 'google';
  if (mimeType === 'application/pdf' || lowerName.endsWith('.pdf')) return 'pdf';
  if (mimeType.startsWith('image/')) return 'image';
  if (mimeType.startsWith('video/')) return 'video';
  if (mimeType.startsWith('audio/')) return 'audio';
  if (/zip|compressed|archive|x-7z|x-rar|x-tar|gzip/.test(mimeType) || /\.(zip|7z|rar|tar|gz)$/i.test(name)) return 'archive';
  if (/word|officedocument\.wordprocessing|rtf/.test(mimeType) || /\.(docx?|rtf)$/i.test(name)) return 'document';
  if (/excel|spreadsheetml/.test(mimeType) || /\.(xlsx?|xlsm|csv)$/i.test(name)) return 'spreadsheet';
  if (/powerpoint|presentationml/.test(mimeType) || /\.(pptx?|pptm)$/i.test(name)) return 'presentation';
  if (mimeType.startsWith('text/') || /json|xml|yaml/.test(mimeType)) return 'text';
  return 'other';
}

function resolvePaths(files, driveId) {
  const byId = new Map(files.map((file) => [file.id, file]));
  const cache = new Map([[driveId, '']]);

  function parentPath(id, visiting = new Set()) {
    if (cache.has(id)) return cache.get(id);
    if (visiting.has(id)) return '[循環参照]';
    const file = byId.get(id);
    if (!file) return '[アクセス不可]';
    visiting.add(id);
    const parentId = file.parents?.[0] || driveId;
    const base = parentPath(parentId, visiting);
    visiting.delete(id);
    const result = [base, file.name].filter(Boolean).join('/');
    cache.set(id, result);
    return result;
  }

  for (const file of files) parentPath(file.id);
  return cache;
}

function maxRisk(reasons) {
  return reasons.reduce((current, item) =>
    RISK_ORDER[item.severity] > RISK_ORDER[current] ? item.severity : current, 'none');
}

export function enrichFiles(files, { driveId, trustedDomains, staleFileDays }) {
  const paths = resolvePaths(files, driveId);
  const staleBefore = Date.now() - staleFileDays * 86_400_000;

  return files.map((file) => {
    const permissions = file.permissions || [];
    const publicPermission = permissions.find((permission) => permission.type === 'anyone');
    const externalPermissions = permissions.filter((permission) => isExternalPermission(permission, trustedDomains));
    const trustedDomainPermission = permissions.find((permission) =>
      permission.type === 'domain' && trustedDomains.includes(String(permission.domain || '').toLowerCase()));
    const category = categoryForMime(file.mimeType, file.name);
    const reasons = [];

    if (publicPermission) {
      reasons.push({ code: 'PUBLIC_LINK', severity: 'critical', label: publicPermission.allowFileDiscovery ? 'ウェブ公開' : 'リンクを知っている全員' });
    }
    if (externalPermissions.length) {
      reasons.push({ code: 'EXTERNAL_SHARING', severity: 'high', label: `外部共有 ${externalPermissions.length}件` });
    }
    if (trustedDomainPermission) {
      reasons.push({ code: 'DOMAIN_SHARING', severity: 'medium', label: 'ドメイン全体に共有' });
    }
    if (category !== 'folder' && file.modifiedTime && Date.parse(file.modifiedTime) < staleBefore) {
      reasons.push({ code: 'STALE_CONTENT', severity: 'low', label: `${staleFileDays}日以上更新なし` });
    }
    if (/\.(exe|msi|bat|cmd|ps1|vbs|js|jar|scr|com|xlsm|docm|pptm)$/i.test(file.name)) {
      reasons.push({ code: 'ACTIVE_FILE_TYPE', severity: 'high', label: '実行・マクロ形式' });
    }
    if (Number(file.size || 0) >= 100 * 1024 * 1024) {
      reasons.push({ code: 'LARGE_FILE', severity: 'medium', label: '100 MB以上' });
    }
    if (file.capabilities?.canDownload === false) {
      reasons.push({ code: 'DOWNLOAD_RESTRICTED', severity: 'low', label: 'ダウンロード制限' });
    }
    if (file.contentRestrictions?.some((restriction) => restriction.readOnly)) {
      reasons.push({ code: 'CONTENT_RESTRICTED', severity: 'low', label: 'コンテンツ制限あり' });
    }

    const path = paths.get(file.id) || file.name;
    return {
      ...file,
      category,
      path,
      parentPath: path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '',
      exposure: publicPermission
        ? 'public'
        : externalPermissions.length
          ? 'external'
          : trustedDomainPermission
            ? 'domain'
            : 'restricted',
      externalPermissions,
      riskReasons: reasons,
      riskLevel: maxRisk(reasons),
    };
  });
}

function finding(id, severity, title, description, recommendation, matchingFiles) {
  return {
    id,
    severity,
    title,
    description,
    recommendation,
    count: matchingFiles.length,
    fileIds: matchingFiles.slice(0, 100).map((file) => file.id),
  };
}

export function buildFindings({ files, members, drive, coverage, sourceType = 'sharedDrive', trustedDomains, staleFileDays }) {
  const match = (code) => files.filter((file) => file.riskReasons.some((reason) => reason.code === code));
  const findings = [];
  const publicFiles = match('PUBLIC_LINK');
  const externalFiles = match('EXTERNAL_SHARING');
  const domainFiles = match('DOMAIN_SHARING');
  const activeFiles = match('ACTIVE_FILE_TYPE');
  const staleFiles = match('STALE_CONTENT');
  const largeFiles = match('LARGE_FILE');
  const downloadRestricted = match('DOWNLOAD_RESTRICTED');

  if (publicFiles.length) findings.push(finding(
    'public-links', 'critical', '一般公開されたファイル',
    '「リンクを知っている全員」またはウェブ公開の権限を持つファイルがあります。',
    '業務上必要か確認し、不要な anyone 権限を削除してください。', publicFiles));
  if (externalFiles.length) findings.push(finding(
    'external-sharing', 'high', '組織外への直接共有',
    '信頼済みドメイン以外のユーザーまたはグループに共有された項目があります。',
    '共有先・契約期間・必要性を確認し、期限付きアクセスまたは共有解除を検討してください。', externalFiles));
  if (activeFiles.length) findings.push(finding(
    'active-content', 'high', '実行可能・マクロ有効ファイル',
    'スクリプト、実行ファイル、またはマクロ有効 Office ファイルが含まれています。',
    '信頼できる作成元か確認し、組織のマルウェア検査基盤で別途スキャンしてください。', activeFiles));
  if (domainFiles.length) findings.push(finding(
    'domain-sharing', 'medium', 'ドメイン全体への共有',
    '組織内の全ユーザーがアクセスできる権限を持つ項目があります。',
    '対象者を必要なユーザーまたはグループに絞れるか確認してください。', domainFiles));
  if (largeFiles.length) findings.push(finding(
    'large-files', 'medium', '大容量ファイル',
    '100 MB 以上のファイルがあり、保管コストや持ち出しリスクが高くなっています。',
    '保管期限、重複、バックアップ用途を確認してください。', largeFiles));
  if (staleFiles.length) findings.push(finding(
    'stale-content', 'low', '長期間更新されていない資料',
    `${staleFileDays}日以上更新されていないファイルがあります。`,
    '保持ポリシーに従い、アーカイブまたは削除候補として確認してください。', staleFiles));
  if (downloadRestricted.length) findings.push(finding(
    'download-restrictions', 'low', '内容取得が制限されたファイル',
    '現在の監査者がダウンロードできない項目があります。',
    '意図した制限か確認し、この監査では本文を確認できないことを記録してください。', downloadRestricted));

  const externalMembers = members.filter((permission) => isExternalPermission(permission, trustedDomains));
  const publicMembers = members.filter((permission) => permission.type === 'anyone');
  const managers = members.filter((permission) => permission.role === 'organizer' && !permission.deleted);

  if (sourceType === 'sharedDrive' && publicMembers.length) findings.push({
    id: 'drive-public-membership', severity: 'critical', title: '共有ドライブ自体が一般公開',
    description: '共有ドライブのルートに anyone 権限があります。', recommendation: '直ちに業務上の必要性を確認してください。', count: publicMembers.length, fileIds: [],
  });
  if (sourceType === 'sharedDrive' && externalMembers.length) findings.push({
    id: 'external-members', severity: 'high', title: '組織外の共有ドライブ メンバー',
    description: '信頼済みドメイン外のメンバーが共有ドライブ全体へアクセスできます。', recommendation: 'メンバーの所属・契約・アクセスレベルを確認してください。', count: externalMembers.length, fileIds: [],
  });
  if (sourceType === 'sharedDrive' && !managers.length) findings.push({
    id: 'no-manager', severity: 'high', title: '有効な Manager が不在',
    description: '共有ドライブを管理する有効な Manager が見つかりません。', recommendation: '責任者を Manager として割り当ててください。', count: 1, fileIds: [],
  });
  if (sourceType === 'sharedDrive' && !drive.restrictions?.domainUsersOnly) findings.push({
    id: 'external-sharing-allowed', severity: 'medium', title: '外部共有を許可する設定',
    description: '共有ドライブの domainUsersOnly 制限が無効です。', recommendation: '外部共同作業が不要なら、組織外ユーザーを禁止する制限を検討してください。', count: 1, fileIds: [],
  });
  if (coverage.truncated || coverage.incompleteSearch) findings.push({
    id: 'incomplete-coverage', severity: 'high', title: '監査対象が不完全',
    description: coverage.truncated ? '設定された最大ファイル数に達したため、残りの項目は検査されていません。' : 'Google Drive API が incompleteSearch を返しました。',
    recommendation: '上限を引き上げるか、対象を分割して再監査してください。', count: 1, fileIds: [],
  });
  if (sourceType === 'sharedDrive' && coverage.level !== 'complete') findings.push({
    id: 'limited-folder-coverage', severity: 'medium', title: '限定アクセス フォルダの網羅性未保証',
    description: '監査者が Manager であることを確認できないため、限定アクセス フォルダが一覧に含まれない可能性があります。',
    recommendation: '変更管理の承認後に「完全監査モード」で再実行してください。', count: 1, fileIds: [],
  });

  return findings.sort((a, b) => RISK_ORDER[b.severity] - RISK_ORDER[a.severity] || b.count - a.count);
}

export function buildSummary(files, members, findings, trustedDomains) {
  const nonFolders = files.filter((file) => file.category !== 'folder');
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const riskCounts = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
  const typeCounts = {};
  const exposureCounts = { public: 0, external: 0, domain: 0, restricted: 0 };

  for (const item of findings) severityCounts[item.severity] = (severityCounts[item.severity] || 0) + item.count;
  for (const file of files) {
    riskCounts[file.riskLevel] = (riskCounts[file.riskLevel] || 0) + 1;
    typeCounts[file.category] = (typeCounts[file.category] || 0) + 1;
    exposureCounts[file.exposure] = (exposureCounts[file.exposure] || 0) + 1;
  }

  const deduction = Math.min(100,
    severityCounts.critical * 18 + severityCounts.high * 7 + severityCounts.medium * 2 + severityCounts.low * 0.2);
  const riskScore = Math.max(0, Math.round(100 - deduction));
  const externalMembers = members.filter((permission) => isExternalPermission(permission, trustedDomains));
  const managers = members.filter((permission) => permission.role === 'organizer' && !permission.deleted);
  const lastModifiedAt = nonFolders.reduce((latest, file) =>
    !latest || (file.modifiedTime && file.modifiedTime > latest) ? file.modifiedTime : latest, null);

  return {
    riskScore,
    riskGrade: riskScore >= 90 ? 'A' : riskScore >= 75 ? 'B' : riskScore >= 60 ? 'C' : riskScore >= 40 ? 'D' : 'E',
    itemCount: files.length,
    fileCount: nonFolders.length,
    folderCount: files.length - nonFolders.length,
    totalBytes: nonFolders.reduce((sum, file) => sum + Number(file.size || file.quotaBytesUsed || 0), 0),
    severityCounts,
    riskCounts,
    typeCounts,
    exposureCounts,
    externalMemberCount: externalMembers.length,
    externalPrincipalCount: externalMembers.length,
    sharedPrincipalCount: members.filter((permission) => !permission.deleted).length,
    managerCount: managers.length,
    lastModifiedAt,
    generatedAt: new Date().toISOString(),
  };
}
