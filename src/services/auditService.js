import crypto from 'node:crypto';
import { AppError } from '../util/errors.js';
import { enrichFiles, buildFindings, buildSummary } from './findings.js';

const GOOGLE_PREFIX = 'application/vnd.google-apps.';
const FOLDER_MIME = 'application/vnd.google-apps.folder';

const previewExports = {
  'application/vnd.google-apps.document': { exportMimeType: 'text/plain', contentType: 'text/plain; charset=utf-8', kind: 'text', extension: '.txt' },
  'application/vnd.google-apps.spreadsheet': { exportMimeType: 'text/csv', contentType: 'text/csv; charset=utf-8', kind: 'text', extension: '.csv' },
  'application/vnd.google-apps.presentation': { exportMimeType: 'text/plain', contentType: 'text/plain; charset=utf-8', kind: 'text', extension: '.txt' },
  'application/vnd.google-apps.script': { exportMimeType: 'application/vnd.google-apps.script+json', contentType: 'application/json; charset=utf-8', kind: 'text', extension: '.json' },
};

const downloadExports = {
  'application/vnd.google-apps.document': { exportMimeType: 'application/pdf', contentType: 'application/pdf', kind: 'pdf', extension: '.pdf' },
  'application/vnd.google-apps.spreadsheet': { exportMimeType: 'application/pdf', contentType: 'application/pdf', kind: 'pdf', extension: '.pdf' },
  'application/vnd.google-apps.presentation': { exportMimeType: 'application/pdf', contentType: 'application/pdf', kind: 'pdf', extension: '.pdf' },
  'application/vnd.google-apps.drawing': { exportMimeType: 'application/pdf', contentType: 'application/pdf', kind: 'pdf', extension: '.pdf' },
  'application/vnd.google-apps.script': { exportMimeType: 'application/vnd.google-apps.script+json', contentType: 'application/json; charset=utf-8', kind: 'download', extension: '.json' },
};

function isTextMime(mimeType = '') {
  return mimeType.startsWith('text/') || /(?:json|xml|yaml|javascript|csv)/i.test(mimeType);
}

function rawPreviewKind(mimeType = '') {
  if (isTextMime(mimeType) || mimeType === 'image/svg+xml') return 'text';
  if (mimeType === 'application/pdf') return 'pdf';
  if (/^image\/(?:png|jpeg|gif|webp|bmp|avif)$/i.test(mimeType)) return 'image';
  return 'unsupported';
}

function publicLease(lease) {
  if (!lease) return null;
  return {
    active: Boolean(lease.active),
    action: lease.action,
    previousRole: lease.previousRole,
    grantedAt: lease.grantedAt,
    expiresAt: lease.expiresAt,
    cleanupFailed: lease.cleanupFailed || false,
  };
}

function publicAudit(audit) {
  const sourceType = audit.input.sourceType || 'sharedDrive';
  return {
    id: audit.id,
    status: audit.status,
    createdAt: audit.createdAt,
    updatedAt: audit.updatedAt,
    expiresAt: audit.expiresAt,
    progress: audit.progress,
    input: {
      sourceType,
      driveId: sourceType === 'sharedDrive' ? audit.input.driveId : null,
      userEmail: sourceType === 'myDrive' ? audit.input.userEmail : null,
      completeAudit: sourceType === 'sharedDrive' && Boolean(audit.input.completeAudit),
    },
    drive: audit.drive,
    members: audit.members,
    findings: audit.findings,
    summary: audit.summary,
    coverage: audit.coverage,
    accessLease: publicLease(audit.accessLease),
    error: audit.error,
  };
}

function csvCell(value) {
  let text = value == null ? '' : String(value);
  if (/^[=+\-@]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

function normalizedFilename(name, extension = '') {
  const base = String(name || 'file').replace(/[\r\n\u0000]/g, '').replace(/[\\/:*?"<>|]/g, '_').slice(0, 150) || 'file';
  return extension && !base.toLowerCase().endsWith(extension.toLowerCase()) ? `${base}${extension}` : base;
}

async function readPreview(stream, limit) {
  const chunks = [];
  let total = 0;
  let truncated = false;
  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (total + buffer.length > limit) {
      chunks.push(buffer.subarray(0, Math.max(0, limit - total)));
      truncated = true;
      stream.destroy?.();
      break;
    }
    chunks.push(buffer);
    total += buffer.length;
  }
  return { buffer: Buffer.concat(chunks), truncated };
}

const ROLE_WEIGHT = { owner: 6, organizer: 5, fileOrganizer: 4, writer: 3, commenter: 2, reader: 1 };

function aggregateSharingPrincipals(files, ownerEmail) {
  const owner = String(ownerEmail || '').toLowerCase();
  const principals = new Map();

  for (const file of files) {
    for (const permission of file.permissions || []) {
      if (permission.deleted || permission.role === 'owner') continue;
      if (permission.type === 'user' && permission.emailAddress?.toLowerCase() === owner) continue;
      const identity = permission.emailAddress || permission.domain || permission.id || permission.type;
      const key = `${permission.type}:${String(identity).toLowerCase()}`;
      const current = principals.get(key) || {
        ...permission,
        roles: [],
        fileIds: [],
        fileCount: 0,
      };
      if (!current.roles.includes(permission.role)) current.roles.push(permission.role);
      if (!current.fileIds.includes(file.id)) {
        current.fileIds.push(file.id);
        current.fileCount += 1;
      }
      if ((ROLE_WEIGHT[permission.role] || 0) > (ROLE_WEIGHT[current.role] || 0)) current.role = permission.role;
      principals.set(key, current);
    }
  }

  return [...principals.values()]
    .map((permission) => ({ ...permission, fileIds: permission.fileIds.slice(0, 100) }))
    .sort((a, b) => b.fileCount - a.fileCount || String(a.emailAddress || a.domain || '').localeCompare(String(b.emailAddress || b.domain || ''), 'ja'));
}

export class AuditService {
  constructor({ config, provider, auditStore, leaseStore, auditLog }) {
    this.config = config;
    this.provider = provider;
    this.auditStore = auditStore;
    this.leaseStore = leaseStore;
    this.auditLog = auditLog;
    this.leaseTimers = new Map();
  }

  async init() {
    await this.leaseStore.init();
    await this.auditLog.init();
    const staleLeases = this.leaseStore.all();
    for (const lease of staleLeases) {
      try {
        await this.provider.restoreAccess(lease);
        await this.leaseStore.remove(lease.id);
        this.auditLog.record('temporary_access.recovered', { auditId: lease.auditId, driveId: lease.driveId });
      } catch (error) {
        this.auditLog.record('temporary_access.recovery_failed', {
          auditId: lease.auditId,
          driveId: lease.driveId,
          outcome: 'failure',
          detail: error.code || 'UNKNOWN',
        });
      }
    }
  }

  createAudit(input, context) {
    const audit = this.auditStore.create(input);
    this.auditLog.record('audit.started', {
      ...context,
      auditId: audit.id,
      sourceType: input.sourceType,
      driveId: input.driveId,
      subjectEmail: input.userEmail,
    });
    setImmediate(() => this.runAudit(audit.id, context).catch((error) => {
      console.error(`Audit ${audit.id} failed unexpectedly:`, error);
    }));
    return publicAudit(audit);
  }

  async runAudit(auditId, context) {
    const audit = this.auditStore.get(auditId);
    if (audit.input.sourceType === 'myDrive') {
      await this.runMyDriveAudit(auditId, context);
      return;
    }
    let lease = null;
    try {
      this.auditStore.update(auditId, { status: 'scanning', progress: { stage: 'drive', message: '共有ドライブ情報を確認しています', filesScanned: 0 } });
      const drive = await this.provider.getDrive(audit.input.driveId);
      let members = await this.provider.listMembers(audit.input.driveId);
      this.auditStore.update(auditId, { drive, members, progress: { stage: 'permissions', message: 'アクセス権限を確認しています', filesScanned: 0 } });

      const directAdmin = members.find((item) =>
        item.type === 'user' && item.emailAddress?.toLowerCase() === this.config.impersonatedAdmin.toLowerCase());
      let managerConfirmed = directAdmin?.role === 'organizer';

      if (audit.input.completeAudit) {
        const access = await this.provider.ensureManagerAccess(audit.input.driveId, members);
        managerConfirmed = true;
        if (access.changed) {
          const now = Date.now();
          lease = {
            id: crypto.randomUUID(),
            auditId,
            driveId: audit.input.driveId,
            permissionId: access.permissionId,
            adminEmail: this.config.impersonatedAdmin,
            action: access.action,
            previousRole: access.previousRole,
            grantedAt: new Date(now).toISOString(),
            expiresAt: new Date(now + audit.input.leaseMinutes * 60_000).toISOString(),
            active: true,
          };
          try {
            await this.leaseStore.add(lease);
          } catch (ledgerError) {
            await this.provider.restoreAccess(lease).catch(() => {});
            throw new AppError(500, 'LEASE_LEDGER_FAILED', '一時権限の安全台帳を保存できなかったため、監査を中止しました。');
          }
          this.auditStore.update(auditId, { accessLease: lease });
          this.scheduleLease(lease);
          this.auditLog.record('temporary_access.granted', {
            ...context, auditId, driveId: audit.input.driveId,
            detail: access.action === 'created' ? 'manager_created' : `upgraded_from_${access.previousRole}`,
          });
          members = await this.provider.listMembers(audit.input.driveId);
          this.auditStore.update(auditId, { members });
        }
      }

      this.auditStore.update(auditId, { progress: { stage: 'files', message: 'ファイル一覧と共有状態を検査しています', filesScanned: 0 } });
      let listed;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          listed = await this.provider.listFiles(audit.input.driveId, {
            maxFiles: this.config.maxAuditFiles,
            onProgress: (filesScanned) => {
              this.auditStore.update(auditId, { progress: { stage: 'files', message: `${filesScanned.toLocaleString('ja-JP')}件を検査しました`, filesScanned } });
            },
          });
          break;
        } catch (error) {
          const canRetryPropagation = audit.input.completeAudit && error.code === 'GOOGLE_ACCESS_DENIED' && attempt < 2;
          if (!canRetryPropagation) throw error;
          this.auditStore.update(auditId, {
            progress: { stage: 'permissions', message: '一時権限の反映を待っています', filesScanned: 0 },
          });
          await new Promise((resolve) => setTimeout(resolve, 500 * (attempt + 1)));
        }
      }

      const coverage = {
        level: managerConfirmed ? 'complete' : 'standard',
        managerConfirmed,
        temporaryManager: Boolean(lease),
        truncated: listed.truncated,
        incompleteSearch: listed.incompleteSearch,
        maxFiles: this.config.maxAuditFiles,
        notes: managerConfirmed
          ? 'Manager 権限で限定アクセス フォルダを含む一覧を取得しました。'
          : '現在の監査者権限で取得しました。限定アクセス フォルダの網羅性は保証されません。',
      };
      const enrichedFiles = enrichFiles(listed.files, {
        driveId: audit.input.driveId,
        trustedDomains: this.config.trustedDomains,
        staleFileDays: this.config.staleFileDays,
      });
      const findings = buildFindings({
        files: enrichedFiles,
        members,
        drive,
        coverage,
        sourceType: 'sharedDrive',
        trustedDomains: this.config.trustedDomains,
        staleFileDays: this.config.staleFileDays,
      });
      const summary = buildSummary(enrichedFiles, members, findings, this.config.trustedDomains);

      this.auditStore.update(auditId, {
        status: 'complete',
        files: enrichedFiles,
        members,
        findings,
        summary,
        coverage,
        progress: { stage: 'complete', message: '監査が完了しました', filesScanned: enrichedFiles.length },
      });
      this.auditLog.record('audit.completed', {
        ...context, auditId, sourceType: 'sharedDrive', driveId: audit.input.driveId,
        detail: `${enrichedFiles.length}_items`,
      });
    } catch (error) {
      if (lease?.active) await this.revokeLease(lease, { ...context, outcome: 'failure' }).catch(() => {});
      const code = error.code || 'AUDIT_FAILED';
      const message = error.message || '監査を完了できませんでした。';
      this.auditStore.update(auditId, {
        status: code === 'GOOGLE_ACCESS_DENIED' ? 'access_required' : 'failed',
        error: { code, message },
        progress: { stage: 'failed', message, filesScanned: audit.progress.filesScanned || 0 },
      });
      this.auditLog.record('audit.failed', {
        ...context, auditId, sourceType: 'sharedDrive', driveId: audit.input.driveId,
        outcome: 'failure', detail: code,
      });
    }
  }

  async runMyDriveAudit(auditId, context) {
    const audit = this.auditStore.get(auditId);
    const subjectEmail = audit.input.userEmail;
    try {
      this.auditStore.update(auditId, {
        status: 'scanning',
        progress: { stage: 'drive', message: '対象ユーザーとしてマイドライブを確認しています', filesScanned: 0 },
      });
      const drive = await this.provider.getMyDrive(subjectEmail);
      this.auditStore.update(auditId, {
        drive,
        progress: { stage: 'permissions', message: '読み取り専用の委任アクセスを確認しています', filesScanned: 0 },
      });

      this.auditStore.update(auditId, {
        progress: { stage: 'files', message: 'ユーザー所有ファイルと共有状態を検査しています', filesScanned: 0 },
      });
      const listed = await this.provider.listMyDrive(subjectEmail, {
        maxFiles: this.config.maxAuditFiles,
        onProgress: (filesScanned) => {
          this.auditStore.update(auditId, {
            progress: { stage: 'files', message: `${filesScanned.toLocaleString('ja-JP')}件を検査しました`, filesScanned },
          });
        },
      });

      const coverage = {
        level: 'complete',
        scope: 'ownedByUser',
        managerConfirmed: false,
        temporaryManager: false,
        truncated: listed.truncated,
        incompleteSearch: listed.incompleteSearch,
        maxFiles: this.config.maxAuditFiles,
        notes: '対象ユーザー本人として委任実行し、そのユーザーが所有するゴミ箱外の項目を取得しました。共有アイテムと共有ドライブ項目は対象外です。',
      };
      const enrichedFiles = enrichFiles(listed.files, {
        driveId: drive.id,
        trustedDomains: this.config.trustedDomains,
        staleFileDays: this.config.staleFileDays,
      });
      const members = aggregateSharingPrincipals(enrichedFiles, subjectEmail);
      const findings = buildFindings({
        files: enrichedFiles,
        members,
        drive,
        coverage,
        sourceType: 'myDrive',
        trustedDomains: this.config.trustedDomains,
        staleFileDays: this.config.staleFileDays,
      });
      const summary = buildSummary(enrichedFiles, members, findings, this.config.trustedDomains);

      this.auditStore.update(auditId, {
        status: 'complete',
        files: enrichedFiles,
        members,
        findings,
        summary,
        coverage,
        progress: { stage: 'complete', message: '監査が完了しました', filesScanned: enrichedFiles.length },
      });
      this.auditLog.record('audit.completed', {
        ...context,
        auditId,
        sourceType: 'myDrive',
        subjectEmail,
        detail: `${enrichedFiles.length}_items`,
      });
    } catch (error) {
      const code = error.code || 'AUDIT_FAILED';
      const message = error.message || '監査を完了できませんでした。';
      this.auditStore.update(auditId, {
        status: ['GOOGLE_ACCESS_DENIED', 'GOOGLE_AUTH_FAILED'].includes(code) ? 'access_required' : 'failed',
        error: { code, message },
        progress: { stage: 'failed', message, filesScanned: audit.progress.filesScanned || 0 },
      });
      this.auditLog.record('audit.failed', {
        ...context,
        auditId,
        sourceType: 'myDrive',
        subjectEmail,
        outcome: 'failure',
        detail: code,
      });
    }
  }

  scheduleLease(lease) {
    const delay = Math.max(0, Date.parse(lease.expiresAt) - Date.now());
    const timer = setTimeout(() => this.revokeLease(lease, { detail: 'expired' }).catch((error) => {
      console.error(`Lease ${lease.id} cleanup failed:`, error.message);
    }), delay);
    timer.unref();
    this.leaseTimers.set(lease.id, timer);
  }

  async revokeLease(leaseOrAudit, context = {}) {
    const lease = leaseOrAudit?.permissionId
      ? leaseOrAudit
      : this.auditStore.get(leaseOrAudit).accessLease;
    if (!lease?.active) return { restored: true, reason: 'not_active' };

    try {
      const result = await this.provider.restoreAccess(lease);
      lease.active = false;
      lease.revokedAt = new Date().toISOString();
      await this.leaseStore.remove(lease.id);
      clearTimeout(this.leaseTimers.get(lease.id));
      this.leaseTimers.delete(lease.id);
      try { this.auditStore.update(lease.auditId, { accessLease: lease }); } catch {}
      this.auditLog.record('temporary_access.revoked', {
        ...context, auditId: lease.auditId, driveId: lease.driveId, detail: result.reason,
      });
      return result;
    } catch (error) {
      lease.cleanupFailed = true;
      try { this.auditStore.update(lease.auditId, { accessLease: lease }); } catch {}
      this.auditLog.record('temporary_access.revoke_failed', {
        ...context, auditId: lease.auditId, driveId: lease.driveId,
        outcome: 'failure', detail: error.code || 'UNKNOWN',
      });
      throw error;
    }
  }

  getAudit(id) {
    return publicAudit(this.auditStore.get(id));
  }

  listAudits() {
    return this.auditStore.list().map((audit) => ({
      id: audit.id,
      status: audit.status,
      createdAt: audit.createdAt,
      sourceType: audit.input.sourceType || 'sharedDrive',
      driveId: audit.input.driveId || null,
      userEmail: audit.input.userEmail || null,
      driveName: audit.drive?.name,
      itemCount: audit.summary?.itemCount,
      riskScore: audit.summary?.riskScore,
      accessLease: publicLease(audit.accessLease),
    }));
  }

  listFiles(auditId, options = {}) {
    const audit = this.auditStore.get(auditId);
    if (audit.status !== 'complete') throw new AppError(409, 'AUDIT_NOT_COMPLETE', '監査はまだ完了していません。');
    const query = String(options.query || '').trim().toLocaleLowerCase('ja');
    const category = String(options.category || 'all');
    const risk = String(options.risk || 'all');
    const exposure = String(options.exposure || 'all');
    const sort = String(options.sort || 'risk');
    const page = Math.max(1, Number.parseInt(options.page, 10) || 1);
    const pageSize = Math.min(200, Math.max(10, Number.parseInt(options.pageSize, 10) || 50));

    let items = audit.files.filter((file) =>
      (!query || `${file.name} ${file.path} ${file.mimeType}`.toLocaleLowerCase('ja').includes(query)) &&
      (category === 'all' || file.category === category) &&
      (risk === 'all' || file.riskLevel === risk) &&
      (exposure === 'all' || file.exposure === exposure));

    const riskWeight = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };
    items = items.sort((a, b) => {
      if (sort === 'name') return a.name.localeCompare(b.name, 'ja');
      if (sort === 'modified') return String(b.modifiedTime || '').localeCompare(String(a.modifiedTime || ''));
      if (sort === 'size') return Number(b.size || 0) - Number(a.size || 0);
      return riskWeight[b.riskLevel] - riskWeight[a.riskLevel] || a.path.localeCompare(b.path, 'ja');
    });

    const total = items.length;
    const start = (page - 1) * pageSize;
    return {
      items: items.slice(start, start + pageSize),
      pagination: { page, pageSize, total, pages: Math.max(1, Math.ceil(total / pageSize)) },
    };
  }

  getFile(auditId, fileId) {
    const audit = this.auditStore.get(auditId);
    const file = audit.files.find((item) => item.id === fileId);
    if (!file) throw new AppError(404, 'FILE_NOT_IN_AUDIT', 'この監査に含まれないファイルです。');
    return file;
  }

  async previewFile(auditId, fileId) {
    const audit = this.auditStore.get(auditId);
    const file = this.getFile(auditId, fileId);
    if (file.mimeType === FOLDER_MIME) throw new AppError(400, 'FOLDER_HAS_NO_CONTENT', 'フォルダにはプレビュー可能な本文がありません。');
    if (file.capabilities?.canDownload === false) throw new AppError(403, 'DOWNLOAD_RESTRICTED', 'このファイルはダウンロードが制限されているため、本文を取得できません。');

    const exportRepresentation = previewExports[file.mimeType];
    const kind = exportRepresentation?.kind || rawPreviewKind(file.mimeType);
    if (kind === 'pdf' || kind === 'image') {
      return { kind, rawUrl: `/api/audits/${auditId}/files/${fileId}/content`, downloadAvailable: true };
    }
    if (kind !== 'text') {
      return {
        kind: 'unsupported',
        message: 'この形式はブラウザ内プレビューに対応していません。権限とサイズの範囲内でダウンロードできます。',
        downloadAvailable: true,
      };
    }

    const representation = exportRepresentation || { contentType: file.mimeType, kind: 'text' };
    if (!representation.exportMimeType && Number(file.size || 0) > this.config.maxPreviewBytes) {
      return {
        kind: 'unsupported',
        message: `テキストプレビュー上限（${this.config.maxPreviewBytes.toLocaleString('ja-JP')} bytes）を超えています。`,
        downloadAvailable: true,
      };
    }
    const content = await this.provider.getContentStream(file, representation, {
      subjectEmail: audit.input.sourceType === 'myDrive' ? audit.input.userEmail : undefined,
    });
    const { buffer, truncated } = await readPreview(content.stream, this.config.maxPreviewBytes);
    return {
      kind: 'text',
      text: buffer.toString('utf8').replace(/^\uFEFF/, ''),
      truncated,
      contentType: content.contentType,
      downloadAvailable: true,
    };
  }

  async getRawContent(auditId, fileId, download = false) {
    const audit = this.auditStore.get(auditId);
    const file = this.getFile(auditId, fileId);
    if (file.mimeType === FOLDER_MIME) throw new AppError(400, 'FOLDER_HAS_NO_CONTENT', 'フォルダはダウンロードできません。');
    if (file.capabilities?.canDownload === false) throw new AppError(403, 'DOWNLOAD_RESTRICTED', 'このファイルはダウンロードが制限されています。');

    const representation = downloadExports[file.mimeType] || {
      contentType: file.mimeType,
      kind: rawPreviewKind(file.mimeType),
      extension: '',
    };
    if (file.mimeType.startsWith(GOOGLE_PREFIX) && !representation.exportMimeType) {
      throw new AppError(415, 'EXPORT_NOT_SUPPORTED', 'この Google Workspace 形式はエクスポートに対応していません。');
    }
    if (!representation.exportMimeType && Number(file.size || 0) > this.config.maxDownloadBytes) {
      throw new AppError(413, 'DOWNLOAD_TOO_LARGE', `このアプリのダウンロード上限（${this.config.maxDownloadBytes.toLocaleString('ja-JP')} bytes）を超えています。`);
    }
    if (!download && !['pdf', 'image'].includes(representation.kind)) {
      throw new AppError(415, 'INLINE_PREVIEW_NOT_SAFE', 'この形式は安全上の理由からブラウザ内に直接表示できません。');
    }

    const content = await this.provider.getContentStream(file, representation, {
      subjectEmail: audit.input.sourceType === 'myDrive' ? audit.input.userEmail : undefined,
    });
    if (content.contentLength && content.contentLength > this.config.maxDownloadBytes) {
      content.stream.destroy?.();
      throw new AppError(413, 'DOWNLOAD_TOO_LARGE', '取得した内容がこのアプリのダウンロード上限を超えています。');
    }
    return {
      ...content,
      kind: representation.kind,
      filename: normalizedFilename(file.name, representation.extension),
      disposition: download ? 'attachment' : 'inline',
      maxBytes: this.config.maxDownloadBytes,
    };
  }

  exportCsv(auditId) {
    const audit = this.auditStore.get(auditId);
    if (audit.status !== 'complete') throw new AppError(409, 'AUDIT_NOT_COMPLETE', '監査はまだ完了していません。');
    const header = ['リスク', '名前', 'パス', '分類', 'MIMEタイプ', 'サイズ(bytes)', '更新日時', '公開範囲', 'リスク理由'];
    const rows = audit.files.map((file) => [
      file.riskLevel, file.name, file.path, file.category, file.mimeType, file.size || '',
      file.modifiedTime || '', file.exposure, file.riskReasons.map((reason) => reason.label).join(' / '),
    ]);
    return `\uFEFF${[header, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;
  }

  exportJson(auditId) {
    const audit = this.auditStore.get(auditId);
    if (audit.status !== 'complete') throw new AppError(409, 'AUDIT_NOT_COMPLETE', '監査はまだ完了していません。');
    return {
      schemaVersion: 2,
      exportedAt: new Date().toISOString(),
      audit: publicAudit(audit),
      files: audit.files,
    };
  }

  async shutdown() {
    const leases = this.leaseStore.all();
    await Promise.allSettled(leases.map((lease) => this.revokeLease(lease, { detail: 'shutdown' })));
    for (const timer of this.leaseTimers.values()) clearTimeout(timer);
    this.leaseTimers.clear();
  }
}
