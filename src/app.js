import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import express from 'express';
import helmet from 'helmet';
import { publicConfig } from './config.js';
import { createSessionSecurity } from './security/session.js';
import { noStore, requestContext } from './security/request.js';
import { AppError, publicError } from './util/errors.js';
import { booleanValue, integerInRange, requireAuditId, requireDriveId, requireFileId, requireUserEmail } from './util/validation.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDirectory = path.resolve(__dirname, '../public');

function contextFor(req) {
  return { requestId: req.requestId, ip: req.ip };
}

function contentDisposition(type, filename) {
  const fallback = filename.replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '_') || 'download';
  const encoded = encodeURIComponent(filename).replace(/[!'()*]/g, (character) =>
    `%${character.charCodeAt(0).toString(16).toUpperCase()}`);
  return `${type}; filename="${fallback}"; filename*=UTF-8''${encoded}`;
}

function safeContentType(value) {
  const type = String(value || 'application/octet-stream');
  return /^[A-Za-z0-9!#$&^_.+\-/]+(?:;\s*charset=[A-Za-z0-9_-]+)?$/i.test(type)
    ? type
    : 'application/octet-stream';
}

export function createApp({ config, auditService, auditLog }) {
  const app = express();
  const sessions = createSessionSecurity(config);

  if (config.trustProxy) app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(requestContext);
  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        frameSrc: ["'self'", 'blob:'],
        connectSrc: ["'self'"],
        fontSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        baseUri: ["'none'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  }));
  app.use(express.json({ limit: '16kb', strict: true }));

  app.get('/healthz', (_req, res) => res.json({ status: 'ok', provider: config.provider }));
  app.get('/api/session', noStore, sessions.sessionStatus);
  app.post('/api/login', noStore, sessions.login);
  app.post('/api/logout', noStore, sessions.logout);

  app.use('/api', noStore, sessions.requireAuth);
  app.get('/api/config', (_req, res) => res.json(publicConfig(config)));

  app.get('/api/audits', (_req, res) => res.json({ items: auditService.listAudits() }));

  app.post('/api/audits', sessions.requireCsrf, (req, res, next) => {
    try {
      const sourceType = String(req.body?.sourceType || 'sharedDrive');
      if (!['sharedDrive', 'myDrive'].includes(sourceType)) {
        throw new AppError(400, 'INVALID_SOURCE_TYPE', '監査対象の種類が正しくありません。');
      }
      const driveId = sourceType === 'sharedDrive' ? requireDriveId(req.body?.driveId) : null;
      const userEmail = sourceType === 'myDrive'
        ? requireUserEmail(req.body?.userEmail, config.auditableUserDomains)
        : null;
      const completeAudit = sourceType === 'sharedDrive' && booleanValue(req.body?.completeAudit, false);
      const leaseMinutes = integerInRange(
        req.body?.leaseMinutes,
        5,
        config.temporaryAccessMaxMinutes,
        config.temporaryAccessDefaultMinutes,
      );

      if (completeAudit && !config.allowTemporaryManagerAccess) {
        throw new AppError(403, 'TEMPORARY_ACCESS_DISABLED', '完全監査モードはサーバー設定で無効です。');
      }
      if (completeAudit && req.body?.acknowledgeTemporaryManagerAccess !== true) {
        throw new AppError(400, 'TEMPORARY_ACCESS_ACK_REQUIRED', '一時 Manager 権限の付与と自動復元について確認が必要です。');
      }

      const audit = auditService.createAudit({ sourceType, driveId, userEmail, completeAudit, leaseMinutes }, contextFor(req));
      res.status(202).location(`/api/audits/${audit.id}`).json(audit);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/audits/:auditId', (req, res, next) => {
    try {
      res.json(auditService.getAudit(requireAuditId(req.params.auditId)));
    } catch (error) { next(error); }
  });

  app.get('/api/audits/:auditId/files', (req, res, next) => {
    try {
      res.json(auditService.listFiles(requireAuditId(req.params.auditId), req.query));
    } catch (error) { next(error); }
  });

  app.get('/api/audits/:auditId/files/:fileId', (req, res, next) => {
    try {
      res.json({ file: auditService.getFile(requireAuditId(req.params.auditId), requireFileId(req.params.fileId)) });
    } catch (error) { next(error); }
  });

  app.get('/api/audits/:auditId/files/:fileId/preview', async (req, res, next) => {
    const auditId = requireAuditId(req.params.auditId);
    const fileId = requireFileId(req.params.fileId);
    try {
      const preview = await auditService.previewFile(auditId, fileId);
      auditLog.record('file.previewed', { ...contextFor(req), auditId, fileId });
      res.json(preview);
    } catch (error) {
      auditLog.record('file.preview_failed', { ...contextFor(req), auditId, fileId, outcome: 'failure', detail: error.code || 'UNKNOWN' });
      next(error);
    }
  });

  app.get('/api/audits/:auditId/files/:fileId/content', async (req, res, next) => {
    const auditId = requireAuditId(req.params.auditId);
    const fileId = requireFileId(req.params.fileId);
    const download = booleanValue(req.query.download, false);
    try {
      const content = await auditService.getRawContent(auditId, fileId, download);
      res.setHeader('Content-Type', safeContentType(content.contentType));
      res.setHeader('Content-Disposition', contentDisposition(content.disposition, content.filename));
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
      if (content.contentLength) res.setHeader('Content-Length', String(content.contentLength));

      let transferred = 0;
      const limiter = new Transform({
        transform(chunk, _encoding, callback) {
          transferred += chunk.length;
          if (transferred > content.maxBytes) {
            callback(new AppError(413, 'DOWNLOAD_TOO_LARGE', 'ストリームがダウンロード上限を超えました。'));
          } else {
            callback(null, chunk);
          }
        },
      });
      auditLog.record(download ? 'file.downloaded' : 'file.inline_viewed', { ...contextFor(req), auditId, fileId });
      await pipeline(content.stream, limiter, res);
    } catch (error) {
      auditLog.record(download ? 'file.download_failed' : 'file.inline_view_failed', {
        ...contextFor(req), auditId, fileId, outcome: 'failure', detail: error.code || 'UNKNOWN',
      });
      if (res.headersSent) return res.destroy(error);
      next(error);
    }
  });

  app.delete('/api/audits/:auditId/access', sessions.requireCsrf, async (req, res, next) => {
    const auditId = requireAuditId(req.params.auditId);
    try {
      const result = await auditService.revokeLease(auditId, contextFor(req));
      res.json({ accessLease: auditService.getAudit(auditId).accessLease, result });
    } catch (error) { next(error); }
  });

  app.get('/api/audits/:auditId/report.csv', (req, res, next) => {
    const auditId = requireAuditId(req.params.auditId);
    try {
      const report = auditService.exportCsv(auditId);
      auditLog.record('report.exported', { ...contextFor(req), auditId, detail: 'csv' });
      res.type('text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', contentDisposition('attachment', `drive-audit-${auditId}.csv`));
      res.send(report);
    } catch (error) { next(error); }
  });

  app.get('/api/audits/:auditId/report.json', (req, res, next) => {
    const auditId = requireAuditId(req.params.auditId);
    try {
      auditLog.record('report.exported', { ...contextFor(req), auditId, detail: 'json' });
      res.setHeader('Content-Disposition', contentDisposition('attachment', `drive-audit-${auditId}.json`));
      res.json(auditService.exportJson(auditId));
    } catch (error) { next(error); }
  });

  app.get('/api/events', async (req, res, next) => {
    try {
      const limit = integerInRange(req.query.limit, 1, 500, 100);
      res.json({ items: await auditLog.recent(limit) });
    } catch (error) { next(error); }
  });

  app.use('/api', (req, _res, next) => next(new AppError(404, 'API_NOT_FOUND', 'API エンドポイントが見つかりません。')));
  app.use(express.static(publicDirectory, { index: false, maxAge: config.nodeEnv === 'production' ? '1h' : 0 }));
  app.get('*splat', (_req, res) => res.sendFile(path.join(publicDirectory, 'index.html')));

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    let normalized = error;
    if (error instanceof SyntaxError && error.status === 400) {
      normalized = new AppError(400, 'INVALID_JSON', 'JSON リクエストの形式が正しくありません。');
    } else if (error?.type === 'entity.too.large') {
      normalized = new AppError(413, 'REQUEST_TOO_LARGE', 'リクエスト本文が大きすぎます。');
    }
    const status = normalized.status || 500;
    if (status >= 500) console.error(`[${req.requestId}]`, error);
    res.status(status).json(publicError(normalized, req.requestId));
  });

  return app;
}
