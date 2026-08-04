import crypto from 'node:crypto';
import { AppError } from '../util/errors.js';

export class AuditStore {
  constructor(ttlMs) {
    this.ttlMs = ttlMs;
    this.audits = new Map();
    this.timer = setInterval(() => this.prune(), Math.min(ttlMs, 5 * 60_000));
    this.timer.unref();
  }

  create(input) {
    const now = new Date();
    const audit = {
      id: crypto.randomUUID(),
      status: 'queued',
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + this.ttlMs).toISOString(),
      progress: { stage: 'queued', message: '監査を待機しています', filesScanned: 0 },
      input,
      drive: null,
      members: [],
      files: [],
      findings: [],
      summary: null,
      coverage: null,
      accessLease: null,
      error: null,
    };
    this.audits.set(audit.id, audit);
    return audit;
  }

  get(id) {
    const audit = this.audits.get(id);
    if (!audit) throw new AppError(404, 'AUDIT_NOT_FOUND', '監査結果が見つからないか、有効期限が切れています。');
    return audit;
  }

  update(id, changes) {
    const audit = this.get(id);
    Object.assign(audit, changes, { updatedAt: new Date().toISOString() });
    return audit;
  }

  list() {
    return [...this.audits.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  remove(id) {
    this.audits.delete(id);
  }

  prune() {
    const now = Date.now();
    for (const [id, audit] of this.audits) {
      if (Date.parse(audit.expiresAt) <= now && !audit.accessLease?.active) this.audits.delete(id);
    }
  }

  stop() {
    clearInterval(this.timer);
  }
}
