import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export class AuditLog {
  constructor(filePath, secret) {
    this.filePath = filePath;
    this.secret = secret;
    this.writeQueue = Promise.resolve();
  }

  async init() {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
  }

  hashIp(ip) {
    return crypto.createHmac('sha256', this.secret).update(String(ip || 'unknown')).digest('hex').slice(0, 16);
  }

  record(event, context = {}) {
    const entry = {
      timestamp: new Date().toISOString(),
      event,
      actor: context.actor || 'authenticated-operator',
      requestId: context.requestId,
      ipHash: context.ip ? this.hashIp(context.ip) : undefined,
      auditId: context.auditId,
      sourceType: context.sourceType,
      subjectEmail: context.subjectEmail,
      driveId: context.driveId,
      fileId: context.fileId,
      outcome: context.outcome || 'success',
      detail: context.detail,
    };
    for (const key of Object.keys(entry)) {
      if (entry[key] === undefined) delete entry[key];
    }

    this.writeQueue = this.writeQueue
      .then(() => fs.appendFile(this.filePath, `${JSON.stringify(entry)}\n`, { encoding: 'utf8', mode: 0o600 }))
      .catch((error) => console.error('Failed to append audit event:', error.message));
    return entry;
  }

  async recent(limit = 100) {
    try {
      const content = await fs.readFile(this.filePath, 'utf8');
      return content
        .trim()
        .split('\n')
        .filter(Boolean)
        .slice(-Math.min(500, Math.max(1, limit)))
        .reverse()
        .map((line) => {
          try { return JSON.parse(line); } catch { return null; }
        })
        .filter(Boolean);
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }
}
