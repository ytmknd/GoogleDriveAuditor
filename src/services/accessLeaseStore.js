import fs from 'node:fs/promises';
import path from 'node:path';

export class AccessLeaseStore {
  constructor(filePath) {
    this.filePath = filePath;
    this.leases = new Map();
    this.writeQueue = Promise.resolve();
  }

  async init() {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    try {
      const parsed = JSON.parse(await fs.readFile(this.filePath, 'utf8'));
      for (const lease of parsed.leases || []) {
        if (lease?.id && lease?.driveId && lease?.permissionId) this.leases.set(lease.id, lease);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') {
        console.error('Lease ledger could not be read; starting with an empty ledger:', error.message);
      }
    }
  }

  all() {
    return [...this.leases.values()].map((lease) => ({ ...lease }));
  }

  get(id) {
    const lease = this.leases.get(id);
    return lease ? { ...lease } : null;
  }

  async add(lease) {
    this.leases.set(lease.id, { ...lease });
    await this.persist();
  }

  async remove(id) {
    this.leases.delete(id);
    await this.persist();
  }

  async persist() {
    const payload = `${JSON.stringify({ version: 1, leases: this.all() }, null, 2)}\n`;
    const tempPath = `${this.filePath}.tmp`;
    this.writeQueue = this.writeQueue.then(async () => {
      await fs.writeFile(tempPath, payload, { encoding: 'utf8', mode: 0o600 });
      await fs.rename(tempPath, this.filePath);
    });
    return this.writeQueue;
  }
}
