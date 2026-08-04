import { GoogleDriveProvider } from './google/driveProvider.js';
import { MockDriveProvider } from './google/mockDriveProvider.js';
import { AuditLog } from './services/auditLog.js';
import { AccessLeaseStore } from './services/accessLeaseStore.js';
import { AuditStore } from './services/auditStore.js';
import { AuditService } from './services/auditService.js';
import { createApp } from './app.js';

export async function createRuntime(config) {
  const provider = config.provider === 'mock'
    ? new MockDriveProvider(config)
    : new GoogleDriveProvider(config);
  await provider.init();

  const auditLog = new AuditLog(config.auditLogPath, config.sessionSecret);
  const leaseStore = new AccessLeaseStore(config.leaseLedgerPath);
  const auditStore = new AuditStore(config.auditResultTtlMs);
  const auditService = new AuditService({ config, provider, auditStore, leaseStore, auditLog });
  await auditService.init();
  const app = createApp({ config, auditService, auditLog });

  return {
    app,
    provider,
    auditLog,
    auditStore,
    leaseStore,
    auditService,
    async shutdown() {
      await auditService.shutdown();
      auditStore.stop();
    },
  };
}
