import path from 'node:path';
import { booleanValue, integerInRange } from './util/validation.js';

function required(name, value) {
  if (!value) throw new Error(`${name} is required.`);
  return value;
}

function splitDomains(value, fallback) {
  return String(value || fallback || '')
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

export function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  const provider = env.GOOGLE_DRIVE_PROVIDER || 'google';
  if (!['google', 'mock'].includes(provider)) {
    throw new Error('GOOGLE_DRIVE_PROVIDER must be "google" or "mock".');
  }
  const demoMode = booleanValue(env.DEMO_MODE, provider === 'mock');
  const appPassword = required('APP_PASSWORD', env.APP_PASSWORD);
  const sessionSecret = required('SESSION_SECRET', env.SESSION_SECRET);

  if (sessionSecret.length < 32) {
    throw new Error('SESSION_SECRET must contain at least 32 characters.');
  }
  if (nodeEnv === 'production' && appPassword.length < 16) {
    throw new Error('APP_PASSWORD must contain at least 16 characters in production.');
  }
  if (nodeEnv === 'production' && demoMode) {
    throw new Error('DEMO_MODE cannot be enabled in production.');
  }

  const impersonatedAdmin = provider === 'google'
    ? required('GOOGLE_IMPERSONATED_ADMIN', env.GOOGLE_IMPERSONATED_ADMIN)
    : (env.GOOGLE_IMPERSONATED_ADMIN || 'drive-auditor@example.com');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(impersonatedAdmin)) {
    throw new Error('GOOGLE_IMPERSONATED_ADMIN must be a valid Workspace user email address.');
  }
  if (provider === 'google' && env.GOOGLE_SERVICE_ACCOUNT_KEY_FILE && env.GOOGLE_SERVICE_ACCOUNT_JSON_BASE64) {
    throw new Error('Set only one of GOOGLE_SERVICE_ACCOUNT_KEY_FILE or GOOGLE_SERVICE_ACCOUNT_JSON_BASE64.');
  }
  const primaryDomain = (env.PRIMARY_DOMAIN || impersonatedAdmin.split('@')[1] || '').toLowerCase();
  const auditableUserDomains = splitDomains(env.AUDITABLE_USER_DOMAINS, primaryDomain);
  if (!auditableUserDomains.length) {
    throw new Error('AUDITABLE_USER_DOMAINS or PRIMARY_DOMAIN must contain at least one domain.');
  }
  const root = process.cwd();

  return {
    nodeEnv,
    port: integerInRange(env.PORT, 1, 65535, 3000),
    provider,
    demoMode,
    appPassword,
    sessionSecret,
    sessionTtlMs: integerInRange(env.SESSION_TTL_MINUTES, 15, 1440, 480) * 60_000,
    trustProxy: booleanValue(env.TRUST_PROXY, false),
    keyFile: env.GOOGLE_SERVICE_ACCOUNT_KEY_FILE,
    keyJsonBase64: env.GOOGLE_SERVICE_ACCOUNT_JSON_BASE64,
    impersonatedAdmin,
    primaryDomain,
    auditableUserDomains,
    trustedDomains: splitDomains(env.TRUSTED_DOMAINS, primaryDomain),
    allowTemporaryManagerAccess: booleanValue(env.ALLOW_TEMPORARY_MANAGER_ACCESS, false),
    temporaryAccessDefaultMinutes: integerInRange(env.TEMPORARY_ACCESS_DEFAULT_MINUTES, 5, 60, 15),
    temporaryAccessMaxMinutes: integerInRange(env.TEMPORARY_ACCESS_MAX_MINUTES, 5, 120, 60),
    maxAuditFiles: integerInRange(env.MAX_AUDIT_FILES, 100, 500_000, 50_000),
    maxPreviewBytes: integerInRange(env.MAX_PREVIEW_BYTES, 16_384, 10_000_000, 2_097_152),
    maxDownloadBytes: integerInRange(env.MAX_DOWNLOAD_BYTES, 1_000_000, 2_000_000_000, 104_857_600),
    staleFileDays: integerInRange(env.STALE_FILE_DAYS, 30, 3650, 365),
    auditResultTtlMs: integerInRange(env.AUDIT_RESULT_TTL_MINUTES, 15, 1440, 120) * 60_000,
    auditLogPath: path.resolve(root, env.AUDIT_LOG_PATH || './data/audit-events.ndjson'),
    leaseLedgerPath: path.resolve(root, env.LEASE_LEDGER_PATH || './data/access-leases.json'),
  };
}

export function publicConfig(config) {
  return {
    provider: config.provider,
    demoMode: config.demoMode,
    sampleDriveId: config.demoMode ? '0AMockSharedDrive2026' : null,
    sampleUserEmail: config.demoMode ? 'yamada@example.com' : null,
    impersonatedAdmin: maskEmail(config.impersonatedAdmin),
    primaryDomain: config.primaryDomain,
    auditableUserDomains: config.auditableUserDomains,
    trustedDomains: config.trustedDomains,
    temporaryManagerAccessAllowed: config.allowTemporaryManagerAccess,
    temporaryAccessDefaultMinutes: config.temporaryAccessDefaultMinutes,
    temporaryAccessMaxMinutes: config.temporaryAccessMaxMinutes,
    maxAuditFiles: config.maxAuditFiles,
    maxPreviewBytes: config.maxPreviewBytes,
    maxDownloadBytes: config.maxDownloadBytes,
    staleFileDays: config.staleFileDays,
  };
}

function maskEmail(email) {
  const [local, domain] = String(email).split('@');
  if (!domain) return '設定済み';
  const visible = local.slice(0, Math.min(3, local.length));
  return `${visible}${'•'.repeat(Math.max(3, local.length - visible.length))}@${domain}`;
}
