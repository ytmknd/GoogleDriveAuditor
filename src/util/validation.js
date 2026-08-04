import { AppError } from './errors.js';

const DRIVE_ID_PATTERN = /^[A-Za-z0-9_-]{10,200}$/;
const FILE_ID_PATTERN = /^[A-Za-z0-9_-]{5,200}$/;

export function requireDriveId(value) {
  const id = String(value ?? '').trim();
  if (!DRIVE_ID_PATTERN.test(id)) {
    throw new AppError(400, 'INVALID_DRIVE_ID', '共有ドライブ ID の形式が正しくありません。');
  }
  return id;
}

export function requireUserEmail(value, allowedDomains = []) {
  const email = String(value ?? '').trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new AppError(400, 'INVALID_USER_EMAIL', '監査対象ユーザーのメールアドレスが正しくありません。');
  }
  const domain = email.split('@')[1];
  if (!allowedDomains.map((item) => String(item).toLowerCase()).includes(domain)) {
    throw new AppError(403, 'USER_DOMAIN_NOT_ALLOWED', 'このユーザーのドメインはマイドライブ監査の許可対象ではありません。');
  }
  return email;
}

export function requireFileId(value) {
  const id = String(value ?? '').trim();
  if (!FILE_ID_PATTERN.test(id)) {
    throw new AppError(400, 'INVALID_FILE_ID', 'ファイル ID の形式が正しくありません。');
  }
  return id;
}

export function requireAuditId(value) {
  const id = String(value ?? '').trim();
  if (!/^[a-f0-9-]{20,50}$/i.test(id)) {
    throw new AppError(400, 'INVALID_AUDIT_ID', '監査 ID の形式が正しくありません。');
  }
  return id;
}

export function integerInRange(value, min, max, fallback) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

export function booleanValue(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'boolean') return value;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}

export function safeText(value, maxLength = 200) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, maxLength);
}
