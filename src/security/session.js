import crypto from 'node:crypto';
import { AppError } from '../util/errors.js';

const COOKIE_NAME = 'gda_session';

function encode(value) {
  return Buffer.from(value).toString('base64url');
}

function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}

function constantTimeEqual(left, right) {
  const a = crypto.createHash('sha256').update(String(left)).digest();
  const b = crypto.createHash('sha256').update(String(right)).digest();
  return crypto.timingSafeEqual(a, b);
}

function parseCookies(header = '') {
  const cookies = {};
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    const key = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (key) cookies[key] = value;
  }
  return cookies;
}

function issueSession(config) {
  const payload = {
    exp: Date.now() + config.sessionTtlMs,
    csrf: crypto.randomBytes(24).toString('base64url'),
    nonce: crypto.randomBytes(12).toString('base64url'),
  };
  const encoded = encode(JSON.stringify(payload));
  return { token: `${encoded}.${sign(encoded, config.sessionSecret)}`, payload };
}

function verifySession(token, config) {
  if (!token || !token.includes('.')) return null;
  const [encoded, signature, ...rest] = token.split('.');
  if (rest.length || !signature || !constantTimeEqual(signature, sign(encoded, config.sessionSecret))) return null;

  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload?.csrf || !payload?.exp || payload.exp <= Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function cookieOptions(config, maxAgeSeconds) {
  return [
    `${COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    config.nodeEnv === 'production' ? 'Secure' : '',
    `Max-Age=${maxAgeSeconds}`,
  ].filter(Boolean);
}

function setSessionCookie(res, token, config) {
  const parts = cookieOptions(config, Math.floor(config.sessionTtlMs / 1000));
  parts[0] = `${COOKIE_NAME}=${token}`;
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res, config) {
  res.setHeader('Set-Cookie', cookieOptions(config, 0).join('; '));
}

function requestOriginIsAllowed(req) {
  const origin = req.get('origin');
  if (!origin) return true;
  const forwardedProto = req.get('x-forwarded-proto')?.split(',')[0]?.trim();
  const protocol = forwardedProto || req.protocol;
  return origin === `${protocol}://${req.get('host')}`;
}

export function createSessionSecurity(config) {
  const loginAttempts = new Map();
  const windowMs = 15 * 60_000;
  const maxAttempts = 8;

  function getSession(req) {
    const token = parseCookies(req.get('cookie'))[COOKIE_NAME];
    return verifySession(token, config);
  }

  function requireAuth(req, _res, next) {
    const session = getSession(req);
    if (!session) return next(new AppError(401, 'AUTH_REQUIRED', 'ログインが必要です。'));
    req.session = session;
    next();
  }

  function requireCsrf(req, _res, next) {
    if (!requestOriginIsAllowed(req)) {
      return next(new AppError(403, 'ORIGIN_REJECTED', 'リクエスト元を確認できませんでした。'));
    }
    const token = req.get('x-csrf-token');
    if (!req.session || !token || !constantTimeEqual(token, req.session.csrf)) {
      return next(new AppError(403, 'CSRF_REJECTED', 'セキュリティトークンが無効です。ページを再読み込みしてください。'));
    }
    next();
  }

  function login(req, res, next) {
    try {
      if (!requestOriginIsAllowed(req)) {
        throw new AppError(403, 'ORIGIN_REJECTED', 'リクエスト元を確認できませんでした。');
      }

      const key = req.ip || req.socket.remoteAddress || 'unknown';
      const now = Date.now();
      const existing = loginAttempts.get(key);
      const record = existing && now - existing.startedAt < windowMs
        ? existing
        : { startedAt: now, count: 0 };

      if (record.count >= maxAttempts) {
        throw new AppError(429, 'LOGIN_RATE_LIMITED', 'ログイン試行回数が多すぎます。15分後に再試行してください。');
      }

      if (!constantTimeEqual(req.body?.password ?? '', config.appPassword)) {
        record.count += 1;
        loginAttempts.set(key, record);
        throw new AppError(401, 'INVALID_PASSWORD', 'パスワードが正しくありません。');
      }

      loginAttempts.delete(key);
      const { token, payload } = issueSession(config);
      setSessionCookie(res, token, config);
      res.json({ authenticated: true, csrfToken: payload.csrf, expiresAt: new Date(payload.exp).toISOString() });
    } catch (error) {
      next(error);
    }
  }

  function sessionStatus(req, res) {
    const session = getSession(req);
    if (!session) return res.json({ authenticated: false });
    return res.json({
      authenticated: true,
      csrfToken: session.csrf,
      expiresAt: new Date(session.exp).toISOString(),
    });
  }

  function logout(req, res, next) {
    requireAuth(req, res, (authError) => {
      if (authError) return next(authError);
      requireCsrf(req, res, (csrfError) => {
        if (csrfError) return next(csrfError);
        clearSessionCookie(res, config);
        res.status(204).end();
      });
    });
  }

  return { login, logout, sessionStatus, requireAuth, requireCsrf, getSession };
}
