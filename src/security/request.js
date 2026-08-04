import crypto from 'node:crypto';

export function requestContext(req, res, next) {
  const supplied = req.get('x-request-id');
  req.requestId = supplied && /^[A-Za-z0-9._-]{8,100}$/.test(supplied)
    ? supplied
    : crypto.randomUUID();
  res.setHeader('X-Request-Id', req.requestId);
  next();
}

export function noStore(_req, res, next) {
  res.setHeader('Cache-Control', 'private, no-store, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  next();
}
