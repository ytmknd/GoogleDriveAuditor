import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { loadConfig } from '../src/config.js';
import { createRuntime } from '../src/runtime.js';

async function request(baseUrl, url, options = {}, auth = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body) headers.set('Content-Type', 'application/json');
  if (auth.cookie) headers.set('Cookie', auth.cookie);
  if (auth.csrf && !['GET', 'HEAD'].includes((options.method || 'GET').toUpperCase())) headers.set('X-CSRF-Token', auth.csrf);
  const response = await fetch(`${baseUrl}${url}`, { ...options, headers, redirect: 'manual' });
  const contentType = response.headers.get('content-type') || '';
  const body = response.status === 204
    ? null
    : contentType.includes('application/json')
      ? await response.json()
      : await response.text();
  return { response, body };
}

async function waitForAudit(baseUrl, auditId, auth) {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const { body } = await request(baseUrl, `/api/audits/${auditId}`, {}, auth);
    if (['complete', 'failed', 'access_required'].includes(body.status)) return body;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error('Audit did not complete in time.');
}

test('authenticated shared-drive audit flow is guarded and reversible', async (t) => {
  const tempDirectory = await fs.mkdtemp(path.join(os.tmpdir(), 'drive-auditor-test-'));
  const config = loadConfig({
    NODE_ENV: 'test',
    APP_PASSWORD: 'correct horse battery staple',
    SESSION_SECRET: 'test-secret-with-more-than-thirty-two-characters',
    GOOGLE_DRIVE_PROVIDER: 'mock',
    DEMO_MODE: 'true',
    GOOGLE_IMPERSONATED_ADMIN: 'drive-auditor@example.com',
    PRIMARY_DOMAIN: 'example.com',
    TRUSTED_DOMAINS: 'example.com',
    ALLOW_TEMPORARY_MANAGER_ACCESS: 'true',
    TEMPORARY_ACCESS_DEFAULT_MINUTES: '5',
    TEMPORARY_ACCESS_MAX_MINUTES: '5',
    MAX_AUDIT_FILES: '1000',
    AUDIT_LOG_PATH: path.join(tempDirectory, 'audit.ndjson'),
    LEASE_LEDGER_PATH: path.join(tempDirectory, 'leases.json'),
  });
  const runtime = await createRuntime(config);
  const server = runtime.app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  t.after(async () => {
    await runtime.shutdown();
    await new Promise((resolve) => server.close(resolve));
    await fs.rm(tempDirectory, { recursive: true, force: true });
  });

  const health = await request(baseUrl, '/healthz');
  assert.equal(health.response.status, 200);
  assert.equal(health.body.provider, 'mock');

  const unauthenticated = await request(baseUrl, '/api/config');
  assert.equal(unauthenticated.response.status, 401);
  assert.equal(unauthenticated.body.error.code, 'AUTH_REQUIRED');

  const badLogin = await request(baseUrl, '/api/login', {
    method: 'POST', body: JSON.stringify({ password: 'wrong' }),
  });
  assert.equal(badLogin.response.status, 401);

  const login = await request(baseUrl, '/api/login', {
    method: 'POST', body: JSON.stringify({ password: config.appPassword }),
  });
  assert.equal(login.response.status, 200);
  const auth = {
    cookie: login.response.headers.get('set-cookie').split(';')[0],
    csrf: login.body.csrfToken,
  };

  const csrfRejected = await request(baseUrl, '/api/audits', {
    method: 'POST', body: JSON.stringify({ driveId: '0AMockSharedDrive2026' }),
  }, { cookie: auth.cookie });
  assert.equal(csrfRejected.response.status, 403);
  assert.equal(csrfRejected.body.error.code, 'CSRF_REJECTED');

  const start = await request(baseUrl, '/api/audits', {
    method: 'POST',
    body: JSON.stringify({
      driveId: '0AMockSharedDrive2026',
      completeAudit: true,
      leaseMinutes: 5,
      acknowledgeTemporaryManagerAccess: true,
    }),
  }, auth);
  assert.equal(start.response.status, 202);
  const audit = await waitForAudit(baseUrl, start.body.id, auth);
  assert.equal(audit.status, 'complete');
  assert.equal(audit.coverage.level, 'complete');
  assert.equal(audit.accessLease.active, true);
  assert.ok(audit.summary.itemCount >= 10);
  assert.ok(audit.findings.some((item) => item.id === 'public-links'));

  const filteredFiles = await request(baseUrl, `/api/audits/${audit.id}/files?risk=critical&pageSize=50`, {}, auth);
  assert.equal(filteredFiles.response.status, 200);
  assert.ok(filteredFiles.body.items.some((file) => file.id === 'public-price'));

  const preview = await request(baseUrl, `/api/audits/${audit.id}/files/doc-board-minutes/preview`, {}, auth);
  assert.equal(preview.response.status, 200);
  assert.equal(preview.body.kind, 'text');
  assert.match(preview.body.text, /取締役会議事録/);
  assert.equal(runtime.provider.lastContentSubject, null);

  const unsafeInline = await request(baseUrl, `/api/audits/${audit.id}/files/external-contract/content`, {}, auth);
  assert.equal(unsafeInline.response.status, 415);
  assert.equal(unsafeInline.body.error.code, 'INLINE_PREVIEW_NOT_SAFE');

  const csv = await request(baseUrl, `/api/audits/${audit.id}/report.csv`, {}, auth);
  assert.equal(csv.response.status, 200);
  // fetch().text() strips a leading BOM by specification; verify both the decoded
  // endpoint body and the service's byte-oriented export value.
  assert.ok(csv.body.startsWith('"リスク"'));
  assert.ok(runtime.auditService.exportCsv(audit.id).startsWith('\uFEFF'));
  assert.match(csv.body, /旧価格表_社外共有/);

  const revoked = await request(baseUrl, `/api/audits/${audit.id}/access`, { method: 'DELETE' }, auth);
  assert.equal(revoked.response.status, 200);
  assert.equal(revoked.body.accessLease.active, false);
  const restoredMember = (await runtime.provider.listMembers('0AMockSharedDrive2026'))
    .find((member) => member.emailAddress === 'drive-auditor@example.com');
  assert.equal(restoredMember.role, 'reader');

  const disallowedUser = await request(baseUrl, '/api/audits', {
    method: 'POST',
    body: JSON.stringify({ sourceType: 'myDrive', userEmail: 'user@untrusted.example' }),
  }, auth);
  assert.equal(disallowedUser.response.status, 403);
  assert.equal(disallowedUser.body.error.code, 'USER_DOMAIN_NOT_ALLOWED');

  const myDriveStart = await request(baseUrl, '/api/audits', {
    method: 'POST',
    body: JSON.stringify({ sourceType: 'myDrive', userEmail: 'yamada@example.com' }),
  }, auth);
  assert.equal(myDriveStart.response.status, 202);
  const myDriveAudit = await waitForAudit(baseUrl, myDriveStart.body.id, auth);
  assert.equal(myDriveAudit.status, 'complete');
  assert.equal(myDriveAudit.input.sourceType, 'myDrive');
  assert.equal(myDriveAudit.input.userEmail, 'yamada@example.com');
  assert.equal(myDriveAudit.input.driveId, null);
  assert.equal(myDriveAudit.input.completeAudit, false);
  assert.equal(myDriveAudit.coverage.scope, 'ownedByUser');
  assert.equal(myDriveAudit.accessLease, null);
  assert.equal(myDriveAudit.summary.itemCount, 4);
  assert.ok(myDriveAudit.summary.externalPrincipalCount >= 1);
  assert.ok(myDriveAudit.members.some((item) => item.emailAddress === 'reviewer@outside.example' && item.fileCount === 1));
  assert.ok(myDriveAudit.findings.some((item) => item.id === 'public-links'));
  assert.ok(myDriveAudit.findings.some((item) => item.id === 'external-sharing'));
  assert.ok(!myDriveAudit.findings.some((item) => item.id === 'no-manager'));

  const myDriveFiles = await request(baseUrl, `/api/audits/${myDriveAudit.id}/files?pageSize=50`, {}, auth);
  assert.equal(myDriveFiles.response.status, 200);
  assert.ok(myDriveFiles.body.items.some((file) => file.id === 'my-doc-roadmap'));
  assert.ok(!myDriveFiles.body.items.some((file) => file.id === 'my-shared-with-me'));

  const myDrivePreview = await request(baseUrl, `/api/audits/${myDriveAudit.id}/files/my-doc-roadmap/preview`, {}, auth);
  assert.equal(myDrivePreview.response.status, 200);
  assert.equal(myDrivePreview.body.kind, 'text');
  assert.match(myDrivePreview.body.text, /新サービス計画書/);
  assert.equal(runtime.provider.lastContentSubject, 'yamada@example.com');

  const myDriveJson = await request(baseUrl, `/api/audits/${myDriveAudit.id}/report.json`, {}, auth);
  assert.equal(myDriveJson.response.status, 200);
  assert.equal(myDriveJson.body.schemaVersion, 2);

  const events = await request(baseUrl, '/api/events', {}, auth);
  assert.equal(events.response.status, 200);
  assert.ok(events.body.items.some((event) => event.event === 'file.previewed'));
  assert.ok(events.body.items.some((event) => event.event === 'temporary_access.revoked'));
  assert.ok(events.body.items.some((event) => event.event === 'audit.completed' && event.sourceType === 'myDrive' && event.subjectEmail === 'yamada@example.com'));
});
