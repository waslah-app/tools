/**
 * Per-consumer scoped credentials (src/scopes.ts): negative tests first.
 * A consumer bearer reaches only the routes its scopes name; admin-only routes
 * and unknown routes answer 403 whatever the scopes; bad configuration refuses
 * to start; on a scoped route a consumer gets the same answer as the admin.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import { createToolPlane } from '../src/server.js';
import { CONSUMER_SCOPES, ROUTE_SCOPES, consumersFromEnv, requiredScope, validateConsumers, type ConsumerScope } from '../src/scopes.js';

const ADMIN = 'scoped-admin-token-0123456789';
const EVIDENCE = 'scoped-evidence-token-0123456789';
const ALL = 'consumer-all-scopes-token-0123456789abcdef';
const READER = 'consumer-tools-read-token-0123456789abcdef';
const ID = 'tool-x';

let base = '';
let close: () => Promise<void>;

beforeAll(async () => {
  const { server } = createToolPlane({
    adminToken: ADMIN,
    evidenceToken: EVIDENCE,
    evidenceIssuers: ['pipeline'],
    consumers: [
      { name: 'all', token: ALL, scopes: [...CONSUMER_SCOPES] },
      { name: 'reader', token: READER, scopes: ['tools:read'] },
    ],
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  close = () => new Promise((resolve) => server.close(() => resolve()));
});
afterAll(async () => close());

async function call(method: string, path: string, token: string) {
  const r = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    ...(method === 'GET' ? {} : { body: '{}' }),
  });
  const text = await r.text();
  let body: Record<string, unknown> = {};
  try { body = JSON.parse(text); } catch { /* non-JSON */ }
  return { status: r.status, code: body.code ?? body.error, body };
}

const ADMIN_ONLY: Array<[string, string]> = [
  ['POST', '/v1/tools'],
  ['POST', `/v1/tools/${ID}/transition`],
  ['POST', '/v1/evidence'],
  ['GET', '/v1/audit'],
  ['GET', '/v1/audit-log'],
  ['GET', '/v1/kill-switch'],
  ['POST', '/v1/kill-switch'],
  ['GET', '/v1/evidence-store/health'],
  ['GET', '/v1/not-a-route'],
  ['DELETE', '/v1/tools'],
];

const SAMPLE = 'x1';
const concrete = (re: RegExp) => re.source.replace(/^\^/, '').replace(/\$$/, '').split('\\/').join('/').split('[^/]+').join(SAMPLE);

describe('scoped consumer credentials', () => {
  it.each(ADMIN_ONLY)('%s %s is admin-only: a consumer with every scope gets 403 SCOPE_NOT_GRANTED', async (method, path) => {
    const r = await call(method, path, ALL);
    expect(r.status).toBe(403);
    expect(r.code).toBe('SCOPE_NOT_GRANTED');
  });

  it('every admin-only sample really has no scope', () => {
    for (const [m, p] of ADMIN_ONLY) expect(requiredScope(m, p)).toBeNull();
  });

  it.each(ROUTE_SCOPES.filter((r) => r.scope !== 'tools:read').map((r) => [r.method, concrete(r.path), r.scope]))(
    '%s %s needs %s: a tools:read consumer gets 403',
    async (method, path) => {
      const r = await call(method, path as string, READER);
      expect(r.status).toBe(403);
      expect(r.code).toBe('SCOPE_NOT_GRANTED');
    },
  );

  it.each(ROUTE_SCOPES.map((r) => [r.method, concrete(r.path)]))('%s %s: a consumer holding the scope gets the same answer as the admin', async (method, path) => {
    const admin = await call(method, path as string, ADMIN);
    const consumer = await call(method, path as string, ALL);
    expect(consumer.code).not.toBe('SCOPE_NOT_GRANTED');
    expect(consumer.status).toBe(admin.status);
    expect(consumer.code).toBe(admin.code);
  });

  it('tools:read reaches GET /v1/tools and GET /v1/capabilities', async () => {
    expect((await call('GET', '/v1/tools', READER)).status).toBe(200);
    expect((await call('GET', '/v1/capabilities', READER)).status).toBe(200);
  });

  it('an unknown bearer is 401, not 403', async () => {
    expect((await call('GET', '/v1/tools', 'consumer-unknown-token-0123456789abcdef')).status).toBe(401);
  });

  it('the consumer token never appears in the audit trail', async () => {
    await call('GET', '/v1/tools', READER);
    const log = await call('GET', '/v1/audit-log', ADMIN);
    expect(JSON.stringify(log.body)).not.toContain(READER);
    expect(JSON.stringify(log.body)).not.toContain(ALL);
  });
});

describe('scoped consumer configuration refuses to start', () => {
  const ok = { name: 'core', token: 'c'.repeat(40), scopes: ['tools:read'] as ConsumerScope[] };
  it.each([
    ['short token', [{ ...ok, token: 'short-token-0123456789' }], /at least 32/],
    ['token equal to admin', [{ ...ok, token: 'a'.repeat(40) }], /differ/],
    ['two consumers, one token', [ok, { ...ok, name: 'market' }], /differ/],
    ['duplicate name', [ok, { ...ok, token: 'd'.repeat(40) }], /twice/],
    ['unknown scope', [{ ...ok, scopes: ['tools:write' as ConsumerScope] }], /unknown scope/],
    ['admin scope name', [{ ...ok, scopes: ['admin' as ConsumerScope] }], /unknown scope/],
    ['empty scopes', [{ ...ok, scopes: [] }], /at least one scope/],
    ['repeated scope', [{ ...ok, scopes: ['tools:read', 'tools:read'] as ConsumerScope[] }], /twice/],
    ['bad name', [{ ...ok, name: 'Core Service' }], /must match/],
  ])('%s', (_label, consumers, message) => {
    expect(() => validateConsumers(consumers, ['a'.repeat(40)])).toThrow(message);
  });

  it('createToolPlane refuses a consumer token equal to the evidence token', () => {
    expect(() =>
      createToolPlane({ adminToken: ADMIN, evidenceToken: 'e'.repeat(40), evidenceIssuers: ['p'], consumers: [{ name: 'core', token: 'e'.repeat(40), scopes: ['tools:read'] }] }),
    ).toThrow(/differ/);
  });

  it('env: tokens come from their own variable, never from the JSON', () => {
    expect(consumersFromEnv({})).toEqual([]);
    expect(consumersFromEnv({ TOOL_PLANE_CONSUMERS: '[{"name":"core","scopes":["tools:read"]}]', TOOL_PLANE_CONSUMER_TOKEN_CORE: 'k'.repeat(40) })).toEqual([
      { name: 'core', token: 'k'.repeat(40), scopes: ['tools:read'] },
    ]);
    expect(() => consumersFromEnv({ TOOL_PLANE_CONSUMERS: '[{"name":"core","scopes":["tools:read"],"token":"inline"}]' })).toThrow(/unexpected key token/);
    expect(() => consumersFromEnv({ TOOL_PLANE_CONSUMERS: '[{"name":"core","scopes":["tools:read"]}]' })).toThrow(/TOOL_PLANE_CONSUMER_TOKEN_CORE is required/);
    expect(() => consumersFromEnv({ TOOL_PLANE_CONSUMERS: '{' })).toThrow(/not valid JSON/);
  });
});
