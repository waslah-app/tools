/**
 * contracts/tool-plane.v1.openapi.json must describe the server that exists.
 * Routes, methods, success statuses and HttpError codes are read from
 * src/server.ts and compared both ways: a route the document lacks, or a
 * documented route the server lacks, fails here.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CONSUMER_SCOPES, requiredScope } from '../src/scopes.js';

const root = new URL('..', import.meta.url).pathname;
const server = readFileSync(join(root, 'src/server.ts'), 'utf8');
const doc = JSON.parse(readFileSync(join(root, 'contracts/tool-plane.v1.openapi.json'), 'utf8')) as {
  paths: Record<string, Record<string, { responses: Record<string, unknown>; security: Array<Record<string, string[]>>; 'x-required-scope'?: string | null; parameters?: Array<{ $ref?: string }> }>>;
  components: { schemas: { Error: { 'x-known-codes': string[] } } };
};

/** `const name = /^\/v1\/x\/([^/]+)\/y$/.exec(path)` → name → `/v1/x/{}/y`. */
const named = new Map<string, string>();
for (const m of server.matchAll(/const (\w+) = \/\^(.+?)\$\/\.exec\(path\)/g)) {
  named.set(m[1]!, m[2]!.split('\\/').join('/').split('([^/]+)').join('{}'));
}

interface Route { method: string; path: string; ok: string; owned: boolean }
function serverRoutes(): Route[] {
  const lines = server.split('\n');
  const starts: Array<{ i: number; method: string; path: string }> = [];
  lines.forEach((line, i) => {
    const lit = /if \(req\.method === '([A-Z]+)' && path === '([^']+)'\)/.exec(line);
    const ref = /if \(req\.method === '([A-Z]+)' && (\w+)\) \{/.exec(line);
    if (lit) starts.push({ i, method: lit[1]!, path: lit[2]! });
    else if (ref && named.has(ref[2]!)) starts.push({ i, method: ref[1]!, path: named.get(ref[2]!)! });
  });
  return starts.map((s, n) => {
    const block = lines.slice(s.i, starts[n + 1]?.i ?? s.i + 60).join('\n');
    const ok = /json\(res, (2\d\d)/.exec(block)?.[1] ?? '';
    return { method: s.method, path: s.path, ok, owned: /\bown(Plan|Run|Approval)\(/.test(block) };
  });
}

const norm = (p: string) => p.replace(/\{[^}]+\}/g, '{}');
const documented = Object.entries(doc.paths).flatMap(([p, ops]) => Object.keys(ops).map((m) => ({ method: m.toUpperCase(), path: norm(p), op: ops[m]! })));

describe('OpenAPI parity with src/server.ts', () => {
  const routes = serverRoutes();

  it('finds every route the server handles (guard against a parser that finds nothing)', () => {
    expect(routes.length).toBeGreaterThanOrEqual(19);
  });

  it('every server route is documented', () => {
    const have = new Set(documented.map((d) => `${d.method} ${d.path}`));
    expect(routes.map((r) => `${r.method} ${r.path}`).filter((r) => !have.has(r))).toEqual([]);
  });

  it('every documented route exists in the server', () => {
    const have = new Set(routes.map((r) => `${r.method} ${r.path}`));
    expect(documented.map((d) => `${d.method} ${d.path}`).filter((d) => !have.has(d))).toEqual([]);
  });

  it('the documented success status equals the one the server answers', () => {
    for (const r of routes) {
      const d = documented.find((x) => x.method === r.method && x.path === r.path)!;
      expect(Object.keys(d.op.responses), `${r.method} ${r.path}`).toContain(r.ok);
    }
  });

  it('every /v1 operation requires a bearer; only /healthz is open', () => {
    for (const d of documented) {
      if (d.path === '/healthz') expect(d.op.security).toEqual([]);
      else expect(d.op.security.length, `${d.method} ${d.path}`).toBeGreaterThan(0);
    }
  });

  it('every HttpError code in the server is a documented known code, and none is invented', () => {
    const codes = [...new Set([...server.matchAll(/HttpError\([^;]*?, \d{3}, '([A-Z_]+)'/g)].map((m) => m[1]!))].sort();
    expect(codes.length).toBeGreaterThan(10);
    expect([...doc.components.schemas.Error['x-known-codes']].sort()).toEqual(codes);
  });

  it('each operation documents exactly the consumer scope src/scopes.ts requires (null = admin-only)', () => {
    for (const [p, ops] of Object.entries(doc.paths)) {
      for (const [m, op] of Object.entries(ops)) {
        const want = requiredScope(m.toUpperCase(), p.replace(/\{[^}]+\}/g, 'x1'));
        const consumer = op.security.find((s) => 'consumerBearer' in s);
        if (p === '/healthz') { expect(want).toBeNull(); continue; }
        expect(op['x-required-scope'], `${m} ${p}`).toBe(want);
        expect(consumer?.consumerBearer ?? null, `${m} ${p}`).toEqual(want ? [want] : null);
      }
    }
  });

  it('every grantable scope is reachable through some documented operation', () => {
    const used = new Set(Object.values(doc.paths).flatMap((ops) => Object.values(ops).map((o) => o['x-required-scope']).filter(Boolean)));
    expect([...CONSUMER_SCOPES].filter((s) => !used.has(s))).toEqual([]);
  });

  it('the operations that resolve an owned id are exactly the ones documenting 404 (tools#55)', () => {
    const owned = serverRoutes().filter((r) => r.owned).map((r) => `${r.method} ${r.path}`).sort();
    expect(owned.length).toBeGreaterThanOrEqual(5);
    const with404 = Object.entries(doc.paths)
      .flatMap(([p, ops]) => Object.entries(ops).filter(([, op]) => '404' in op.responses).map(([m]) => `${m.toUpperCase()} ${p.replace(/\{[^}]+\}/g, '{}')}`))
      .sort();
    expect(with404).toEqual(owned);
  });
});
