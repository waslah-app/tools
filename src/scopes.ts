/**
 * Per-consumer scoped client credentials (ROADMAP "Next": consumers call the
 * control plane only, never a runner).
 *
 * The admin bearer can do everything, so handing it to Core or a product
 * would make every consumer an operator. A consumer credential is a separate
 * bearer with a name and an explicit list of scopes. Each `/v1` route needs
 * exactly one scope, or is admin-only.
 *
 * Fail closed:
 *  - a route with no entry in `ROUTE_SCOPES` is admin-only, so a new route
 *    never becomes reachable by consumers by accident;
 *  - registering or moving tools, posting evidence, reading the audit trail
 *    and the kill switch are admin-only and cannot be granted;
 *  - an unknown scope, an empty scope list, a short token or a token equal to
 *    any other credential refuses to start the plane.
 *
 * A consumer credential does not replace Core identity. Runs and approvals
 * still need the caller's Core session and Core's permission answer
 * (`runAuthorization`, `toolAccess`) exactly as with the admin bearer. The
 * scope only narrows which routes the bearer reaches. Tokens are never logged
 * or written to the audit trail; the consumer `name` is.
 */

export const CONSUMER_SCOPES = [
  'tools:read',
  'plans:create',
  'runs:start',
  'runs:read',
  'runs:cancel',
  'approvals:request',
  'approvals:read',
  'approvals:decide',
] as const;
export type ConsumerScope = (typeof CONSUMER_SCOPES)[number];

export interface ConsumerCredential {
  /** Lower-case identifier recorded in the audit trail (`core`, `market`…). */
  name: string;
  /** Bearer token. At least 32 characters. Never logged. */
  token: string;
  scopes: ConsumerScope[];
}

type Matcher = { method: string; path: RegExp; scope: ConsumerScope };

/** The only routes a consumer bearer can reach. Everything else is admin-only. */
export const ROUTE_SCOPES: readonly Matcher[] = [
  { method: 'GET', path: /^\/v1\/tools$/, scope: 'tools:read' },
  { method: 'GET', path: /^\/v1\/capabilities$/, scope: 'tools:read' },
  { method: 'POST', path: /^\/v1\/plans$/, scope: 'plans:create' },
  { method: 'POST', path: /^\/v1\/plans\/[^/]+\/runs$/, scope: 'runs:start' },
  { method: 'GET', path: /^\/v1\/runs\/[^/]+$/, scope: 'runs:read' },
  { method: 'POST', path: /^\/v1\/runs\/[^/]+\/cancel$/, scope: 'runs:cancel' },
  { method: 'POST', path: /^\/v1\/approvals$/, scope: 'approvals:request' },
  { method: 'GET', path: /^\/v1\/approvals$/, scope: 'approvals:read' },
  { method: 'GET', path: /^\/v1\/approvals\/[^/]+$/, scope: 'approvals:read' },
  { method: 'POST', path: /^\/v1\/approvals\/[^/]+\/decision$/, scope: 'approvals:decide' },
];

/** The scope a route needs, or `null` when the route is admin-only. */
export function requiredScope(method: string, path: string): ConsumerScope | null {
  return ROUTE_SCOPES.find((r) => r.method === method && r.path.test(path))?.scope ?? null;
}

const NAME = /^[a-z][a-z0-9-]{0,31}$/;

/** Validates consumer credentials against each other and against the other plane tokens. Throws on the first problem. */
export function validateConsumers(consumers: readonly ConsumerCredential[], otherTokens: ReadonlyArray<string | undefined>): void {
  const names = new Set<string>();
  const tokens = new Set(otherTokens.filter((t): t is string => typeof t === 'string' && t.length > 0));
  for (const c of consumers) {
    if (!NAME.test(c.name)) throw new Error(`consumer name ${JSON.stringify(c.name)} must match ${NAME}`);
    if (names.has(c.name)) throw new Error(`consumer ${c.name} is declared twice`);
    names.add(c.name);
    if (typeof c.token !== 'string' || c.token.length < 32) throw new Error(`consumer ${c.name}: token must be at least 32 characters`);
    if (tokens.has(c.token)) throw new Error(`consumer ${c.name}: token must differ from every other plane credential`);
    tokens.add(c.token);
    if (!Array.isArray(c.scopes) || c.scopes.length === 0) throw new Error(`consumer ${c.name}: at least one scope is required`);
    for (const s of c.scopes) {
      if (!(CONSUMER_SCOPES as readonly string[]).includes(s)) throw new Error(`consumer ${c.name}: unknown scope ${JSON.stringify(s)}`);
    }
    if (new Set(c.scopes).size !== c.scopes.length) throw new Error(`consumer ${c.name}: a scope is listed twice`);
  }
}

/**
 * `TOOL_PLANE_CONSUMERS` is JSON: `[{"name":"core","scopes":["tools:read","runs:start"]}]`.
 * Each token comes from its own variable, `TOOL_PLANE_CONSUMER_TOKEN_<NAME>` (upper case,
 * `-` as `_`), so the JSON never holds a secret. Unset: no consumer credential exists.
 */
export function consumersFromEnv(env: NodeJS.ProcessEnv): ConsumerCredential[] {
  const raw = env.TOOL_PLANE_CONSUMERS;
  if (raw === undefined || raw.trim() === '') return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('TOOL_PLANE_CONSUMERS is not valid JSON');
  }
  if (!Array.isArray(parsed)) throw new Error('TOOL_PLANE_CONSUMERS must be a JSON array');
  return parsed.map((entry, i) => {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) throw new Error(`TOOL_PLANE_CONSUMERS[${i}] must be an object`);
    const e = entry as Record<string, unknown>;
    const keys = Object.keys(e).filter((k) => k !== 'name' && k !== 'scopes');
    if (keys.length > 0) throw new Error(`TOOL_PLANE_CONSUMERS[${i}]: unexpected key ${keys[0]} (tokens come from their own variable)`);
    if (typeof e.name !== 'string') throw new Error(`TOOL_PLANE_CONSUMERS[${i}].name must be a string`);
    const variable = `TOOL_PLANE_CONSUMER_TOKEN_${e.name.toUpperCase().replace(/-/g, '_')}`;
    const token = env[variable];
    if (!token) throw new Error(`${variable} is required for consumer ${e.name}`);
    if (!Array.isArray(e.scopes) || !e.scopes.every((s) => typeof s === 'string')) throw new Error(`TOOL_PLANE_CONSUMERS[${i}].scopes must be an array of strings`);
    return { name: e.name, token, scopes: e.scopes as ConsumerScope[] };
  });
}
