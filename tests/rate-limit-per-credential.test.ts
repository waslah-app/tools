/**
 * Review note 54-I3: the per-minute window used to be keyed by the socket
 * address. Behind a reverse proxy every request comes from one address, so one
 * consumer running out blocked every other consumer and the admin. The window
 * is now keyed by the authenticated credential. All requests here come from
 * 127.0.0.1, the same situation as behind a proxy. Real HTTP, real socket.
 */
import { describe, expect, it } from 'vitest';
import { CONSUMER_SCOPES } from '../src/scopes.js';
import { start } from './control-harness.js';

const A = 'consumer-market-token-0123456789abcdef';
const B = 'consumer-trust-token-0123456789abcdefgh';
const consumers = [
  { name: 'market', token: A, scopes: [...CONSUMER_SCOPES] },
  { name: 'trust', token: B, scopes: [...CONSUMER_SCOPES] },
];

describe('54-I3: one credential exhausting the rate limit does not block another', () => {
  it('consumer A gets 429; consumer B and the admin, from the same address, still get 200', async () => {
    const { call } = await start({ consumers, requestsPerMinute: 3 });
    const a: number[] = [];
    for (let i = 0; i < 5; i += 1) a.push((await call('/v1/tools', { token: A })).status);
    expect(a).toEqual([200, 200, 200, 429, 429]);
    expect((await call('/v1/tools', { token: B })).status).toBe(200);
    expect((await call('/v1/tools')).status).toBe(200);
  });

  it('the limit still holds per credential: B also runs out after its own 3', async () => {
    const { call } = await start({ consumers, requestsPerMinute: 3 });
    const b: number[] = [];
    for (let i = 0; i < 4; i += 1) b.push((await call('/v1/tools', { token: B })).status);
    expect(b).toEqual([200, 200, 200, 429]);
  });

  it('requests with no valid bearer are limited by address and never consume a credential window', async () => {
    const { call } = await start({ consumers, requestsPerMinute: 3 });
    const bad: number[] = [];
    for (let i = 0; i < 5; i += 1) bad.push((await call('/v1/tools', { token: 'not-a-valid-token-at-all-000000000' })).status);
    expect(bad).toEqual([401, 401, 401, 429, 429]);
    expect((await call('/v1/tools', { token: A })).status).toBe(200);
  });
});
