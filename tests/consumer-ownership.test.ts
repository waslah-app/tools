/**
 * Review note 53-N1: a consumer bearer sees and acts on its own plans, runs and
 * approvals only. Another owner's object answers exactly like an id that does
 * not exist (404, same body shape), so the id's existence is not disclosed.
 * The admin bearer still sees everything. Real HTTP, real socket.
 */
import { describe, expect, it } from 'vitest';
import { CONSUMER_SCOPES } from '../src/scopes.js';
import { alice, bob, highRisk, promote, start } from './control-harness.js';

const A = 'consumer-market-token-0123456789abcdef';
const B = 'consumer-trust-token-0123456789abcdefgh';
const consumers = [
  { name: 'market', token: A, scopes: [...CONSUMER_SCOPES] },
  { name: 'trust', token: B, scopes: [...CONSUMER_SCOPES] },
];
const task = { id: 't', goal: 'extract', steps: [{ capability: 'text.extract', input: { text: 'hello' } }] };

async function setup() {
  const s = await start({ consumers });
  promote(s.plane.registry, s.plane.ledger, highRisk());
  const plan = (await s.call('/v1/plans', { body: task, token: A })).body.plan.id as string;
  const approval = (await s.call('/v1/approvals', { body: { planId: plan }, as: alice, token: A })).body.approval;
  const run = (await s.call(`/v1/plans/${plan}/runs?wait=false`, { body: {}, as: alice, token: A })).body.run;
  return { ...s, plan, approvalId: approval.id as string, runId: run.id as string };
}

describe('53-N1: consumer reads and actions are limited to the owner', () => {
  it('setup: consumer A made a plan, an approval and a run (ids recorded)', async () => {
    const { plan, approvalId, runId } = await setup();
    expect(plan).toBeTruthy();
    expect(approvalId).toBeTruthy();
    expect(runId).toBeTruthy();
  });

  it('GET /v1/runs/:id with consumer B => 404, the same answer as a nonexistent run; A and admin => 200', async () => {
    const { call, runId } = await setup();
    const other = await call(`/v1/runs/${runId}`, { token: B });
    const none = await call('/v1/runs/run-does-not-exist', { token: B });
    expect(other.status).toBe(404);
    expect(none.status).toBe(404);
    expect(other.body.error).toBe('UNKNOWN_RUN');
    expect(none.body.error).toBe('UNKNOWN_RUN');
    expect(other.body.message).toBe(`unknown run ${runId}`);
    expect(JSON.stringify(other.body)).not.toContain('hello');
    expect((await call(`/v1/runs/${runId}`, { token: A })).status).toBe(200);
    expect((await call(`/v1/runs/${runId}`)).status).toBe(200);
  });

  it('GET /v1/approvals with consumer B lists none of A\'s approvals; A and admin see it', async () => {
    const { call, approvalId } = await setup();
    const ids = async (token?: string) => ((await call('/v1/approvals', token ? { token } : {})).body.approvals as Array<{ id: string }>).map((a) => a.id);
    expect(await ids(B)).not.toContain(approvalId);
    expect(await ids(A)).toContain(approvalId);
    expect(await ids()).toContain(approvalId);
  });

  it('GET /v1/approvals/:id with consumer B => 404 UNKNOWN_APPROVAL, same as a nonexistent id', async () => {
    const { call, approvalId } = await setup();
    const other = await call(`/v1/approvals/${approvalId}`, { token: B });
    const none = await call('/v1/approvals/approval-does-not-exist', { token: B });
    expect(other.status).toBe(404);
    expect(other.body.error).toBe('UNKNOWN_APPROVAL');
    expect(none.body.error).toBe('UNKNOWN_APPROVAL');
    expect((await call(`/v1/approvals/${approvalId}`, { token: A })).status).toBe(200);
  });

  it('consumer B cannot act on A\'s objects: decide, cancel, start a run, request an approval => 404', async () => {
    const { call, plan, approvalId, runId } = await setup();
    expect((await call(`/v1/approvals/${approvalId}/decision`, { body: { decision: 'grant', reason: 'x' }, as: bob, token: B })).status).toBe(404);
    expect((await call(`/v1/runs/${runId}/cancel`, { body: { reason: 'not mine' }, as: alice, token: B })).status).toBe(404);
    expect((await call(`/v1/plans/${plan}/runs?wait=false`, { body: {}, as: alice, token: B })).status).toBe(404);
    expect((await call('/v1/approvals', { body: { planId: plan }, as: alice, token: B })).status).toBe(404);
    // A itself still can: the approval is undecided after B's refused attempt.
    expect((await call(`/v1/approvals/${approvalId}`, { token: A })).body.approval.status).toBe('pending');
    expect((await call(`/v1/approvals/${approvalId}/decision`, { body: { decision: 'deny', reason: 'own' }, as: bob, token: A })).status).toBe(200);
  });

  it('a plan made with the admin bearer is not visible to any consumer', async () => {
    const { call } = await start({ consumers });
    const plan = (await call('/v1/plans', { body: task })).body.plan.id as string;
    expect((await call(`/v1/plans/${plan}/runs?wait=false`, { body: {}, as: alice, token: A })).status).toBe(404);
  });

  it('an unknown run or plan answers 404, not 400 (the old status branch compared a code that was never set)', async () => {
    const { call } = await start({ consumers });
    expect(await call('/v1/runs/nope')).toMatchObject({ status: 404, body: { error: 'UNKNOWN_RUN' } });
    expect(await call('/v1/plans/nope/runs?wait=false', { body: {}, as: alice })).toMatchObject({ status: 404, body: { error: 'UNKNOWN_PLAN' } });
  });
});
