import { describe, it, expect } from 'bun:test';
import { classifyDispatch, retryDecision, staleSession, proofNeedsReview, parseAdvice } from '../src/watcher-policy.js';
const job = { id:'1',target_id:'t',job_type:'recon',status:'failed', attempts:1,max_attempts:3, created_at: new Date().toISOString() };
describe('watcher safety rules', () => {
  it('does not treat a 200 JSON error as success', () => { expect(classifyDispatch({error:'provider failed'}).ok).toBe(false); expect(classifyDispatch({ok:false}).ok).toBe(false); expect(classifyDispatch({ok:true}).ok).toBe(true); });
  it('retries only a known pre-execution rejection', () => { expect(retryDecision({...job,error_message:'pre_execution:429 rate limit'}).retry).toBe(true); expect(retryDecision({...job,error_message:'HTTP 429'}).retry).toBe(false); });
  it('never replays an unknown timeout or network outcome', () => { for(const error_message of ['fetch failed','timed out','ECONNRESET']) expect(retryDecision({...job,error_message}).retry).toBe(false); });
  it('bounds retries and never restarts aborted jobs', () => { expect(retryDecision({...job,attempts:3,error_message:'pre_execution:429'}).retry).toBe(false); expect(retryDecision({...job,status:'aborted',error_message:'pre_execution:429'}).retry).toBe(false); });
  it('requires owner recovery for key/model/approval failures', () => { for(const error_message of ['404 model retired','API key absent','approval denied','402 credits']) expect(retryDecision({...job,error_message}).retry).toBe(false); });
  it('stops only running sessions with a stale heartbeat', () => { const old=new Date(Date.now()-600_000).toISOString(); expect(staleSession({status:'running',last_heartbeat:old})).toBe(true); expect(staleSession({status:'paused',last_heartbeat:old})).toBe(false); expect(staleSession({status:'running',last_heartbeat:new Date().toISOString()})).toBe(false); });
  it('missing proof means review, not false-positive or confirmation', () => { expect(proofNeedsReview({proof_tier:'candidate'})).toBe(true); expect(proofNeedsReview({proof_tier:'proven',validation_status:'confirmed',hard_evidence:{dialog:'marker'}})).toBe(false); });
  it('rejects arbitrary AI actions and malformed output', () => { expect(parseAdvice('[{"action":"shell","subject_id":"1","reason":"install"}]')).toEqual([]); expect(parseAdvice('not json')).toEqual([]); expect(parseAdvice('[{"action":"guidance","subject_id":"1","reason":"change approach"}]')).toHaveLength(1); });
});

it('actual scanner worker classifies false-success JSON', async () => {
  const { scannerFailure } = await import('../../supabase/functions/scan-job-worker/outcome.ts');
  expect(scannerFailure({error:'provider model missing'})).toBe('provider model missing');
  expect(scannerFailure({success:false})).toBeTruthy();
  expect(scannerFailure({ok:true,accepted:true})).toBeNull();
  expect(scannerFailure('__unread_ack__')).toContain('execution_outcome_unknown');
});
