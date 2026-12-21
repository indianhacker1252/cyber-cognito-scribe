// The AI can recommend, but only this deterministic policy authorizes recovery.
export type Job = { id: string; target_id: string; job_type: string; status: string; attempts: number; max_attempts: number; error_message?: string; result?: unknown; created_at: string; started_at?: string };
export function classifyDispatch(body: unknown): { ok: boolean; error?: string; uncertain?: boolean } {
  if (!body || typeof body !== 'object') return { ok: true };
  const b = body as Record<string, unknown>;
  if (b.error || b.ok === false || b.success === false) return { ok: false, error: String(b.error || b.message || 'function reported failure') };
  return { ok: true };
}
export function retryDecision(job: Job, now = Date.now()): { retry: boolean; reason: string; delayMs?: number } {
  if (job.status !== 'failed') return { retry: false, reason: 'not_failed' };
  if (job.attempts >= Math.min(job.max_attempts || 3, 3)) return { retry: false, reason: 'retry_budget_exhausted' };
  const error = job.error_message || '';
  if (/timeout|timed out|aborted|fetch failed|ECONNRESET|unknown|soft_success/i.test(error)) return { retry: false, reason: 'execution_outcome_unknown' };
  if (/401|402|403|404|key|credit|quota|permission|model|approval|denied|cancel/i.test(error)) return { retry: false, reason: 'owner_action_required' };
  // Only explicit pre-execution rejection, not an ambiguous server/network failure.
  if (!/^pre_execution:(429|503)\b/.test(error)) return { retry: false, reason: 'not_proven_safe_to_replay' };
  if (now - Date.parse(job.created_at) > 24 * 3600_000) return { retry: false, reason: 'scan_too_old' };
  return { retry: true, reason: 'explicit_pre_execution_rejection', delayMs: Math.min(300_000, 30_000 * 2 ** Math.max(0, job.attempts)) };
}
export function staleSession(session: { status: string; last_heartbeat?: string; started_at?: string }, now = Date.now()): boolean {
  const timestamp = session.last_heartbeat || session.started_at;
  return session.status === 'running' && !!timestamp && now - Date.parse(timestamp) > 5 * 60_000;
}
export function proofNeedsReview(finding: { proof_tier?: string; validation_status?: string; hard_evidence?: unknown }): boolean {
  // Missing proof is uncertainty, never an automatic false-positive verdict.
  return finding.validation_status !== 'confirmed' || !finding.hard_evidence || !['proven', 'exploited', 'confirmed'].includes(finding.proof_tier || '');
}
export type Advice = { action: 'retry_job' | 'guidance' | 'review_finding'; subject_id: string; reason: string };
export function parseAdvice(text: string): Advice[] {
  try {
    const parsed = JSON.parse(text.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, ''));
    if (!Array.isArray(parsed)) return [];
    return parsed.slice(0, 5).filter((a): a is Advice => a && ['retry_job','guidance','review_finding'].includes(a.action) && typeof a.subject_id === 'string' && a.subject_id.length <= 100 && typeof a.reason === 'string' && a.reason.length <= 1200);
  } catch { return []; }
}
export function redact(text: string): string {
  return text.replace(/Bearer\s+\S+/gi, 'Bearer [redacted]').replace(/\b(api[_-]?key|token|secret|password)\s*[=:]\s*["']?[^\s,"'}]+/gi, '$1=[redacted]').slice(0, 1200);
}
