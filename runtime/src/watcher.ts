import { db } from './db.js';
import { classifyDispatch, parseAdvice, proofNeedsReview, redact, retryDecision, staleSession, type Job } from './watcher-policy.js';
export type WatcherDependencies = { store: typeof db; advise: (snapshot: unknown) => Promise<string>; mode: 'safe' | 'suggest' };
async function checked(query: PromiseLike<any>) { const r = await query; if(r.error) throw new Error(r.error.message); return r.data || []; }
export async function watcherTick(deps: WatcherDependencies) {
  const {store, mode} = deps;
  const jobs: Job[] = await checked(store.from('scan_jobs').select('id,target_id,job_type,status,attempts,max_attempts,error_message,result,created_at,started_at').in('status',['failed','queued','running','done']).order('created_at',{ascending:false}).limit(80));
  const sessions: any[] = await checked(store.from('agent_sessions').select('id,target_id,status,steps_taken,last_heartbeat,started_at,metadata').eq('status','running').limit(20));
  const targets = [...new Set([...jobs.map(j=>j.target_id), ...sessions.map(s=>s.target_id)])];
  if (!targets.length) return {idle:true};
  const active: any[] = await checked(store.from('target_workspaces').select('id,status').in('id',targets));
  const activeIds = new Set(active.filter(t=>t.status==='scanning').map(t=>t.id));
  // Rotate targets, so a busy target cannot starve every other target.
  const targetId = targets[Math.floor(Date.now()/60_000)%targets.length];
  const targetJobs = jobs.filter(j=>j.target_id===targetId);
  const targetSessions = sessions.filter(s=>s.target_id===targetId);
  const log = async (message:string, metadata:unknown) => checked(store.from('scan_logs').insert({target_id:targetId,log_type:'action',message,metadata}));
  for(const s of targetSessions.filter(s=>staleSession(s))) {
    if(mode==='safe') {
      // Never queue a replacement: cleanup must acknowledge cancellation first.
      await checked(store.from('agent_sessions').update({status:'aborted',completed_at:new Date().toISOString(),error_message:'watcher: stale heartbeat; stopped for review'}).eq('id',s.id).eq('status','running').eq('last_heartbeat',s.last_heartbeat));
    }
    await log(`Watcher stale session ${s.id}: ${mode==='safe'?'cancellation requested':'review required'}`,{kind:'watcher_stale',session_id:s.id,mode});
  }
  const findings:any[] = await checked(store.from('vulnerability_findings').select('id,proof_tier,validation_status,hard_evidence').eq('target_id',targetId).order('created_at',{ascending:false}).limit(10));
  const uncertain = findings.filter(proofNeedsReview).map(f=>({id:f.id,proof_tier:f.proof_tier,validation_status:f.validation_status}));
  const recent:any[] = await checked(store.from('agent_events').select('session_id,kind,payload').eq('target_id',targetId).in('kind',['observe','error']).order('id',{ascending:false}).limit(8));
  const signature = JSON.stringify({jobs:targetJobs.map(j=>[j.id,j.status,j.attempts]),sessions:targetSessions.map(s=>[s.id,Math.floor(s.steps_taken/5)]),findings:uncertain});
  const digest = (await import('node:crypto')).createHash('sha256').update(signature).digest('hex');
  const reservation=`Watcher review ${digest}`;
  const previous = await checked(store.from('scan_logs').select('id').eq('target_id',targetId).eq('log_type','action').eq('message',reservation).limit(1));
  if(previous.length) return {deduped:true,targetId};
  // Persist BEFORE inference: crash or unknown outcome must not replay the AI request.
  await log(reservation,{kind:'watcher_review_started',mode});
  const snapshot = {target_id:targetId,jobs:targetJobs.map(j=>({id:j.id,status:j.status,type:j.job_type,attempts:j.attempts,error:redact(j.error_message||''),dispatch_uncertain:!!(j.result && (typeof j.result==='object') && ((j.result as any).soft_success || (j.result as any).uncertain || (j.result as any).body?.error))})), sessions:targetSessions.map(s=>({id:s.id,status:s.status,steps:s.steps_taken})),uncertain_findings:uncertain, observations:recent.map(e=>({session_id:e.session_id,kind:e.kind,tool:String(e.payload?.tool||''),error:e.kind==='error'?redact(String(e.payload?.msg||'execution error')):undefined}))};
  let advice;
  try { advice=parseAdvice(await deps.advise(snapshot)); }
  catch(e) { await log('Watcher AI unavailable; backend continues independently',{kind:'watcher_ai_error',error:redact(String(e))}); return {aiUnavailable:true,targetId}; }
  const liveSession = async (id:string) => {
    const rows=await checked(store.from('agent_sessions').select('id').eq('id',id).eq('status','running').limit(1)); return rows.length>0;
  };
  for(const a of advice) {
    const job=targetJobs.find(j=>j.id===a.subject_id);
    const session=targetSessions.find(s=>s.id===a.subject_id);
    const finding=uncertain.find(f=>f.id===a.subject_id);
    if(!job&&!session&&!finding) continue;
    let outcome='suggestion_only';
    if(a.action==='retry_job' && job) {
      const decision=retryDecision(job);
      outcome=decision.reason;
      if(mode==='safe'&&decision.retry&&activeIds.has(targetId)) {
        await checked(store.from('scan_jobs').update({status:'queued',next_run_at:new Date(Date.now()+(decision.delayMs||60_000)).toISOString(),completed_at:null}).eq('id',job.id).eq('status','failed').eq('attempts',job.attempts));
        outcome='bounded_retry_requested';
      }
    }
    const reason=redact(a.reason);
    await log(`Watcher ${a.action}: ${reason}`,{kind:'watcher_decision',action:a.action,subject_id:a.subject_id,outcome,mode});
    // Feed advice into the ACTIVE operator's next step, not a new scan.
    for(const s of targetSessions) if(await liveSession(s.id)) {
      await checked(store.from('agent_events').insert({session_id:s.id,target_id:targetId,kind:'watcher_guidance',payload:{action:a.action,subject_id:a.subject_id,reason,outcome}}));
    }
  }
  return {targetId,advice:advice.length};
}
export async function dispatchPending(store = db) {
  const jobs = await checked(store.from('scan_jobs').select('id').eq('status','queued').lt('next_run_at',new Date().toISOString()).limit(1));
  if(!jobs.length) return {idle:true};
  const response=await fetch(`${process.env.SUPABASE_URL}/functions/v1/scan-job-worker`,{method:'POST',headers:{'Content-Type':'application/json','x-runtime-secret':process.env.RUNTIME_SECRET!},body:'{}',signal:AbortSignal.timeout(48_000)});
  const body=await response.json();
  const result=classifyDispatch(body);
  if(!response.ok||!result.ok) throw new Error(result.error||`dispatcher HTTP ${response.status}`);
  return body;
}
