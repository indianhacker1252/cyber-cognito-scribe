import { describe, expect, it } from 'bun:test';
process.env.SUPABASE_URL ||= 'http://fixture.invalid';
process.env.RUNTIME_SECRET ||= 'fixture-only';
const { watcherTick } = await import('../src/watcher.js');
function fixture(error = 'pre_execution:429 rate limit') {
  const target='target-1', id='job-1', session='session-1';
  const tables:Record<string,any[]>={
    scan_jobs:[{id,target_id:target,job_type:'recon',status:'failed',attempts:1,max_attempts:3,error_message:error,created_at:new Date().toISOString()}],
    agent_sessions:[{id:session,target_id:target,status:'running',steps_taken:5,last_heartbeat:new Date().toISOString()}],
    target_workspaces:[{id:target,status:'scanning'}], vulnerability_findings:[{id:'finding-1',target_id:target,proof_tier:'candidate'}],agent_events:[],scan_logs:[]
  };
  const writes:any[]=[];
  function query(table:string, op='query', payload?:any) {
    const filters:any[]=[];
    const q:any={eq:(key:string,value:any)=>{filters.push([key,value]);return q;},in:()=>q,order:()=>q,limit:()=>q,select:()=>q,
      then:(resolve:any,reject:any)=>Promise.resolve().then(()=>{
        if(op!=='query') writes.push({table,op,payload});
        const matches=(tables[table]||[]).filter(row=>filters.every(([k,v])=>row[k]===v));
        if(op==='insert') tables[table].push({id:tables[table].length+1,...payload});
        if(op==='update') matches.forEach(row=>Object.assign(row,payload));
        return {data:op==='query'?matches:[],error:null};
      }).then(resolve,reject)};
    return q;
  }
  const store:any={from:(t:string)=>({select:()=>query(t),insert:(p:any)=>query(t,'insert',p),update:(p:any)=>query(t,'update',p)})};
  return {tables,writes,store,id,session};
}
describe('parallel supervisor collaboration',()=>{
  it('persists a bounded retry and feeds advice into the active operator',async()=>{
    const f=fixture();
    await watcherTick({store:f.store,mode:'safe',advise:async()=>JSON.stringify([{action:'retry_job',subject_id:f.id,reason:'Explicit pre-execution throttle; defer.'}])});
    expect(f.tables.scan_jobs[0].status).toBe('queued');
    expect(f.tables.agent_events.some(e=>e.kind==='watcher_guidance'&&e.session_id===f.session)).toBe(true);
    expect(f.tables.scan_logs.some(e=>e.metadata.outcome==='bounded_retry_requested')).toBe(true);
  });
  it('AI advice cannot override unknown-outcome recovery rules',async()=>{
    const f=fixture('fetch failed: unknown outcome');
    await watcherTick({store:f.store,mode:'safe',advise:async()=>JSON.stringify([{action:'retry_job',subject_id:f.id,reason:'retry'}])});
    expect(f.tables.scan_jobs[0].status).toBe('failed');
    expect(f.tables.scan_logs.some(e=>e.metadata.outcome==='execution_outcome_unknown')).toBe(true);
    expect(f.writes.some(w=>w.table==='vulnerability_findings')).toBe(false);
  });
  it('suggestion mode never changes job/session state',async()=>{
    const f=fixture();f.tables.agent_sessions[0].last_heartbeat=new Date(Date.now()-600_000).toISOString();
    await watcherTick({store:f.store,mode:'suggest',advise:async()=>JSON.stringify([{action:'retry_job',subject_id:f.id,reason:'defer'}])});
    expect(f.writes.some(w=>w.op==='update')).toBe(false);
  });
  it('stale cancellation never enqueues a replacement session',async()=>{
    const f=fixture();f.tables.agent_sessions[0].last_heartbeat=new Date(Date.now()-600_000).toISOString();
    await watcherTick({store:f.store,mode:'safe',advise:async()=> '[]'});
    expect(f.tables.agent_sessions[0].status).toBe('aborted');
    expect(f.writes.some(w=>w.table==='agent_sessions'&&w.op==='insert')).toBe(false);
  });
  it('durable reservation prevents repeat inference after an AI failure',async()=>{
    const f=fixture();let calls=0;const advise=async()=>{calls++;throw new Error('provider unavailable');};
    await watcherTick({store:f.store,mode:'safe',advise});await watcherTick({store:f.store,mode:'safe',advise});
    expect(calls).toBe(1);expect(f.tables.scan_jobs[0].status).toBe('failed');
  });
});
