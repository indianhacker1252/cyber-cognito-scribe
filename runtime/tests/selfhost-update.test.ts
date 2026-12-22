import { describe, expect, it } from 'bun:test';
import {mkdtempSync,copyFileSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';import {join} from 'node:path';import {spawnSync} from 'node:child_process';
function run(fail=''){
 const dir=mkdtempSync(join(tmpdir(),'watcher-update-'));mkdirSync(join(dir,'bin'));mkdirSync(join(dir,'app/src'),{recursive:true});
 copyFileSync(new URL('../../deploy/selfhost/update.sh',import.meta.url),join(dir,'update.sh'));
 writeFileSync(join(dir,'.env'),'PUBLIC_URL=http://fixture.test\nANON_KEY=fixture\nSERVICE_ROLE_KEY=fixture\nRUNTIME_SECRET=fixture\nGEMINI_API_KEY=fixture\n');
 writeFileSync(join(dir,'bin/sudo'),'#!/bin/sh\nexec "$@"\n',{mode:0o755});
 writeFileSync(join(dir,'bin/systemctl'),'#!/bin/sh\nexit 0\n',{mode:0o755});
 writeFileSync(join(dir,'bin/docker'),`#!/bin/sh
 echo "$*" >> "$HOME/calls"
 case "$*" in
  *pg_dump*) [ "$FAIL" != backup ] || exit 1; echo fixture_database ;;
  *inspect*) echo running ;;
  *"ps -q"*) echo container ;;
 esac
 exit 0
 `,{mode:0o755});
 const result=spawnSync('bash',[join(dir,'update.sh')],{env:{...process.env,HOME:dir,PATH:`${dir}/bin:${process.env.PATH}`,FAIL:fail},encoding:'utf8'});
 const calls=spawnSync('cat',[join(dir,'calls')],{encoding:'utf8'}).stdout;rmSync(dir,{recursive:true,force:true});return {result,calls};
}
describe('non-destructive VPS update',()=>{
 it('backs up before builds and never deletes a volume',()=>{const {result,calls}=run();expect(result.status).toBe(0);expect(calls.indexOf('pg_dump')).toBeLessThan(calls.indexOf('build gateway'));expect(calls).toContain('up -d --force-recreate agent watcher');expect(calls).not.toContain('down');expect(calls).not.toContain('restart db');});
 it('does not restart anything after a failed backup',()=>{const {result,calls}=run('backup');expect(result.status).not.toBe(0);expect(calls).not.toContain('build');expect(calls).not.toContain('stop');});
});
