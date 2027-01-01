// Trusted operator process only. Neither the signer nor installation capabilities
// cross the worker boundary. No key material or bearer values belong in this API.
import { createHash } from 'node:crypto';
import { isProxy } from 'node:util/types';
import { installationPin } from './github-app.mjs';
import { openIssueDesk } from './operator-issues.mjs';
import { openNativeOperator, serveNativePeer } from './native-host.mjs';

const freeze=Object.freeze,held=freeze({state:'held'}),refuse=async()=>held;
const closed=freeze({current:()=>false,activate:refuse,revoke:refuse,startup:refuse,attached:refuse,serve:refuse,issues:refuse});
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const pos=x=>Number.isSafeInteger(x)&&x>0;
const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
function check(ok){if(ok!==true)throw Error('held');}
function data(x,names){
  check(x!==null&&typeof x==='object'&&!isProxy(x)&&Object.getPrototypeOf(x)===Object.prototype);
  const keys=names.split(' ');
  check(Reflect.ownKeys(x).length===keys.length);
  return freeze(Object.fromEntries(keys.map(k=>{
    const d=Object.getOwnPropertyDescriptor(x,k);
    check(d?.enumerable===true&&Object.hasOwn(d,'value'));
    return [k,d.value];
  })));
}
function windowOK(x,t){
  check(pos(x.issued)&&pos(x.expires)&&pos(t)&&x.issued<=t&&t<x.expires);
}
const audience='https://api.github.com';
const requirements='machineScoped authenticated isolated workerDenied ownerImportOnly signOnly protected scoped existingAccess approved';
function preflight(profile,host){
  const g=data(host.preflight(),'owner operator worker profile actor provider audience issued expires '+requirements);
  check(['claude-enterprise','opencode-go'].includes(profile)&&g.profile===profile&&
    g.audience===audience&&g.actor===g.operator&&g.provider==='Microsoft Software Key Storage Provider');
  const principals=[g.owner,g.operator,g.worker];
  check(principals.every(pin)&&new Set(principals).size===3&&requirements.split(' ').every(k=>g[k]===true));
  return g;
}
export function readiness(profile,host){
  try{
    const g=preflight(profile,host);
    windowOK(g,host.now());
    return freeze({state:'ready-for-owner-review'});
  }catch{return held;}
}
const appFields='kind appId installationId repositoryId repositoryNumber incarnation';
function planOf(raw,g){
  const p=data(raw,'profile kind owner operator worker github audience key revision previous action issued expires');
  check(p.profile===g.profile&&p.audience===audience&&['contents','issues'].includes(p.kind)&&
    p.owner===g.owner&&p.worker===g.worker&&p.operator===g.operator&&pin(p.key)&&pos(p.revision));
  const github=installationPin(data(p.github,appFields),p.github);
  let previous=null;
  if(p.action==='enroll')check(p.revision===1&&p.previous===null);
  else{
    check(['renew','rotate'].includes(p.action));
    const a=previous=data(p.previous,'owner operator worker receipt revision expires key incarnation binding installationId appId repositoryId repositoryNumber kind profile');
    for(const k of ['owner','operator','worker','kind','profile'])check(a[k]===p[k]);
    for(const k of ['installationId','appId','repositoryId','repositoryNumber'])check(a[k]===github[k]);
    check(pos(a.revision)&&a.revision+1===p.revision&&pos(a.expires)&&
      [a.receipt,a.binding,a.incarnation,a.key].every(pin)&&a.incarnation!==github.incarnation&&
      (p.action==='rotate'?a.key!==p.key:a.key===p.key));
  }
  return freeze({...p,github,previous});
}
const proofKeys='current ownerImported nonExportable machineScoped appKeyVerified versionPinned independent quiet priorFenced retained';
function proof(h,binding){
  const a=data(h.approval(binding),'binding ticket issued expires '+proofKeys);
  check(a.binding===binding&&pin(a.ticket)&&proofKeys.split(' ').every(k=>a[k]===true));
  return a;
}
function identity(cap,plan){
  const f=data(cap.inspect(),appFields+' issued expires authenticated active operatorOnly private repositoryCount permissions');
  for(const k of appFields.split(' '))check(f[k]===plan.github[k]);
  const permissions=data(f.permissions,'metadata '+plan.kind);
  check(permissions.metadata==='read'&&permissions[plan.kind]==='write'&&
    f.authenticated===true&&f.active===true&&f.operatorOnly===true&&f.private===true&&
    f.repositoryCount===1&&pos(f.issued)&&pos(f.expires)&&f.expires-f.issued<=3600000);
  return freeze({...f,permissions});
}

export function openEnrollment(profile,raw,host){
  try{
    const gate=preflight(profile,host),plan=planOf(raw,gate),binding=hash(plan);
    const launch=host.workerLaunch,attest=launch?.attest,open=launch?.open;
    const auth=proof(host,binding),ticket=auth.ticket,signer=host.signer,sign=signer.signAssertion;
    const methods=['now','preflight','approval','reserve','exchange','commit','revoke'].map(k=>[k,host[k]]);
    check(methods.every(([,f])=>typeof f==='function')&&typeof sign==='function');
    let state='new',last=0,cap,original,handles,operator;
    function pinned(){
      check(methods.every(([k,f])=>host[k]===f)&&host.signer===signer&&signer.signAssertion===sign&&
        signer.keyID===plan.key&&!('graphql' in host)&&hash(planOf(raw,gate))===binding);
      if(cap)check(handles.every(([k,v])=>cap[k]===v)&&!('graphql' in cap));
    }
    function live(){
      try{
        check(state==='pending'||state==='active');
        pinned();
        check(hash(preflight(profile,host))===hash(gate)&&hash(proof(host,binding))===hash(auth));
        if(cap)check(hash(identity(cap,plan))===hash(original));
        const t=host.now();
        check(pos(t)&&t>=last);
        for(const entry of [gate,plan,auth])windowOK(entry,t);
        if(state==='pending'&&plan.previous)check(t<plan.previous.expires);
        if(cap)windowOK(original,t);
        last=t;
        pinned();
        check(state==='pending'||state==='active');
        return true;
      }catch{state='held';throw Error('held');}
    }
    async function guarded(fn){
      let used=false,open=true;
      const guard=()=>{
        if(!open||used){state='held';throw Error('held');}
        used=true;return live();
      };
      live();
      let result;
      try{result=fn(guard);}finally{open=false;}
      const reply=await result;
      check(used);live();
      return reply;
    }
    async function activate(){
      if(state!=='new')return held;
      state='pending';
      try{
        live();
        check(await host.reserve(binding,ticket,plan)===true);
        live();
        const now=Math.floor(last/1000),iat=now-60;
        const exp=Math.min(now+300,Math.floor(Math.min(gate.expires,plan.expires,auth.expires,
          plan.previous?.expires??Infinity)/1000));
        check(pos(iat)&&exp>now);
        const assertion=await guarded(guard=>sign.call(signer,plan.key,plan.github.appId,iat,exp,guard));
        check(typeof assertion==='object'&&assertion!==null&&last<exp*1000);
        const request=freeze({audience,installationId:plan.github.installationId,repository_ids:freeze([plan.github.repositoryNumber]),
          permissions:freeze({metadata:'read',[plan.kind]:'write'}),assertion});
        const grant=data(await guarded(guard=>host.exchange(request,()=>{guard();check(last<exp*1000);return true;})),
          'audience capability');
        check(grant.audience===audience);
        cap=grant.capability;
        const names=plan.kind==='contents'?'inspect view commit':'inspect create read comment';
        handles=Object.entries(data(cap,names));
        check(handles.every(([,f])=>typeof f==='function'));
        original=identity(cap,plan);live();
        const receipt=hash(['enrollment/v1',binding,ticket,original,plan.previous?.receipt??null]);
        check(await host.commit(binding,ticket,receipt)===receipt);
        live();
        state='active';
        const restricted=freeze(Object.fromEntries(handles.map(([k,fn])=>[k,k==='inspect'?
          ()=>{live();return original;}:
          (payload,guard)=>guarded(current=>fn.call(cap,payload,()=>{check(guard()===true);return current();}))])));
        operator=plan.kind==='contents'?openNativeOperator(profile,freeze({githubApp:restricted}),host,
          a=>host.workerLaunch===launch&&launch?.attest===attest&&launch?.open===open&&
            a.operator===plan.operator&&a.worker===plan.worker&&live()&&
            Math.min(auth.expires,plan.expires,gate.expires,original.expires)):restricted;
        return freeze({state:'enrolled'});
      }catch{state='held';return held;}
    }
    async function revoke(){
      if(state!=='active')return held;
      state='revoking';
      try{
        pinned();
        const g=preflight(profile,host);
        windowOK(g,host.now());
        check(hash(g)===hash(gate)&&await host.revoke(binding,ticket)===true);
        state='revoked';return freeze({state:'revoked'});
      }catch{state='held';return held;}
    }
    async function run(kind,fn){
      try{
        check(state==='active'&&plan.kind===kind);live();
        const reply=await fn();live();return reply;
      }catch{return held;}
    }
    return freeze({activate,revoke,current:(deadline=Infinity)=>state==='active'&&live()&&last<deadline,
      startup:io=>run('contents',()=>operator.startup(io)),
      attached:(io,input,output)=>run('contents',()=>operator.attached(io,input,output)),
      async serve(socket,peer){
        try{return await run('contents',()=>serveNativePeer(profile,operator,socket,peer,live));}
        finally{if(!socket?.writableEnded)socket?.end();}
      },
      issues:station=>run('issues',()=>{
        const local=station.issues;
        const {policy,verified,principal,now,reserve,current,record}=data(local,'policy verified principal now reserve current record');
        const bound=freeze({policy,verified,principal,now,reserve,current,record,...operator});
        const originalHost=freeze({...local});
        return openIssueDesk(profile,new Proxy(station,{get(target,key){
          if(key!=='issues')return target[key];
          check(station.issues===local&&Object.keys(originalHost).every(k=>originalHost[k]===local[k]));
          live();return bound;
        }}));
      })
    });
  }catch{return closed;}
}
