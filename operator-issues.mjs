// Operator-only issue proposals. The existing independent authority owns
// approval, global capacity, unique operations, queue admission and receipts.
import { createHash } from 'node:crypto';
import { isProxy } from 'node:util/types';
import { validateProfile } from './built-in-operator.mjs';
import { installationPin } from './github-app.mjs';

const freeze=Object.freeze;
const held=freeze({state:'held'});
const refuse=async()=>held;
const closed=freeze({brief:()=>held,submit:refuse,track:refuse,correct:refuse});
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const sha=v=>createHash('sha256').update(v).digest('hex');
const check=value=>{if(!value)throw Error('held');};
const pin=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&!/^0+$/.test(v);
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(v);
const nat=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const pos=v=>nat(v)&&v>0;
const rank=v=>pos(v)&&v<=3;
const distinct=keys=>keys.every(pin)&&new Set(keys).size===keys.length;
function field(o,k){
  check(o!==null&&typeof o==='object'&&!isProxy(o));
  const d=Object.getOwnPropertyDescriptor(o,k);
  check(d?.enumerable&&Object.hasOwn(d,'value'));
  return d.value;
}
function exact(o,keys){
  check(o!==null&&typeof o==='object'&&!isProxy(o)&&Object.getPrototypeOf(o)===Object.prototype);
  const fields=keys.split(' ');
  check(Reflect.ownKeys(o).length===fields.length);
  return freeze(Object.fromEntries(fields.map(k=>[k,field(o,k)])));
}
function parse(text,keys){
  check(typeof text==='string'&&text.length<=131072);
  const data=JSON.parse(text);
  check(JSON.stringify(data)===text);
  return exact(data,keys);
}
function list(items,max){
  check(Array.isArray(items)&&!isProxy(items)&&items.length>0&&items.length<=max&&
    Object.getPrototypeOf(items)===Array.prototype&&Reflect.ownKeys(items).length===items.length+1);
  return Array.from({length:items.length},(_,i)=>field(items,String(i)));
}
function text(value,limit){
  return typeof value==='string'&&value.trim().length>0&&Buffer.byteLength(value)<=limit&&
    Buffer.from(value).toString()===value&&!/[\x00-\x09\x0b-\x1f\x7f]/.test(value);
}
function principals(policy){
  const people=list(policy.submitters,64).map(row=>exact(row,'id role delegatedBy limit maxPriority projects'));
  check(distinct([policy.approver,...people.map(a=>a.id)]));
  const managers=people.filter(a=>a.role==='manager');
  check(managers.length===1&&managers[0].delegatedBy===null);
  const manager=managers[0];
  for(const person of people){
    check(pos(person.limit)&&person.limit<=policy.capacity&&rank(person.maxPriority)&&
      distinct(list(person.projects,128)));
    if(person!==manager)check(person.role==='coordinator'&&person.delegatedBy===manager.id&&
      person.limit<=manager.limit&&person.maxPriority<=manager.maxPriority&&
      person.projects.every(p=>manager.projects.includes(p)));
  }
  return people;
}
const appFields='kind appId installationId repositoryId repositoryNumber incarnation';
const clientFields='policy verified principal inspect now reserve current record create read comment';
function inspect(client,policy){
  const f=exact(client.inspect(),appFields+' issued expires authenticated active private operatorOnly repositoryCount permissions');
  for(const key of appFields.split(' '))check(f[key]===policy[key]);
  const p=exact(f.permissions,'issues metadata');
  check(p.issues==='write'&&p.metadata==='read'&&f.repositoryCount===1&&f.authenticated===true&&
    f.active===true&&f.private===true&&f.operatorOnly===true&&pos(f.issued)&&pos(f.expires)&&
    f.expires>f.issued&&f.expires-f.issued<=3600000);
  return freeze({issued:f.issued,expires:f.expires});
}
function principal(client){
  const p=exact(client.principal(),'actor role authenticated trusted incarnation');
  check(p.authenticated===true&&p.trusted===true&&distinct([p.actor,p.incarnation])&&
    ['manager','coordinator'].includes(p.role));
  return p;
}
function request(kind,raw,actor,policy,user,approval){
  const extra=kind==='submit'?'priority title body':kind==='correct'?'number priority body':'number';
  const r=exact(raw,'operation revision project scope '+extra);
  check(pos(r.revision)&&distinct([r.operation,r.project,r.scope,policy.queue])&&actor.projects.includes(r.project)&&r.scope===policy.scope);
  if(kind!=='submit')check(pos(r.number));
  if(kind!=='track')check(rank(r.priority)&&r.priority<=actor.maxPriority&&text(r.body,16384));
  if(kind==='submit')check(text(r.title,200)&&!r.title.includes('\n'));
  // Only digests go to the independent decision surface. The original issue
  // text is passed as inert data to the corresponding fixed write method.
  const content=kind==='track'?null:kind==='submit'?hash([r.title,r.body]):hash(r.body);
  const reservation=kind==='track'?hash(['track/v1',actor.id,r.operation]):
    hash(['submitter/v1',policy.github.repositoryId,policy.queue,actor.id,r.revision]);
  const q=freeze({kind,reservation,revision:r.revision,operator:policy.operator,approval,actor:actor.id,role:actor.role,incarnation:user.incarnation,
    repositoryId:policy.github.repositoryId,queue:policy.queue,operation:r.operation,project:r.project,
    scope:r.scope,priority:r.priority??0,number:r.number??null,content,
    ...(kind==='correct'?{correction:hash(['correction/v1',policy.github.repositoryId,r.number,r.revision])}:{})});
  return {r,q};
}
function outcome(value,q,approver){
  if(q.kind==='submit'){check(value===null);return null;}
  const o=exact(value,'repositoryId number id content queue scope project origin revision writer reviewer state receipt');
  check(o.repositoryId===q.repositoryId&&o.number===q.number&&id(o.id)&&o.queue===q.queue&&
    o.project===q.project&&o.scope===q.scope&&pos(o.revision)&&
    distinct([o.origin,o.receipt,o.content,o.writer,o.reviewer,approver,q.operation])&&
    ['submitted','queued','active','held','changes-requested','complete'].includes(o.state));
  if(q.kind==='correct')check(o.state==='changes-requested'&&q.revision===o.revision+1);
  else check(q.revision===o.revision);
  return o;
}
function clearance(raw,q,actor,policy){
  const g=exact(raw,'reservation ticket binding approver authenticated approved cleared exclusive budget quota included legacyClear active assigned priority expires original'+(q.kind==='correct'?' correction lineage':''));
  check(g.reservation===q.reservation&&g.binding===hash(q)&&g.approver===policy.approver&&distinct([g.ticket,g.binding,q.actor,g.approver,q.operation]));
  for(const key of ['authenticated','approved','cleared','exclusive','budget','quota','included','legacyClear'])
    check(g[key]===true);
  check(pos(g.expires)&&g.priority===q.priority&&nat(g.active)&&nat(g.assigned)&&g.assigned<=g.active);
  if(q.kind!=='track')check(g.active<policy.capacity&&g.assigned<actor.limit);
  const original=outcome(g.original,q,g.approver);
  if(q.kind==='correct')check(g.correction===q.correction&&
    g.lineage===hash(['outcome/v1',q.correction,original.id,original.origin,original.receipt,original.revision]));
  return freeze({...g,original});
}

// This debit ceiling can only narrow the operator's shared request allowance.
// The operator reserve callback must debit the global pool across both APIs,
// processes and restarts, including outstanding reservations.
const ceilings=new WeakMap(),observed=new WeakMap();
function meter(requests){
  const {limit,writes,points,floor,reserve}=exact(requests,'limit writes points floor reserve');
  check([limit,writes,points,floor].every(pos)&&writes<=limit&&typeof reserve==='function');
  if(!ceilings.has(requests))ceilings.set(requests,{left:limit,writes,points,reserve,limit,floor});
  const pool=ceilings.get(requests);
  return async write=>{
    const weight=write?5:1;
    check(pool.reserve===reserve&&requests.reserve===reserve&&pool.limit===limit&&pool.floor===floor&&
      requests.limit===limit&&requests.writes===writes&&requests.points===points&&requests.floor===floor&&
      pool.left>0&&pool.points>=weight&&(!write||pool.writes>0));
    pool.left--;pool.points-=weight;if(write)pool.writes--;
    const ticket=freeze({write,weight,idleMs:0,remaining:null,resetAt:null,floor,
      left:pool.left,writes:pool.writes,points:pool.points});
    check(await reserve.call(requests,ticket)===true);
  };
}

export async function openIssueDesk(profile,station){
  try{
    check(['claude-enterprise','opencode-go'].includes(profile));
    const {policyPin,read,verified,issues,requests}=station;
    const client=exact(issues,clientFields);
    const operate=policyPin.call(station,profile);
    const bytes=await read.call(station,profile);
    const root=parse(bytes,'version profile lanes github');
    check(root.version===1&&root.profile===profile&&sha(bytes)===operate);
    const policy=parse(client.policy,'operator github queue scope capacity approver submitters');
    const approval=sha(client.policy);
    check(policy.operator===operate&&pos(policy.capacity)&&policy.capacity<=64&&distinct([policy.queue,policy.scope]));
    const rows=list(root.lanes,profile==='opencode-go'?3:64);
    const lanes=rows.map(row=>validateProfile(profile,row));
    for(const lane of lanes)installationPin(root.github,lane);
    const refs=lanes.flatMap(l=>[l.refId,l.journalRefId]);
    check(new Set(refs).size===refs.length);
    for(const key of ['lane','queue','approval','console'])check(new Set(lanes.map(l=>l[key])).size===lanes.length);
    const matching=rows.filter(row=>row.lane.queue===policy.queue);
    check(matching.length===1);
    const {lane,standing}=exact(matching[0],'lane standing');
    const ledger=installationPin(root.github,lane),github=installationPin(policy.github,lane);
    check(github.appId===ledger.appId && github.installationId===ledger.installationId &&
      github.repositoryNumber===ledger.repositoryNumber && github.incarnation!==ledger.incarnation);
    check(lane.profile===profile&&standing.profile===profile&&standing.scope===policy.scope&&
      standing.repository===github.repositoryNumber&&standing.queue===lane.queue&&
      pos(standing.capacity)&&policy.capacity<=standing.capacity&&pos(standing.issued)&&pos(standing.expires));
    const people=principals(policy),user=principal(client),times=inspect(client,github);
    const actor=people.find(p=>p.id===user.actor);
    check(actor&&actor.role===user.role);
    const debit=meter(requests);
    let prior=0,stopped=false,busy=false;
    if(!observed.has(requests))observed.set(requests,new Set());
    const seen=observed.get(requests);
    const allocation=exact(requests,'limit writes points floor reserve');
    function pinned(){
      check(!stopped&&!('graphql' in station)&&station.issues===issues&&station.requests===requests&&
        station.policyPin===policyPin&&station.verified===verified&&station.read===read);
      const live=exact(issues,clientFields),limits=exact(requests,'limit writes points floor reserve');
      check(Object.keys(client).every(k=>client[k]===live[k])&&
        Object.keys(allocation).every(k=>allocation[k]===limits[k]));
    }
    function current(grant){
      pinned();
      check(policyPin.call(station,profile)===operate &&
        verified.call(station,profile,operate)===true && client.verified(operate,approval)===true);
      const live=exact(issues,clientFields);
      check(Object.keys(client).every(k=>client[k]===live[k])&&hash(principal(client))===hash(user)&&
        hash(inspect(client,github))===hash(times));
      if(grant)check(client.current(grant.ticket,hash(grant))===true);
      const now=client.now();
      check(pos(now)&&now>=prior&&now>=Math.max(times.issued,standing.issued)&&
        now<Math.min(times.expires,standing.expires,grant?.expires??Infinity));
      pinned();
      prior=now;
      return true;
    }
    current();
    async function physical(method,data,g){
      current(g);
      await debit(method!=='read');
      current(g);
      let used=false,open=true;
      const guard=()=>{
        if(used||!open){stopped=true;throw Error('held');}
        used=true;
        try{return current(g);}catch{stopped=true;throw Error('held');}
      };
      let reply;
      try{reply=client[method](freeze(data),guard);}finally{open=false;}
      const result=await reply;
      check(used);current(g);
      return result;
    }
    async function execute(kind,raw){
      if(stopped||busy)return held;
      busy=true;
      try{
        current();
        const {r,q}=request(kind,raw,actor,policy,user,approval);
        const keys=[q.operation,q.reservation];
        if(kind==='correct')keys.push(q.correction);
        check(distinct(keys)&&keys.every(k=>!seen.has(k)));
        for(const key of keys)seen.add(key);
        // Require one durable decision covering all keys and the original
        // outcome. A lost response cannot release any of these reservations.
        const g=clearance(await client.reserve(q),q,actor,policy);
        current(g);
        const {repositoryId}=github;
        let number=q.number,issue;
        if(kind!=='submit'){
          const row=exact(await physical('read',{repositoryId,number},g),'repositoryId number id content');
          check(Object.keys(row).every(k=>row[k]===g.original[k]));
          if(kind==='track'){
            current(g);
            return freeze({state:g.original.state,number,receipt:g.original.receipt,revision:g.original.revision});
          }
          issue=exact(await physical('comment',{repositoryId,number,issue:row.id,body:r.body},g),
            'repositoryId number issue id content');
          check(issue.number===number&&issue.issue===row.id&&issue.id!==row.id);
        }else{
          issue=exact(await physical('create',{repositoryId,title:r.title,body:r.body},g),
            'repositoryId number id content');
          number=issue.number;
        }
        check(issue.repositoryId===repositoryId&&id(issue.id)&&pos(number)&&issue.content===q.content);
        current(g);
        const result=freeze({request:q,ticket:g.ticket,decision:hash(g),original:g.original,issue});
        check(await client.record(result)===true);
        current(g);
        return freeze({state:kind==='submit'?'submitted':'commented',number,operation:q.operation});
      }catch{stopped=true;return held;}
      finally{busy=false;}
    }
    function brief(){
      try{
        current();
        return freeze({role:actor.role,queue:policy.queue,scope:policy.scope,projects:freeze([...actor.projects]),
          maxPriority:actor.maxPriority,limit:actor.limit,approval:false,dispatch:false});
      }catch{stopped=true;return held;}
    }
    return freeze({brief,submit:r=>execute('submit',r),track:r=>execute('track',r),correct:r=>execute('correct',r)});
  }catch{return closed;}
}
