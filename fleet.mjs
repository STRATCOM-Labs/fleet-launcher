// Fleet Launcher • Node 22.20.0, 22.22.2 or 24.2+ • no ambient transport or execution backend
import { createHash } from 'node:crypto';
import { isProxy } from 'node:util/types';
import { planReclamation } from './storage.mjs';
export { createDiagnostics, createSpaceGuard, planReclamation } from './storage.mjs';
import { reconcileBatches } from './queue.mjs';
export { planAppend, reconcileBatches } from './queue.mjs';

const profiles = ['claude-enterprise', 'opencode-go'];
const eligibility = {
  'claude-enterprise': {client:'claude-code',provider:'anthropic',subscription:'enterprise'},
  'opencode-go': {client:'opencode',provider:'opencode',subscription:'go'},
};
const profileKeys = ['client','provider','subscription'];
const eligible = (v,q) => profileKeys.every(k => v[k] === eligibility[q.profile][k]);
const actions = ['refresh', 'rollback'];
const commands = ['status', 'preflight', ...actions];
const intentKeys = ['profile','action','role','recipient','session','generation','operation','task','from','to'];
const controls = ['unlocked','laneOpen','draftFree','reservationsSafe','historyIntact','handoverSafe','billingOpen'];
const presence = ['visible','interactive','attached','eligible','exclusive','idle'];
const approvals = ['billingVerified','authenticated','delegated','packageVerified','sessionVerified','quotaCurrent','includedOnly'];
const receiptKeys = ['binding','claim','native','task','outcome','units','costMicros','coverage'];
const freeze = Object.freeze;
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
const count = n => Number.isSafeInteger(n) && n >= 0 && !Object.is(n,-0);
const requireThat = ok => { if (ok !== true) throw Error('unverified'); };
const allTrue = (data,keys) => keys.every(k => data[k] === true);

function result(state, reason, receipt = null) {
  const usage = receipt ? freeze({units:receipt.units, costMicros:receipt.costMicros}) : null;
  return freeze({state, reason, billing:receipt ? 'included' : 'unknown', usage});
}
const held = reason => result('held', reason);
const plan = () => result('plan','trusted-host-unavailable');

// Copy explicit fields once. Ignore no extensions and invoke no property getters.
function record(raw, keys) {
  requireThat(raw !== null && typeof raw === 'object' &&
    Object.getPrototypeOf(raw) === Object.prototype && Reflect.ownKeys(raw).length === keys.length);
  return freeze(Object.fromEntries(keys.map(key => {
    const d = Object.getOwnPropertyDescriptor(raw,key);
    requireThat(d?.enumerable === true && Object.hasOwn(d,'value'));
    return [key,d.value];
  })));
}

function bind(raw) {
  const q = record(raw,intentKeys);
  requireThat(profiles.includes(q.profile) && actions.includes(q.action));
  requireThat(typeof q.role === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(q.role));
  requireThat(count(q.generation) && q.generation > 0);
  const refs = [q.recipient,q.session,q.operation,q.task,q.from,q.to];
  requireThat(refs.every(hash) && new Set(refs).size === refs.length);
  const binding = digest(['fleet/v2',...intentKeys.map(k => q[k])]);
  return freeze({...q,binding});
}

// Reserve before shape, freshness, eligibility and interruption checks.
// These exclusions give no credit toward validating an original receipt.
function field(raw,key) {
  if (raw === null || typeof raw !== 'object') return undefined;
  const d = Object.getOwnPropertyDescriptor(raw,key);
  return d?.enumerable && Object.hasOwn(d,'value') ? d.value : undefined;
}

function observeReply(memory,raw,ledger=false) {
  const {q,owners} = memory;
  if (field(raw,'binding') !== q.binding) return raw;
  if (ledger) {
    const revision = field(raw,'revision');
    if (count(revision)) memory.revision = Math.max(memory.revision,revision);
  }
  function reserve(row) {
    for (const kind of ['claim','native']) {
      const value = field(row,kind);
      if (hash(value) && !Object.values(q).includes(value) && !owners.has(value))
        owners.set(value,{binding:q.binding,kind});
    }
  }
  reserve(raw);
  const nested = field(raw,'receipt');
  if (field(nested,'binding') === q.binding && field(nested,'task') === q.task)
    reserve(nested);
  return raw;
}

// Only an accepted stage or bound acknowledgment can pin a canonical field.
// Never transfer a reservation, even when the previous evidence was uncertain.
function pinIdentity(memory,kind,value) {
  requireThat(hash(value) && !Object.values(memory.q).includes(value));
  const owner = memory.owners.get(value);
  if (!owner || owner.binding !== memory.q.binding || owner.kind !== kind) {
    memory.collision = true;
    throw Error('identity collision');
  }
  requireThat(!memory[kind] || memory[kind] === value);
  memory[kind] = value;
}

function receipt(raw, q, claim) {
  const r = record(raw,receiptKeys);
  requireThat(r.binding === q.binding && r.claim === claim && r.task === q.task);
  requireThat(r.outcome === 'applied' && count(r.units) && r.costMicros === 0 &&
    count(r.costMicros) && r.coverage === 'included');
  return r;
}

function observeStage(memory,prior,revision,stage,claim) {
  requireThat(count(revision) && revision === memory.revision);
  const rank = ['absent','claimed','complete'].indexOf(stage);
  requireThat(rank >= 0 && rank >= memory.rank);
  if (rank > memory.rank) requireThat(revision > prior);
  if (rank === 0) requireThat(claim === null);
  else pinIdentity(memory,'claim',claim);
  memory.rank = rank;
}

function viewOf(raw,q,memory) {
  const prior = memory.revision;
  const v = record(observeReply(memory,raw,true),['binding','revision','stage','current','previous','claim',
    'receipt','settled','lock',...controls]);
  requireThat(v.binding === q.binding);
  observeStage(memory,prior,v.revision,v.stage,v.claim);
  if (v.stage === 'complete') {
    requireThat(v.revision >= 2);
    const final = receipt(v.receipt,q,v.claim);
    pinIdentity(memory,'native',final.native);
    const fingerprint = digest(final);
    requireThat(!memory.final || memory.final === fingerprint);
    memory.final = fingerprint;
    requireThat(v.current === q.to && v.previous === q.from && v.settled === true);
    requireThat(v.lock === 'current' && allTrue(v,controls));
    return freeze({...v,receipt:final});
  }
  requireThat(v.lock === 'current' && allTrue(v,controls));
  requireThat(v.previous === null || (hash(v.previous) && v.previous !== v.current));
  requireThat(v.current === q.from && v.receipt === null && v.settled === false);
  if (q.action === 'rollback') requireThat(v.previous === q.to);
  return v;
}

function sessionOf(raw,q,v,memory) {
  const s = record(observeReply(memory,raw),['binding','pending','receipt',...profileKeys,...presence]);
  requireThat(s.binding === q.binding && eligible(s,q));
  requireThat(allTrue(s,presence) && s.pending === false);
  if (!v.receipt) {
    requireThat(s.receipt === null);
    return s;
  }
  const r = receipt(s.receipt,q,v.claim);
  requireThat(receiptKeys.every(k => r[k] === v.receipt[k]));
  return freeze({...s,receipt:r});
}

function proofOf(raw,q,v) {
  const p = record(raw,['binding','revision','capability','from','to','fallback',...profileKeys,...approvals]);
  requireThat(p.binding === q.binding && p.revision === v.revision && p.capability === q.action);
  requireThat(p.from === q.from && p.to === q.to && eligible(p,q) && allTrue(p,approvals) && p.fallback === false);
  return p;
}

const identities = ['recipient','session','operation','task'];

function group(profile,command,rows) {
  requireThat(profiles.includes(profile) && commands.includes(command));
  requireThat(Array.isArray(rows) && rows.length >= 1 && rows.length <= 64 &&
    Reflect.ownKeys(rows).length === rows.length + 1);
  const seen = new Set();
  const targets = [];
  for (let i=0; i<rows.length; i++) {
    const d = Object.getOwnPropertyDescriptor(rows,String(i));
    requireThat(d?.enumerable === true && Object.hasOwn(d,'value'));
    const q = bind(d.value);
    requireThat(q.profile === profile && (!actions.includes(command) || command === q.action));
    if (i) requireThat(['action','from','to'].every(k => targets[0][k] === q[k]));
    for (const key of ['role',...identities]) {
      requireThat(!seen.has(q[key]));
      seen.add(q[key]);
    }
    targets.push(q);
  }
  return targets;
}

function overlaps(a,b) {
  return (a.profile === b.profile && a.role === b.role) ||
    identities.some(k => identities.some(other => a[k] === b[other]));
}

// Pin the five supplied methods once. Direct calls retain their original
// receiver. A changed or unavailable method permanently closes this client.
function pinPorts(authority,adapter) {
  function method(receiver,name) {
    const d = Object.getOwnPropertyDescriptor(receiver,name);
    requireThat(typeof d?.value === 'function');
    return d.value;
  }
  try {
    const entries = [[authority,'read'],[authority,'verify'],[authority,'claim'],
      [adapter,'inspect'],[adapter,'deliver']].map(([receiver,name]) =>
        ({receiver,name,fn:method(receiver,name)}));
    let closed = false;
    function current() {
      if (closed) return false;
      try {
        if (entries.every(p => method(p.receiver,p.name) === p.fn)) return true;
      } catch { /* Treat inaccessible methods as replaced. */ }
      closed = true;
      return false;
    }
    const calls = entries.map(({receiver,name,fn}) =>
      [name,(...args) => Reflect.apply(fn,receiver,args)]);
    return freeze({current,...Object.fromEntries(calls)});
  } catch { return null; }
}

// Validate synchronous replies before yielding to a later mutation.
function consume(reply,validate) {
  return reply instanceof Promise ? reply.then(validate) : validate(reply);
}


// Offline policy. The trusted embedding supplies one independently authenticated
// snapshot. Neither a title nor a proposal is an admission or an effect permit.
const hintPattern = /^(\[(DEV|REVIEW)\/(CLAUDE|GO|CODEX|ANY)\/L([123])(\+?)\]) ([^\s\[].*)$/u;
export function parseHint(title) {
  if (typeof title !== 'string' || title.length > 256 || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(title)) return null;
  const m = hintPattern.exec(title);
  if (!m || /\[(?:DEV|REVIEW)\//i.test(m[6])) return null;
  return freeze({tag:m[1],kind:m[2],family:m[3],level:Number(m[4]),minimum:m[5]==='+'});
}

const workKeys = ['id','revision','slice','writer','approver','manager','requestedBy','scope',
  'capability','approval','claim','attempt','budget','level','family','provider','model','effort',
  'head','base','intent'];
const rootKeys = ['authenticated','capacityVerified','packageVerified','approvalCurrent',
  'revision','dispatcher','manager','capacity','cursor','packageDigest','entries'];
const bounded = (n,max) => count(n) && n>0 && n<=max;
const token = s => typeof s==='string' && /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,95}$/.test(s);
const commit = s => typeof s==='string' && /^[0-9a-f]{40}$/.test(s) && !/^0+$/.test(s);
const same = (a,b) => JSON.stringify(a)===JSON.stringify(b);

function list(rows,max=64) {
  requireThat(Array.isArray(rows) && Object.getPrototypeOf(rows)===Array.prototype &&
    rows.length<=max && Reflect.ownKeys(rows).length===rows.length+1);
  return freeze(Array.from({length:rows.length},(_,i)=>{
    const value=field(rows,String(i));
    requireThat(value!==undefined);
    return value;
  }));
}

function unique(set,ref) {
  requireThat(hash(ref) && !set.has(ref));
  set.add(ref);
}

function assignment(raw) {
  const a=record(raw,workKeys);
  const scope=list(a.scope);
  const intent=record(a.intent,intentKeys);
  bind(intent);
  requireThat(scope.length>0 && scope.every(hash) && new Set(scope).size===scope.length);
  for(const k of ['id','slice','writer','approver','manager','requestedBy','capability','approval','claim'])
    requireThat(hash(a[k]));
  for(const k of ['revision','attempt','budget']) requireThat(count(a[k]) && a[k]>0);
  requireThat(commit(a.head) && commit(a.base) && a.head!==a.base);
  requireThat(bounded(a.level,3) && token(a.model) && token(a.effort));
  requireThat(a.provider===eligibility[intent.profile].provider &&
    a.family===(intent.profile==='opencode-go'?'GO':'CLAUDE'));
  const {recipient,role}=intent;
  requireThat(['writer','helper','advisor','approver'].includes(role));
  requireThat(new Set([a.requestedBy,a.manager,a.writer,a.approver]).size===4);
  requireThat(recipient!==a.manager && recipient!==a.requestedBy);
  requireThat((role==='writer')===(recipient===a.writer));
  requireThat((role==='approver')===(recipient===a.approver));
  return freeze({...a,scope,intent});
}

function compatible(h,a,accounting=false) {
  const dev=['writer','helper'].includes(a.intent.role);
  const review=a.intent.role==='advisor' || (accounting && a.intent.role==='approver');
  const roleMatches=h && (h.kind==='DEV'?dev:h.kind==='REVIEW' && review);
  return roleMatches && (h.family==='ANY'||h.family===a.family) &&
    (h.minimum?a.level>=h.level:a.level===h.level);
}

function checkHistory(entry,seen) {
  const a=entry.assignment;
  if (a.attempt===1) { requireThat(entry.previous===null); return null; }
  const p=record(entry.previous,['assignment','tag','receipt','outcome','reconciled','reservation']);
  const old=assignment(p.assignment);
  requireThat(typeof p.tag==='string' && p.reconciled===true && p.reservation===false);
  requireThat(p.outcome==='failed'||p.outcome==='changes-requested');
  requireThat(a.attempt===old.attempt+1);
  for(const ref of [p.receipt,old.approval,old.claim,old.intent.operation]) unique(seen,ref);
  const fix=p.outcome==='changes-requested';
  requireThat(fix ? a.revision===old.revision+1 && a.head!==old.head :
    a.revision===old.revision && a.head===old.head);
  // Only an explicit correction may change the reviewed work revision and head.
  const allowed={...old,revision:a.revision,head:a.head,approval:a.approval,claim:a.claim,
    attempt:a.attempt,intent:{...old.intent,operation:a.intent.operation}};
  requireThat(same(allowed,a));
  return freeze({claim:old.claim,receipt:p.receipt,retagged:p.tag!==entry.tag,correction:fix});
}

function excludeAssignment(a,liveIdentities,scopes) {
  for(const key of identities) unique(liveIdentities,a.intent[key]);
  if(a.intent.role==='writer'||a.intent.role==='helper')
    for(const unit of a.scope) unique(scopes,unit);
}

function planningSnapshot(raw,scaled) {
  const root=record(raw,scaled?[...rootKeys,'queue']:rootKeys);
  requireThat(allTrue(root,['authenticated','capacityVerified','packageVerified','approvalCurrent']));
  requireThat(hash(root.dispatcher) && hash(root.manager) && hash(root.packageDigest));
  requireThat(count(root.revision) && root.revision>0 && bounded(root.capacity,64));
  const rows=list(root.entries);
  requireThat(count(root.cursor) && root.cursor<rows.length);
  const seen=new Set(), scopes=new Set(), slices=new Map(), liveIdentities=new Set();
  const blocked=new Set();
  let occupied=0;
  const entries=rows.map(rawEntry=>{
    const e=record(rawEntry,['assignment','tag','phase','exclusive','ledgerRevision','previous','completion']);
    const a=assignment(e.assignment);
    requireThat(a.requestedBy===root.dispatcher && a.manager===root.manager && a.intent.to===root.packageDigest);
    requireThat(e.exclusive===true && count(e.ledgerRevision));
    requireThat(['ready','active','held','complete'].includes(e.phase));
    requireThat(typeof e.tag==='string');
    if(e.phase!=='ready'){
      const hint=parseHint(e.tag+' Check');
      requireThat(hint?.tag===e.tag && compatible(hint,a,true));
    }
    for (const ref of [a.id,a.approval,a.claim,a.intent.operation,a.intent.session,a.intent.task]) unique(seen,ref);
    const prior=checkHistory({...e,assignment:a},seen);
    const retagged=prior?.retagged??false;
    requireThat(!retagged || e.phase==='ready');
    const team=slices.get(a.slice)??{writer:a.writer,approver:a.approver,head:a.head,
      base:a.base,revision:a.revision,helpers:0,advisors:0};
    requireThat(['writer','approver','head','base','revision'].every(k=>team[k]===a[k]));
    slices.set(a.slice,team);
    let terminal=null;
    if(e.phase==='complete'){
      const c=record(e.completion,['receipt','assignment','operation','claim','verified','outcome','reservation']);
      unique(seen,c.receipt);
      terminal=c.receipt;
      requireThat(c.assignment===a.id && c.operation===a.intent.operation && c.claim===a.claim &&
        c.verified===true && c.outcome==='complete' && c.reservation===false);
    }else{
      requireThat(e.completion===null);
      // All live and proposed entries share the release identity namespace.
      excludeAssignment(a,liveIdentities,scopes);
      const role=a.intent.role;
      // Independently assigned approval work counts against capacity only.
      requireThat(e.phase!=='ready' || role!=='approver');
      if(role==='helper') requireThat(++team.helpers<=3);
      if(role==='advisor') requireThat(++team.advisors<=2);
      if(e.phase!=='ready') occupied++;
      if(e.phase==='held') blocked.add(a.slice);
    }
    return freeze({assignment:a,terminal,prior,retagged,tag:e.tag,phase:e.phase,
      ledgerRevision:e.ledgerRevision,correction:prior?.correction??false});
  });
  requireThat(occupied<=root.capacity);
  return freeze({queue:root.queue,revision:root.revision,packageDigest:root.packageDigest,entries:freeze(entries),
    cursor:root.cursor,free:root.capacity-occupied,blocked,liveIdentities,scopes});
}

// Refusal memory may reduce available capacity. It never credits a completion.
// A contrary observation quarantines the slice and keeps its slot occupied.
function planningPool(snapshot,history,policy) {
  const actors=new Set(policy?.liveActors);
  const blocked=new Set(snapshot.blocked);
  const liveIdentities=new Set(snapshot.liveIdentities), scopes=new Set(snapshot.scopes);
  const occupied=snapshot.entries.filter(e=>e.phase==='active'||e.phase==='held');
  let free=snapshot.free;
  for(const [operation,m] of history){
    const e=snapshot.entries.find(row=>row.assignment.intent.operation===operation);
    const uncertain=m.held || m.conflict || m.collision || m.rank===1;
    if(!e){
      // An omitted unresolved original has no independently identified slot.
      requireThat(!uncertain);
      continue;
    }
    requireThat(bind(e.assignment.intent).binding===m.q.binding);
    const consistent=!uncertain && e.ledgerRevision===m.revision &&
      ((e.phase==='ready' && m.rank===0) ||
       (e.phase==='complete' && m.rank===2 && m.final));
    if(consistent) continue;
    blocked.add(e.assignment.slice);
    if(e.phase==='complete'){
      excludeAssignment(e.assignment,liveIdentities,scopes);
      if(policy) unique(actors,policy.completedActors.get(e.assignment.id));
    }
    if(e.phase==='ready' || e.phase==='complete') { occupied.push(e); free--; }
  }
  requireThat(free>=0);
  return {...snapshot,free,blocked,occupied};
}

// Reconcile the original pages here. No caller-created comparison is accepted.
// A host mapping binds each compact scope pin to the exact approved work units.
function comparedPool(planning,input) {
  const trust=record(planning.queue,['root','checkpointRevision','checkpointRoot','bindings']);
  requireThat(hash(trust.root) && hash(trust.checkpointRoot));
  const bindings=new Map(), unitsByScope=new Map();
  for(const raw of list(trust.bindings)){
    const b=record(raw,['id','scope','units','actor','repository','issue','pin','authority']);
    const e=planning.entries.find(row=>row.assignment.id===b.id);
    requireThat(!!e && !bindings.has(b.id) && hash(b.scope) && hash(b.actor) &&
      hash(b.authority) && hash(b.pin));
    const units=list(b.units);
    requireThat(units.length===e.assignment.scope.length && units.every(hash) &&
      units.every((unit,i)=>unit===e.assignment.scope[i]));
    const previous=unitsByScope.get(b.scope);
    if(previous) requireThat(units.length===previous.length && units.every((unit,i)=>unit===previous[i]));
    else unitsByScope.set(b.scope,units);
    bindings.set(b.id,b);
  }
  requireThat(bindings.size===planning.entries.length);
  const {snapshot,pages}=input;
  const result=reconcileBatches(snapshot,pages);
  requireThat(result.state==='compared' && result.revision===planning.revision &&
    result.root===trust.root && snapshot.checkpoint.revision===trust.checkpointRevision &&
    snapshot.checkpoint.root===trust.checkpointRoot);

  // The queue has already verified event order, references and terminal lineage.
  // Cross-check each lane with the host without crediting a queue-only release.
  const refs=new Map(), latest=new Map(), spent=new Set();
  const liveActors=new Set(), completedActors=new Map();
  for(const batch of snapshot.batches){
    for(const ref of batch.references) refs.set(ref.id,ref);
    for(const event of batch.events){
      spent.add(event.id);
      latest.set(event.assignment,event);
    }
  }
  for(const event of latest.values())
    if(event.kind==='claim') requireThat(bindings.has(event.assignment));
  for(const e of planning.entries){
    const a=e.assignment, b=bindings.get(a.id), r=refs.get(a.id), event=latest.get(a.id);
    requireThat(!!r && r.revision===a.revision && r.task===a.intent.task &&
      ['scope','repository','issue','pin','authority'].every(k=>r[k]===b[k]));
    // A prior attempt is eligible only outside the queue's spent event namespace.
    if(e.prior) requireThat(!spent.has(e.prior.claim) && !spent.has(e.prior.receipt));
    if(e.phase==='complete') completedActors.set(a.id,b.actor);
    else unique(liveActors,b.actor);
    if(e.phase==='ready'){
      requireThat(!event && !spent.has(a.claim));
      continue;
    }
    requireThat(!!event && event.claim===a.claim && event.actor===b.actor);
    if(e.phase==='complete') requireThat(event.kind==='complete' && event.id===e.terminal);
    else requireThat(event.kind==='claim' || (e.phase==='held' && event.kind==='blocked'));
  }
  requireThat(result.eligible.length===planning.entries.filter(e=>e.phase==='ready').length);
  return {result,liveActors,completedActors};
}

function scalingPolicy(raw,snapshot) {
  const p=record(raw,['verified','revision','snapshot','pages','caps','helperLimit','budget',
    'developersPerAdvisor','reservesPerLane','maxWait','pressure','lanes']);
  requireThat(p.verified===true && p.revision===snapshot.revision);
  const {result:c,liveActors,completedActors}=comparedPool(snapshot,p);
  const eligible=field(c,'eligible');
  requireThat(Object.isFrozen(c) && field(c,'state')==='compared' &&
    field(c,'revision')===snapshot.revision && Object.isFrozen(eligible));
  const refs=new Map();
  for(const item of list(eligible)){
    const id=field(item,'id'), revision=field(item,'revision'), task=field(item,'task');
    const entry=snapshot.entries.find(e=>e.assignment.id===id);
    requireThat(Object.isFrozen(item) && !refs.has(id) && entry?.phase==='ready' &&
      entry.assignment.revision===revision && entry.assignment.intent.task===task);
    refs.set(id,freeze({id,revision,task}));
  }
  const caps=record(p.caps,profiles);
  requireThat(profiles.every(k=>count(caps[k]) && caps[k]<=64));
  requireThat(count(p.helperLimit) && p.helperLimit<=64 && count(p.budget) &&
    bounded(p.developersPerAdvisor,64) && count(p.reservesPerLane) && p.reservesPerLane<=64 &&
    count(p.maxWait) && p.maxWait>0);
  const h=record(p.pressure,['review','integration','low','high','paused']);
  requireThat([h.review,h.integration,h.low,h.high].every(count) &&
    h.low<h.high && typeof h.paused==='boolean');
  const depth=Math.max(h.review,h.integration);
  const paused=depth>=h.high || (h.paused && depth>h.low);
  const lanes=new Map();
  for(const row of list(p.lanes)){
    const l=record(row,['id','revision','task','recipient','capability','competency',
      'risk','riskLimit','workload','workLimit','wait','blocker']);
    const ref=refs.get(l.id);
    requireThat(!!ref && !lanes.has(l.id) && l.revision===ref.revision && l.task===ref.task);
    const a=snapshot.entries.find(e=>e.assignment.id===l.id).assignment;
    requireThat(l.recipient===a.intent.recipient && l.capability===a.capability &&
      bounded(l.competency,3) && bounded(l.risk,3) && bounded(l.riskLimit,3) &&
      count(l.workload) && count(l.workLimit) && count(l.wait) && typeof l.blocker==='boolean');
    lanes.set(l.id,freeze({ref,wait:l.wait,blocker:l.blocker,
      eligible:l.competency>=a.level && l.risk<=l.riskLimit && l.workload<l.workLimit}));
  }
  requireThat(lanes.size===refs.size);
  return freeze({root:c.root,liveActors,completedActors,caps,lanes,paused,helperLimit:p.helperLimit,budget:p.budget,
    ratio:p.developersPerAdvisor,maxWait:p.maxWait,standby:p.reservesPerLane});
}

// Everything below is local arithmetic for one proposal. Only the authority
// may consume a slot, advance the cursor or carry pressure across revisions.
function scaledSelection(pool,wanted,policy,bootstrap) {
  const {entries,occupied,blocked}=pool;
  const slots={...policy.caps}, selected=[], reserves=[];
  let budget=policy.budget, helpers=policy.helperLimit, nextCursor=pool.cursor;
  let developers=0, advisors=0, agedIntake=false;
  function account({assignment:a},active) {
    const {role,profile}=a.intent;
    requireThat(slots[profile]>0 && a.budget<=budget);
    slots[profile]--;budget-=a.budget;
    if(role==='helper') requireThat(--helpers>=0);
    if(active && role==='advisor') advisors++;
    if(active && (role==='writer'||role==='helper')) developers++;
  }
  for(const entry of occupied) account(entry,entry.phase==='active' && !blocked.has(entry.assignment.slice));

  const candidates=[];
  for(const [index,entry] of entries.entries()){
    const a=entry.assignment, lane=policy.lanes.get(a.id);
    if(!wanted.has(a.id) || blocked.has(a.slice) || !lane?.eligible) continue;
    const review=a.intent.role==='advisor';
    const aged=lane.wait>=policy.maxWait;
    const intake=!review && !entry.correction && !lane.blocker;
    if(policy.paused && intake && !aged) continue;
    candidates.push({index,entry,lane,review,aged,intake});
  }
  function priority(x){
    // Even the oldest routine entry yields the first saturated slot to relief.
    if(policy.paused && !selected.length && x.intake) return 5;
    if(x.aged) return 0;
    if(x.entry.correction) return 1;
    if(x.lane.blocker) return 2;
    if(x.review && (policy.paused || developers>=policy.ratio*(advisors+1))) return 3;
    return 4;
  }
  const distance=x=>(x.index-nextCursor+entries.length)%entries.length;
  const compare=(a,b)=>priority(a)-priority(b) ||
    (a.aged && b.aged ? b.lane.wait-a.lane.wait : 0) || distance(a)-distance(b);
  function fits(x,replacement){
    const a=x.entry.assignment, old=replacement?.assignment;
    if(old ? old.intent.profile!==a.intent.profile : !slots[a.intent.profile]) return false;
    if(old && x.review!==(old.intent.role==='advisor')) return false;
    if(a.budget>budget+(old?.budget??0)) return false;
    if(a.intent.role==='helper' && !helpers && old?.intent.role!=='helper') return false;
    if(!policy.paused || !x.intake) return true;
    return old ? !replacement.correction && !policy.lanes.get(old.id).blocker : !agedIntake;
  }
  while(selected.length<pool.free){
    const i=candidates.sort(compare).findIndex(x=>fits(x));
    if(i<0) break;
    const [x]=candidates.splice(i,1);
    account(x.entry,true);
    selected.push(x.entry);
    if(x.intake) agedIntake=true;
    nextCursor=(x.index+1)%entries.length;
  }

  // Match a round per selected slot. Reassign an earlier flexible match
  // when that is the only way to cover a more constrained slot.
  const reserveSlots=[];
  if(!bootstrap){
    candidates.sort(compare);
    const owner=new Map();
    function match(slot,visited){
      for(const occupied of [false,true]){
        for(const x of candidates){
          if(owner.has(x)!==occupied || visited.has(x) || !fits(x,slot)) continue;
          visited.add(x);
          if(!occupied || match(owner.get(x),visited)){
            owner.set(x,slot);
            return true;
          }
        }
      }
      return false;
    }
    for(let n=0;n<policy.standby && owner.size<candidates.length;n++){
      const before=owner.size;
      for(const entry of selected) match(entry,new Set());
      if(owner.size===before) break;
    }
    for(const entry of selected){
      const alternatives=[];
      for(const x of candidates){
        if(owner.get(x)!==entry) continue;
        reserves.push(x.entry);
        alternatives.push(x.entry.assignment.id);
      }
      reserveSlots.push(freeze({assignment:entry.assignment.id,
        kind:entry.assignment.intent.role==='advisor'?'advisor':'developer',
        alternatives:freeze(alternatives),shortfall:policy.standby-alternatives.length}));
    }
  }
  return {selected,nextCursor,reserves,reserveSlots:freeze(reserveSlots)};
}

function select(snapshot,rows,bootstrap,policy) {
  const requests=bootstrap?[rows]:list(rows);
  requireThat(requests.length>0);
  const wanted=new Set();
  for(const row of requests){
    const hint=parseHint(field(row,'title'));
    if(!hint) return null;
    const candidate=assignment(record(row,['title','assignment']).assignment);
    const entry=snapshot.entries.find(e=>e.assignment.id===candidate.id && e.phase==='ready');
    requireThat(!!entry && same(candidate,entry.assignment) && !wanted.has(candidate.id));
    if(entry.retagged || entry.tag!==hint.tag || !compatible(hint,candidate)) return null;
    wanted.add(candidate.id);
  }
  const {entries,free,cursor,blocked}=snapshot;
  requireThat(bootstrap||entries.filter(e=>e.phase==='ready').length===wanted.size);
  if(policy) return scaledSelection(snapshot,wanted,policy,bootstrap);
  const selected=[];
  let nextCursor=cursor;
  for(let n=0;n<entries.length && selected.length<free;n++){
    const i=(cursor+n)%entries.length;
    const e=entries[i];
    if(!wanted.has(e.assignment.id)||blocked.has(e.assignment.slice)) continue;
    selected.push(e);
    nextCursor=(i+1)%entries.length;
  }
  return {selected,nextCursor};
}

// Report only already verified receipts. A deployment never counts as integration.
export function summarizeIntegrations(input) {
  try {
    const receipts=new Map(), tasks=new Set(), defects=new Set(), days=new Map();
    const latencyMs=[], deployments=new Set();
    for(const raw of list(input,4096)){
      const deploy=field(raw,'kind')==='deployment';
      const row=record(raw,deploy?['kind','receipt','integration','verified']:
        ['kind','receipt','assignment','head','reviewedHead','base','liveBase','branch','verified',
          'approved','checksPassed','startedMs','integratedMs','defects']);
      requireThat(hash(row.receipt) && row.verified===true);
      const resolved=deploy?null:list(row.defects);
      if(deploy) requireThat(hash(row.integration));
      else {
        requireThat(row.kind==='integration' && row.approved===true && row.checksPassed===true);
        requireThat(commit(row.head) && row.head===row.reviewedHead && commit(row.base) &&
          row.liveBase===row.base && row.head!==row.base && token(row.branch));
        requireThat(count(row.startedMs) && count(row.integratedMs) && row.integratedMs>=row.startedMs);
        requireThat(hash(row.assignment) && resolved.every(hash));
      }
      const fingerprint=digest(deploy?row:{...row,defects:resolved});
      if(receipts.has(row.receipt)){
        requireThat(receipts.get(row.receipt).fingerprint===fingerprint);
        continue;
      }
      receipts.set(row.receipt,{kind:row.kind,fingerprint});
      if(deploy) {
        unique(deployments,row.integration);
        continue;
      }
      unique(tasks,row.assignment);
      const day=new Date(row.integratedMs).toISOString().split('T')[0];
      days.set(day,(days.get(day)??0)+1);
      latencyMs.push(row.integratedMs-row.startedMs);
      for(const defect of resolved) defects.add(defect);
    }
    for(const ref of deployments) requireThat(receipts.get(ref)?.kind==='integration');
    return freeze({state:'summary',days:freeze([...days.keys()].sort().map(day=>
      freeze({day,integrations:days.get(day)}))),defectsResolved:defects.size,
      latencyMs:freeze(latencyMs),deployments:deployments.size});
  } catch { return held('unverified-receipts'); }
}

/**
 * Trusted embedding only. Each port returns a record or a promise for it.
 * @param {{read:Function, verify:Function, claim:Function}} [authority] Independent host authority.
 * @param {{inspect:Function, deliver:Function}} [adapter] Existing interactive session transport.
 * @param {object} [planning] Independently authenticated, read-only planning snapshot.
 * @param {object} [scaling] Queue snapshot, pages and verified operator limits.
 */
export function createFleet(authority,adapter,planning=undefined,scaling=undefined) {
  let snapshot=null, policy=null, consumed=false;
  const scaled=arguments.length>=4;
  let queueBound=scaled;
  if(planning!==undefined){
    try {
      queueBound=true;
      if(!scaled && !Object.hasOwn(planning,'queue')) queueBound=false;
      const prepared=planningSnapshot(planning,scaled);
      if(scaled) policy=scalingPolicy(scaling,prepared);
      snapshot=scaled?freeze({...prepared,queue:undefined}):prepared;
    } catch { /* Missing scaling evidence must never fall back to ordinary planning. */ }
  }
  const ports = pinPorts(authority,adapter);
  let active = null;
  const owners = new Map();
  const history = new Map(); // Only refusal memory. The host owns the durable ledger.

  async function visit(command,q,turn) {
    function guard() { requireThat(!turn.invalid && ports.current() && !turn.invalid); }
    let reason = 'missing-port';
    let memory;
    try {
      if (authority === undefined && adapter === undefined) return plan();
      requireThat(ports !== null);
      guard();
      reason = 'original-required';
      for (const previous of history.values()) {
        if (previous.held && previous.q.binding !== q.binding)
          requireThat(!overlaps(previous.q,q));
      }
      const prior = history.get(q.operation);
      requireThat(!prior || prior.q.binding === q.binding);
      memory = prior ?? {q,owners,revision:-1,rank:-1,held:false};
      requireThat(!memory.collision);
      history.set(q.operation,memory);

      async function inspect() {
        guard();
        const view = await consume(ports.read(q),raw => viewOf(raw,q,memory));
        guard();
        const session = await consume(ports.inspect(q),raw => sessionOf(raw,q,view,memory));
        guard();
        const proof = await consume(ports.verify(q,view,session),
          raw => proofOf(observeReply(memory,raw),q,view));
        guard();
        return {view,proof};
      }
      function confirmed(view) {
        guard();
        requireThat(view.stage === 'complete' && !memory.conflict);
        memory.held = false;
        return result('complete','independently-confirmed',view.receipt);
      }

      reason = 'evidence-required';
      const {view,proof} = await inspect();
      guard();
      if (view.stage === 'complete') return confirmed(view);
      if (memory.held || view.stage !== 'absent') {
        memory.held = true;
        return held('reconcile-original');
      }
      if (command === 'status') return result('pending','no-original-delivery');
      if (command === 'preflight') return result('ready','snapshot-only');

      // Fence before either possible effect. Only read-only confirmation clears it.
      memory.held = true;
      reason = 'claim-uncertain';
      const beforeClaim = memory.revision;
      // An explicit contradictory reply stays disputed. A lost reply leaves
      // only read-only reconciliation of this original binding available.
      const grant = await consume(ports.claim(q,view,proof),raw => {
        memory.conflict = true;
        const ticket = record(observeReply(memory,raw,true),['binding','revision','claim']);
        requireThat(ticket.binding === q.binding);
        observeStage(memory,beforeClaim,ticket.revision,'claimed',ticket.claim);
        memory.conflict = false;
        return ticket;
      });
      guard();

      reason = 'claim-not-current';
      const fresh = await inspect();
      guard();
      requireThat(fresh.view.stage === 'claimed' && fresh.view.claim === grant.claim &&
        fresh.view.revision === grant.revision && fresh.view.previous === view.previous);

      // The authorized host must recheck the same fence atomically at the write.
      reason = 'delivery-uncertain';
      await consume(ports.deliver(q,grant),raw => {
        memory.conflict = true;
        const ack = record(observeReply(memory,raw),['binding','claim','native']);
        requireThat(ack.binding === q.binding && ack.claim === grant.claim && hash(ack.native));
        pinIdentity(memory,'native',ack.native);
        memory.conflict = false;
      });
      guard();
      reason = 'confirmation-required';
      return confirmed((await inspect()).view);
    } catch {
      ports?.current();
      if (memory) memory.held = true;
      return held(turn.invalid ? 'interrupted' : reason);
    }
  }

  async function run(command,input,batch=false,profile) {
    if (active) {
      active.invalid = true;
      return held('overlap');
    }
    const turn = active = {invalid:false};
    try {
      if(queueBound && (actions.includes(command) || !snapshot)) return held('planning-only');
      const targets = batch ? group(profile,command,input) : [bind(input)];
      for (const q of targets) {
        requireThat(!actions.includes(command) || command === q.action);
        const old = history.get(q.operation);
        requireThat(!old || old.q.binding === q.binding);
      }
      const results = [];
      for (const q of targets) {
        const response = turn.invalid ? held('interrupted') : await visit(command,q,turn);
        if (!batch) return turn.invalid ? held('interrupted') : response;
        results.push(freeze({role:q.role,...(turn.invalid ? held('interrupted') : response)}));
      }
      const state = results.some(r => r.state === 'held') ? 'held'
        : results.every(r => r.state === 'complete') ? 'complete'
        : results.every(r => r.state === 'plan') ? 'plan'
        : command === 'preflight' ? 'ready' : 'pending';
      return freeze({state,results:freeze(results)});
    } catch {
      return held('invalid-intent');
    } finally {
      active = null;
    }
  }

  // No planning call can reach the effect branch. Only the public preflight
  // is reused. A proposal consumes this local snapshot, never a host claim.
  async function propose(rows,bootstrap,mode) {
    if(active) {
      active.invalid=true;
      return held('overlap');
    }
    const turn=active={invalid:false};
    try {
      if(!snapshot || !ports || !ports.current() || consumed) return held('planning-evidence-required');
      if(!bootstrap) consumed=true;
      if(bootstrap && mode==='create') return held('cold-creation-unavailable');
      if(bootstrap && mode!=='attach' && mode!=='refresh') return held('unsupported-bootstrap');
      const selection=select(planningPool(snapshot,history,policy),rows,bootstrap,policy);
      if(!selection) return freeze({state:'triage',reason:'title-review'});
      if(!selection.selected.length){
        const refusal=held('capacity-or-lane');
        return policy?freeze({...refusal,paused:policy.paused}):refusal;
      }
      if(bootstrap && mode==='refresh')
        requireThat(selection.selected[0].assignment.intent.action==='refresh');
      for(const entry of [...selection.selected,...(selection.reserves??[])]){
        const q=bind(entry.assignment.intent);
        const prior=history.get(q.operation);
        requireThat(!prior||prior.q.binding===q.binding);
        const checked=await visit('preflight',q,turn);
        requireThat(!turn.invalid && ports.current() && !turn.invalid && checked.state==='ready' &&
          history.get(q.operation)?.revision===entry.ledgerRevision);
      }
      const identities=freeze(selection.selected.map(e=>e.assignment));
      const details=policy?{root:policy.root,reserveSlots:selection.reserveSlots,paused:policy.paused,reserves:freeze(selection.reserves.map(
        e=>policy.lanes.get(e.assignment.id).ref))}:{};
      return freeze({state:'proposed',kind:bootstrap?'bootstrap':'allocation',...details,
        revision:snapshot.revision,packageDigest:snapshot.packageDigest,
        nextCursor:bootstrap?snapshot.cursor:selection.nextCursor,assignments:identities});
    } catch { return held('planning-mismatch'); }
    finally { active=null; }
  }

  return freeze({
    bootstrap:(row,mode='attach')=>propose(row,true,mode),
    allocate:rows=>propose(rows,false),
    ...Object.fromEntries(commands.map(command=>[command,request=>run(command,request)])),
    reconcile:(profile,command,rows)=>run(command,rows,true,profile),
  });
}

// Deliberately isolated, one invocation only. No injected host or external task.
async function demo(command,profile) {
  const ref = n => digest(['offline-example',n]);
  const request = {profile,role:'example',action:command === 'rollback' ? 'rollback' : 'refresh',
    recipient:ref(1),session:ref(2),generation:1,operation:ref(3),task:ref(4),from:ref(5),to:ref(6)};
  let revision=1, stage='absent', claim=null, simulated=null;
  const authority = {
    read(q) {
      return {binding:q.binding,revision,stage,claim,receipt:simulated,
        current:simulated ? q.to : q.from,previous:simulated ? q.from : q.to,
        lock:'current',unlocked:true,laneOpen:true,draftFree:true,reservationsSafe:true,historyIntact:true,
        handoverSafe:true,billingOpen:true,settled:!!simulated};
    },
    verify(q,v) {
      return {binding:q.binding,revision:v.revision,capability:q.action,from:q.from,to:q.to,
        ...eligibility[q.profile],billingVerified:true,authenticated:true,delegated:true,packageVerified:true,sessionVerified:true,
        quotaCurrent:true,includedOnly:true,fallback:false};
    },
    claim(q,v) {
      requireThat(stage === 'absent' && v.revision === revision);
      stage='claimed';
      claim=ref(7);
      return {binding:q.binding,revision:++revision,claim};
    },
  };
  const adapter = {
    inspect(q) {
      return {binding:q.binding,...eligibility[q.profile],visible:true,interactive:true,attached:true,eligible:true,
        exclusive:true,idle:true,pending:false,receipt:simulated && {...simulated}};
    },
    deliver(q,grant) {
      requireThat(stage === 'claimed' && grant.revision === revision && grant.claim === claim);
      stage='complete';
      revision++;
      const ack={binding:q.binding,claim,native:ref(8)};
      simulated={...ack,task:q.task,outcome:'applied',units:3,costMicros:0,coverage:'included'};
      return ack;
    },
  };
  const response = await createFleet(authority,adapter)[command](request);
  return freeze({demo:true,profile,command,...response});
}

// Read only the fixed, protected inventory. No path, branch or action
// arguments are accepted. Independent Git and inventory verification stays
// with the operator. Even a fully verified result is only an estimate.
const nativeReclamationModule=()=>import('./standalone.mjs');
async function reclamation(profile,io) {
  try {
    const {nativeFiles}=await nativeReclamationModule();
    const files=nativeFiles(io);
    const seal=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
    const config=JSON.parse(files.text);
    const lanes=config.version===1?[config]:config.version===2?config.lanes:[];
    const proof=files.readEvidence('reclaim-proof');
    const start=io.now();
    const snapshot=files.readEvidence('reclaim');
    const result=planReclamation(snapshot);
    if (!lanes.length || !lanes.every(a=>a.profile===profile) ||
        proof.policy!==seal(config) || proof.profile!==profile || proof.accepted!==true ||
        proof.snapshot!==seal(snapshot) || result.state!=='plan' || proof.branch!==result.target ||
        proof.tip!==result.tip || proof.repository!==result.repository ||
        !Number.isSafeInteger(proof.issued) || !Number.isSafeInteger(proof.expires) ||
        !Number.isSafeInteger(start) || proof.issued<=0 || start<proof.issued ||
        !files.current() || seal(files.readEvidence('reclaim-proof'))!==seal(proof) ||
        seal(files.readEvidence('reclaim'))!==proof.snapshot) throw Error('held');
    const finish=io.now();
    if (!Number.isSafeInteger(finish)||finish<start||finish>=proof.expires) throw Error('held');
    return result;
  } catch { return held('reclamation-evidence-required'); }
}

// Command-line values select a route. Protected custody is a separate argument
// supplied by the already authenticated supervisor to this same entry.
function cliArguments(args) {
  if(isProxy(args) || !Array.isArray(args) || Object.getPrototypeOf(args)!==Array.prototype ||
    ![2,3].includes(args.length) || Reflect.ownKeys(args).length!==args.length+1) return null;
  const values=[];
  for(let i=0;i<args.length;i++){
    const value=field(args,String(i));
    if(typeof value!=='string') return null;
    values.push(value);
  }
  return values;
}

const composeHeld=freeze({state:'held',executable:false,exitCode:2});
// One CLI instance per original boundary. An overlapping or later invocation
// reaches its existing one-shot cancellation guard instead of rebuilding it.
const composeInvocations=new WeakMap();
async function composeInvocation(args,boundary) {
  if(args.length!==2 || args[1]!=='opencode-go' || boundary===null ||
    typeof boundary!=='object' || isProxy(boundary)) return composeHeld;
  try {
    let invocation=composeInvocations.get(boundary);
    if(!invocation){
      invocation=(async()=>{
        const [{createComposeCli},{createComposeOperator},{createComposeAccess}]=await Promise.all([
          import('./compose-cli.mjs'),import('./compose-operator.mjs'),import('./compose-access.mjs')
        ]);
        return createComposeCli(createComposeOperator(createComposeAccess(boundary)));
      })();
      composeInvocations.set(boundary,invocation);
    }
    return await (await invocation).run(args);
  } catch { return composeHeld; }
}

export async function cli(args,io) {
  const values=cliArguments(args);
  if (!values) return held('usage');
  const [command,profile,option] = values;
  if (command==='compose') return composeInvocation(values,io);
  if (command==='reclaim' && profiles.includes(profile) && values.length===2)
    return reclamation(profile,io);
  if (['bootstrap','allocate'].includes(command) && profiles.includes(profile) && values.length===2)
    return held('planning-evidence-required');
  if (!commands.includes(command) || !profiles.includes(profile) ||
      (values.length === 3 && option !== '--demo')) return held('usage');
  if (option === '--demo') return demo(command,profile);
  return freeze({demo:false,profile,command,...plan()});
}

if (import.meta.main) {
  const args=process.argv.slice(2);
  const io=args[0]==='reclaim'?(await nativeReclamationModule()).nativePlatform():undefined;
  const response = await cli(args,io);
  console.log(JSON.stringify(response));
  process.exitCode = response.state === 'held' ? 2 : response.state === 'plan' ? 3 : 0;
}
