// Fleet Launcher • Node 22.20.0, 22.22.2 or 24.2+ • no ambient transport or execution backend
import { createHash } from 'node:crypto';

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

/**
 * Trusted embedding only. Each port returns a record or a promise for it.
 * @param {{read:Function, verify:Function, claim:Function}} [authority] Independent host authority.
 * @param {{inspect:Function, deliver:Function}} [adapter] Existing interactive session transport.
 */
export function createFleet(authority,adapter) {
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

  return freeze({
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

export async function cli(args) {
  if (!Array.isArray(args) || ![2,3].includes(args.length)) return held('usage');
  const [command,profile,option] = args;
  if (!commands.includes(command) || !profiles.includes(profile) ||
      (args.length === 3 && option !== '--demo')) return held('usage');
  if (option === '--demo') return demo(command,profile);
  return freeze({demo:false,profile,command,...plan()});
}

if (import.meta.main) {
  const response = await cli(process.argv.slice(2));
  console.log(JSON.stringify(response));
  process.exitCode = response.state === 'held' ? 2 : response.state === 'plan' ? 3 : 0;
}
