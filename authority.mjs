// Operator-side decision logic. No ambient client or credentials.
import { createHash } from 'node:crypto'
import { isProxy } from 'node:util/types'
import { createLedger } from './claim-ledger.mjs'

const freeze = Object.freeze
const held = freeze({ state: 'held' })
const json = JSON.stringify
const hash = x => createHash('sha256').update(json(x)).digest('hex')
const delivery = (...args) => hash(['delivery/v1', ...args])
const same = (a, b) => json(a) === json(b)
const pin = (s, n = 64) => typeof s === 'string' && s.length === n &&
  /^[0-9a-f]+$/.test(s) && !/^0+$/.test(s)
const nodeId = x => typeof x === 'string' && /^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(x)
const pos = x => Number.isSafeInteger(x) && x > 0
const label = x => typeof x === 'string' && /^[a-z][a-z0-9-]{0,30}$/.test(x) &&
  !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(x)

function check(ok) {
  if (ok !== true) throw Error('held')
}

function field(o, k) {
  const d = Object.getOwnPropertyDescriptor(o, k)
  check(d?.enumerable && Object.hasOwn(d, 'value'))
  return d.value
}

// Snapshot untrusted data before the first await. No getters or coercion.
function copy(x, depth = 0) {
  check(depth < 16)
  if (x === null || typeof x === 'boolean' || typeof x === 'string' ||
      (Number.isSafeInteger(x) && !Object.is(x, -0))) return x
  check(typeof x === 'object' && !isProxy(x))
  const keys = Reflect.ownKeys(x)
  if (Array.isArray(x)) {
    check(Object.getPrototypeOf(x) === Array.prototype && keys.length === x.length + 1)
    return freeze(Array.from({ length: x.length }, (_, i) => copy(field(x, i), depth + 1)))
  }
  check(Object.getPrototypeOf(x) === Object.prototype)
  return freeze(Object.fromEntries(keys.map(k => {
    check(typeof k === 'string')
    return [k, copy(field(x, k), depth + 1)]
  })))
}

function shape(x, keys) {
  check(x !== null && typeof x === 'object' && !Array.isArray(x) &&
    Object.keys(x).join(' ') === keys)
  return x
}

const readRef = 'query LedgerRef($id:ID!){node(id:$id){... on Ref{id prefix repository{id isPrivate} target{oid}}}}'
const readFile = 'query LedgerFile($id:ID!,$expression:String!){node(id:$id){... on Repository{id isPrivate object(expression:$expression){... on Blob{isBinary isTruncated text}}}}}'
const writeCommit = 'mutation LedgerCommit($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){commit{oid} ref{id}}}'

function client(c) {
  async function call(document, variables) {
    const reply = copy(await c.graphql(document, copy(variables)))
    return shape(reply, 'data').data
  }
  async function head(id) {
    const { node } = await call(readRef, { id })
    check(node.id === id && node.prefix === 'refs/heads/' &&
      node.repository.id === c.repositoryId && node.repository.isPrivate === true &&
      pin(node.target.oid, 40))
    return node.target.oid
  }
  async function read(id, path) {
    const oid = await head(id)
    const { node } = await call(readFile, { id: c.repositoryId, expression: oid + ':' + path })
    check(node.id === c.repositoryId && node.isPrivate === true)
    const file = node.object
    check(file.isBinary === false && file.isTruncated === false && typeof file.text === 'string')
    const body = copy(JSON.parse(file.text))
    check(json(body) === file.text && body.version === 1 && await head(id) === oid)
    return { head: oid, body }
  }
  async function commit(input) {
    const { createCommitOnBranch: ack } = await call(writeCommit, { input })
    check(ack.ref.id === input.branch.id && pin(ack.commit.oid, 40) &&
      ack.commit.oid !== input.expectedHeadOid)
    return ack.commit.oid
  }
  return { read, commit }
}

function journal(c, git) {
  const id = c.journalRefId
  async function load() {
    if (id === undefined) return copy(await c.load())
    const { head, body } = await git.read(id, 'authority.json')
    shape(body, 'version events')
    return copy({ head, events: body.events })
  }
  async function append(prior, event) {
    const events = [...prior.events, event]
    let head
    if (id === undefined) {
      head = await c.append(copy({ expectedHead: prior.head, event }))
    } else {
      const contents = Buffer.from(json({ version: 1, events })).toString('base64')
      head = await git.commit({
        branch: { id }, expectedHeadOid: prior.head,
        message: { headline: 'Preserve operator decision' },
        fileChanges: { additions: [{ path: 'authority.json', contents }] }
      })
    }
    check(pin(head, 40) && head !== prior.head)
    const after = await load()
    check(same(after, { head, events }))
    return after
  }
  return { load, append }
}

const bindingKeys = 'profile role level lane queue owner policy session config boot generation limit emptyLimit budget'
function admission(a, c, history = false) {
  shape(a, 'approval channel owner binding')
  const b = shape(a.binding, bindingKeys)
  check(a.approval === c.approval && a.owner === c.owner && b.owner === c.owner)
  check(['claude-enterprise', 'opencode-go'].includes(b.profile))
  const legacy = b.profile === 'opencode-go' ? 'opencode-session' : 'claude-channel'
  const pull = b.profile === 'opencode-go' ? 'opencode-stdio' : 'claude-stdio'
  check(a.channel === legacy || a.channel === pull)
  if (!history) check(a.channel === (c.channel ?? legacy))
  check(label(b.role) && label(b.lane) && ['L1', 'L2', 'L3'].includes(b.level))
  check(pos(b.limit) && b.limit <= 64 && pos(b.emptyLimit) && b.emptyLimit <= 8 &&
    pos(b.budget) && pos(b.generation))
  const pins = [b.owner, b.policy, b.queue, b.config, b.boot]
  if (b.session !== null) pins.push(b.session)
  check(pins.every(p => pin(p)) && new Set(pins).size === pins.length)
  return b
}

function policy(c, a, facts, request) {
  const flags = 'authenticated historyVerified exclusive legacyFenced approved included quota capacity reviewed supported'
  shape(facts, 'decision ' + flags + ' clear paused fallback session products challenge cost goActive predecessor' + (c.channel ? ' channel' : ''))
  if (c.channel) check(facts.channel === c.channel)
  check(facts.decision === hash(request))
  for (const k of flags.split(' ')) check(facts[k])
  check(facts.fallback === false && typeof facts.paused === 'boolean' && typeof facts.clear === 'boolean')
  check(Number.isSafeInteger(facts.goActive) && facts.goActive >= 0 && facts.goActive <= 3)
  check(facts.session === null || pin(facts.session))
  if (a && a.binding.session !== null) check(facts.session === a.binding.session)
  check(Array.isArray(facts.products) && facts.products.every(x => pin(x)) &&
    new Set(facts.products).size === facts.products.length)
  return facts
}

function proof(c, view, facts, transition, clear) {
  const { refId, owner } = c
  const { head, digest } = view
  return freeze({ refId, owner, head, digest,
    decision: hash({ refId, owner, head, digest, transition }),
    authenticated: true, historyVerified: true, legacyFenced: true,
    exclusive: true, approved: true, clear, products: facts.products })
}

const stages = ['ready', 'claimed', 'intent', 'pickup', 'complete']
function match(e, b) {
  return ['profile', 'role', 'level', 'lane', 'queue'].every(k => e[k] === b[k])
}
const active = e => e.stage !== 'ready' && e.stage !== 'complete'

// Append-only evidence. An unfinished branch write blocks further effects.
// Consuming is irreversible even when no native acknowledgement arrives.
function replay(log) {
  shape(log, 'head events')
  check(pin(log.head, 40) && Array.isArray(log.events))
  const lanes = new Map(), owners = new Set(), approvals = new Set()
  const receipts = new Set(), ops = new Map(), sessions = new Map()
  function bind(lane, session) {
    check(pin(session) && (lane.session === null || lane.session === session))
    const previous = sessions.get(session)
    check(!previous || previous === lane)
    sessions.set(session, lane)
    lane.session = session
  }
  let previous = null, pending = null
  for (const event of log.events) {
    const { kind, owner, approval, head, session, data } =
      shape(event, 'previous kind owner approval head session data')
    check(event.previous === previous && pin(owner) && pin(approval) && pin(head, 40))
    previous = hash(event)
    if (kind === 'admit') {
      const b = admission(data, { owner, approval }, true)
      check(!pending && !owners.has(owner) && !approvals.has(approval) && b.session === session)
      owners.add(owner)
      approvals.add(approval)
      const old = lanes.get(b.lane)
      check(!old || (!old.active && b.generation > old.admit.binding.generation))
      const lane = { admit: data, active: null, spent: 0, count: 0, session: null }
      // A new native session remains separate from original-session
      // handover. Never recycle an old receipt onto a different session.
      if (old) {
        // Costs and counts belong to the lane, even across interrupted
        // admissions with no startup receipt. Never reprice earlier work.
        lane.predecessor = old.admit.owner
        lane.count = old.count
        lane.spent = old.spent
        if (old.handover) check(old.attached === true)
      }
      if (old?.origin && session === old.session) {
        check(data.channel === old.admit.channel)
        const prior = old.admit.binding
        check(old.attached === true && sessions.get(session) === old && old.session === session)
        check(match(b, prior) && b.boot === prior.boot && b.config === prior.config)
        check(b.limit <= prior.limit && b.budget <= prior.budget &&
          b.emptyLimit <= prior.emptyLimit && b.limit >= old.count && b.budget >= old.spent)
        lane.handover = true
        lane.origin = old.origin
        lane.scopes = new Set(old.scopes)
        check(lane.scopes.size <= 1)
        // The new reservation fences the old incarnation immediately.
        // Work remains blocked until attachment is confirmed again.
        lane.session = session
        sessions.set(session, lane)
      } else {
        lane.scopes = new Set()
        if (session !== null) bind(lane, session)
      }
      lanes.set(b.lane, lane)
      continue
    }
    if (kind === 'attach') {
      shape(data, 'owner approval session receipt')
      const lane = [...lanes.values()].find(x => x.admit.owner === owner)
      check(!pending && !!lane && !lane.attached && !lane.started && data.owner === owner &&
        data.approval === approval && lane.admit.approval === approval &&
        data.session === session && pin(data.receipt))
      if (lane.handover) {
        check(data.receipt === lane.origin && receipts.has(data.receipt))
      } else {
        check(!receipts.has(data.receipt))
        lane.origin = data.receipt
      }
      bind(lane, session)
      lane.attached = true
      receipts.add(data.receipt)
      continue
    }
    const lane = lanes.get(data.entry.lane)
    check(!!lane && lane.admit.owner === owner && lane.admit.approval === approval &&
      pin(session) && lane.session === session && sessions.get(session) === lane)
    check((!lane.predecessor && !lane.admit.channel.endsWith('-stdio')) || lane.attached === true)
    const e = data.entry
    check(match(e, lane.admit.binding) && e.owner === owner && pin(e.operation))
    let op = ops.get(e.operation)
    if (kind === 'reserve') {
      shape(data, 'entry cost')
      check(!pending && pos(data.cost))
      if (e.stage === 'claimed') {
        check(!op && !lane.active)
        op = { cost: data.cost, entries: [], proofs: new Map() }
        ops.set(e.operation, op)
        lane.active = op
        lane.started = true
        lane.scopes.add(e.scope)
        check(!lane.handover || lane.scopes.size === 1)
        lane.spent += data.cost
        lane.count++
        check(lane.spent <= lane.admit.binding.budget && lane.count <= lane.admit.binding.limit)
      }
      check(!!op && lane.active === op && op.cost === data.cost &&
        e.stage === stages[op.entries.length + 1] && pin(e.receipt))
      if (['pickup', 'complete'].includes(e.stage)) {
        check(op.proofs.get(e.stage)?.proof.receipt === e.receipt)
      } else {
        check(!receipts.has(e.receipt))
        receipts.add(e.receipt)
      }
      pending = event
    } else if (kind === 'commit') {
      check(!!pending && pending.owner === owner && same(data, pending.data) &&
        head !== pending.head && pending.session === session)
      op.entries.push(e)
      op.head = head
      if (e.stage === 'complete') lane.active = null
      pending = null
    } else {
      check(!pending && !!op && op === lane.active &&
        same(e, op.entries.at(-1)))
      if (kind === 'consume') {
        shape(data, 'entry head binding session')
        check(e.stage === 'intent' && !op.token && op.head === head && data.head === head &&
          data.session === session && pin(data.binding))
        op.token = data.binding
      } else {
        check(kind === 'record')
        shape(data, 'entry query proof')
        const { query: q, proof: p } = data
        shape(q, 'stage entry head binding previous')
        shape(p, 'stage binding previous authenticated durable independent receipt result')
        check(!!op.token && q.binding === op.token && (q.head === op.head || q.head === head) && same(q.entry, e) &&
          q.previous === e.receipt && ['pickup', 'complete'].includes(q.stage) &&
          q.stage === stages[op.entries.length + 1] && !op.proofs.has(q.stage))
        check(p.stage === q.stage && p.binding === op.token && p.previous === q.previous &&
          p.authenticated === true && p.independent === true && p.durable === true)
        const pins = [p.receipt]
        if (p.stage === 'pickup') check(p.result === null)
        else pins.push(p.result)
        for (const key of pins) {
          check(pin(key) && key !== op.token && !Object.values(e).includes(key) && !receipts.has(key))
          receipts.add(key)
        }
        op.proofs.set(q.stage, data)
      }
    }
  }
  return { lanes, owners, approvals, receipts, ops, previous, pending }
}

// The same canonical tuple is computed independently from the authenticated
// journal and the native reply. A digest by itself grants no authority.
export function nativeEvidenceDigest(context, query, proof) {
  const { profile, lane, owner, session, approval } = shape(copy(context),
    'profile lane owner session approval')
  const q = shape(copy(query), 'stage entry head binding previous')
  const p = shape(copy(proof), 'stage binding previous authenticated durable independent receipt result')
  const e = q.entry
  check(['claude-enterprise','opencode-go'].includes(profile) && label(lane) &&
    e.profile === profile && e.lane === lane && e.owner === owner && pin(q.head,40))
  check(['pickup','complete'].includes(q.stage) && q.stage === p.stage &&
    e.stage === (q.stage === 'pickup' ? 'intent' : 'pickup') && q.binding === p.binding &&
    q.previous === p.previous && e.receipt === p.previous &&
    p.authenticated === true && p.durable === true && p.independent === true)
  const pins = [owner,session,approval,e.operation,q.binding,q.previous,p.receipt]
  if (q.stage === 'pickup') check(p.result === null)
  else pins.push(p.result)
  check(pins.every(x => pin(x)) && new Set(pins).size === pins.length)
  return hash(['native-evidence/v1',profile,lane,owner,session,approval,
    e.operation,q.stage,q.head,q.binding,q.previous,p.receipt,p.result])
}

function configure(config) {
  check(!!config && !isProxy(config))
  const { refId, repositoryId, owner, approval, journalRefId } = config
  check(nodeId(refId) && nodeId(repositoryId) && refId !== repositoryId &&
    pin(owner) && pin(approval) && owner !== approval)
  const c = { refId, repositoryId, owner, approval, journalRefId }
  if (Object.hasOwn(config, 'channel')) {
    c.channel = field(config, 'channel')
    check(['claude-stdio', 'opencode-stdio'].includes(c.channel))
  }
  const callbacks = ['graphql', 'inspect', 'exclusive']
  if (journalRefId === undefined) callbacks.push('load', 'append')
  else check(nodeId(journalRefId) && ![refId, repositoryId].includes(journalRefId) &&
    config.load === undefined && config.append === undefined)
  for (const key of callbacks) {
    const fn = field(config, key)
    check(typeof fn === 'function')
    c[key] = fn.bind(config)
  }
  return freeze(c)
}

function authority(c) {
  const { owner, refId, approval, repositoryId } = c
  const git = client(c), store = journal(c, git)
  let admitted = null, prepared = null, halted = false, busy = false
  let prior = null
  const checkpoints = new Map()

  async function inspect(action, payload, a, log, view) {
    const request = copy({ action, refId, repositoryId, owner, approval,
      admission: a, journalHead: log.head, journalDigest: hash(log.events),
      ...view, payload })
    const facts = policy(c, a, copy(await c.inspect(request)), request)
    if (prior) {
      check(prior.log.events.every((e, i) => same(e, log.events[i])))
      check(prior.facts.products.every((key, i) => facts.products[i] === key))
      if (prior.view.head === view.head) check(prior.view.digest === view.digest)
      else check(view.revision > prior.view.revision &&
        view.history.length > prior.view.history.length &&
        prior.view.history.every((e, i) => same(e, view.history[i])))
    }
    return facts
  }

  async function read(action, payload, a) {
    const log = await store.load()
    const state = replay(log)
    const { head, body } = await git.read(refId, 'ledger.json')
    shape(body, 'version revision history')
    const { revision, history } = body
    const raw = freeze({ head, revision, history })
    const view = freeze({ ...raw, digest: hash(body) })
    const facts = await inspect(action, payload, a, log, view)
    // Reuse the unchanged ledger for canonical full-stream validation.
    // The local reader never has a write capability.
    const reader = createLedger({
      refId, owner, snapshot: () => raw,
      verify: () => proof(c, view, facts, null, true),
      compareAndSet: () => { throw Error('held') }
    })
    const result = await reader.read()
    check(result.state === 'ok' && result.entries.length <= 4096)
    const entries = result.entries
    const seen = new Map()
    for (const e of history) {
      if (!seen.has(e.operation)) seen.set(e.operation, [])
      if (e.stage !== 'ready') seen.get(e.operation).push(e)
    }
    for (const [key, op] of state.ops) {
      const actual = seen.get(key)
      check(!!actual && op.entries.every((e, i) => same(e, actual[i])))
      if (actual.length !== op.entries.length) {
        check(actual.length === op.entries.length + 1 &&
          same(actual.at(-1), state.pending?.data.entry))
      }
    }
    for (const e of entries) {
      if (state.owners.has(e.owner)) check(state.ops.has(e.operation))
    }
    const lane = a && state.lanes.get(a.binding.lane)
    if (lane?.handover) {
      const scopes = new Set(lane.scopes)
      for (const e of entries) {
        if (e.lane === lane.admit.binding.lane && e.stage === 'ready') {
          check(match(e, lane.admit.binding))
          scopes.add(e.scope)
        }
      }
      check(scopes.size <= 1)
    }
    const clear = facts.clear && !facts.paused && !state.pending && !halted
    if (admitted && action !== 'reconcile') {
      check(lane?.admit.owner === owner && same(lane.admit, admitted))
      // Only a verified attach may first establish a cold target.
      if (action !== 'attach' || lane.session !== null) check(lane.session === facts.session)
    }
    const known = checkpoints.get(head)
    check(!known || (known.digest === view.digest && known.revision === revision))
    checkpoints.set(head, { length: history.length, revision, digest: view.digest })
    prior = { view, log, facts }
    return { log, state, view, facts, entries, raw, lane, clear }
  }

  async function save(v, kind, data, session) {
    const event = copy({ previous: v.state.previous, kind, owner, approval,
      head: v.view.head, session, data })
    replay({ head: v.log.head, events: [...v.log.events, event] })
    const log = await store.append(v.log, event)
    prior = { view: v.view, log, facts: v.facts }
    return log
  }

  // No positive result after withdrawal. The independent operator also
  // fences the actual external effect after this decision is returned.
  async function finalize(v, kind, data, session, a = admitted) {
    const log = await save(v, kind, data, session)
    const after = await read('finalize', { kind, data }, a)
    check(after.clear && after.log.head === log.head && after.view.head === v.view.head &&
      after.facts.session === session && after.lane?.admit.owner === owner)
    if (after.lane.predecessor && (kind === 'admit' || kind === 'attach')) {
      check(after.facts.predecessor === after.lane.predecessor)
    }
    if (kind !== 'admit' && kind !== 'attach') check(after.facts.cost === v.facts.cost &&
      after.facts.challenge === v.facts.challenge)
  }

  // Only after consumption may a pending receipt span other lanes' commits.
  // inspect has authenticated ancestry and checked every retained prefix.
  function receiptHead(v, op, e) {
    check(op.token && ['intent', 'pickup'].includes(e.stage) && same(e, op.entries.at(-1)))
    const anchor = checkpoints.get(op.head)
    const { history, revision } = v.view
    check(!!anchor && revision > anchor.revision && history.length > anchor.length &&
      same(history[anchor.length - 1], e))
    for (const row of history.slice(anchor.length)) {
      check(row.lane !== e.lane && row.owner !== owner && row.operation !== e.operation &&
        row.id !== e.id && row.task !== e.task)
    }
  }

  function cost(v, e) {
    const { facts, lane } = v
    check((!lane.predecessor && !lane.admit.channel.endsWith('-stdio')) || lane.attached === true)
    check(pos(facts.cost) && pin(facts.session) && lane.session === facts.session && match(e, admitted.binding))
    const op = v.state.ops.get(e.operation)
    if (op) {
      check(op.cost === facts.cost && op === lane.active)
      if (op.head !== v.view.head) receiptHead(v, op, e)
    } else check(lane.count < admitted.binding.limit &&
      facts.cost <= admitted.binding.budget - lane.spent && !lane.active)
    return facts.cost
  }

  function transition(v, next) {
    const old = v.entries.find(e => e.operation === next.operation)
    check(v.clear && !!old && old.stage !== 'complete' && match(old, admitted.binding))
    const stage = stages[stages.indexOf(old.stage) + 1]
    const b = { ...admitted.binding, session: v.facts.session }
    const amount = cost(v, old)
    let receipt
    if (stage === 'claimed' || stage === 'intent') {
      check(pin(v.facts.challenge))
      receipt = delivery('reservation', stage, v.facts.challenge, old, b, v.view.head)
    } else {
      receipt = v.lane.active?.proofs.get(stage)?.proof.receipt
    }
    check(pin(receipt) && same(next, { ...old, stage, owner, receipt }))
    check(!v.view.history.some(e => e.receipt === receipt))
    return { entry: next, cost: amount }
  }

  async function admit(a) {
    check(!admitted)
    const b = admission(a, c)
    const v = await read('admit', a, a)
    const { state, lane, facts } = v
    check(v.clear && !state.owners.has(owner) && !state.approvals.has(approval))
    check(!v.entries.some(e => e.owner === owner || (active(e) && e.lane === b.lane)))
    check(v.entries.every(e => e.stage !== 'ready' || e.lane !== b.lane ||
      e.profile !== b.profile || match(e, b)))
    check(facts.predecessor === (lane?.admit.owner ?? null))
    if (lane?.origin && b.session === lane.session) {
      check(a.channel === lane.admit.channel)
      check(lane.attached === true)
      const scopes = new Set(lane.scopes)
      for (const e of v.entries) {
        if (e.lane === b.lane && e.stage === 'ready') {
          check(match(e, b))
          scopes.add(e.scope)
        }
      }
      check(scopes.size <= 1)
    }
    const other = [...state.lanes.values()].filter(x => x !== lane)
    if (b.profile === 'opencode-go') {
      check(facts.goActive < 3 &&
        other.filter(x => x.admit.binding.profile === 'opencode-go').length < 3)
    }
    check(facts.session === b.session)
    await finalize(v, 'admit', a, b.session, a)
    admitted = a
    return true
  }

  async function attach(q) {
    shape(q, 'owner approval session receipt')
    check(q.owner === owner && q.approval === approval && pin(q.session) && pin(q.receipt) &&
      ![owner, approval, q.session].includes(q.receipt))
    const v = await read('attach', q, admitted)
    if (v.lane.predecessor) {
      check(v.facts.predecessor === v.lane.predecessor)
      if (v.lane.handover) check(q.receipt === v.lane.origin)
    }
    check(v.clear && v.facts.session === q.session && !v.lane.active &&
      !v.entries.some(e => e.receipt === q.receipt || (active(e) &&
        (e.lane === admitted.binding.lane || e.owner === owner))))
    await finalize(v, 'attach', q, q.session)
    return true
  }

  async function verify(q) {
    shape(q, 'refId owner head revision digest history transition')
    prepared = null
    const v = await read('verify', q, admitted)
    const { view, facts, clear } = v
    check(same(q, { refId, owner, head: view.head, revision: view.revision,
      digest: view.digest, history: view.history, transition: q.transition }))
    if (q.transition !== null) {
      const data = transition(v, q.transition)
      prepared = { data, head: view.head, journal: v.log.head, session: facts.session }
    }
    const quietPause = q.transition === null && facts.paused && facts.clear &&
      !halted && !v.state.pending && !v.lane.active &&
      !v.entries.some(e => active(e) && (e.owner === owner || e.lane === admitted.binding.lane))
    return proof(c, view, facts, q.transition, clear || quietPause)
  }

  async function compareAndSet(input) {
    const ticket = prepared
    prepared = null
    check(!!ticket)
    const { data, session } = ticket
    const v = await read('commit', data.entry, admitted)
    check(v.clear && ticket.journal === v.log.head && session === v.facts.session)
    if (v.view.head !== ticket.head) return freeze({ state: 'conflict' })
    check(same(transition(v, data.entry), data))
    const { revision, history } = v.view
    check(pos(revision + 1))
    const body = { version: 1, revision: revision + 1, history: [...history, data.entry] }
    const contents = Buffer.from(json(body)).toString('base64')
    check(same(input, { branch: { id: refId }, expectedHeadOid: ticket.head,
      message: { headline: 'Advance task ledger' },
      fileChanges: { additions: [{ path: 'ledger.json', contents }] } }))
    const log = await save(v, 'reserve', data, session)
    const pre = await inspect('reserved', data.entry, admitted, log, v.view)
    check(pre.clear && !pre.paused && pre.session === session && pre.cost === data.cost &&
      pre.challenge === v.facts.challenge && same(pre.products, v.facts.products))
    const head = await git.commit(input)
    const after = await read('confirm', data.entry, admitted)
    check(after.view.head === head && after.facts.session === session &&
      after.facts.challenge === pre.challenge && after.facts.cost === data.cost &&
      after.log.head === log.head && after.facts.clear && !after.facts.paused &&
      after.view.digest === hash(body))
    await finalize(after, 'commit', data, session)
    return freeze({ state: 'committed', head })
  }

  async function consume(q) {
    shape(q, 'entry head binding session')
    const v = await read('consume', q, admitted)
    const op = v.lane.active
    check(v.clear && !!op && op.head === v.view.head && q.head === op.head &&
      q.session === v.facts.session && pin(v.facts.challenge))
    cost(v, q.entry)
    const b = { ...admitted.binding, session: q.session }
    check(q.binding === delivery('handoff', b, q.head, op.entries[0], q.entry, v.facts.challenge))
    await finalize(v, 'consume', q, q.session)
    return true
  }

  async function record(pair) {
    const { query, proof: p } = shape(pair, 'query proof')
    const v = await read('record', pair, admitted)
    check(v.clear && (query.head === v.lane.active?.head || query.head === v.view.head) &&
      !v.view.history.some(e => e.receipt === p.receipt || (p.result && p.result === e.receipt)))
    cost(v, query.entry)
    await finalize(v, 'record', { entry: query.entry, query, proof: p }, v.facts.session)
    return true
  }

  async function dispatch(method, payload) {
    if (method === 'reconcileNative') {
      check(pin(payload) && !!admitted && !halted && c.channel === admitted.channel)
      // No reply fields are supplied by the caller. Re-read both protected
      // heads under the same authorization and replay the retained chain.
      const v = await read('reconcile', payload, admitted)
      const lane = v.lane, op = v.state.ops.get(payload)
      check(v.clear && lane?.attached === true && same(lane.admit, admitted) &&
        lane.session === v.facts.session && pin(lane.origin) && !!op && pin(op.token))
      const entry = v.entries.find(e => e.operation === payload)
      check(entry?.owner === owner && entry.lane === admitted.binding.lane &&
        same(entry,op.entries.at(-1)) && ['intent','pickup','complete'].includes(entry.stage))
      const terminal = entry.stage === 'complete'
      check(terminal ? !lane.active : lane.active === op)
      check(op.proofs.size === op.entries.length - 2)
      let correlation = null
      if (entry.stage !== 'intent') {
        const { query, proof } = op.proofs.get(entry.stage)
        check(proof.receipt === entry.receipt && proof.binding === op.token &&
          same(query.entry,op.entries.at(-2)))
        correlation = nativeEvidenceDigest({ profile:entry.profile, lane:entry.lane,
          owner, session:lane.session, approval },query,proof)
      }
      return freeze({ state:'ok', entry, head:v.view.head, correlation })
    }
    if (method === 'reconcile') {
      check(pin(payload))
      const v = await read(method, payload, admitted)
      const entry = v.entries.find(e => e.operation === payload)
      check(!!entry)
      return freeze({ state: 'ok', entry, head: v.view.head })
    }
    check(!halted)
    if (method === 'admit') return admit(payload)
    check(!!admitted)
    if (method === 'attach') return attach(payload)
    if (method === 'snapshot') {
      check(payload === null)
      return (await read(method, null, admitted)).raw
    }
    if (method === 'verify') return verify(payload)
    if (method === 'compareAndSet') return compareAndSet(payload)
    if (method === 'consume') return consume(payload)
    return record(payload)
  }

  async function run(method, value) {
    if (busy) throw Error('held')
    busy = true
    try {
      const payload = copy(value)
      let entered = false, result
      const answer = await c.exclusive(async () => {
        check(!entered)
        entered = true
        result = await dispatch(method, payload)
        return result
      })
      check(entered && result !== undefined && result === answer)
      return result
    } catch {
      if (method === 'reconcile' || method === 'reconcileNative') return held
      halted = true
      throw Error('held')
    } finally {
      busy = false
    }
  }
  return run
}

export function createAuthority(config) {
  let run
  try { run = authority(configure(config)) } catch {
    run = async method => {
      if (method === 'reconcile' || method === 'reconcileNative') return held
      throw Error('held')
    }
  }
  const methods = ['admit', 'attach', 'snapshot', 'verify', 'compareAndSet', 'consume', 'record', 'reconcile', 'reconcileNative']
  return freeze(Object.fromEntries(methods.map(name => [name, payload => run(name, payload)])))
}
