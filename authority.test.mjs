import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createAuthority } from './authority.mjs'
import { createLedger } from './claim-ledger.mjs'
import { runLoop } from './delivery.mjs'

const pin = x => createHash('sha256').update(JSON.stringify(x)).digest('hex')
const oid = x => pin(x).slice(0, 40)
const refId = 'REF_queue01', journalRefId = 'REF_journal01', repositoryId = 'R_example001'
const claude = 'claude-enterprise', go = 'opencode-go'
const ready = (i, profile = claude, lane = 'blue') => ({
  id: pin('id' + i), revision: 1, task: pin('task' + i), scope: pin('scope'),
  queue: pin('queue'), profile, role: 'review', level: 'L1', lane,
  operation: pin('operation' + i), stage: 'ready', owner: null, receipt: null
})
const a = ready(1), b = ready(2)

function database(rows = [a]) {
  const branch = (id, body) => ({ id, body, head: oid(id), writes: 0 })
  const db = {
    ledger: branch(refId, { version: 1, revision: 1, history: rows }),
    log: branch(journalRefId, { version: 1, events: [] }),
    tail: Promise.resolve(), delivered: [], observations: [], queries: 0,
    exclusive: async fn => {
      const current = db.tail.then(fn)
      db.tail = current.catch(() => {})
      return current
    },
    graphql: async (doc, vars) => {
      db.queries++
      const repo = { id: repositoryId, isPrivate: !db.public }
      if (doc.startsWith('query LedgerRef(')) {
        const r = vars.id === refId ? db.ledger : db.log
        return { data: { node: { id: r.id, prefix: 'refs/heads/', repository: repo,
          target: { oid: r.head } } } }
      }
      if (doc.startsWith('query LedgerFile(')) {
        const r = vars.expression.endsWith(':ledger.json') ? db.ledger : db.log
        const path = r === db.ledger ? 'ledger.json' : 'authority.json'
        assert.equal(vars.expression, r.head + ':' + path)
        assert.equal(vars.id, repositoryId)
        const text = JSON.stringify(r.body) + (db.extra ?? '')
        return { data: { node: { ...repo, object: { isBinary: false, isTruncated: !!db.cut, text } } } }
      }
      assert.ok(doc.includes('createCommitOnBranch(input:$input)'))
      const { input } = vars
      const r = input.branch.id === refId ? db.ledger : db.log
      assert.equal(input.branch.id, r.id)
      assert.equal(input.fileChanges.additions.length, 1)
      const file = input.fileChanges.additions[0]
      assert.equal(file.path, r === db.ledger ? 'ledger.json' : 'authority.json')
      const body = JSON.parse(Buffer.from(file.contents, 'base64').toString('utf8'))
      const key = r === db.ledger ? 'branch' : body.events.at(-1).kind
      if (db.stale === key) r.head = oid('concurrent writer')
      if (r.head !== input.expectedHeadOid) return { errors: [{ message: 'conflict' }] }
      if (db.before === key) throw Error('unavailable')
      r.body = body
      r.head = oid([r.id, ++r.writes])
      if (db.after === key) throw Error('lost acknowledgement')
      if (db.wrong === key) return { data: { createCommitOnBranch: { commit: { oid: oid('wrong') }, ref: { id: r.id } } } }
      return { data: { createCommitOnBranch: { commit: { oid: r.head }, ref: { id: r.id } } } }
    }
  }
  return db
}

function operator(db, opts = {}) {
  const key = opts.key ?? 1, profile = opts.profile ?? claude
  const owner = pin('owner' + key), approval = pin('approval' + key)
  const session = opts.session ?? pin('session' + key)
  const binding = {
    profile, role: 'review', level: 'L1', lane: opts.lane ?? 'blue',
    queue: pin('queue'), owner, policy: pin('policy'), session, config: pin('config'),
    boot: pin('boot'), generation: key, limit: opts.limit ?? 1, emptyLimit: 1, budget: 4
  }
  const admit = {
    approval, channel: profile === claude ? 'claude-channel' : 'opencode-session',
    owner, binding: { ...binding, session: opts.cold ? null : session }
  }
  const x = { owner, binding, admit, session: admit.binding.session, challenge: null }
  const config = {
    owner, approval, refId, repositoryId, journalRefId,
    graphql: db.graphql, exclusive: db.exclusive,
    async inspect(request) {
      const products = request.history.filter(e => e.stage === 'ready').map(e => pin(['product', e.id]))
      const facts = {
        decision: pin(request), authenticated: true, historyVerified: true, exclusive: true,
        legacyFenced: true, approved: true, included: true, quota: true, capacity: true,
        reviewed: true, supported: true, clear: true, paused: false, fallback: false,
        session: x.session, products, challenge: x.challenge, cost: 1, goActive: 0,
        predecessor: opts.predecessor ?? null, ...(opts.channel ? { channel: opts.channel } : {})
      }
      return { ...facts, ...db.flags, ...db.adjust?.(request) }
    }
  }
  if (opts.channel) {
    config.channel = opts.channel
    admit.channel = opts.channel
  }
  const auth = createAuthority(config)
  const ledger = createLedger({
    owner, refId, snapshot: () => auth.snapshot(null), verify: auth.verify,
    compareAndSet: q => auth.compareAndSet(db.tamper ? db.tamper(q) : q)
  })
  const host = {
    binding: () => binding,
    async authorize(q) {
      x.challenge = q.challenge
      return { current: true, authorized: true, exclusive: true, legacyClear: true,
        authenticated: true, included: true, fallback: false, capacity: true, quota: true,
        supported: true, paused: false, challenge: q.challenge, cost: 1 }
    },
    async deliver(q) {
      x.last = q
      assert.equal(await auth.consume(db.change ? db.change(q) : q), true)
      db.delivered.push(q)
      if (db.lost) throw Error('unknown native outcome')
      return { state: 'queued', binding: q.binding }
    },
    async observe(query) {
      if (db.noEvidence) throw Error('no independent evidence')
      const proof = { stage: query.stage, binding: query.binding, previous: query.previous,
        authenticated: true, durable: true, independent: true, receipt: pin(['receipt', query]),
        result: query.stage === 'complete' ? pin(['result', query]) : null }
      const pair = { query, proof }
      const value = db.mutate ? db.mutate(structuredClone(pair)) : pair
      assert.equal(await auth.record(value), true)
      db.observations.push(pair)
      return proof
    },
    async wait(q) {
      if (db.add) {
        db.ledger.body.history.push(db.add)
        db.add = null
        db.ledger.body.revision++
        db.ledger.head = oid('new ready')
      }
      return { state: 'awake', ...q }
    }
  }
  return Object.assign(x, { auth, config, ledger, host,
    start: () => auth.admit(admit),
    attach: () => auth.attach({ owner, approval, session: x.session, receipt: opts.origin ?? pin(['origin', key]) }),
    run: () => runLoop(ledger, host) })
}

for (const profile of [claude, go]) {
  for (const cold of [true, false]) test('full protocol and immediate refill ' + profile + ' cold=' + cold, async () => {
    const db = database([ready(1, profile), ready(2, profile)])
    const op = operator(db, { profile, cold, limit: 2 })
    assert.equal(await op.start(), true)
    assert.equal((await op.ledger.read()).state, 'ok')
    op.session = op.binding.session
    if (cold) assert.equal(await op.attach(), true)
    assert.deepEqual(await op.run(), { state: 'bounded', completed: 2 })
    assert.equal(db.ledger.writes, 8)
    assert.equal(db.delivered.length, 2)
    assert.deepEqual(db.log.body.events.filter(e => e.kind === 'record')
      .map(e => ({ query: e.data.query, proof: e.data.proof })), db.observations)
    assert.equal(db.observations.length, 4)
    const recovered = operator(db)
    const writes = db.log.writes
    const result = await recovered.auth.reconcile(a.operation)
    assert.deepEqual(result, { state: 'ok', entry: db.ledger.body.history[5], head: db.ledger.head })
    assert.equal(result.entry.stage, 'complete')
    assert.equal(db.log.writes, writes)
    await assert.rejects(recovered.start(), /held/)
  })
}

test('empty to ready uses the same durable admission', async () => {
  const db = database([])
  db.add = a
  const op = operator(db)
  await op.start()
  assert.equal((await op.run()).completed, 1)
})

test('exclusive admission across independent owners', async () => {
  const db = database()
  const actors = [operator(db), operator(db, { key: 2 })]
  const results = await Promise.allSettled(actors.map(x => x.start()))
  assert.equal(results.filter(r => r.value === true).length, 1)
  assert.equal(db.log.writes, 1)
})

test('explicit quiet successor fences original owner without dropping receipts', async () => {
  const db = database([a]), old = operator(db, { limit: 2 })
  await old.start()
  assert.equal((await old.run()).completed, 1)
  db.ledger.body.history.push(b)
  db.ledger.body.revision++
  db.ledger.head = oid('second ready')
  const next = operator(db, { key: 2, limit: 2, predecessor: old.owner })
  await next.start()
  await next.attach()
  assert.equal((await old.ledger.read()).state, 'held')
  assert.equal((await next.run()).completed, 1)
  assert.equal(db.delivered.length, 2)
})

test('three Go lanes maximum across a shared journal', async () => {
  const db = database([])
  for (const [i, lane] of ['red', 'green', 'blue', 'extra'].entries()) {
    const x = operator(db, { key: i + 1, profile: go, lane })
    if (i < 3) assert.equal(await x.start(), true)
    else await assert.rejects(x.start(), /held/)
  }
})

test('no attachment after cold admission cannot claim', async () => {
  const db = database(), x = operator(db, { cold: true })
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.ledger.writes, 0)
})

for (const key of ['authenticated', 'historyVerified', 'exclusive', 'legacyFenced',
  'approved', 'included', 'quota', 'capacity', 'reviewed', 'supported', 'clear',
  'paused', 'fallback', 'decision', 'products']) {
  test('admission requires independent ' + key, async () => {
    const db = database()
    db.flags = { [key]: ['paused', 'fallback'].includes(key) }
    await assert.rejects(operator(db).start(), /held/)
    assert.equal(db.log.writes, 0)
  })
}

for (const key of ['admit', 'reserve', 'branch', 'commit', 'consume', 'record']) {
  for (const point of ['before', 'after', 'stale', 'wrong']) {
    test(point + ' interrupted ' + key + ' never retries', async () => {
      const db = database()
      db[point] = key
      const x = operator(db)
      if (key === 'admit') await assert.rejects(x.start(), /held/)
      else {
        await x.start()
        assert.equal((await x.run()).state, 'held')
      }
      const writes = [db.log.writes, db.ledger.writes]
      const history = structuredClone(db.ledger.body)
      const restarted = operator(db)
      const result = await restarted.auth.reconcile(a.operation)
      assert.equal(result.state, 'ok')
      assert.equal(result.entry.stage, history.history.at(-1).stage)
      await assert.rejects(restarted.auth.consume(x.last ?? {}), /held/)
      assert.deepEqual(writes, [db.log.writes, db.ledger.writes])
      assert.deepEqual(db.ledger.body, history)
      assert.equal(db.delivered.length, key === 'record' ? 1 : 0)
      assert.ok(db.ledger.writes <= (['consume', 'record'].includes(key) ? 2 : 1))
    })
  }
}

for (const flag of ['lost', 'noEvidence']) test('no implicit pickup after ' + flag, async () => {
  const db = database()
  db[flag] = true
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.delivered.length, 1)
  assert.equal(db.ledger.body.history.at(-1).stage, 'intent')
  assert.equal(db.log.body.events.at(-1).kind, 'consume')
  await assert.rejects(x.auth.consume(x.last), /held/)
  const fresh = operator(db, { key: 2, predecessor: x.owner })
  await assert.rejects(fresh.start(), /held/)
  assert.equal((await fresh.auth.reconcile(a.operation)).entry.stage, 'intent')
})

for (const [label, change] of Object.entries({
  binding: q => ({ ...q, binding: pin('altered') }),
  target: q => ({ ...q, session: pin('different') }),
  operation: q => ({ ...q, entry: { ...q.entry, operation: b.operation } }),
  stale: q => ({ ...q, head: oid('old') }),
  extra: q => ({ ...q, other: true })
})) test('consume checks exact ' + label, async () => {
  const db = database()
  db.change = change
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.delivered.length, 0)
  assert.ok(!db.log.body.events.some(e => e.kind === 'consume'))
})

for (const [label, change] of Object.entries({
  independent: p => { p.proof.independent = false },
  previous: p => { p.query.previous = pin('other') },
  duplicate: p => { p.proof.receipt = p.query.previous },
  late: p => { p.query.head = oid('other') },
  result: p => { p.proof.result = pin('premature') },
  substitution: p => { p.query.entry.task = b.task },
  forged: p => { p.proof.binding = pin('wrong') },
  terminal: p => { if (p.query.stage === 'complete') p.proof.result = p.proof.receipt }
})) test('receipt storage holds on ' + label, async () => {
  const db = database()
  db.mutate = pair => { change(pair); return pair }
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.ledger.body.history.at(-1).stage, label === 'terminal' ? 'pickup' : 'intent')
})

for (const option of ['cut', 'extra', 'public']) test('invalid branch or blob ' + option, async () => {
  const db = database()
  db[option] = option === 'extra' ? ' ' : true
  await assert.rejects(operator(db).start(), /held/)
  assert.equal(db.log.writes, 0)
})

for (const stage of ['commit', 'reserved', 'confirm', 'consume', 'record']) {
  test('revocation at ' + stage, async () => {
    const db = database()
    db.adjust = request => request.action === stage ? { approved: false } : {}
    const x = operator(db)
    await x.start()
    assert.equal((await x.run()).state, 'held')
    assert.equal(db.delivered.length, stage === 'record' ? 1 : 0)
    if (['commit', 'reserved'].includes(stage)) assert.equal(db.ledger.writes, 0)
  })
}

test('tampered expected-head request cannot change a different file', async () => {
  const db = database()
  db.tamper = input => {
    const value = structuredClone(input)
    value.fileChanges.additions[0].path = 'other.json'
    return value
  }
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.ledger.writes, 0)
})

test('immutable admission and queue mapping are mandatory', async () => {
  const db = database()
  const x = operator(db)
  x.admit.binding.queue = pin('other')
  await assert.rejects(x.start(), /held/)
  assert.equal(db.log.writes, 0)
})

test('no account discovery or ref creation with missing custody or identical refs', async () => {
  const db = database()
  const x = operator(db)
  for (const cfg of [null, {}, { ...x.config, exclusive: null },
    { ...x.config, journalRefId: refId }, { ...x.config, inspect: null }]) {
    const auth = createAuthority(cfg)
    await assert.rejects(auth.admit(x.admit), /held/)
    assert.deepEqual(await auth.reconcile(a.operation), { state: 'held' })
  }
  assert.equal(db.queries, 0)
})

test('a later session change cannot inherit a pending operation', async () => {
  const db = database()
  db.adjust = r => r.action === 'consume' ? { session: pin('new session') } : {}
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.delivered.length, 0)
})

test('authority enforces budget independently of the consumer', async () => {
  const db = database([a, b])
  db.flags = { cost: 3 }
  const x = operator(db, { limit: 2 })
  await x.start()
  assert.deepEqual(await x.run(), { state: 'held', completed: 1 })
  assert.equal(db.delivered.length, 1)
})

test('historical branch substitution blocks progress', async () => {
  const db = database()
  const x = operator(db)
  await x.start()
  db.ledger.body.history[0] = b
  assert.equal((await x.ledger.read()).state, 'held')
})

test('external append-only backend requires exact durable readback', async () => {
  const db = database(), x = operator(db)
  const { journalRefId: ignored, ...cfg } = x.config
  const preserved = { head: db.log.head, events: [] }
  const auth = createAuthority({ ...cfg, load: async () => preserved, append: async () => oid('false') })
  await assert.rejects(auth.admit(x.admit), /held/)
  assert.equal(db.log.writes, 0)
})

for (const kind of ['admit', 'consume', 'record']) {
  test('withdrawal at the durable ' + kind + ' decision refuses a positive return', async () => {
    const db = database()
    db.adjust = () => db.log.body.events.at(-1)?.kind === kind ? { clear: false } : {}
    const x = operator(db)
    if (kind === 'admit') await assert.rejects(x.start(), /held/)
    else {
      await x.start()
      assert.equal((await x.run()).state, 'held')
      assert.equal(db.delivered.length, kind === 'consume' ? 0 : 1)
      assert.equal(db.observations.length, 0)
    }
    assert.equal(db.log.body.events.at(-1).kind, kind)
  })
}

test('hold on a receipt independently disavowed despite plausible wire flags', async () => {
  const db = database(), x = operator(db)
  db.adjust = req => req.action === 'record' ? { authenticated: false } : {}
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.ledger.body.history.at(-1).stage, 'intent')
  assert.equal(db.log.body.events.some(e => e.kind === 'record'), false)
})

test('interrupted branch write leaves durable pending with no successor claim', async () => {
  const db = database()
  db.before = 'branch'
  const first = operator(db)
  await first.start()
  assert.equal((await first.run()).state, 'held')
  const restarted = operator(db, { key: 2, predecessor: first.owner })
  await assert.rejects(restarted.start(), /held/)
  assert.equal(db.log.body.events.at(-1).kind, 'reserve')
  assert.equal(db.ledger.writes, 0)
})

test('paused read is available only for confirming a clean stop', async () => {
  const db = database(), x = operator(db)
  await x.start()
  const original = x.host.authorize
  x.host.authorize = async q => {
    db.flags = { paused: true }
    return { ...await original(q), paused: true }
  }
  assert.deepEqual(await x.run(), { state: 'paused', completed: 0 })
  assert.equal(db.ledger.writes, 0)
})

test('cross-host competing journal CAS has a single confirmed winner', async () => {
  const db = database()
  const old = db.graphql
  let release
  const both = new Promise(resolve => { release = resolve })
  let arrivals = 0
  db.graphql = async (doc, vars) => {
    if (doc.startsWith('mutation ')) {
      if (++arrivals === 2) release()
      await both
    }
    return old(doc, vars)
  }
  // Two independent guards force the branch CAS itself to break the tie.
  db.exclusive = fn => fn()
  const actors = [operator(db), operator(db, { key: 2 })]
  const results = await Promise.allSettled(actors.map(x => x.start()))
  assert.equal(arrivals, 2)
  assert.equal(results.filter(r => r.value === true).length, 1)
  assert.equal(db.log.writes, 1)
})

test('an active operation cannot pass to a newly admitted successor', async () => {
  const db = database(), first = operator(db)
  db.noEvidence = true
  await first.start()
  await first.run()
  const next = operator(db, { key: 2, predecessor: first.owner })
  await assert.rejects(next.start(), /held/)
  assert.equal(db.ledger.body.history.at(-1).stage, 'intent')
})

test('exact keys and frozen surface', async () => {
  const db = database(), x = operator(db)
  assert.ok(Object.isFrozen(x.auth))
  assert.deepEqual(Object.keys(x.auth), ['admit', 'attach', 'snapshot', 'verify', 'compareAndSet',
    'consume', 'record', 'reconcile', 'reconcileNative'])
  await assert.rejects(x.auth.admit({ ...x.admit, extra: true }), /held/)
  assert.equal(db.queries, 0)
})

test('a session switched at readback cannot take custody', async () => {
  const db = database(), x = operator(db, { cold: true })
  await x.start()
  x.session = x.binding.session
  await x.attach()
  db.adjust = r => r.action === 'finalize' && r.payload.kind === 'consume'
    ? { session: pin('replacement') } : {}
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.log.body.events.at(-1).kind, 'consume')
  assert.equal(db.delivered.length, 0)
})

test('paused during an intent cannot authorize delivery', async () => {
  const db = database(), x = operator(db)
  db.adjust = r => r.action === 'consume' ? { paused: true } : {}
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.delivered.length, 0)
})

test('a different challenge after consumption prevents positive confirmation', async () => {
  const db = database(), x = operator(db)
  db.adjust = r => r.action === 'finalize' && r.payload.kind === 'consume'
    ? { challenge: pin('different') } : {}
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.delivered.length, 0)
})

test('in-memory journal port requires exact heads and returns confirmed events', async () => {
  const db = database(), x = operator(db)
  const { journalRefId: ignored, ...cfg } = x.config
  let state = { head: db.log.head, events: [] }
  const auth = createAuthority({ ...cfg, load: async () => state,
    append: async ({ expectedHead, event }) => {
      assert.equal(state.head, expectedHead)
      state = { head: oid('accepted'), events: [...state.events, event] }
      return state.head
    } })
  assert.equal(await auth.admit(x.admit), true)
  assert.deepEqual(state.events[0].data, x.admit)
  assert.equal(db.log.writes, 0)
})

test('shared authority supports queued independent lanes on both profiles', async () => {
  const db = database([a, ready(2, go, 'green')])
  const p = operator(db), q = operator(db, { key: 2, profile: go, lane: 'green' })
  await p.start()
  await q.start()
  assert.equal((await p.run()).completed, 1)
  assert.equal((await q.run()).completed, 1)
  assert.deepEqual(db.delivered.map(d => d.entry.profile), [claude, go])
})

// Model only the consumer seam. The observation remains bound to its
// original head. Read the current authenticated head once before advancing.
async function advanceOnce(x, current, stage, receipt) {
  const view = await x.ledger.read()
  assert.equal(view.state, 'ok')
  assert.deepEqual(view.entries.find(e => e.operation === current.operation), current)
  x.challenge = pin([stage, view.head, current.operation])
  const next = { ...current, stage, owner: x.owner, receipt: receipt ??
    pin(['delivery/v1', 'reservation', stage, x.challenge, current, x.binding, view.head]) }
  const reply = await x.ledger.advance(view.head, next)
  assert.equal(reply.state, 'committed')
  return reply
}

async function intentFor(x, row) {
  await x.start()
  const claim = await advanceOnce(x, row, 'claimed')
  const intent = await advanceOnce(x, claim.entry, 'intent')
  x.challenge = pin(['delivery', intent.head])
  return { entry: intent.entry, head: intent.head,
    binding: pin(['delivery/v1', 'handoff', x.binding, intent.head, claim.entry, intent.entry, x.challenge]),
    session: x.session }
}

function queryFor(effect, current, stage) {
  return { stage, entry: current.entry, head: current.head,
    binding: effect.binding, previous: current.entry.receipt }
}

for (const profile of [claude, go]) {
  test(profile + ' cold observations cannot switch before claim', async () => {
    const db = database([ready(1, profile)])
    const x = operator(db, { cold: true, profile })
    await x.start()
    x.session = pin('first observation')
    await x.ledger.read()
    x.session = x.binding.session
    assert.equal((await x.run()).state, 'held')
    assert.equal(db.delivered.length, 0)
  })

  test(profile + ' unresolved native session excludes another lane', async () => {
    const first = ready(1, profile), second = ready(2, profile, 'green')
    const db = database([first, second]), x = operator(db, { profile })
    const effect = await intentFor(x, first)
    await x.host.deliver(effect)
    const other = operator(db, { profile, lane: 'green', key: 2, session: x.session })
    await assert.rejects(other.start(), /held/)
    assert.equal(db.delivered.length, 1)
  })

  for (const stage of ['pickup', 'complete']) {
    test(profile + ' original ' + stage + ' query survives unrelated commits', async () => {
      const row = ready(1, profile)
      const other = ready(2, profile === go ? claude : go, 'green')
      const db = database([row, other])
      const x = operator(db, { profile })
      const y = operator(db, { profile: other.profile, key: 2, lane: 'green' })
      const effect = await intentFor(x, row)
      await x.host.deliver(effect)
      let current = effect
      for (const which of ['pickup', 'complete']) {
        const query = queryFor(effect, current, which)
        if (which === stage) {
          await y.start()
          assert.equal((await y.run()).completed, 1)
          assert.notEqual(db.ledger.head, query.head)
        }
        const originalHead = query.head
        const proof = await x.host.observe(query)
        const latest = db.ledger.head
        current = await advanceOnce(x, current.entry, which, proof.receipt)
        assert.equal(db.log.body.events.at(-2).head, latest)
        assert.equal(db.log.body.events.at(-3).data.query.head, originalHead)
      }
      assert.equal(db.delivered.length, 2)
      const recovered = operator(db, { profile })
      assert.equal((await recovered.auth.reconcile(row.operation)).entry.stage, 'complete')
      assert.equal((await recovered.auth.reconcile(other.operation)).entry.stage, 'complete')
    })
  }
}

for (const profile of [claude, go]) {
  test(profile + ' authenticated cold attachment survives substitution and restart', async () => {
    const db = database([ready(1, profile)])
    const x = operator(db, { cold: true, profile })
    await x.start()
    x.session = x.binding.session
    assert.equal(await x.attach(), true)
    assert.equal(db.log.body.events.at(-1).session, x.session)
    x.session = pin('other session')
    assert.equal((await x.run()).state, 'held')
    const restarted = operator(db, { cold: true, profile })
    await assert.rejects(restarted.start(), /held/)
    assert.equal(db.delivered.length, 0)
  })

  test(profile + ' simultaneous cold attaches cannot share a session', async () => {
    const db = database([])
    const x = operator(db, { cold: true, profile })
    const y = operator(db, { cold: true, profile, lane: 'green', key: 2 })
    await x.start()
    await y.start()
    x.session = y.session = pin('shared target')
    const results = await Promise.allSettled([x.attach(), y.attach()])
    assert.equal(results.filter(r => r.value === true).length, 1)
    assert.equal(db.log.body.events.filter(e => e.kind === 'attach').length, 1)
  })
}

test('replay rejects two original admissions with the same session', async () => {
  const db = database([])
  const x = operator(db), y = operator(db, { key: 2, lane: 'green' })
  await x.start()
  await y.start()
  const second = db.log.body.events[1]
  second.session = second.data.binding.session = x.session
  const z = operator(db, { key: 3, lane: 'red' })
  await assert.rejects(z.start(), /held/)
})

test('warm attach matches the existing reservation once', async () => {
  const db = database()
  const x = operator(db)
  await x.start()
  assert.equal(await x.attach(), true)
  await assert.rejects(x.attach(), /held/)
  assert.equal(db.log.body.events.length, 2)
})

test('unrelated work cannot move the head before delivery', async () => {
  const db = database([a, ready(2, go, 'green')])
  const x = operator(db), y = operator(db, { key: 2, profile: go, lane: 'green' })
  const effect = await intentFor(x, a)
  await y.start()
  assert.equal((await y.run()).completed, 1)
  await assert.rejects(x.auth.consume(effect), /held/)
  assert.equal(db.delivered.length, 1)
})

for (const what of ['affected lane', 'changed cost', 'history rewrite', 'prior head', 'receipt collision']) {
  test('observation refuses ' + what, async () => {
    const db = database([a, ready(2, go, 'green')])
    const x = operator(db), y = operator(db, { key: 2, profile: go, lane: 'green' })
    const effect = await intentFor(x, a)
    await x.host.deliver(effect)
    const q = queryFor(effect, effect, 'pickup')
    await y.start()
    assert.equal((await y.run()).completed, 1)
    if (what === 'changed cost') db.flags = { cost: 2 }
    if (what === 'affected lane') {
      db.ledger.body.history.push(ready(3))
      db.ledger.body.revision++
      db.ledger.head = oid('affected')
    }
    if (what === 'history rewrite') db.ledger.body.history[0].revision++
    if (what === 'prior head') q.head = oid(refId)
    if (what === 'receipt collision') db.mutate = pair => {
      pair.proof.receipt = db.ledger.body.history.at(-1).receipt
      return pair
    }
    await assert.rejects(x.host.observe(q), /held/)
    assert.equal(db.delivered.length, 2)
    assert.equal(db.log.body.events.filter(e => e.owner === x.owner && e.kind === 'record').length, 0)
  })
}

test('a later unrelated commit after proof storage still needs fresh expected head', async () => {
  const db = database([a, ready(2, go, 'green')])
  const x = operator(db), y = operator(db, { key: 2, profile: go, lane: 'green' })
  const effect = await intentFor(x, a)
  await x.host.deliver(effect)
  const proof = await x.host.observe(queryFor(effect, effect, 'pickup'))
  await y.start()
  assert.equal((await y.run()).completed, 1)
  const latest = db.ledger.head
  await advanceOnce(x, effect.entry, 'pickup', proof.receipt)
  assert.equal(db.log.body.events.at(-2).head, latest)
  assert.equal(db.delivered.length, 2)
})

for (const stage of ['before', 'after', 'stale', 'wrong']) {
  test('uncertain attach fences the original admission: ' + stage, async () => {
    const db = database()
    db[stage] = 'attach'
    const x = operator(db, { cold: true })
    await x.start()
    x.session = x.binding.session
    await assert.rejects(x.attach(), /held/)
    await assert.rejects(x.attach(), /held/)
    assert.equal((await x.run()).state, 'held')
    const restarted = operator(db, { cold: true })
    await assert.rejects(restarted.start(), /held/)
    assert.equal(db.log.body.events.filter(e => e.kind === 'attach').length,
      ['after', 'wrong'].includes(stage) ? 1 : 0)
    assert.equal(db.ledger.writes, 0)
  })
}

test('mixed profiles cannot alias another lane through a cold attach', async () => {
  const db = database()
  const x = operator(db)
  const effect = await intentFor(x, a)
  await x.host.deliver(effect)
  const y = operator(db, { profile: go, lane: 'green', key: 2, cold: true })
  await y.start()
  y.session = x.session
  await assert.rejects(y.attach(), /held/)
  assert.equal(db.delivered.length, 1)
})

test('replay rejects duplicate session ownership across different attachment types', async () => {
  const db = database([])
  const x = operator(db), y = operator(db, { key: 2, cold: true, lane: 'green' })
  await x.start()
  await y.start()
  y.session = y.binding.session
  await y.attach()
  const last = db.log.body.events.at(-1)
  last.session = last.data.session = x.session
  await assert.rejects(operator(db, { key: 3, lane: 'purple' }).start(), /held/)
})

for (const field of ['owner', 'approval', 'session', 'receipt']) {
  test('attach checks the original ' + field, async () => {
    const db = database()
    const x = operator(db, { cold: true })
    await x.start()
    x.session = x.binding.session
    const q = { owner: x.owner, approval: x.admit.approval, session: x.session,
      receipt: pin(['origin', 1]) }
    q[field] = field === 'receipt' ? x.session : pin('mismatched')
    await assert.rejects(x.auth.attach(q), /held/)
    assert.equal(db.log.writes, 1)
  })
}

test('attachment withdrawal after journal commit preserves the pin', async () => {
  const db = database()
  const x = operator(db, { cold: true })
  await x.start()
  x.session = x.binding.session
  db.adjust = r => r.action === 'finalize' ? { clear: false } : {}
  await assert.rejects(x.attach(), /held/)
  assert.equal(db.log.body.events.at(-1).session, x.session)
  assert.equal(db.ledger.writes, 0)
})

test('late receipt cannot be applied after same-lane refill', async () => {
  const db = database()
  const x = operator(db)
  const effect = await intentFor(x, a)
  await x.host.deliver(effect)
  const p = await x.host.observe(queryFor(effect, effect, 'pickup'))
  db.ledger.body.history.push(b)
  db.ledger.body.revision++
  db.ledger.head = oid('same lane')
  const view = await x.ledger.read()
  assert.equal(view.state, 'ok')
  const reply = await x.ledger.advance(view.head, { ...effect.entry, stage: 'pickup', receipt: p.receipt })
  assert.equal(reply.state, 'held')
  assert.equal(db.ledger.writes, 2)
  assert.equal(db.delivered.length, 1)
})

async function handoffCase(profile = claude, options = {}) {
  const db = database([ready(1, profile)])
  const first = operator(db, { profile, cold: options.cold, limit: 2 })
  if (options.budget) first.admit.binding.budget = first.binding.budget = options.budget
  await first.start()
  first.session = first.binding.session
  assert.equal(await first.attach(), true)
  assert.equal((await first.run()).completed, 1)
  const origin = db.log.body.events.find(e => e.kind === 'attach').data.receipt
  const next = operator(db, { profile, key: 2, limit: 2, session: first.session,
    predecessor: first.owner, origin, ...options.next })
  if (options.budget) next.admit.binding.budget = next.binding.budget = options.budget
  db.ledger.body.history.push(ready(2, profile))
  db.ledger.body.revision++
  db.ledger.head = oid('next ready')
  return { db, first, next, origin }
}

for (const profile of [claude, go]) {
  for (const cold of [true, false]) test('same native session and receipt, fresh owner ' + profile + ' cold=' + cold, async () => {
    const { db, first, next, origin } = await handoffCase(profile, { cold })
    const retained = structuredClone(db.log.body.events)
    assert.equal(await next.start(), true)
    assert.equal((await first.ledger.read()).state, 'held')
    assert.equal(await next.attach(), true)
    assert.equal(db.log.body.events.at(-1).data.receipt, origin)
    assert.equal((await next.run()).completed, 1)
    assert.deepEqual(db.log.body.events.slice(0, retained.length), retained)
    assert.deepEqual(db.delivered.map(q => q.session), [first.session, first.session])
    assert.deepEqual(db.delivered.map(q => q.entry.owner), [first.owner, next.owner])
    const old = operator(db, { profile })
    await assert.rejects(old.start(), /held/)
    assert.equal((await old.auth.reconcile(ready(1).operation)).entry.stage, 'complete')
  })
}

test('wrong original receipt leaves both generations fenced', async () => {
  const { db, first, next } = await handoffCase(claude, { next: { origin: pin('different startup') } })
  await next.start()
  await assert.rejects(next.attach(), /held/)
  assert.equal((await first.ledger.read()).state, 'held')
  assert.equal((await next.run()).state, 'held')
  assert.equal(db.delivered.length, 1)
})

test('handover cannot skip startup receipt confirmation', async () => {
  const { db, next } = await handoffCase()
  await next.start()
  assert.equal((await next.run()).state, 'held')
  assert.equal(db.ledger.writes, 4)
})

test('no attachment proof on original session means no handover', async () => {
  const db = database([])
  const x = operator(db)
  await x.start()
  const y = operator(db, { key: 2, session: x.session, predecessor: x.owner })
  await assert.rejects(y.start(), /held/)
})

for (const [field, value] of Object.entries({
  boot: pin('new boot'), config: pin('different'), queue: pin('new queue'),
  level: 'L3', role: 'builder', generation: 1, budget: 5, limit: 3, emptyLimit: 2
})) test('same-session handover refuses changed ' + field, async () => {
  const { next, db } = await handoffCase()
  next.binding[field] = next.admit.binding[field] = value
  const n = db.log.writes
  await assert.rejects(next.start(), /held/)
  assert.equal(db.log.writes, n)
})

for (const [name, next] of Object.entries({
  'unconfirmed predecessor': { predecessor: null }, 'other owner': { predecessor: pin('other') },
  'other lane': { lane: 'green' }, 'other profile': { profile: go }
})) test('handover refuses ' + name, async () => {
  const x = await handoffCase(claude, { next })
  await assert.rejects(x.next.start(), /held/)
})

test('same-session successor rejects changed task scope', async () => {
  const { db, next } = await handoffCase()
  db.ledger.body.history.at(-1).scope = pin('other permission')
  await assert.rejects(next.start(), /held/)
})

test('original spend cannot be reset when the same session is retained', async () => {
  const { db, next } = await handoffCase(go, { budget: 1 })
  await next.start()
  await next.attach()
  assert.equal((await next.run()).state, 'held')
  assert.equal(db.ledger.writes, 4)
})

test('earlier work counts across multiple independent generations', async () => {
  const { db, first, next, origin } = await handoffCase()
  await next.start()
  await next.attach()
  assert.equal((await next.run()).completed, 1)
  db.ledger.body.history.push(ready(3))
  db.ledger.body.revision++
  db.ledger.head = oid('third')
  const last = operator(db, { key: 3, session: first.session, limit: 2, origin, predecessor: next.owner })
  await last.start()
  await last.attach()
  assert.equal((await last.run()).state, 'held')
  assert.equal(db.delivered.length, 2)
  assert.equal((await next.ledger.read()).state, 'held')
})

test('a same-session handoff cannot adopt an outstanding intent', async () => {
  const db = database()
  const x = operator(db)
  await x.start()
  await x.attach()
  db.noEvidence = true
  await x.run()
  const y = operator(db, { key: 2, session: x.session, predecessor: x.owner, origin: pin(['origin', 1]) })
  await assert.rejects(y.start(), /held/)
  assert.equal(db.delivered.length, 1)
})

test('withdrawn predecessor proof at finalization preserves the reservation', async () => {
  const { db, first, next } = await handoffCase()
  db.adjust = r => r.action === 'finalize' ? { predecessor: null } : {}
  await assert.rejects(next.start(), /held/)
  assert.equal(db.log.body.events.at(-1).owner, next.owner)
  assert.equal((await first.ledger.read()).state, 'held')
  assert.equal(db.delivered.length, 1)
})

test('ambiguous attachment does not admit a third owner or restore the original', async () => {
  const { db, first, next, origin } = await handoffCase()
  await next.start()
  db.before = 'attach'
  await assert.rejects(next.attach(), /held/)
  const third = operator(db, { key: 3, session: first.session, limit: 2, origin, predecessor: next.owner })
  await assert.rejects(third.start(), /held/)
  assert.equal((await first.ledger.read()).state, 'held')
})

test('another native session cannot inherit the original startup receipt', async () => {
  const { db, first, origin } = await handoffCase()
  const other = operator(db, { key: 3, limit: 2, predecessor: first.owner, origin })
  await other.start()
  await assert.rejects(other.attach(), /held/)
  assert.equal(db.delivered.length, 1)
})

for (const profile of [claude, go]) {
  test(profile + ' distinct warm successor must confirm attachment', async () => {
    const { db, first } = await handoffCase(profile)
    const y = operator(db, { key: 2, profile, limit: 2, predecessor: first.owner })
    await y.start()
    assert.equal((await y.run()).state, 'held')
    assert.equal(db.ledger.writes, 4)
    assert.equal(db.delivered.length, 1)
  })
  for (const cold of [true, false]) {
    for (const step of ['admit-final', 'attach', 'attach-final']) {
      test(profile + ' predecessor withdrawal ' + step + ' cold=' + cold, async () => {
        const { db, first } = await handoffCase(profile)
        const y = operator(db, { key: 2, profile, limit: 2, cold, predecessor: first.owner })
        db.adjust = r => (r.action === 'finalize' ? r.payload.kind + '-final' : r.action) === step
          ? { predecessor: null } : {}
        if (step === 'admit-final') await assert.rejects(y.start(), /held/)
        else {
          await y.start()
          y.session = y.binding.session
          await assert.rejects(y.attach(), /held/)
        }
        assert.equal(db.ledger.writes, 4)
        assert.equal((await first.ledger.read()).state, 'held')
      })
    }
  }
  for (const limit of [1, 2]) {
    test(profile + ' historical allowance survives interrupted generation, limit=' + limit, async () => {
      const db = database([ready(1, profile)])
      const first = operator(db, { profile, limit })
      db.flags = { cost: limit === 1 ? 1 : 4 }
      await first.start()
      await first.attach()
      assert.equal((await first.run()).completed, 1)
      const mid = operator(db, { key: 2, profile, limit, cold: true, predecessor: first.owner })
      await mid.start()
      db.flags = { cost: 1 }
      db.ledger.body.history.push(ready(2, profile))
      db.ledger.body.revision++
      db.ledger.head = oid('arrival after interruption')
      const last = operator(db, { key: 3, profile, limit, predecessor: mid.owner })
      await last.start()
      await last.attach()
      assert.equal((await last.run()).state, 'held')
      assert.equal(db.ledger.writes, 4)
      assert.equal(db.delivered.length, 1)
    })
  }
}

for (const [profile, channel, old, other] of [
  [claude, 'claude-stdio', 'claude-channel', 'opencode-stdio'],
  [go, 'opencode-stdio', 'opencode-session', 'claude-stdio']
]) {
  const make = () => database([ready(1, profile)])
  test(channel + ' explicitly admitted and observed', async () => {
    const db = make(), x = operator(db, { profile, channel })
    assert.equal(await x.start(), true)
    assert.equal(await x.attach(), true)
    assert.equal((await x.run()).completed, 1)
    assert.equal(db.log.body.events[0].data.channel, channel)
    assert.equal(db.delivered.length, 1)
  })
  for (const [policy, actual] of [[null, channel], [channel, old], [other, other], [channel, other], ['stdio','stdio']]) {
    test(channel + ' refuses ' + actual + ' under ' + policy, async () => {
      const db = make(), x = operator(db, { profile, channel: policy })
      x.admit.channel = actual
      assert.notEqual(await x.start().catch(() => false), true)
      assert.equal(db.log.writes, 0)
    })
  }
  test(channel + ' unconfirmed attachment', async () => {
    const db = make(), x = operator(db, { profile, channel })
    assert.equal(await x.start(), true)
    await x.run()
    assert.equal(db.ledger.writes, 0)
    assert.equal(db.delivered.length, 0)
  })
  test(channel + ' effect requires continuing independent channel', async () => {
    const db = make(), x = operator(db, { profile, channel })
    assert.equal(await x.start(), true)
    assert.equal(await x.attach(), true)
    db.adjust = q => q.action === 'consume' ? { channel: old } : {}
    assert.equal((await x.run()).state, 'held')
    assert.equal(db.delivered.length, 0)
  })
  test(channel + ' cannot inherit an old transport session', async () => {
    const db = make(), x = operator(db, { profile })
    assert.equal(await x.start(), true)
    assert.equal(await x.attach(), true)
    const y = operator(db, { profile, channel, key: 2, predecessor: x.owner, session: x.session })
    const writes = db.log.writes
    assert.notEqual(await y.start().catch(() => false), true)
    assert.equal(db.log.writes, writes)
  })
}

for (const [profile,channel] of [[claude,'claude-stdio'],[go,'opencode-stdio']]) {
  test(channel + ' protected journal correlation comes only from the actual owner', async () => {
    const db = database([ready(1,profile)]), x = operator(db,{profile,channel})
    await x.start()
    await x.attach()
    assert.equal((await x.run()).completed,1)
    const operation = db.delivered[0].entry.operation
    const log = db.log.body.events
    const record = log.find(e=>e.kind==='record' && e.data.query.stage==='complete')
    const {query,proof} = record.data
    const expected = pin(['native-evidence/v1',profile,'blue',x.owner,x.session,x.admit.approval,
      operation,'complete',query.head,query.binding,query.previous,proof.receipt,proof.result])
    const baseline = [db.log.writes,db.ledger.writes]
    const v = await x.auth.reconcileNative(operation)
    assert.equal(v.state,'ok')
    assert.equal(v.correlation,expected)
    assert.ok(Object.isFrozen(v))
    assert.deepEqual(Object.keys(await x.auth.reconcile(operation)),['state','entry','head'])
    const other = operator(db,{profile,channel,key:2})
    assert.equal((await other.auth.reconcileNative(operation)).state,'held')
    assert.equal((await x.auth.reconcileNative({operation,proof})).state,'held')
    assert.deepEqual([db.log.writes,db.ledger.writes],baseline)
  })
  for (const bad of ['withdraw','changed','replaced','pending']) {
    test(channel + ' refuses native readback ' + bad, async () => {
      const db = database([ready(1,profile)]), x = operator(db,{profile,channel})
      await x.start()
      await x.attach()
      assert.equal((await x.run()).completed,1)
      const op = db.delivered[0].entry.operation
      if (bad==='withdraw') db.flags={clear:false}
      if (bad==='changed') db.log.body.events.at(-3).data.proof.result=pin('changed')
      if (bad==='pending') db.log.body.events.pop()
      if (bad==='replaced') {
        const y = operator(db,{profile,channel,key:2,predecessor:x.owner})
        await y.start()
        await y.attach()
      }
      const baseline = [db.log.writes,db.ledger.writes]
      assert.equal((await x.auth.reconcileNative(op)).state,'held')
      assert.deepEqual([db.log.writes,db.ledger.writes],baseline)
    })
  }
}
