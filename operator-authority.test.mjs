import { createOperatorAuthority } from './operator-authority.mjs'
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
function row(i, profile = claude) {
  const entry = ready(i, profile)
  const repository = 123, issue = i, revision = oid('revision' + i), capability = 'review'
  const text = JSON.stringify({ version: 1, capability, repository, issue, revision, scope: entry.scope })
  const content = text
  entry.task = createHash('sha256').update(content).digest('hex')
  return { entry, repository, issue, revision, capability }
}

function database(assignments = [row(1)]) {
  const rows = assignments.map(r => structuredClone(r.entry))
  const branch = (id, body) => ({ id, body, head: oid(id), writes: 0 })
  const db = {
    charges: [], signals: [],
    requests: { limit: 400, writes: 60, points: 600, floor: 100,
      reserve: async ticket => { db.charges.push(ticket); return !db.deny } },
    ledger: branch(refId, { version: 1, revision: 1, history: rows }),
    log: branch(journalRefId, { version: 1, events: [] }),
    tasks: { version: 1, assignments }, tail: Promise.resolve(), delivered: [], observations: [], queries: 0,
    exclusive: async fn => {
      const current = db.tail.then(fn)
      db.tail = current.catch(() => {})
      return current
    },
    graphql: async (doc, vars) => {
      db.queries++
      const repo = { id: repositoryId, isPrivate: !db.public }
      if (doc.startsWith('query AuthorityView(')) {
        const ref = r => ({ id: r.id, prefix: 'refs/heads/', repository: repo, target: { oid: r.head } })
        const data = { ledger: ref(db.ledger), journal: ref(db.log),
          rateLimit: { remaining: db.remaining ?? 4500 - db.queries, cost: 1, resetAt: '2027-01-01T10:00:00Z' } }
        assert.equal(vars.ledger, refId)
        assert.equal(vars.journal, journalRefId)
        if (vars.repo) {
          assert.equal(vars.repo, repositoryId)
          data.repo = { ...repo }
          for (const [k, body, path, r] of [
            ['work', db.ledger.body, 'ledger.json', db.ledger],
            ['tasks', db.tasks, 'assignments.json', db.ledger],
            ['log', db.log.body, 'authority.json', db.log]
          ]) if (vars[k]) {
            assert.equal(vars[k], r.head + ':' + path)
            data.repo[k] = { isBinary: false, isTruncated: !!db.cut, text: JSON.stringify(body) + (db.extra ?? '') }
          }
        }
        if (db.interference && vars.repo) data.journal.target.oid = oid('unexpected')
        return { data }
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


function operator(db, options = {}) {
  const { profile = claude, key = 1, cold = false } = options
  const owner = pin('incarnation' + key), approval = pin('approval' + key)
  const session = pin('session' + (options.origin ?? key)), receipt = pin('receipt' + (options.origin ?? key))
  const binding = {
    profile, role: 'review', level: 'L1', lane: 'blue', queue: options.queue ?? pin('queue'), owner,
    policy: pin('policy'), session, config: pin('config'), boot: pin('boot'),
    generation: key, limit: 2, emptyLimit: 1, budget: options.budget ?? 4
  }
  const { owner: unused, session: target, ...base } = binding
  const standing = { ...base, issued: 10, expires: 100, capability: 'review', scope: pin('scope'),
    repository: 123, capacity: 2, cost: 2, ...options.rules }
  const policy = { refId, journalRefId, repositoryId, approval, standing }
  const admission = { approval, channel: standing.channel ?? (profile === claude ? 'claude-channel' : 'opencode-session'),
    owner, binding: { ...binding, session: cold ? null : session } }
  const state = { session: admission.binding.session, now: 50, observation: null }
  const io = { owner, exclusive: db.exclusive, graphql: db.graphql,
    requests: db.requests, ready: async signal => { db.signals.push(signal); return true },
    evidence: async req => ({
      owner, approval, standing: pin(policy), now: state.now, session: state.session,
      attachment: state.session ? receipt : null,
      authenticated: true, exclusive: true, legacyFenced: true, historyVerified: true,
      approved: true, reviewed: true, supported: true, included: true, fallback: false,
      quota: true, capacity: true, paused: false, clear: true, goActive: 0,
      predecessor: null, observation: state.observation,
      ...(standing.channel ? { channel: standing.channel } : {}), ...db.flags, ...db.adjust?.(req)
    }) }
  const op = createOperatorAuthority(policy, io)
  let auth, ledger
  async function start() {
    const config = await op.bind(admission)
    auth = createAuthority(config)
    assert.equal(await auth.admit(admission), true)
    ledger = createLedger({ refId, owner, snapshot: () => auth.snapshot(null),
      verify: auth.verify, compareAndSet: auth.compareAndSet })
    assert.equal((await ledger.read()).state, 'ok')
    state.session = session
    assert.equal(await auth.attach({ owner, approval, session, receipt }), true)
  }
  const host = {
    binding: () => binding,
    async authorize(q) {
      if (db.inject === q.step) {
        db.inject = null
        const fresh = row(9, profile)
        db.tasks.assignments.push(fresh)
        db.ledger.body.history.push(fresh.entry)
        db.ledger.body.revision++
        db.ledger.head = oid('added')
      }
      const { cost, ...flags } = await op.authorize(q)
      return { ...flags, challenge: q.challenge, cost }
    },
    async deliver(q) {
      state.last = q
      assert.equal(await auth.consume(q), true)
      const task = await op.resolve(db.replace ? db.replace(q) : q)
      db.delivered.push(task)
      if (db.lost) throw Error('uncertain')
      return { state: 'queued', binding: q.binding }
    },
    async observe(query) {
      const proof = { stage: query.stage, binding: query.binding, previous: query.previous,
        authenticated: true, durable: true, independent: true, receipt: pin(['receipt', query]),
        result: query.stage === 'complete' ? pin(['result', query]) : null }
      state.observation = pin({ query, proof })
      assert.equal(await auth.record({ query, proof }), true)
      db.observations.push(proof)
      return proof
    },
    async wait(q) {
      db.waitCalls ??= []
      db.waitCalls.push(db.queries)
      if (db.add) {
        db.tasks.assignments.push(db.add)
        db.ledger.body.history.push(db.add.entry)
        db.ledger.head = oid('refill')
        db.ledger.body.revision++
        db.add = null
      }
      return { state: 'awake', ...q }
    }
  }
  return { op, policy, io, admission, state, host, start, run: () => runLoop(ledger, host) }
}

for (const profile of [claude, go]) {
  for (const cold of [true, false]) test('integrated standing approval ' + profile + ' cold=' + cold, async () => {
    const db = database([row(1, profile), row(2, profile)])
    const x = operator(db, { profile, cold })
    await x.start()
    assert.deepEqual(await x.run(), { state: 'bounded', completed: 2 })
    assert.equal(db.delivered.length, 2)
    assert.equal(db.observations.length, 4)
    for (const [i, task] of db.delivered.entries()) {
      assert.equal(task.approved, true)
      assert.equal(task.digest, db.tasks.assignments[i].entry.task)
      assert.equal(task.task, task.digest)
      assert.equal(createHash('sha256').update(task.content).digest('hex'), task.digest)
      assert.equal(task.session, x.state.session)
      assert.ok(Object.isFrozen(task))
    }
    const records = db.log.body.events.filter(e => e.kind === 'record')
    assert.deepEqual(records.map(e => e.data.proof), db.observations)
    assert.equal(db.ledger.writes, 8)
    const operation = db.delivered[0].operation
    const receipt = await operator(db, { profile }).op.reconcile(operation)
    assert.equal(receipt.entry.stage, 'complete')
    assert.equal(db.ledger.writes, 8)
    await assert.rejects(x.op.resolve(x.state.last), /held/)
  })
}

test('two independent consumers compete through the same durable journal', async () => {
  const db = database()
  const actors = [operator(db), operator(db, { key: 2 })]
  const starts = await Promise.allSettled(actors.map(x => x.start()))
  assert.equal(starts.filter(x => x.status === 'fulfilled').length, 1)
  const winner = actors[starts.findIndex(x => x.status === 'fulfilled')]
  assert.deepEqual(await winner.run(), { state: 'idle', completed: 1 })
  assert.equal(db.delivered.length, 1)
  assert.equal(db.log.body.events.filter(e => e.kind === 'admit').length, 1)
})

test('verified idle can admit a new ready row after an empty observation', async () => {
  const db = database([])
  db.add = row(9)
  const x = operator(db)
  await x.start()
  assert.deepEqual(await x.run(), { state: 'idle', completed: 1 })
  assert.equal(db.delivered[0].task, row(9).entry.task)
})

test('remaining budget cannot be reset by a fresh owner', async () => {
  const db = database([row(1), row(2)])
  const x = operator(db, { budget: 2 })
  await x.start()
  assert.deepEqual(await x.run(), { state: 'bounded', completed: 1 })
  db.flags = { predecessor: x.io.owner }
  const fresh = operator(db, { key: 2, budget: 2 })
  await fresh.start()
  assert.equal((await fresh.run()).state, 'held')
  assert.equal(db.delivered.length, 1)
  assert.equal(db.ledger.writes, 4)
})

for (const mode of ['after', 'before', 'stale', 'wrong']) {
  for (const kind of ['reserve', 'branch', 'commit', 'consume', 'record']) {
    test(mode + ' interrupted ' + kind + ' preserves original evidence', async () => {
      const db = database()
      db[mode] = kind
      const x = operator(db)
      await x.start()
      assert.equal((await x.run()).state, 'held')
      assert.equal(db.delivered.length, kind === 'record' ? 1 : 0)
      const before = structuredClone([db.ledger, db.log])
      const fresh = operator(db, { key: 2 })
      const report = await fresh.op.reconcile(db.tasks.assignments[0].entry.operation)
      assert.equal(report.state, 'ok')
      assert.deepEqual(report.entry, db.ledger.body.history.at(-1))
      assert.deepEqual([db.ledger, db.log], before)
      await assert.rejects(fresh.start(), /held/)
      assert.deepEqual([db.ledger, db.log], before)
    })
  }
}

test('lost native acknowledgement never becomes pickup or replay', async () => {
  const db = database()
  const x = operator(db)
  db.lost = true
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.delivered.length, 1)
  assert.equal(db.log.body.events.at(-1).kind, 'consume')
  assert.equal((await x.op.reconcile(db.delivered[0].operation)).entry.stage, 'intent')
  await assert.rejects(x.op.resolve(x.state.last), /held/)
  assert.equal(db.ledger.writes, 2)
  await assert.rejects(operator(db, { key: 2 }).start(), /held/)
})

for (const key of ['authenticated', 'exclusive', 'legacyFenced', 'historyVerified',
  'approved', 'reviewed', 'supported', 'included', 'fallback', 'quota',
  'capacity', 'paused', 'clear', 'goActive', 'standing', 'approval', 'owner']) {
  test('missing or contradictory independent evidence: ' + key, async () => {
    const db = database()
    db.flags = { [key]: key === 'goActive' ? 4 : ['fallback', 'paused'].includes(key) }
    await assert.rejects(operator(db).start(), /held/)
    assert.equal(db.log.writes, 0)
  })
}

for (const [label, patch] of Object.entries({
  profile: { profile: 'Claude-Enterprise' }, level: { level: 'L0' }, role: { role: 'reviewer' },
  lane: { lane: 'b' }, repository: { repository: 321 }, scope: { scope: pin('unapproved') },
  capability: { capability: 'publish' }, budget: { budget: 1 }, capacity: { capacity: 0 },
  cost: { cost: 0 }, issued: { issued: 51 }, expires: { expires: 50 }, unknown: { urgent: true }
})) test('standing constraints: ' + label, async () => {
  const db = database()
  await assert.rejects(operator(db, { rules: patch }).start(), /held/)
  assert.equal(db.log.writes, 0)
})

for (const [name, change] of Object.entries({
  duplicate: db => db.tasks.assignments.push(row(1)),
  missing: db => { db.tasks.assignments = [] },
  mixed: db => { db.tasks.assignments[0].entry.lane = 'other' },
  command: db => { db.tasks.assignments[0].text = 'arbitrary text' },
  capability: db => { db.tasks.assignments[0].capability = 'write' },
  substitution: db => { db.tasks.assignments[0].revision = oid('changed') },
  private: db => { db.public = true },
  truncated: db => { db.cut = true },
  ambiguous: db => { db.extra = ' ' }
})) test('register refusal: ' + name, async () => {
  const db = database()
  change(db)
  await assert.rejects(operator(db).start(), /held/)
  assert.equal(db.log.writes, 0)
})

for (const step of ['reserved', 'commit', 'consume', 'resolve', 'record']) {
  test('withdrawal at ' + step, async () => {
    const db = database()
    db.adjust = r => r.action === step ? { approved: false } : {}
    const x = operator(db)
    await x.start()
    assert.equal((await x.run()).state, 'held')
    assert.equal(db.delivered.length, step === 'record' ? 1 : 0)
    assert.equal(db.observations.length, 0)
  })
}

test('only independent native observations authorize reporting', async () => {
  const db = database()
  db.adjust = r => r.action === 'record' ? { observation: pin('unrelated') } : {}
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.log.body.events.at(-1).kind, 'consume')
})

test('substituted native target cannot consume a resolution', async () => {
  const db = database()
  db.replace = q => ({ ...q, session: pin('other') })
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.delivered.length, 0)
})

test('go holds when three other reservations already exist', async () => {
  const db = database([row(1, go)])
  db.flags = { goActive: 3 }
  await assert.rejects(operator(db, { profile: go }).start(), /held/)
  assert.equal(db.log.writes, 0)
})

test('expiry and time reversal are terminal', async () => {
  for (const now of [100, 49]) {
    const db = database(), x = operator(db)
    await x.start()
    x.state.now = now
    assert.equal((await x.run()).state, 'held')
    assert.equal(db.ledger.writes, 0)
  }
})

test('pre-approval rejection does not query any client', async () => {
  const db = database(), x = operator(db)
  db.flags = { approved: false }
  await assert.rejects(x.start(), /held/)
  assert.equal(db.queries, 0)
})

test('both profiles send identical pinned data bytes with no transport envelope', async () => {
  const values = []
  for (const profile of [claude, go]) {
    const db = database([row(8, profile)])
    const x = operator(db, { profile })
    await x.start()
    assert.equal((await x.run()).completed, 1)
    values.push(db.delivered[0].content)
  }
  const exact = JSON.stringify({ version: 1, capability: 'review', repository: 123,
    issue: 8, revision: oid('revision8'), scope: pin('scope') })
  assert.deepEqual(values, [exact, exact])
})

test('attachment evidence cannot switch at the final write check', async () => {
  let commits = 0
  const db = database(), x = operator(db)
  db.adjust = r => r.action === 'commit' && ++commits === 2 ? { attachment: pin('replacement') } : {}
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.log.body.events.some(e => e.kind === 'reserve'), false)
})

test('a stale authorization challenge cannot be reused for a different action', async () => {
  const db = database(), x = operator(db)
  await x.start()
  const b = { ...x.admission.binding }
  const query = { owner: b.owner, session: b.session, step: 'read', head: null,
    entry: null, challenge: pin(['delivery/v1', 'approval', b, 1, null, null, 'read', b.budget]) }
  const flags = await x.op.authorize(query)
  assert.equal(flags.authorized, true)
  assert.ok(!Object.hasOwn(flags, 'challenge'))
  await assert.rejects(x.op.authorize({ ...query, step: 'wait', head: db.ledger.head }), /held/)
  assert.equal(db.ledger.writes, 0)
})

test('concurrent compare and set without a process-local shared guard still excludes a loser', async () => {
  const db = database()
  const client = db.graphql
  let release
  const both = new Promise(resolve => { release = resolve })
  let attempts = 0
  db.exclusive = run => run()
  db.graphql = async (doc, vars) => {
    if (doc.startsWith('mutation ') && attempts < 2) {
      if (++attempts === 2) release()
      await both
    }
    return client(doc, vars)
  }
  const workers = [operator(db), operator(db, { key: 2 })]
  const results = await Promise.allSettled(workers.map(x => x.start()))
  assert.equal(attempts, 2)
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1)
  assert.equal(db.log.body.events.filter(e => e.kind === 'admit').length, 1)
})

test('supplied client cannot receive a request without independent standing evidence', async () => {
  const db = database(), x = operator(db)
  const bad = createOperatorAuthority(x.policy, { ...x.io, evidence: undefined })
  await assert.rejects(bad.bind(x.admission), /held/)
  assert.equal(db.queries, 0)
})

test('reconciliation after replacement rejects an out-of-scope original', async () => {
  const db = database()
  const op = operator(db, { rules: { scope: pin('other') } })
  assert.deepEqual(await op.op.reconcile(row(1).entry.operation), { state: 'held' })
  assert.equal(db.ledger.writes, 0)
})

test('mutation of original register at a later revision blocks the next claim', async () => {
  const db = database(), x = operator(db)
  await x.start()
  db.tasks.assignments[0] = row(9)
  db.ledger.body.history[0] = row(9).entry
  db.ledger.body.revision++
  db.ledger.head = oid('substitution')
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.ledger.writes, 0)
})

test('declarative policy is detached and grants no custom execution property', async () => {
  const db = database(), x = operator(db)
  const bad = createOperatorAuthority({ ...x.policy, command: 'ignored' }, x.io)
  await assert.rejects(bad.bind(x.admission), /held/)
  assert.equal(db.queries, 0)
  assert.deepEqual(Object.keys(x.op), ['bind', 'authorize', 'resolve', 'reconcile'])
  assert.ok(Object.isFrozen(x.op))
})

for (const profile of [claude, go]) {
  for (const rotate of [true, false]) test('original 4 cannot be repriced to 2 ' + profile + ' rotate=' + rotate, async () => {
    const db = database([row(1, profile)])
    const x = operator(db, { profile, rules: { cost: 4 } })
    await x.start()
    assert.equal((await x.run()).completed, 1)
    const fresh = row(2, profile)
    if (rotate) fresh.entry.queue = pin('rotated')
    db.tasks.assignments.push(fresh)
    db.ledger.body.history.push(fresh.entry)
    db.ledger.head = oid('second')
    db.ledger.body.revision++
    db.flags = { predecessor: x.io.owner }
    const y = operator(db, { profile, key: 2, queue: fresh.entry.queue })
    await y.start()
    assert.equal((await y.run()).completed, 0)
    assert.equal(db.delivered.length, 1)
  })
  test('arrival before wait on ' + profile, async () => {
    const db = database([])
    const x = operator(db, { profile })
    await x.start()
    db.inject = 'wait'
    assert.equal((await x.run()).completed, 1)
    assert.equal(db.delivered.length, 1)
  })
}

for (const profile of [claude, go]) {
  test('arrival during extension triggers an original consumer refresh ' + profile, async () => {
    const db = database([])
    const x = operator(db, { profile })
    await x.start()
    db.inject = 'extend'
    x.host.extend = async q => ({ ...q, authenticated: true, approved: db.signals.length === 1 && q.completed === 0 })
    assert.deepEqual(await x.run(), { state: 'idle', completed: 1 })
    assert.equal(db.signals.length, 1)
    assert.equal(db.signals[0].step, 'extend')
    assert.equal(db.delivered.length, 1)
  })
  test('using the actual lower historical cost leaves the exact balance ' + profile, async () => {
    const db = database([row(1, profile)])
    const x = operator(db, { profile, rules: { cost: 1 } })
    await x.start()
    assert.equal((await x.run()).completed, 1)
    const fresh = row(2, profile)
    db.tasks.assignments.push(fresh)
    db.ledger.body.history.push(fresh.entry)
    db.ledger.head = oid('added')
    db.ledger.body.revision++
    db.flags = { predecessor: x.io.owner }
    const y = operator(db, { profile, key: 2, origin: 1, rules: { cost: 3 } })
    await y.start()
    assert.equal((await y.run()).completed, 1)
    assert.deepEqual(db.log.body.events.filter(e => e.kind === 'reserve' &&
      e.data.entry.stage === 'claimed').map(e => e.data.cost), [1, 3])
  })
  test('physical request measurements ' + profile, async t => {
    const db = database([row(1, profile), row(2, profile)])
    const x = operator(db, { profile })
    await x.start()
    const startup = db.queries, initialWrites = db.log.writes
    assert.deepEqual(await x.run(), { state: 'bounded', completed: 2 })
    const writes = db.log.writes + db.ledger.writes
    assert.equal(writes, 32)
    assert.equal(initialWrites, 2)
    assert.equal(db.charges.length, db.queries)
    assert.equal(db.charges.filter(t => t.write).length, writes)
    const idle = database([]), y = operator(idle, { profile })
    await y.start()
    const initial = idle.queries
    assert.deepEqual(await y.run(), { state: 'idle', completed: 0 })
    assert.equal(idle.log.writes, 2)
    assert.equal(idle.ledger.writes, 0)
    t.diagnostic(JSON.stringify({ profile, startup, total: db.queries, writes,
      idleRound: idle.queries - initial, firstWait: idle.waitCalls[0] - initial }))
    assert.ok(db.queries <= 200)
    assert.ok(idle.queries - initial <= 5)
    assert.deepEqual(idle.charges.filter(t => t.idleMs).map(t => t.idleMs), [250])
  })
}

test('idle intervals increase across bounded wait rounds', async () => {
  const db = database([])
  const x = operator(db)
  x.host.extend = async q => ({ ...q, authenticated: true, approved: q.round <= 5 })
  await x.start()
  assert.equal((await x.run()).state, 'idle')
  assert.deepEqual(db.charges.filter(t => t.idleMs).map(t => t.idleMs), [250, 500, 1000, 2000, 4000, 4000])
})

for (const kind of ['limit', 'writes', 'points']) {
  test('shared request limit survives replacement ' + kind, async () => {
    const db = database()
    db.requests[kind] = 1
    await assert.rejects(operator(db).start(), /held/)
    const before = db.queries
    await assert.rejects(operator(db, { key: 2 }).start(), /held/)
    if (kind === 'writes') assert.equal(db.log.writes, 1)
    else assert.equal(db.queries, before)
    assert.equal(db.ledger.writes, 0)
  })
}

test('independent host refusal spends no physical requests and never retries', async () => {
  const db = database()
  db.deny = true
  await assert.rejects(operator(db).start(), /held/)
  assert.equal(db.queries, 0)
  assert.equal(db.charges.length, 1)
})

test('verified quota floor holds all consumers', async () => {
  const db = database()
  db.remaining = 100
  await assert.rejects(operator(db).start(), /held/)
  await assert.rejects(operator(db, { key: 2 }).start(), /held/)
  assert.equal(db.queries, 1)
})

test('changed head during object loading is not a coherent snapshot', async () => {
  const db = database()
  db.interference = true
  await assert.rejects(operator(db).start(), /held/)
  assert.equal(db.queries, 2)
  assert.equal(db.log.writes, 0)
})

test('a settled claim without its original cost cannot be estimated', async () => {
  const db = database()
  const x = operator(db)
  await x.start()
  await x.run()
  const event = db.log.body.events.find(e => e.kind === 'reserve')
  delete event.data.cost
  const y = operator(db, { key: 2 })
  await assert.rejects(y.op.bind(y.admission), /held/)
})

test('authorization withdrawn during write pacing stops before transport', async () => {
  const db = database()
  const reserve = db.requests.reserve
  db.requests.reserve = async ticket => {
    if (ticket.write && db.log.writes === 2) db.flags = { approved: false }
    return reserve(ticket)
  }
  const x = operator(db)
  await x.start()
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.log.writes, 2)
  assert.equal(db.ledger.writes, 0)
  assert.equal(db.delivered.length, 0)
})

for (const step of ['wait', 'extend']) {
  test('withdrawn approval with arrival at ' + step + ' never signals', async () => {
    const db = database([])
    const x = operator(db)
    x.host.extend = async q => ({ ...q, authenticated: true, approved: true })
    await x.start()
    db.adjust = r => r.action === 'authorize' && r.payload.step === step ? { approved: false } : {}
    db.inject = step
    assert.equal((await x.run()).state, 'held')
    assert.equal(db.signals.length, 0)
    assert.equal(db.ledger.writes, 0)
    assert.equal(db.delivered.length, 0)
  })
}

test('absent extension acknowledgement holds without further effects', async () => {
  const db = database([])
  const x = operator(db)
  delete x.io.ready
  x.host.extend = async q => ({ ...q, authenticated: true, approved: q.completed === 0 })
  await x.start()
  db.inject = 'extend'
  assert.equal((await x.run()).state, 'held')
  assert.equal(db.ledger.writes, 0)
  assert.equal(db.delivered.length, 0)
})

for (const stage of ['admit', 'attach']) {
  test('withdrawn predecessor during successor ' + stage + ' pacing prevents commit', async () => {
    const db = database([])
    const reserve = db.requests.reserve
    db.requests.reserve = async ticket => {
      if (ticket.write && db.log.writes === (stage === 'admit' ? 2 : 3)) db.flags = { predecessor: null }
      return reserve(ticket)
    }
    const original = operator(db)
    await original.start()
    db.flags = { predecessor: original.io.owner }
    const replacement = operator(db, { key: 2 })
    await assert.rejects(replacement.start())
    assert.equal(db.log.writes, stage === 'admit' ? 2 : 3)
    assert.equal(db.ledger.writes, 0)
    assert.equal(db.delivered.length, 0)
  })
}

for (const profile of [claude, go]) {
  for (const healthy of [false, true]) {
    test('zero balance fences replacement ' + profile + ' prior healthy=' + healthy, async () => {
      const db = database([])
      if (healthy) {
        const original = operator(db, { profile })
        await original.start()
        db.flags = { predecessor: original.io.owner }
      }
      const calls = db.queries, writes = db.log.writes
      db.remaining = 0
      await assert.rejects(operator(db, { profile, key: 2 }).start(), /held/)
      assert.equal(db.queries, calls + 1)
      db.remaining = 4500
      await assert.rejects(operator(db, { profile, key: 3 }).start(), /held/)
      assert.equal(db.queries, calls + 1)
      assert.equal(db.log.writes, writes)
      assert.equal(db.ledger.writes, 0)
    })
  }
}

for (const [profile, channel, old, other] of [
  [claude, 'claude-stdio', 'claude-channel', 'opencode-stdio'],
  [go, 'opencode-stdio', 'opencode-session', 'claude-stdio']
]) {
  const make = () => database([row(1, profile), row(2, profile)])
  for (const cold of [true, false]) test('approved ' + channel + ' refill cold=' + cold, async () => {
    const db = make(), x = operator(db, { profile, cold, rules: { channel } })
    await x.start()
    assert.equal((await x.run()).completed, 2)
    assert.equal(db.log.body.events[0].data.channel, channel)
    assert.equal(db.delivered.length, 2)
  })
  for (const [policy, actual] of [[null,channel], [channel,old], [other,other], [channel,other], ['stdio','stdio']]) {
    test(channel + ' refuses ' + actual + ' under ' + policy, async () => {
      const db = make(), x = operator(db, { profile, rules: policy ? { channel: policy } : {} })
      x.admission.channel = actual
      await assert.rejects(x.start())
      assert.equal(db.queries, 0)
    })
  }
  for (const step of ['bind','attach','consume','resolve','record']) {
    test(channel + ' refuses channel drift on ' + step, async () => {
      const db = make(), x = operator(db, { profile, rules: { channel } })
      db.adjust = r => r.action === step ? { channel: old } : {}
      if (['bind','attach'].includes(step)) await assert.rejects(x.start())
      else {
        await x.start()
        assert.equal((await x.run()).state, 'held')
      }
      assert.equal(db.delivered.length, step === 'record' ? 1 : 0)
      assert.equal(db.observations.length, 0)
    })
  }
}
