import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createLedger } from './claim-ledger.mjs'

const pin = text => createHash('sha256').update(text).digest('hex')
const oid = n => pin('head:' + n).slice(0, 40)
const one = pin('incarnation one'), two = pin('incarnation two')
const refId = 'REF_synthetic_private_branch'
const stages = ['ready', 'claimed', 'intent', 'pickup', 'complete']
function ready(n, lane = 'blue', profile = 'claude-enterprise') {
  return {
    id: pin('assignment' + n), revision: 1, task: pin('task' + n),
    scope: pin('scope'), queue: pin('batch'), profile, role: 'builder', level: 'L2',
    lane, operation: pin('operation' + n), stage: 'ready', owner: null, receipt: null
  }
}
function step(row, owner = one) {
  const stage = stages[stages.indexOf(row.stage) + 1]
  return { ...row, owner, stage, receipt: pin(stage + row.operation + owner) }
}
function sequence(row, owner = one) {
  const rows = [row]
  while (rows.length < 5) rows.push(step(rows.at(-1), owner))
  return rows
}
const a = ready(1), b = ready(2), c = ready(3, 'green', 'opencode-go')
const [initial, claim, intent, pickup, complete] = sequence(a)
const held = value => assert.deepEqual(value, { state: 'held' })
const unknown = value => assert.deepEqual(value, { state: 'unknown' })

// One shared in-memory branch, two separately bound operator ports.
// No transport or filesystem. A simulated atomic section has no await.
function host(rows = [a]) {
  const db = {
    head: oid(1), revision: 1, history: structuredClone(rows),
    calls: 0, writes: 0, proof: {}, clear: true,
    append(row) {
      this.history.push(structuredClone(row))
      this.head = oid(++this.revision)
    },
    port(owner = one) {
      return {
        owner, refId,
        async snapshot() {
          return structuredClone({ head: db.head, revision: db.revision, history: db.history })
        },
        async verify(view) {
          const products = view.history.filter(r => r.stage === 'ready').map(r => pin('product' + r.id))
          return {
            refId, owner, head: db.head,
            decision: pin(JSON.stringify({
              refId, owner, head: view.head, digest: view.digest, transition: view.transition
            })),
            digest: pin(JSON.stringify({ version: 1, revision: db.revision, history: db.history })),
            authenticated: true, historyVerified: true, legacyFenced: true,
            exclusive: true, approved: true, clear: db.clear, products, ...db.proof
          }
        },
        async compareAndSet(request) {
          db.calls++
          if (request.expectedHeadOid !== db.head) return { state: 'conflict' }
          const data = request.fileChanges.additions[0]
          const body = JSON.parse(Buffer.from(data.contents, 'base64').toString('utf8'))
          db.last = request
          db.append(body.history.at(-1))
          db.writes++
          return { state: 'committed', head: db.head }
        }
      }
    }
  }
  return db
}

test('exact surface, immutable detached snapshot and conditional commit input', async () => {
  const db = host()
  const ledger = createLedger(db.port())
  assert.deepEqual(Object.keys(ledger).sort(), ['advance', 'read', 'reconcile'])
  const start = await ledger.read()
  assert.deepEqual(start, { state: 'ok', head: oid(1), revision: 1, entries: [a] })
  assert.ok([ledger, start, start.entries, start.entries[0]].every(Object.isFrozen))
  const row = { ...claim }
  const promise = ledger.advance(start.head, row)
  row.owner = two
  const won = await promise
  assert.deepEqual(won, { state: 'committed', head: oid(2), entry: claim })
  assert.ok(Object.isFrozen(won) && Object.isFrozen(won.entry))
  const json = JSON.stringify({ version: 1, revision: 2, history: [a, claim] })
  assert.deepEqual(db.last, {
    branch: { id: refId }, expectedHeadOid: oid(1),
    message: { headline: 'Advance task ledger' },
    fileChanges: { additions: [{ path: 'ledger.json', contents: Buffer.from(json).toString('base64') }] }
  })
  assert.ok([db.last, db.last.branch, db.last.message, db.last.fileChanges,
    db.last.fileChanges.additions, db.last.fileChanges.additions[0]].every(Object.isFrozen))
  assert.deepEqual(start.entries, [a])
})

test('only one of two simultaneous process incarnations wins the same assignment', async () => {
  const db = host()
  const p = createLedger(db.port()), q = createLedger(db.port(two))
  const results = await Promise.all([p.advance(db.head, claim), q.advance(db.head, step(a, two))])
  assert.deepEqual(results.map(r => r.state).sort(), ['committed', 'conflict'])
  assert.equal(db.writes, 1)
  assert.equal(db.calls, 2)
  assert.deepEqual((await q.reconcile(a.operation)).entry, db.history[1])
  held(await q.advance(db.head, step(db.history[1], db.history[1].owner === two ? one : two)))
  assert.equal(db.calls, 2)
})

test('concurrent different assignments for one lane cannot both start', async () => {
  const db = host([a, b])
  const p = createLedger(db.port()), q = createLedger(db.port(two))
  const results = await Promise.all([p.advance(db.head, claim), q.advance(db.head, step(b, two))])
  assert.deepEqual(results.map(r => r.state).sort(), ['committed', 'conflict'])
  const loser = results[0].state === 'committed' ? [q, step(b, two)] : [p, claim]
  held(await loser[0].advance(db.head, loser[1]))
  assert.equal(db.writes, 1)
})

test('empty to ready, mixed profiles and immediate eligible refill after completion', async () => {
  const db = host([])
  const p = createLedger(db.port()), q = createLedger(db.port(two))
  assert.deepEqual((await p.read()).entries, [])
  db.append(a)
  db.append(c)
  db.append(b)
  assert.equal((await p.advance(db.head, claim)).state, 'committed')
  held(await p.advance(db.head, step(c)))
  assert.equal((await q.advance(db.head, step(c, two))).state, 'committed')
  for (const transition of [intent, pickup, complete]) {
    held(await q.advance(db.head, step(b, two)))
    assert.equal((await p.advance(db.head, transition)).state, 'committed')
  }
  assert.equal((await p.advance(db.head, step(b))).state, 'committed')
  const restart = createLedger(db.port())
  assert.deepEqual((await restart.read()).entries, [complete, step(c, two), step(b)])
  assert.deepEqual(await restart.reconcile(a.operation), { state: 'ok', head: db.head, entry: complete })
  held(await restart.advance(db.head, claim))
  assert.equal(db.writes, 6)
})

for (const current of [claim, intent, pickup, complete]) {
  test('restart observes ' + current.stage + ' without replay or owner substitution', async () => {
    const db = host(sequence(a).slice(0, stages.indexOf(current.stage) + 1))
    const p = createLedger(db.port()), q = createLedger(db.port(two))
    assert.deepEqual((await p.reconcile(a.operation)).entry, current)
    held(await p.advance(db.head, current))
    held(await q.advance(db.head, step(current, two)))
    held(await p.reconcile(b.operation))
    assert.equal(db.calls, 0)
  })
}

test('two intent callers with identical owner yield a single winner', async () => {
  const db = host([a, claim])
  const out = await Promise.all([1, 2].map(() => createLedger(db.port()).advance(db.head, intent)))
  assert.deepEqual(out.map(r => r.state).sort(), ['committed', 'conflict'])
  assert.equal(db.writes, 1)
})

test('same instance reserves the transition before awaiting a snapshot', async () => {
  const db = host(), p = createLedger(db.port())
  const first = p.advance(db.head, claim)
  held(await p.advance(db.head, claim))
  assert.equal((await first).state, 'committed')
  assert.equal(db.calls, 1)
})

for (const mode of ['lost before', 'lost after', 'no write', 'wrong head', 'extra ack',
  'conflicting readback', 'read error', 'changed proof', 'late commit', 'unconfirmed']) {
  test('uncertainty is sticky and reconciliation is observational: ' + mode, async () => {
    const db = host([a, claim])
    const port = db.port()
    const commit = port.compareAndSet
    let calls = 0
    port.compareAndSet = async request => {
      calls++
      if (mode === 'lost before') throw Error('not disclosed')
      if (mode === 'no write') return { state: 'committed', head: oid(2) }
      if (mode === 'unconfirmed') return { state: 'unknown' }
      const ack = await commit(request)
      if (mode === 'lost after') throw Error('not disclosed')
      if (mode === 'wrong head') return { ...ack, head: oid(8) }
      if (mode === 'extra ack') return { ...ack, other: 1 }
      if (mode === 'conflicting readback') db.history[2].receipt = pin('other')
      if (mode === 'read error') port.offline = true
      if (mode === 'changed proof') db.proof.authenticated = false
      if (mode === 'late commit') db.append(c)
      return ack
    }
    const original = port.snapshot
    port.snapshot = async () => {
      if (port.offline) throw Error('unavailable')
      return original()
    }
    const p = createLedger(port)
    unknown(await p.advance(db.head, intent))
    held(await p.advance(db.head, intent))
    held(await p.advance(db.head, pickup))
    if (['lost before', 'lost after'].includes(mode)) {
      const row = mode === 'lost after' ? intent : claim
      assert.deepEqual((await p.reconcile(a.operation)).entry, row)
      db.clear = false
      const fresh = createLedger(db.port())
      held(await fresh.read())
      held(await fresh.advance(db.head, step(row)))
      assert.deepEqual((await fresh.reconcile(a.operation)).entry, row)
    }
    assert.equal(calls, 1)
  })
}

test('stale head conflicts before any callback can write', async () => {
  const db = host(), p = createLedger(db.port())
  assert.deepEqual(await p.advance(oid(2), claim), { state: 'conflict' })
  held(await p.advance('0'.repeat(40), claim))
  assert.equal(db.calls, 0)
})

for (const [key, value] of Object.entries({
  refId: 'REF_substitute', owner: two, head: oid(2), digest: pin('other'),
  authenticated: false, exclusive: false, legacyFenced: false, approved: false,
  historyVerified: false, products: [pin('same'), pin('same')]
})) test('authentication or canonical mapping refusal: ' + key, async () => {
  const db = host([a, b])
  db.proof[key] = value
  const p = createLedger(db.port())
  held(await p.read())
  held(await p.reconcile(a.operation))
  held(await p.advance(db.head, claim))
  assert.equal(db.calls, 0)
})

test('paused admission and unbound authority never write', async () => {
  const db = host()
  db.clear = false
  for (const port of [null, {}, db.port(), { ...db.port(), verify: null },
    { ...db.port(), refId: 'https://invalid' }, { ...db.port(), owner: '0'.repeat(64) }]) {
    const p = createLedger(port)
    held(await p.read())
    held(await p.advance(db.head, claim))
  }
  assert.equal(db.calls, 0)
})

for (const [key, value] of Object.entries({
  id: b.id, revision: 2, task: b.task, scope: pin('other'), queue: pin('elsewhere'),
  profile: 'opencode-go', role: 'reviewer', level: 'L1', lane: 'green',
  operation: b.operation, owner: two, receipt: null, stage: 'intent', extra: 0
})) test('transition rejects changed ' + key, async () => {
  const db = host()
  held(await createLedger(db.port()).advance(db.head, { ...claim, [key]: value }))
  assert.equal(db.calls, 0)
})

for (const [key, value] of Object.entries({
  id: '0'.repeat(64), task: a.id, operation: a.scope, revision: 0, owner: one,
  profile: 'other', lane: 'con', role: 'A', level: 'L4', receipt: pin('unused')
})) test('invalid ready field: ' + key, async () => {
  held(await createLedger(host([{ ...a, [key]: value }]).port()).read())
})

for (const [reason, rows] of Object.entries({
  skipped: [a, intent], orphan: [claim], replay: [a, claim, claim],
  takeover: [a, claim, step(claim, two)], duplicate: [a, a],
  repeatedReceipt: [a, claim, { ...intent, receipt: claim.receipt }],
  operation: [a, { ...b, operation: a.operation }],
  task: [a, { ...b, task: a.task }], lane: [a, b, claim, step(b, two)],
  multipleLanes: [a, c, claim, step(c)],
  historicalTask: [...sequence(a), { ...b, task: a.task }],
  historicalId: [...sequence(a), { ...b, id: a.id }],
  historicalReceipt: [...sequence(a), b, { ...step(b), receipt: claim.receipt }],
  late: [...sequence(a), intent]
})) test('reject malformed or conflicting history: ' + reason, async () => {
  const db = host(rows)
  const p = createLedger(db.port())
  held(await p.read())
  held(await p.advance(db.head, claim))
  assert.equal(db.calls, 0)
})

for (const mode of ['rewrite', 'truncate', 'rollback', 'alias', 'same head', 'same revision']) {
  test('pinned history survives ' + mode, async () => {
    const db = host([a, claim])
    const p = createLedger(db.port())
    assert.equal((await p.read()).state, 'ok')
    db.append(intent)
    if (mode === 'rewrite') db.history[1].receipt = pin('changed receipt')
    if (mode === 'truncate') db.history = [a]
    if (mode === 'rollback') db.revision = 0
    if (mode === 'alias') db.proof.products = [pin('remapped')]
    if (mode === 'same head') db.head = oid(1)
    if (mode === 'same revision') db.revision = 1
    held(await p.read())
  })
}

test('hostile data properties cannot run getters or disclose error messages', async () => {
  let touched = false
  const db = host(), p = createLedger(db.port())
  const hostile = { ...claim, get lane() { touched = true } }
  held(await p.advance(db.head, hostile))
  held(await p.advance(db.head, new Proxy(claim, { get() { touched = true } })))
  assert.equal(touched, false)
  const bad = createLedger({ ...db.port(), snapshot: async () => { throw Error('redacted') } })
  held(await bad.read())
  held(await bad.advance(db.head, claim))
  assert.equal(db.calls, 0)
})

test('authorization for reading cannot stand in for admission', async () => {
  const db = host()
  const port = db.port()
  const verify = port.verify
  port.verify = view => verify({ ...view, transition: null })
  const p = createLedger(port)
  assert.equal((await p.read()).state, 'ok')
  held(await p.advance(db.head, claim))
  assert.equal(db.calls, 0)
})

test('authority must attest the exact proposed receipt and owner', async () => {
  const db = host()
  const port = db.port(), verify = port.verify
  port.verify = view => verify({ ...view, transition: claim })
  held(await createLedger(port).advance(db.head, { ...claim, receipt: pin('substitute') }))
  assert.equal(db.calls, 0)
})

test('an original operation cannot be reused as a new task or assignment alias', async () => {
  for (const key of ['task', 'id', 'scope', 'queue']) {
    const db = host([...sequence(a), { ...b, [key]: a.operation }])
    held(await createLedger(db.port()).read())
  }
})

test('later authenticated state cannot erase a retained receipt or product mapping', async () => {
  const db = host(sequence(a))
  const p = createLedger(db.port())
  assert.equal((await p.read()).state, 'ok')
  db.append(c)
  db.history[2].receipt = pin('rewritten')
  held(await p.reconcile(a.operation))
  held(await p.advance(db.head, step(c)))
  assert.equal(db.calls, 0)
})

test('invalid acknowledgement cannot double as a definite conflict', async () => {
  const db = host()
  const port = db.port()
  port.compareAndSet = async () => ({ state: 'conflict', head: oid(2) })
  const p = createLedger(port)
  unknown(await p.advance(db.head, claim))
  held(await p.read())
  held(await p.advance(db.head, claim))
})

test('invalid revision cannot wrap during advance', async () => {
  const db = host()
  db.revision = Number.MAX_SAFE_INTEGER
  held(await createLedger(db.port()).advance(db.head, claim))
  assert.equal(db.calls, 0)
})
