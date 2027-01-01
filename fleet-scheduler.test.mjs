import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {test} from 'node:test'
import {createFleetScheduler} from './fleet-scheduler.mjs'

const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex')
const pin = value => digest(['synthetic scheduler fixture', value])
const oid = value => pin(value).slice(0, 40)
const profile = 'opencode-go'
const authority = pin('authority')
const batchId = pin('batch')
const writer = pin('writer')
const approver = pin('approver')
const manager = pin('manager')
const requestedBy = pin('dispatcher')
const capsule = {authenticated: true, capacityVerified: true, packageVerified: true,
  approvalCurrent: true, trust: 'synthetic', authority, packageDigest: pin('package')}

// Synthetic contract doubles. Product verification binds the same two
// callbacks to the protected embedding's existing Fleet implementations.
const fixturePlanning = Object.freeze({
  parseHint(title) {
    if (title === '[DEV/GO/L1+] Fixture') return {tag: '[DEV/GO/L1+]', kind: 'DEV',
      family: 'GO', level: 1, minimum: true}
    if (title === '[REVIEW/GO/L1+] Fixture') return {tag: '[REVIEW/GO/L1+]', kind: 'REVIEW',
      family: 'GO', level: 1, minimum: true}
    return null
  },
  summarizeIntegrations(rows) {
    const days = new Map(), latencyMs = [], receipts = new Set()
    for (const row of rows) {
      assert.equal(row.kind, 'integration')
      assert.equal(row.verified && row.approved && row.checksPassed, true)
      assert.equal(row.head, row.reviewedHead)
      assert.equal(row.base, row.liveBase)
      assert.ok(row.integratedMs >= row.startedMs)
      assert.ok(!receipts.has(row.receipt))
      receipts.add(row.receipt)
      const day = new Date(row.integratedMs).toISOString().slice(0, 10)
      days.set(day, (days.get(day) ?? 0) + 1)
      latencyMs.push(row.integratedMs - row.startedMs)
    }
    return {state: 'summary', days: [...days].map(([day, integrations]) => ({day, integrations})),
      defectsResolved: 0, latencyMs, deployments: 0}
  }
})

function fixture(planning = fixturePlanning) {
  const items = [], lanes = [], history = [], references = [], events = [], observations = [], integrations = []
  let revision = 1, ledgerRevision = 1, reads = 0, writes = 0
  const head = () => oid(['ledger', ledgerRevision])
  const ledger = {
    owner: pin('ledger owner'), refId: 'SyntheticRef',
    snapshot() {
      reads++
      return {head: head(), revision: ledgerRevision, history: structuredClone(history)}
    },
    verify(query) {
      assert.equal(query.transition, null)
      assert.equal(query.refId, this.refId)
      assert.equal(query.owner, this.owner)
      assert.equal(query.head, head())
      assert.equal(query.revision, ledgerRevision)
      assert.equal(query.digest, digest({version: 1, revision: ledgerRevision, history}))
      const decision = digest({
        refId: query.refId, owner: query.owner, head: query.head, digest: query.digest, transition: query.transition
      })
      const ids = [...new Set(history.map(row => row.operation))]
      return {refId: this.refId, owner: this.owner, head: query.head, digest: query.digest,
        decision, authenticated: true, historyVerified: true, legacyFenced: true,
        exclusive: true, approved: true, clear: true, products: ids.map(id => pin(['product', id]))}
    },
    compareAndSet() { writes++; throw Error('unexpected write') }
  }
  const limits = {
    cursor: 0, capacity: 8, caps: {'claude-enterprise': 0, 'opencode-go': 8},
    helperLimit: 3, budget: 100, developersPerAdvisor: 4, maxWait: 5,
    pressure: {review: 0, integration: 0, low: 1, high: 4, paused: false}
  }
  function item(n, extra = {}) {
    const {role = extra.title?.startsWith('[REVIEW') ? 'advisor' : 'helper',
      queueOnly = false, ledgerOnly = false, ...fields} = extra
    const row = {id: pin(['id', n]), revision: 1, operation: pin(['operation', n]),
      task: pin(['task', n]), scope: pin(['scope', n]), units: [pin(['unit', n])],
      slice: pin(['slice', n]), head: oid(['source', n]),
      title: '[DEV/GO/L1+] Fixture', capability: pin('common'), model: 'example',
      effort: 'standard', writer, approver, manager, requestedBy,
      dependencies: [], budget: 1, risk: 1, wait: 0, blocker: false, ...fields}
    items.push(row)
    if (!ledgerOnly) references.push({id: row.id, revision: row.revision, task: row.task, scope: row.scope,
      repository: 1, issue: items.length, pin: pin(['reference', n]), authority})
    if (!queueOnly) history.push({id: row.id, revision: row.revision, task: row.task, scope: row.scope,
      queue: batchId, profile, role,
      level: 'L1', lane: 'slot-' + items.length, operation: row.operation,
      stage: 'ready', owner: null, receipt: null})
    return row
  }
  function lane(id, extra = {}) {
    const row = {id, actor: pin(['actor', id]), profile, role: 'helper', competency: 2,
      capabilities: [pin('common'), pin('scarce')], models: ['example'], efforts: ['standard'],
      units: [...new Set(items.flatMap(item => item.units))], riskLimit: 2, workload: 0, workLimit: 1,
      ...extra}
    lanes.push(row)
    return row
  }
  function view() {
    const batches = [{id: batchId, authority, label: 'synthetic', references, events}]
    const root = digest({version: 1, revision, batches})
    const queue = {revision, root, active: batchId, batches,
      checkpoint: {revision, root, counts: [{batch: batchId, references: references.length, events: events.length}]}}
    const pages = ['references', 'events'].map(stream => ({
      revision, root, batch: batchId, stream, offset: 0, total: batches[0][stream].length,
      next: null, items: batches[0][stream]
    }))
    return structuredClone({...capsule, revision, root, ledgerHead: head(), ledgerRevision,
      queue, pages, ...limits, lanes, items, events: observations, integrations})
  }
  function advance(changeLedger = false) {
    revision++
    if (changeLedger) ledgerRevision++
  }
  function queueClaim(row, owner, receipt) {
    events.push({id: receipt, sequence: events.length + 1, assignment: row.id,
      revision: row.revision, task: row.task, actor: owner, kind: 'claim', claim: receipt})
  }
  function queueOnlyClaim(row, owner) {
    queueClaim(row, owner, pin(['queue-only claim', row.id]))
    advance()
  }
  function claim(row, owner = pin(['owner', row.id])) {
    const original = history.find(entry => entry.id === row.id)
    const receipt = pin(['claim', row.id])
    history.push({...original, stage: 'claimed', owner, receipt})
    queueClaim(row, owner, receipt)
    advance(true)
  }
  function finish(row, {notify = true, ambiguous = false} = {}) {
    const claimed = history.find(entry => entry.id === row.id && entry.stage === 'claimed')
    const {owner} = claimed
    for (const stage of ['intent', 'pickup', 'complete']) {
      history.push({...claimed, stage, receipt: pin([stage, row.id])})
    }
    const id = pin(['queue complete', row.id])
    events.push({id, sequence: events.length + 1, assignment: row.id,
      revision: row.revision, task: row.task, actor: owner, kind: 'complete', claim: claimed.receipt})
    if (notify) observations.push({id, kind: 'complete', assignment: row.id, revision: row.revision,
      operation: row.operation, actor: owner, receipt: ambiguous ? pin('other receipt') : history.at(-1).receipt,
      at: 25, costMicros: 0})
    advance(true)
  }
  function review(row, kind, at, costMicros = null) {
    const actor = kind === 'review-ready' ? row.requestedBy :
      kind === 'repair-complete' ? row.writer : row.approver
    const event = {id: pin([row.id, kind]), kind, assignment: row.id, revision: row.revision,
      operation: row.operation, actor, receipt: null, at, costMicros}
    observations.push(event)
    return event
  }
  const scheduler = createFleetScheduler(ledger, planning)
  return {scheduler, ledger, item, lane, view, claim, queueOnlyClaim, finish, advance, review, limits,
    observations, integrations, reads: () => reads, writes: () => writes}
}
test('uses only the supplied pure Fleet planning and reporting callbacks', async () => {
  const calls = []
  const f = fixture({
    parseHint(title) { calls.push('hint'); return fixturePlanning.parseHint(title) },
    summarizeIntegrations(rows) { calls.push('integrations'); return fixturePlanning.summarizeIntegrations(rows) }
  })
  f.item(1)
  f.lane('a')
  assert.equal((await createFleetScheduler(f.ledger).propose(f.view())).state, 'held')
  assert.equal((await f.scheduler.propose(f.view())).state, 'proposed')
  assert.deepEqual(calls, ['hint', 'integrations'])
  assert.equal(f.writes(), 0)
})

const ids = result => Object.fromEntries(result.lanes.map(lane =>
  [lane.id, lane.alternatives.map(row => row.id)]))

test('deterministic contention assigns three distinct alternatives to each qualified lane', async () => {
  const f = fixture()
  const items = Array.from({length: 6}, (_, i) =>
    f.item(i, {capability: pin(i < 3 ? 'scarce' : 'common')}))
  f.lane('a')
  f.lane('b', {capabilities: [pin('scarce')]})
  const first = await f.scheduler.propose(f.view())
  assert.equal(first.state, 'proposed')
  assert.deepEqual(ids(first), {a: items.slice(3).map(row => row.id), b: items.slice(0, 3).map(row => row.id)})
  assert.deepEqual(first.lanes.map(row => row.shortfall), [0, 0])
  assert.equal(new Set(Object.values(ids(first)).flat()).size, 6)
  assert.deepEqual(await f.scheduler.propose(f.view()), first)
  assert.ok(Object.isFrozen(first) && Object.isFrozen(first.lanes[0].alternatives[0]))
  assert.equal(f.writes(), 0)
})

test('rematches a flexible choice when it blocks three constrained lanes', async () => {
  const f = fixture()
  const x = f.item(1, {capability: pin('x')})
  const y = f.item(2, {capability: pin('y')})
  const z = f.item(3, {capability: pin('z')})
  f.lane('a', {capabilities: [x.capability, z.capability]})
  f.lane('b', {capabilities: [x.capability, y.capability]})
  f.lane('c', {capabilities: [x.capability, y.capability]})
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result).a, [z.id])
  assert.deepEqual(new Set([...ids(result).b, ...ids(result).c]), new Set([x.id, y.id]))
  assert.deepEqual(result.lanes.map(row => row.shortfall), [2, 2, 2])
})

test('overlapping write scopes never appear in simultaneous alternative lanes', async () => {
  const f = fixture()
  const shared = pin('shared write unit')
  f.item(1, {units: [shared]})
  f.item(2, {units: [shared]})
  f.lane('a')
  f.lane('b')
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.equal(result.lanes.filter(lane => lane.alternatives.length > 0).length, 1)
  assert.equal(result.lanes.reduce((sum, lane) => sum + lane.shortfall, 0), 4)
})

test('dependency eligibility changes immediately on the verified original completion', async () => {
  const f = fixture()
  const parent = f.item(1)
  const child = f.item(2, {dependencies: [{id: parent.id, revision: parent.revision}]})
  f.item(3)
  f.claim(parent)
  f.lane('a')
  assert.ok(!ids(await f.scheduler.propose(f.view())).a.includes(child.id))
  f.finish(parent)
  const after = await f.scheduler.propose(f.view())
  assert.equal(after.state, 'proposed')
  assert.ok(ids(after).a.includes(child.id))
  assert.ok(!ids(after).a.includes(parent.id))
  assert.equal(f.writes(), 0)
})

test('ambiguous completion holds its dependent work and does not free capacity', async () => {
  const f = fixture()
  const parent = f.item(1)
  f.item(2, {dependencies: [{id: parent.id, revision: parent.revision}]})
  f.item(3)
  f.limits.capacity = 1
  f.claim(parent)
  f.lane('a')
  await f.scheduler.propose(f.view())
  f.finish(parent, {ambiguous: true})
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result).a, [])
  assert.equal(result.lanes[0].shortfall, 3)
  assert.ok(result.held.some(row => row.id === parent.id && row.reason === 'terminal-evidence'))
})

test('review alternatives require an independent qualified reviewer', async () => {
  const f = fixture()
  const review = f.item(1, {title: '[REVIEW/GO/L1+] Fixture'})
  f.lane('a', {role: 'advisor', actor: writer, units: []})
  f.lane('b', {role: 'advisor', units: []})
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result), {a: [], b: [review.id]})
  assert.deepEqual(result.lanes.map(row => row.shortfall), [3, 2])
})

test('writer lanes can offer only their approved writer and a writer cannot offer as helper', async () => {
  const f = fixture()
  const writerB = pin('writer B'), writerC = pin('writer C')
  const ownA = f.item(1, {role: 'writer'})
  const ownB = f.item(2, {role: 'writer', writer: writerB})
  const help = f.item(3, {writer: writerC})
  f.lane('a', {role: 'writer', actor: writer})
  f.lane('b', {role: 'writer', actor: writerB})
  f.lane('same-writer-helper', {actor: writerC})
  f.lane('independent-helper')
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result), {a: [ownA.id], b: [ownB.id],
    'same-writer-helper': [], 'independent-helper': [help.id]})
})

test('verified prerequisites require the approved current revision and a closed correction', async () => {
  const f = fixture()
  const old = f.item(1)
  const fixed = f.item(2, {slice: old.slice, revision: 2})
  const stale = f.item(3, {dependencies: [{id: old.id, revision: old.revision}]})
  const wrongRevision = f.item(4, {dependencies: [{id: fixed.id, revision: 1}]})
  const exact = f.item(5, {dependencies: [{id: fixed.id, revision: fixed.revision}]})
  f.claim(old)
  f.finish(old)
  f.claim(fixed)
  f.finish(fixed)
  f.review(old, 'review-ready', 30)
  f.review(old, 'changes-requested', 36, 0)
  f.review(fixed, 'repair-complete', 40, 0)
  f.lane('a')
  const open = await f.scheduler.propose(f.view())
  assert.equal(open.state, 'proposed')
  assert.deepEqual(ids(open).a, [])
  assert.deepEqual(new Set(open.held.map(row => row.id)), new Set([stale.id, wrongRevision.id, exact.id]))
  f.review(fixed, 'review-ready', 40)
  f.review(fixed, 'approved', 43, 0)
  f.advance()
  const closed = await f.scheduler.propose(f.view())
  assert.equal(closed.state, 'proposed')
  assert.deepEqual(ids(closed).a, [exact.id])
  assert.deepEqual(new Set(closed.held.map(row => row.id)), new Set([stale.id, wrongRevision.id]))
  assert.equal(f.writes(), 0)
})

test('queue-only claim holds the disputed slice and authentic queue actor', async () => {
  const f = fixture()
  const owner = pin('queue claim actor')
  const disputed = f.item(1)
  const sibling = f.item(2, {slice: disputed.slice})
  const unrelated = f.item(3)
  const completedSibling = f.item(4, {slice: disputed.slice})
  const dependent = f.item(5, {dependencies: [{id: completedSibling.id, revision: completedSibling.revision}]})
  f.claim(completedSibling)
  f.finish(completedSibling)
  f.queueOnlyClaim(disputed, owner)
  f.lane('claimant', {actor: owner})
  f.lane('independent')
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result), {claimant: [], independent: [unrelated.id]})
  assert.ok(result.held.some(row => row.id === disputed.id && row.reason === 'terminal-evidence'))
  assert.ok(result.held.some(row => row.id === sibling.id && row.reason === 'disputed-slice'))
  assert.ok(result.held.some(row => row.id === completedSibling.id && row.reason === 'disputed-slice'))
  assert.ok(result.held.some(row => row.id === dependent.id && row.reason === 'dependency'))
  assert.equal(f.writes(), 0)
})

test('ambiguous terminal evidence holds the entire slice and original owner', async () => {
  const f = fixture()
  const owner = pin('original owner')
  const disputed = f.item(1)
  const sibling = f.item(2, {slice: disputed.slice})
  const unrelated = f.item(3)
  f.claim(disputed, owner)
  f.finish(disputed, {ambiguous: true})
  f.lane('owner', {actor: owner})
  f.lane('independent')
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result), {owner: [], independent: [unrelated.id]})
  assert.ok(result.held.some(row => row.id === sibling.id && row.reason === 'disputed-slice'))
})

test('an original actor must be authenticated before a dispute can be isolated', async () => {
  const f = fixture()
  const item = f.item(1)
  f.item(2)
  f.lane('a')
  f.observations.push({id: pin('unmatched notice'), kind: 'complete', assignment: item.id,
    revision: item.revision, operation: item.operation, actor: pin('uncorroborated actor'),
    receipt: pin('uncorroborated receipt'), at: 25, costMicros: 0})
  assert.equal((await f.scheduler.propose(f.view())).state, 'held')
  assert.equal(f.writes(), 0)
})

test('an unversioned dependency does not establish an approved prerequisite', async () => {
  const f = fixture()
  const prerequisite = f.item(1)
  f.item(2, {dependencies: [prerequisite.id]})
  f.claim(prerequisite)
  f.finish(prerequisite)
  f.lane('a')
  assert.equal((await f.scheduler.propose(f.view())).state, 'held')
})

test('reviewer ratio changes priority after the first placement in the same round', async () => {
  const f = fixture()
  const first = f.item(1, {capability: pin('first developer')})
  const next = f.item(2, {capability: pin('second developer')})
  const review = f.item(3, {title: '[REVIEW/GO/L1+] Fixture', capability: pin('reviewer skill')})
  f.lane('first', {capabilities: [first.capability]})
  f.lane('next', {capabilities: [next.capability]})
  f.lane('review', {role: 'advisor', capabilities: [review.capability], units: []})
  f.limits.capacity = 2
  f.limits.developersPerAdvisor = 1
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result), {first: [first.id], next: [], review: [review.id]})
})

test('budget exhaustion and summed worst-case alternatives cannot oversubscribe', async () => {
  const f = fixture()
  for (let i = 0; i < 6; i++) f.item(i, {budget: i < 3 ? 2 : 1})
  f.lane('a')
  f.lane('b')
  f.limits.budget = 2
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  const limit = result.lanes.reduce((sum, row) =>
    sum + Math.max(0, ...row.alternatives.map(item => item.budget)), 0)
  assert.ok(limit <= 2)
  f.limits.budget = 0
  f.advance()
  assert.deepEqual(ids(await f.scheduler.propose(f.view())), {a: [], b: []})
})

test('saturated pressure keeps relief and a starvation exception ahead of routine intake', async () => {
  const f = fixture()
  const routine = f.item(1)
  const aged = f.item(2, {wait: 8})
  const blocker = f.item(3, {blocker: true})
  f.lane('a')
  f.limits.pressure.review = 4
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.paused, true)
  assert.deepEqual(ids(result).a, [blocker.id, aged.id])
  assert.ok(!ids(result).a.includes(routine.id))
  assert.equal(result.metrics.starvation.aged, 1)
})

test('verified correction supersedes the older revision and the cursor breaks equal priorities', async () => {
  const f = fixture()
  const before = f.item(1)
  const routine = [f.item(2), f.item(3), f.item(4)]
  const fix = f.item(5, {slice: before.slice, revision: 2})
  f.review(before, 'review-ready', 10)
  f.review(before, 'changes-requested', 11, 0)
  f.lane('a')
  f.limits.cursor = 2
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(ids(result).a, [fix.id, routine[1].id, routine[2].id])
  assert.ok(result.held.some(row => row.id === before.id && row.reason === 'superseded-review'))
})

test('duplicate verdict is counted once, with two waits and separate repair time', async () => {
  const f = fixture()
  const first = f.item(1)
  const repair = f.item(2, {slice: first.slice, revision: 2})
  f.review(first, 'review-ready', 10)
  const verdict = f.review(first, 'changes-requested', 16, 0)
  f.observations.push({...verdict})
  f.review(repair, 'repair-complete', 20, 2)
  f.review(repair, 'review-ready', 20)
  f.review(repair, 'approved', 23, 3)
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.deepEqual(result.metrics.reviewWait.samples.map(sample => sample.ms), [6, 3])
  assert.equal(result.metrics.reviewWait.totalMs, 9)
  assert.equal(result.metrics.rework.totalMs, 4)
  assert.equal(result.metrics.cost.totalMicros, 5)
})

test('unknown review start, starvation age and measured cost remain unknown', async () => {
  const f = fixture()
  const item = f.item(1, {wait: null})
  f.review(item, 'review-ready', null)
  f.review(item, 'approved', 23)
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.equal(result.metrics.reviewWait.samples[0].ms, null)
  assert.equal(result.metrics.reviewWait.totalMs, null)
  assert.equal(result.metrics.starvation.unknown, 1)
  assert.equal(result.metrics.cost.totalMicros, null)
})

test('integration preserves an unknown start without passing a substitute to Fleet', async () => {
  const fleetInputs = []
  const f = fixture({...fixturePlanning, summarizeIntegrations(rows) {
    fleetInputs.push(structuredClone(rows))
    return fixturePlanning.summarizeIntegrations(rows)
  }})
  const item = f.item(1)
  f.claim(item)
  f.finish(item)
  f.review(item, 'review-ready', 26)
  f.review(item, 'approved', 29, 0)
  const base = oid('base')
  const integration = {kind: 'integration', receipt: pin('integration'), assignment: item.id,
    head: item.head, reviewedHead: item.head, base, liveBase: base, branch: 'selected',
    verified: true, approved: true, checksPassed: true, startedMs: null, integratedMs: 30, defects: []}
  const deployment = {kind: 'deployment', receipt: pin('deployment'), integration: integration.receipt,
    verified: true}
  f.integrations.push(integration, {...integration}, deployment)
  const result = await f.scheduler.propose(f.view())
  assert.equal(result.state, 'proposed')
  assert.equal(result.metrics.integrations.count, 1)
  assert.equal(result.metrics.integrations.deployments, 1)
  assert.deepEqual(result.metrics.integrations.latencyMs, [null])
  assert.deepEqual(fleetInputs, [[]])
})

test('changed authority, stale roots and unauthenticated evidence fail closed', async () => {
  const f = fixture()
  f.item(1)
  f.lane('a')
  const old = f.view()
  assert.equal((await f.scheduler.propose(old)).state, 'proposed')
  f.advance()
  assert.equal((await f.scheduler.propose(f.view())).state, 'proposed')
  assert.equal((await f.scheduler.propose(old)).state, 'held')
  assert.equal((await f.scheduler.propose({...f.view(), authenticated: false})).state, 'held')
  assert.equal((await f.scheduler.propose({...f.view(), authority: pin('replacement')})).state, 'held')
  assert.equal((await f.scheduler.propose(f.view())).state, 'held')
  assert.equal(f.writes(), 0)
})

test('omitting a newer ready revision cannot reactivate a completed obsolete prerequisite', async () => {
  const f = fixture()
  const original = f.item(1)
  const dependent = f.item(2, {dependencies: [{id: original.id, revision: original.revision}]})
  f.claim(original)
  f.finish(original)
  f.lane('a')
  assert.deepEqual(ids(await f.scheduler.propose(f.view())).a, [dependent.id])

  const newer = f.item(3, {slice: original.slice, revision: original.revision + 1})
  f.advance(true)
  const covered = await f.scheduler.propose(f.view())
  assert.equal(covered.state, 'proposed')
  assert.ok(covered.held.some(row => row.id === dependent.id && row.reason === 'dependency'))

  f.advance()
  const incomplete = f.view()
  incomplete.items = incomplete.items.filter(row => row.id !== newer.id)
  assert.equal((await f.scheduler.propose(incomplete)).state, 'held')
  const complete = await f.scheduler.propose(f.view())
  assert.equal(complete.state, 'proposed')
  assert.ok(!ids(complete).a.includes(dependent.id))
  assert.equal(f.writes(), 0)
})

test('an omitted eligible queue entry holds even before the canonical ledger contains it', async () => {
  const f = fixture()
  f.item(1)
  const absent = f.item(2, {queueOnly: true})
  f.lane('a')
  const incomplete = f.view()
  incomplete.items = incomplete.items.filter(row => row.id !== absent.id)
  assert.equal((await f.scheduler.propose(incomplete)).state, 'held')
  assert.equal(f.writes(), 0)
})

test('an omitted canonical ready entry holds even without a queue reference', async () => {
  const f = fixture()
  f.item(1)
  const absent = f.item(2, {ledgerOnly: true})
  f.lane('a')
  const incomplete = f.view()
  incomplete.items = incomplete.items.filter(row => row.id !== absent.id)
  assert.equal((await f.scheduler.propose(incomplete)).state, 'held')
  assert.equal(f.writes(), 0)
})

test('moving an original prerequisite or its successor to another slice cannot reactivate it', async () => {
  const f = fixture()
  const original = f.item(1)
  const newer = f.item(2, {slice: original.slice, revision: original.revision + 1})
  const dependent = f.item(3, {dependencies: [{id: original.id, revision: original.revision}]})
  f.claim(original)
  f.finish(original)
  f.lane('a')
  const covered = await f.scheduler.propose(f.view())
  assert.equal(covered.state, 'proposed')
  assert.ok(!ids(covered).a.includes(dependent.id))
  for (const [index, row] of [original, newer].entries()) {
    f.advance()
    const changed = f.view()
    changed.items.find(candidate => candidate.id === row.id).slice = pin(['moved slice', index])
    assert.equal((await f.scheduler.propose(changed)).state, 'held')
  }
  const recovered = await f.scheduler.propose(f.view())
  assert.equal(recovered.state, 'proposed')
  assert.ok(!ids(recovered).a.includes(dependent.id))
  assert.equal(f.writes(), 0)
})

async function rejectApprovalReplay(field) {
  const f = fixture()
  const item = f.item(1)
  f.claim(item)
  f.finish(item)
  f.review(item, 'review-ready', 26)
  f.review(item, 'approved', 29, 0)
  const base = oid('approval target base')
  f.integrations.push({kind: 'integration', receipt: pin('approval target integration'), assignment: item.id,
    head: item.head, reviewedHead: item.head, base, liveBase: base, branch: 'selected',
    verified: true, approved: true, checksPassed: true, startedMs: 10, integratedMs: 30, defects: []})
  const original = await f.scheduler.propose(f.view())
  assert.equal(original.state, 'proposed')
  assert.equal(original.metrics.integrations.count, 1)
  f.advance()
  const rewritten = f.view()
  if (field === 'head') {
    const changedHead = oid('different reviewed head')
    rewritten.items[0].head = changedHead
    rewritten.integrations[0].head = changedHead
    rewritten.integrations[0].reviewedHead = changedHead
  } else {
    rewritten.items[0].slice = pin('different reviewed slice')
  }
  assert.equal((await f.scheduler.propose(rewritten)).state, 'held')
  const retained = await f.scheduler.propose(f.view())
  assert.equal(retained.state, 'proposed')
  assert.equal(retained.metrics.integrations.count, 1)
  assert.equal(f.writes(), 0)
}

test('retained approval cannot follow an integration to a changed head at the same item revision',
  () => rejectApprovalReplay('head'))

test('retained approval cannot move to another slice at the same item revision',
  () => rejectApprovalReplay('slice'))
