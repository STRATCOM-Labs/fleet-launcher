// Run beside the sealed offline source assembly. These fixtures project the
// existing R4 gates and receipts from inert data, with no ledger writes or I/O.
import assert from 'node:assert/strict'
import {test} from 'node:test'
import {createComposeAttachedGuard} from './compose-attached-guard.mjs'
import {planBackend} from './compose-backend.mjs'
import {workerSpec} from './compose-isolation.mjs'
import {createStartEvidence} from './compose-start-evidence.mjs'
import {digestValue as pin} from './compose-fixtures.mjs'

const freeze = Object.freeze
const oid = value => pin(value).slice(0, 40)
function fixture() {
  const profile = freeze({
    version: 1, site: 'home', backend: 'compose', profile: 'opencode-go',
    provider: 'opencode', image: 'example.invalid/synthetic/worker@sha256:' + pin('image'),
    trust: 'synthetic', includedOnly: true, fallback: false,
    roles: [freeze({role: 'writer', model: 'synthetic', level: 'L1', capability: 'propose',
      count: 1, budget: 1})]
  })
  const plan = planBackend(profile, {
    refId: 'REF_synthetic', profileDigest: pin(profile), epoch: pin('epoch'),
    authenticated: true, verified: true, protected: true, exclusive: true,
    legacyFenced: true, approvalCurrent: true, clear: true, included: true,
    fallback: false, paused: false, capacity: 1, occupied: 0, goActive: 0,
    helperLimit: 0, helpersActive: 0, budget: 1, committed: 0, issued: 10, expires: 100
  }, {}, 20)
  const slot = plan.slots[0]
  const generation = 7
  const controller = new AbortController()
  const {signal} = controller
  const entry = freeze({
    id: pin('id'), revision: 1, task: pin('task'), scope: pin('scope'), queue: pin('queue'),
    profile: plan.profile, role: slot.role, level: slot.level, lane: slot.lane,
    operation: pin('operation'), stage: 'claimed', owner: pin('owner'), receipt: pin('claim receipt')
  })
  const r = freeze({
    version: 1, plan: plan.digest, epoch: plan.epoch, backend: plan.backend,
    lane: slot.lane, workspace: slot.workspace, session: pin('session'),
    incarnation: pin('incarnation'), approval: pin('approval'), owner: entry.owner,
    refId: plan.refId, allocationHead: oid('allocated'), head: oid('claimed'), entry,
    mode: 'attached', verified: true, exclusive: true, authenticated: true, original: true,
    settled: true, clear: true, expires: 90
  })
  const effective = workerSpec(profile.image)
  const a = freeze({
    version: 2, account: pin('account'), principal: pin('principal'), channel: 'stdio-v1',
    peer: pin('peer'), challenge: pin('challenge'), plan: plan.digest, policy: plan.policy,
    epoch: plan.epoch, reservation: pin(r), workspace: slot.workspace, session: r.session,
    incarnation: r.incarnation, owner: r.owner, approval: r.approval, operation: entry.operation,
    claim: pin(entry), mode: r.mode, slot: pin(slot), spec: pin(effective), issued: 20, expires: 80,
    authenticated: true, isolated: true, included: true, legacyFenced: true, fallback: false,
    unspent: true, clear: true, exclusive: true, imageVerified: true
  })
  const enrollment = freeze({reservation: r, authorization: a, approved: pin(a), effective})
  const table = freeze({expires: 95})
  const term = Object.preventExtensions(Object.defineProperty({}, 'current', {
    value: table, enumerable: true, configurable: true, writable: false
  }))
  const allocation = freeze({
    space: freeze({}), approval: r.approval, head: r.allocationHead, operation: entry.operation,
    table, term
  })
  const evidenceBinding = freeze({
    owner: r.owner, generation, reservation: a.reservation, operation: entry.operation,
    lane: r.lane, session: r.session, image: profile.image.slice(-64), spec: a.spec
  })
  const anchor = freeze({version: 1, binding: evidenceBinding, revision: 3, issued: 20,
    expires: 95, signal})
  const attempt = freeze({binding: evidenceBinding, receipt: pin('start attempt receipt'), durable: true})
  const start = freeze({binding: evidenceBinding, receipt: pin('start receipt'),
    previous: attempt.receipt, incarnation: r.incarnation, durable: true})
  const seenStart = freeze({binding: evidenceBinding, receipt: start.receipt, incarnation: r.incarnation,
    independent: true})
  const sourceView = {
    ...anchor, expires: 60, authenticated: true, exclusive: true, complete: true, state: 'started',
    absence: null, attempt, start, observation: seenStart, resolution: null
  }
  const f = {now: 30, sourceView, term, controller, seen: [], observations: [], patch: null}
  const startEvidence = createStartEvidence(freeze({
    now: () => f.now,
    inspect(original) {
      assert.equal(original, anchor)
      return freeze({...sourceView})
    }
  }), anchor)

  const checkpoint = (head, entry, journal) => freeze({head, entry, journal, allocation})
  const binding = pin('existing handoff binding')
  const container = pin('original container')
  const attach = checkpoint(r.head, a.claim, pin('empty journal'))
  const disclose = checkpoint(oid('intent'), pin('intent entry'), pin('consume journal'))
  const pickup = checkpoint(oid('pickup'), pin('pickup entry'), pin('pickup journal'))
  const complete = checkpoint(oid('complete'), pin('complete entry'), pin('terminal journal'))
  const canonical = {attach, disclose, infer: pickup, reply: pickup, complete}
  const settlement = freeze({operation: entry.operation, owner: r.owner,
    receipt: pin('original terminal receipt'), ack: pin('original acknowledgment')})
  const originalProof = {binding: evidenceBinding, start, attempt, observation: seenStart}

  let observed
  const ports = freeze({
    generation, signal, allocation, startEvidence, now: () => f.now,
    observe(window) {
      const current = canonical[window.phase]
      const containerView = freeze({
        version: 1, head: current.head, operation: entry.operation, claim: a.claim,
        claimState: 'current', owner: r.owner, session: r.session, incarnation: r.incarnation,
        peer: a.peer, state: 'running', container, effective, ...f.patch?.containerView
      })
      observed = freeze({generation, entry: current.entry, journal: current.journal,
        binding: window.phase === 'attach' ? null : binding, containerView, ...f.patch?.observation})
      f.observations.push(window.phase)
      return observed
    },
    confirm(query) {
      f.seen.push(query.phase)
      const current = canonical[query.phase]
      const accepted = query.observation === observed && query.checkpoint.allocation === allocation &&
        query.checkpoint.head === current.head && query.checkpoint.entry === current.entry &&
        query.checkpoint.journal === current.journal && query.scope.approved === enrollment.approved &&
        query.scope.claim === a.claim && query.scope.generation === generation &&
        query.scope.session === r.session && query.scope.incarnation === r.incarnation &&
        query.observation.containerView.container === container && query.evidence.signal === signal &&
        Object.keys(originalProof).every(key => query.evidence[key] === originalProof[key]) &&
        (query.phase === 'complete' ? query.settlement === settlement : query.settlement === null)
      f.onConfirm?.(query)
      return accepted && !f.refuse
    }
  })
  f.create = overrides => createComposeAttachedGuard(plan, enrollment,
    overrides ? freeze({...ports, ...overrides}) : ports)
  return {...f, state: f, lifecycle: f.create(), binding, attach, disclose, pickup, complete, settlement}
}

function throughDisclosure(f) {
  assert.equal(f.lifecycle.attach(f.attach), true)
  assert.equal(f.lifecycle.disclose(f.disclose, f.binding), true)
}

function throughReply(f) {
  throughDisclosure(f)
  assert.equal(f.lifecycle.infer(f.pickup, f.binding), true)
  assert.equal(f.lifecycle.reply(f.pickup, f.binding), true)
}

test('original synthetic attachment remains in custody through terminal settlement', () => {
  const f = fixture()
  throughReply(f)
  f.state.patch = {containerView: {state: 'stopped'}}
  assert.equal(f.lifecycle.complete(f.complete, f.binding, f.settlement), true)
  assert.deepEqual(f.seen, ['attach', 'disclose', 'infer', 'reply', 'complete'])
  assert.deepEqual(f.observations, f.seen)
  assert.equal(f.lifecycle.complete(f.complete, f.binding, f.settlement), false)
})

test('lack of confirmed original attachment permanently withholds disclosure', () => {
  const missing = fixture()
  assert.equal(missing.lifecycle.disclose(missing.disclose, missing.binding), false)
  assert.equal(missing.lifecycle.attach(missing.attach), false)
  assert.deepEqual(missing.seen, [])

  const rejected = fixture()
  rejected.state.patch = {containerView: {container: pin('same-label replacement')}}
  assert.equal(rejected.lifecycle.attach(rejected.attach), false)
  rejected.state.patch = null
  assert.equal(rejected.lifecycle.disclose(rejected.disclose, rejected.binding), false)
  assert.deepEqual(rejected.seen, ['attach'])
})

test('withdrawn or changed durable start evidence cannot authorize inference', () => {
  for (const change of [{state: 'unknown'}, {revision: 4}, {authenticated: false}]) {
    const f = fixture()
    throughDisclosure(f)
    const original = {...f.sourceView}
    Object.assign(f.sourceView, change)
    assert.equal(f.lifecycle.infer(f.pickup, f.binding), false)
    Object.assign(f.sourceView, original)
    assert.equal(f.lifecycle.infer(f.pickup, f.binding), false)
    assert.deepEqual(f.seen, ['attach', 'disclose'])
  }
})

test('fresh container observations must match the original generation, session, claim and spec', () => {
  const controls = [
    {observation: {generation: 8}},
    {containerView: {session: pin('new session')}},
    {containerView: {incarnation: pin('new incarnation')}},
    {containerView: {container: pin('observed replacement')}},
    {containerView: {claim: pin('unknown claim')}},
    {containerView: {claimState: 'unresolved'}},
    {containerView: {effective: freeze({network_mode: 'bridge'})}}
  ]
  for (const patch of controls) {
    const f = fixture()
    throughDisclosure(f)
    f.state.patch = patch
    assert.equal(f.lifecycle.infer(f.pickup, f.binding), false)
    assert.deepEqual(f.seen, ['attach', 'disclose'])
  }
})

test('reply requires the exact inference checkpoint and delivery binding', () => {
  for (const change of ['binding', 'journal', 'head', 'allocation']) {
    const f = fixture()
    throughDisclosure(f)
    assert.equal(f.lifecycle.infer(f.pickup, f.binding), true)
    const checkpoint = change === 'binding' ? f.pickup : freeze({...f.pickup, [change]: pin('substitute')})
    const binding = change === 'binding' ? pin('other binding') : f.binding
    assert.equal(f.lifecycle.reply(checkpoint, binding), false)
    assert.equal(f.lifecycle.reply(f.pickup, f.binding), false)
  }
})

test('a late loss of the original signal or allocation blocks reply', () => {
  for (const interrupt of [
    f => f.controller.abort(),
    f => { assert.equal(Reflect.deleteProperty(f.term, 'current'), true) }
  ]) {
    const f = fixture()
    throughDisclosure(f)
    assert.equal(f.lifecycle.infer(f.pickup, f.binding), true)
    f.state.onConfirm = () => interrupt(f)
    assert.equal(f.lifecycle.reply(f.pickup, f.binding), false)
    assert.equal(f.lifecycle.complete(f.complete, f.binding, f.settlement), false)
  }
})

test('confirmation that reaches either exact protected expiry withholds the phase', () => {
  for (const [evidenceExpiry, limit] of [[60, 60], [90, 80]]) {
    const f = fixture()
    f.sourceView.expires = evidenceExpiry
    throughDisclosure(f)
    f.state.onConfirm = () => { f.state.now = limit }
    assert.equal(f.lifecycle.infer(f.pickup, f.binding), false)
    assert.equal(f.lifecycle.reply(f.pickup, f.binding), false)
  }
})

test('terminal completion requires the original durable acknowledged settlement', () => {
  const f = fixture()
  throughReply(f)
  const uncertain = freeze({...f.settlement, ack: pin('unconfirmed acknowledgment')})
  assert.equal(f.lifecycle.complete(f.complete, f.binding, uncertain), false)
  assert.equal(f.lifecycle.complete(f.complete, f.binding, f.settlement), false)
  assert.deepEqual(f.seen, ['attach', 'disclose', 'infer', 'reply', 'complete'])
})

test('a reentrant confirmation fails the original gate and the nested gate', () => {
  const f = fixture()
  throughDisclosure(f)
  f.state.onConfirm = () => {
    assert.equal(f.lifecycle.reply(f.pickup, f.binding), false)
  }
  assert.equal(f.lifecycle.infer(f.pickup, f.binding), false)
  assert.equal(f.lifecycle.infer(f.pickup, f.binding), false)
})
