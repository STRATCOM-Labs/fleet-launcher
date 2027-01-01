import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {test} from 'node:test'
import {createComposeLifecycle} from './compose-lifecycle.mjs'

const pin = name => createHash('sha256').update(name).digest('hex')
const digest = value => pin(JSON.stringify(value))
const head = name => pin(name).slice(0, 40)
function freeze(value) {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child)
    Object.freeze(value)
  }
  return value
}

const image = 'example.invalid/synthetic/worker@sha256:' + pin('image')
const service = {
  image, platform: 'linux/amd64', pull_policy: 'never', network_mode: 'none',
  user: '65532:65532', privileged: false, read_only: true, cap_drop: ['ALL'],
  security_opt: ['no-new-privileges:true'], init: true, ipc: 'private',
  working_dir: '/work', restart: 'no', pids_limit: 64, cpus: 0.5, mem_limit: '256m',
  memswap_limit: '256m', logging: {driver: 'none'},
  tmpfs: [
    '/work:rw,noexec,nosuid,nodev,size=33554432,mode=0700,uid=65532,gid=65532',
    '/tmp:rw,noexec,nosuid,nodev,size=8388608,mode=0700,uid=65532,gid=65532'
  ]
}
const worker = freeze({
  ...service, entrypoint: ['/usr/local/bin/fleet-worker'], command: ['--stdio-v1'],
  stdin_open: true, tty: false, healthcheck: {disable: true}, shm_size: '8m',
  ulimits: {core: 0, nofile: 128}
})
const slot = freeze({lane: 'writer-1', role: 'writer', model: 'synthetic',
  level: 'L1', capability: 'propose', budget: 1, workspace: pin('workspace')})
const body = freeze({
  version: 1, profile: 'opencode-go', provider: 'opencode', backend: 'compose',
  trust: 'synthetic', planned: 10, refId: 'syntheticRef', epoch: pin('epoch'),
  issued: 9, expires: 90, policy: pin('policy'), budget: 1, slots: [slot],
  compose: {services: {[slot.lane]: service}}
})
const plan = freeze({state: 'planned', executable: false, ...body, digest: digest(body)})
const held = {state: 'held', executable: false}

function fixture(mode = 'attached', spec = worker, selectedPlan = plan) {
  const entry = freeze({id: pin('id'), revision: 1, task: pin('task'),
    scope: pin('scope'), queue: pin('queue'), profile: selectedPlan.profile, role: slot.role,
    level: slot.level, lane: slot.lane, operation: pin('operation'), stage: 'claimed',
    owner: pin('owner'), receipt: pin('receipt')})
  const reservation = freeze({
    version: 1, plan: selectedPlan.digest, epoch: selectedPlan.epoch, backend: selectedPlan.backend,
    lane: slot.lane, workspace: slot.workspace, session: pin('session'),
    incarnation: pin('incarnation'), approval: pin('approval'), owner: entry.owner,
    refId: selectedPlan.refId, allocationHead: head('before'), head: head('claimed'),
    entry, mode, verified: true, exclusive: true, authenticated: true, original: true,
    settled: true, clear: true, expires: 80
  })
  const authorization = freeze({
    version: 2, account: pin('account'), principal: pin('principal'), channel: 'stdio-v1',
    peer: pin('peer'), challenge: pin('challenge'), plan: selectedPlan.digest, policy: selectedPlan.policy,
    epoch: selectedPlan.epoch, reservation: digest(reservation), workspace: slot.workspace,
    session: reservation.session, incarnation: reservation.incarnation,
    owner: reservation.owner, approval: reservation.approval, operation: entry.operation,
    claim: digest(entry), mode, slot: digest(slot), spec: digest(spec), issued: 11,
    expires: 70, authenticated: true, isolated: true, included: true, legacyFenced: true,
    fallback: false, unspent: true, clear: true, exclusive: true, imageVerified: true
  })
  const controller = new AbortController()
  const original = mode === 'attached' ? pin('original container') : null
  const generation = 7
  const binding = freeze({
    owner: authorization.owner, generation, reservation: authorization.reservation,
    operation: authorization.operation, lane: slot.lane, session: authorization.session,
    image: image.slice(-64), spec: authorization.spec
  })
  const absence = freeze({binding, proof: pin('positive absence'), noPriorStart: true, independent: true})
  const attempt = freeze({binding, receipt: pin('original start attempt'), durable: true})
  const start = freeze({binding, receipt: pin('original start receipt'), previous: attempt.receipt,
    incarnation: authorization.incarnation, durable: true})
  const originalObservation = freeze({binding, receipt: start.receipt, incarnation: start.incarnation,
    independent: true})
  const evidence = {
    state: original ? 'started' : 'never-started', binding, revision: 1,
    issued: 12, expires: 60, signal: controller.signal, absence: original ? null : absence,
    attempt: original ? attempt : null, start: original ? start : null,
    observation: original ? originalObservation : null, resolution: null
  }
  const observation = {
    version: 1, head: reservation.head, operation: entry.operation,
    claim: authorization.claim, claimState: 'current', owner: authorization.owner,
    session: authorization.session, incarnation: authorization.incarnation,
    peer: authorization.peer, state: original ? 'running' : 'absent',
    container: original, effective: original ? spec : null
  }
  const f = {observation, evidence, controller, attempt, now: 20, observed: 0, confirmed: [], prepared: false}
  f.ports = Object.freeze({
    authorization, reservation, approved: digest(authorization), spec,
    signal: controller.signal, generation, now: () => f.now,
    startEvidence: Object.freeze({inspect: () => Object.freeze({...f.evidence})}),
    observe: () => {
      f.observed += 1
      return f.observation
    },
    confirm: query => {
      f.confirmed.push(query)
      if (query.observation.container !== original) return false
      if (query.action !== 'prepare') return true
      if (f.prepared) return false
      f.prepared = true
      return true
    }
  })
  f.create = overrides => createComposeLifecycle(selectedPlan, slot.lane,
    overrides ? Object.freeze({...f.ports, ...overrides}) : f.ports)
  return f
}

test('preparation returns the exact approved spec and consumes one host decision', () => {
  const f = fixture('reserved')
  const lifecycle = f.create()
  assert.deepEqual(lifecycle.inspect(), {
    state: 'observed', executable: false, status: 'absent', container: null
  })
  const decision = lifecycle.prepare()
  assert.equal(decision.state, 'prepared')
  assert.equal(decision.executable, false)
  assert.deepEqual(decision.spec, worker)
  assert.ok(Object.isFrozen(decision.spec.tmpfs))
  assert.deepEqual(lifecycle.prepare(), held)
  assert.deepEqual(f.create().prepare(), held)
  assert.equal(f.confirmed.filter(query => query.action === 'prepare').length, 2)
  assert.equal(f.confirmed[1].scope.allocationHead, f.ports.reservation.allocationHead)
})

test('an original running incarnation can be inspected, attached once and retained', () => {
  const f = fixture()
  const lifecycle = f.create()
  const container = f.observation.container
  assert.deepEqual(lifecycle.inspect(), {state: 'observed', executable: false, status: 'running', container})
  assert.deepEqual(lifecycle.reattach(), {state: 'attachable', executable: false, status: 'running', container})
  assert.deepEqual(lifecycle.reattach(), held)
  assert.deepEqual(lifecycle.reconcile(), {state: 'reconciled', executable: false, status: 'running', container})
})

test('an original stopped container can be reconciled without a replacement decision', () => {
  const f = fixture()
  f.observation.state = 'stopped'
  assert.equal(f.create().reconcile().status, 'stopped')
  assert.deepEqual(f.create().reattach(), held)
  assert.deepEqual(f.create().prepare(), held)
})

test('a stopped observation cannot become a running incarnation again', () => {
  const f = fixture()
  const lifecycle = f.create()
  f.observation.state = 'stopped'
  assert.equal(lifecycle.inspect().status, 'stopped')
  f.observation.state = 'running'
  assert.deepEqual(lifecycle.reconcile(), held)
})

test('lost and ambiguous starts hold even if a later observer claims absence', () => {
  for (const status of ['ambiguous', 'start-lost', 'missing', 'creating']) {
    const f = fixture('reserved')
    f.observation.state = status
    const lifecycle = f.create()
    assert.deepEqual(lifecycle.prepare(), held)
    f.observation.state = 'absent'
    assert.deepEqual(lifecycle.prepare(), held)
    assert.equal(f.confirmed.length, 0)
  }
})

test('a lost confirmation response cannot reissue preparation', () => {
  const f = fixture('reserved')
  const lifecycle = f.create({confirm(query) {
    f.ports.confirm(query)
    throw Error('synthetic lost response')
  }})
  assert.deepEqual(lifecycle.prepare(), held)
  assert.deepEqual(lifecycle.prepare(), held)
  assert.deepEqual(f.create().prepare(), held)
  assert.equal(f.confirmed.length, 2)
})

test('unresolved claim or wrong canonical head blocks every decision', () => {
  for (const action of ['inspect', 'prepare', 'reattach', 'reconcile']) {
    const f = fixture(action === 'prepare' ? 'reserved' : 'attached')
    f.observation.claimState = 'unresolved'
    assert.deepEqual(f.create()[action](), held)
    f.observation.claimState = 'current'
    f.observation.head = head('different')
    assert.deepEqual(f.create()[action](), held)
    assert.equal(f.confirmed.length, 0)
  }
})

test('replacement and another owner, peer, session or incarnation hold', () => {
  for (const key of ['owner', 'peer', 'session', 'incarnation', 'container']) {
    const f = fixture()
    f.observation[key] = pin('replacement ' + key)
    assert.deepEqual(f.create().reattach(), held)
  }
  const f = fixture()
  const lifecycle = f.create({confirm: () => true})
  assert.equal(lifecycle.inspect().status, 'running')
  f.observation.container = pin('replacement during custody')
  assert.deepEqual(lifecycle.reconcile(), held)
})

test('altered effective configuration is rejected before confirmation', () => {
  for (const change of [
    {image: image.slice(0, -64) + pin('alternate image')},
    {network_mode: 'bridge'}, {read_only: false}, {privileged: true},
    {pids_limit: 65}, {memswap_limit: '512m'}, {platform: 'linux/arm64'},
    {environment: ['TOKEN=synthetic']}, {volumes: ['synthetic:synthetic']}
  ]) {
    const f = fixture()
    f.observation.effective = {...worker, ...change}
    assert.deepEqual(f.create().reattach(), held)
    assert.equal(f.confirmed.length, 0)
  }
})

test('an approved digest alone does not permit a different worker spec', () => {
  const altered = freeze({...worker, pids_limit: 65})
  const f = fixture('reserved', altered)
  assert.deepEqual(f.create().prepare(), held)
  assert.equal(f.observed, 0)
  const good = fixture('reserved')
  assert.deepEqual(good.create({approved: pin('bad approval')}).prepare(), held)
})

test('worker-shaped evidence alone cannot stand in for host confirmation', () => {
  const f = fixture()
  for (const confirm of [undefined, () => false, () => ({verified: true}), async () => true]) {
    assert.deepEqual(f.create({confirm}).reattach(), held)
  }
})

test('expiry, clock regression and custody loss fail closed', () => {
  const expired = fixture()
  expired.now = expired.ports.authorization.expires
  assert.deepEqual(expired.create().inspect(), held)
  const regressed = fixture()
  assert.deepEqual(regressed.create({observe() {
    regressed.now -= 1
    return regressed.observation
  }}).inspect(), held)
  const withdrawn = fixture()
  assert.deepEqual(withdrawn.create({confirm() {
    withdrawn.controller.abort()
    return true
  }}).reattach(), held)
})

test('recursive calls invalidate an in-flight decision', () => {
  const f = fixture()
  const lifecycle = f.create({confirm() {
    assert.deepEqual(lifecycle.reconcile(), held)
    return true
  }})
  assert.deepEqual(lifecycle.reattach(), held)
})

test('observation accessors and unexpected properties are rejected without reading them', () => {
  const f = fixture()
  let called = false
  Object.defineProperty(f.observation, 'container', {enumerable: true, get() {
    called = true
    return pin('unexpected')
  }})
  assert.deepEqual(f.create().inspect(), held)
  assert.equal(called, false)
  const extra = fixture()
  extra.observation.cleanup = true
  assert.deepEqual(extra.create().inspect(), held)
})

test('absence requires positive never-started evidence', () => {
  for (const state of ['held', 'unknown', 'interrupted']) {
    const f = fixture('reserved')
    f.evidence.state = state
    assert.deepEqual(f.create().prepare(), held)
    assert.equal(f.observed, 0)
  }
  const missing = fixture('reserved')
  assert.deepEqual(missing.create({startEvidence: undefined}).prepare(), held)
})

test('resolved uncertainty can only reconcile the recorded outcome', () => {
  const absent = fixture('reserved')
  Object.assign(absent.evidence, {
    state: 'resolved', absence: null, attempt: absent.attempt,
    resolution: freeze({binding: absent.evidence.binding, receipt: pin('no start settlement'),
      previous: absent.attempt.receipt, outcome: 'not-started', settled: true, independent: true})
  })
  assert.deepEqual(absent.create().prepare(), held)
  assert.deepEqual(absent.create().reconcile(), {
    state: 'reconciled', executable: false, status: 'not-started', container: null
  })
  const attached = fixture()
  Object.assign(attached.evidence, {
    state: 'resolved',
    resolution: freeze({binding: attached.evidence.binding, receipt: pin('start settlement'),
      previous: attached.evidence.start.receipt, outcome: 'started', settled: true, independent: true})
  })
  assert.deepEqual(attached.create().reattach(), held)
  assert.equal(attached.create().reconcile().status, 'started')
  attached.observation.state = 'absent'
  attached.observation.container = null
  attached.observation.effective = null
  assert.deepEqual(attached.create().reconcile(), held)
})

test('the evidence must bind original custody, specification and generation', () => {
  for (const [field, value] of [
    ['generation', 6], ['owner', pin('another owner')], ['reservation', pin('other reservation')],
    ['operation', pin('other operation')], ['lane', 'writer-2'], ['session', pin('other session')],
    ['image', pin('another image')], ['spec', pin('other spec')]
  ]) {
    const f = fixture()
    f.evidence.binding = freeze({...f.evidence.binding, [field]: value})
    assert.deepEqual(f.create().reattach(), held)
  }
  const withdrawn = fixture()
  withdrawn.evidence.signal = new AbortController().signal
  assert.deepEqual(withdrawn.create().reattach(), held)

  for (const change of [{incarnation: pin('other incarnation')}, {receipt: null}]) {
    const f = fixture()
    f.evidence.start = freeze({...f.evidence.start, ...change})
    assert.deepEqual(f.create().reattach(), held)
  }
})

test('evidence expires at its exact deadline and withdrawal cannot be restored', () => {
  const expired = fixture()
  expired.now = expired.evidence.expires
  assert.deepEqual(expired.create().inspect(), held)
  const withdrawn = fixture()
  const lifecycle = withdrawn.create()
  assert.equal(lifecycle.inspect().state, 'observed')
  withdrawn.controller.abort()
  withdrawn.evidence.signal = new AbortController().signal
  assert.deepEqual(lifecycle.reconcile(), held)
})

test('evidence revision cannot regress or substitute the original start receipt', () => {
  const regressed = fixture()
  regressed.evidence.revision = 2
  const lifecycle = regressed.create()
  assert.equal(lifecycle.inspect().state, 'observed')
  regressed.evidence.revision = 1
  assert.deepEqual(lifecycle.reconcile(), held)

  const substituted = fixture()
  const second = substituted.create()
  assert.equal(second.inspect().state, 'observed')
  const receipt = pin('substituted start receipt')
  substituted.evidence.start = freeze({...substituted.evidence.start, receipt})
  substituted.evidence.observation = freeze({...substituted.evidence.observation, receipt})
  assert.deepEqual(second.reconcile(), held)
})

test('confirmation that reaches the exact evidence deadline holds preparation', () => {
  const f = fixture('reserved')
  const lifecycle = f.create({confirm(query) {
    const accepted = f.ports.confirm(query)
    f.now = f.evidence.expires
    return accepted
  }})
  assert.deepEqual(lifecycle.prepare(), held)
  f.now -= 1
  assert.deepEqual(lifecycle.prepare(), held)
  assert.equal(f.confirmed.length, 1)
})

test('confirmation that reaches the exact authority deadline holds with live evidence', () => {
  const f = fixture()
  f.evidence.expires = f.ports.reservation.expires
  const lifecycle = f.create({confirm() {
    f.now = f.ports.authorization.expires
    return true
  }})
  assert.ok(f.ports.authorization.expires < f.evidence.expires)
  assert.deepEqual(lifecycle.reattach(), held)
})

test('the final clock sample cannot withdraw custody or move backward', () => {
  for (const interrupt of [
    f => f.controller.abort(),
    f => { f.now -= 1 }
  ]) {
    const f = fixture()
    let confirmed = false
    const lifecycle = f.create({
      now() {
        if (confirmed) interrupt(f)
        return f.now
      },
      confirm() {
        confirmed = true
        return true
      }
    })
    assert.deepEqual(lifecycle.reconcile(), held)
    assert.equal(confirmed, true)
    assert.deepEqual(lifecycle.reconcile(), held)
  }
})

test('a pinned public plan cannot use the synthetic lifecycle', () => {
  const publicBody = freeze({...body, trust: 'public'})
  const publicPlan = freeze({state: 'planned', executable: false, ...publicBody, digest: digest(publicBody)})
  const f = fixture('reserved', worker, publicPlan)
  assert.deepEqual(f.create().prepare(), held)
  assert.equal(f.observed, 0)
  assert.equal(f.confirmed.length, 0)
})
