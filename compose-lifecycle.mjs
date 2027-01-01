// Offline decisions for one original Compose reservation. The protected host
// supplies the approved worker spec, startEvidence.inspect(), and current
// container observations. This module owns no ledger, transport or runtime.
import {createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {isPromise, isProxy} from 'node:util/types'

const freeze = Object.freeze
const held = freeze({state: 'held', executable: false})
const disabled = freeze({inspect: () => held, prepare: () => held,
  reattach: () => held, reconcile: () => held})
const readAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get
const promiseThen = Promise.prototype.then
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex')
const positive = value => Number.isSafeInteger(value) && value > 0
const pin = (value, length = 64) => typeof value === 'string' &&
  value.length === length && /^[a-f0-9]+$/.test(value) && !/^0+$/.test(value)

const authorizationFields = 'version account principal channel peer challenge plan policy epoch reservation workspace session incarnation owner approval operation claim mode slot spec issued expires authenticated isolated included legacyFenced fallback unspent clear exclusive imageVerified'
const reservationFields = 'version plan epoch backend lane workspace session incarnation approval owner refId allocationHead head entry mode verified exclusive authenticated original settled clear expires'
const entryFields = 'id revision task scope queue profile role level lane operation stage owner receipt'
const evidenceFields = 'state binding revision issued expires signal absence attempt start observation resolution'
const evidenceBindingFields = 'owner generation reservation operation lane session image spec'
const observationFields = 'version head operation claim claimState owner session incarnation peer state container effective'

function check(condition) {
  if (condition !== true) throw Error('held')
}

function field(object, key) {
  check(object !== null && typeof object === 'object' && !isProxy(object))
  const descriptor = Object.getOwnPropertyDescriptor(object, key)
  check(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value') &&
    !isProxy(descriptor.value))
  return descriptor.value
}

function exact(object, fields) {
  const keys = fields.split(' ')
  check(object !== null && typeof object === 'object' && !isProxy(object) &&
    Object.getPrototypeOf(object) === Object.prototype && Reflect.ownKeys(object).length === keys.length)
  for (const key of keys) field(object, key)
  return object
}

// Take a bounded data projection. Keep insertion order for existing approval
// digests, and reject getters, proxies, sparse arrays and foreign prototypes.
function snapshot(value, immutable = false, depth = 0) {
  check(depth <= 7 && !isProxy(value))
  if (value === null || typeof value === 'boolean' || value === 0.5 ||
    (Number.isSafeInteger(value) && !Object.is(value, -0))) return value
  if (typeof value === 'string') {
    check(value.length <= 256)
    return value
  }
  check(value !== null && typeof value === 'object' && (!immutable || Object.isFrozen(value)))
  const keys = Reflect.ownKeys(value)
  if (Array.isArray(value)) {
    check(Object.getPrototypeOf(value) === Array.prototype && value.length <= 3 &&
      keys.length === value.length + 1)
    return freeze(Array.from({length: value.length}, (_, index) =>
      snapshot(field(value, String(index)), immutable, depth + 1)))
  }
  check(Object.getPrototypeOf(value) === Object.prototype && keys.length <= 40 &&
    keys.every(key => typeof key === 'string' && /^[a-zA-Z0-9_-]{1,48}$/.test(key)))
  return freeze(Object.fromEntries(keys.map(key =>
    [key, snapshot(field(value, key), immutable, depth + 1)])))
}

function sync(result) {
  if (isPromise(result)) {
    if (Object.getPrototypeOf(result) === Promise.prototype && !Object.hasOwn(result, 'constructor')) {
      Reflect.apply(promiseThen, result, [undefined, () => undefined])
    }
    throw Error('held')
  }
  return result
}

// The isolation contract supplies the approved spec. Check its complete
// contents against the pinned plan and the permitted worker-only additions.
function verifySpec(plan, lane, spec) {
  const service = plan.compose.services[lane]
  check(service !== undefined && typeof service.image === 'string' &&
    /^[a-z0-9]+(?:[.-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[a-f0-9]{64}$/.test(service.image) &&
    pin(service.image.slice(-64)))
  const restrictions = {
    image: service.image, platform: 'linux/amd64', pull_policy: 'never', network_mode: 'none',
    user: '65532:65532', privileged: false, read_only: true, cap_drop: ['ALL'],
    security_opt: ['no-new-privileges:true'], init: true, ipc: 'private',
    working_dir: '/work', restart: 'no', pids_limit: 64, cpus: 0.5, mem_limit: '256m',
    memswap_limit: '256m', logging: {driver: 'none'},
    tmpfs: [
      '/work:rw,noexec,nosuid,nodev,size=33554432,mode=0700,uid=65532,gid=65532',
      '/tmp:rw,noexec,nosuid,nodev,size=8388608,mode=0700,uid=65532,gid=65532'
    ]
  }
  check(isDeepStrictEqual(service, restrictions) && isDeepStrictEqual(spec, {
    ...service, entrypoint: ['/usr/local/bin/fleet-worker'], command: ['--stdio-v1'],
    stdin_open: true, tty: false, healthcheck: {disable: true}, shm_size: '8m',
    ulimits: {core: 0, nofile: 128}
  }))
}

function bind(plan, lane, authorization, reservation, spec, approved, generation) {
  const {state, executable, digest: planDigest, ...body} = plan
  check(state === 'planned' && executable === false && digest(body) === planDigest &&
    plan.version === 1 && plan.backend === 'compose' && plan.profile === 'opencode-go' &&
    plan.provider === 'opencode' && plan.trust === 'synthetic' &&
    positive(plan.planned) && positive(plan.expires) && plan.planned < plan.expires &&
    typeof lane === 'string' && /^(writer|helper|advisor)-[1-9][0-9]?$/.test(lane) &&
    positive(generation) && Array.isArray(plan.slots) && plan.slots.length <= 3)
  const slots = plan.slots.filter(slot => slot.lane === lane)
  check(slots.length === 1)
  const [slot] = slots
  verifySpec(plan, lane, spec)

  const a = exact(authorization, authorizationFields)
  const r = exact(reservation, reservationFields)
  const entry = exact(r.entry, entryFields)
  check(a.version === 2 && a.channel === 'stdio-v1' && a.fallback === false &&
    pin(approved) && digest(a) === approved && digest(r) === a.reservation &&
    planDigest === a.plan && planDigest === r.plan && a.policy === plan.policy &&
    a.epoch === plan.epoch && r.epoch === plan.epoch && r.refId === plan.refId &&
    r.version === 1 && r.backend === 'compose' && r.lane === lane && entry.lane === lane &&
    a.workspace === slot.workspace && r.workspace === slot.workspace && a.slot === digest(slot) &&
    entry.stage === 'claimed' && positive(entry.revision) &&
    [entry.id, entry.task, entry.scope, entry.queue, entry.receipt].every(value => pin(value)) &&
    entry.profile === plan.profile && entry.role === slot.role &&
    entry.level === slot.level && a.operation === entry.operation && a.owner === entry.owner &&
    a.claim === digest(entry) && a.spec === digest(spec) &&
    ['reserved', 'attached'].includes(a.mode) && r.mode === a.mode &&
    pin(r.head, 40) && pin(r.allocationHead, 40) && r.head !== r.allocationHead &&
    positive(a.issued) && positive(a.expires) && positive(r.expires) &&
    plan.planned <= a.issued && a.issued < a.expires && a.expires <= r.expires &&
    r.expires <= plan.expires)
  for (const key of ['session', 'incarnation', 'workspace', 'owner', 'approval']) {
    check(a[key] === r[key])
  }
  for (const key of ['authenticated', 'isolated', 'included', 'legacyFenced',
    'unspent', 'clear', 'exclusive', 'imageVerified']) check(a[key])
  for (const key of ['verified', 'exclusive', 'authenticated', 'original', 'settled', 'clear']) {
    check(r[key])
  }
  const pins = [a.principal, a.peer, a.challenge, a.plan, a.policy, a.epoch, a.reservation,
    a.workspace, a.session, a.incarnation, a.owner, a.approval, a.operation, a.claim, a.slot, a.spec]
  check(pin(a.account) && pins.every(value => pin(value)) && new Set(pins).size === pins.length)

  return freeze({
    plan: planDigest, lane, approved, generation, reservation: a.reservation, refId: r.refId,
    head: r.head, allocationHead: r.allocationHead, owner: a.owner, operation: a.operation,
    claim: a.claim, session: a.session, incarnation: a.incarnation, peer: a.peer,
    image: spec.image, imageDigest: spec.image.slice(-64), spec: a.spec
  })
}

// Consume the exact frozen projection from createStartEvidence(). The
// provider authenticates the chain. Retain its original binding identity
// and scope before using its conclusion alongside the container observation.
function startView(raw, scope, signal, mode, issued, previous) {
  const evidence = exact(raw, evidenceFields)
  const binding = exact(evidence.binding, evidenceBindingFields)
  check(Object.isFrozen(evidence) && Object.isFrozen(binding) && evidence.signal === signal &&
    binding.image === scope.imageDigest && positive(evidence.revision) &&
    positive(evidence.issued) && positive(evidence.expires) &&
    issued <= evidence.issued && evidence.issued < evidence.expires)
  for (const key of ['owner', 'generation', 'reservation', 'operation', 'lane', 'session', 'spec']) {
    check(binding[key] === scope[key])
  }

  function pinnedRecord(value, fields) {
    const record = exact(value, 'binding ' + fields)
    check(Object.isFrozen(record) && record.binding === binding)
    return record
  }

  const {state, absence, attempt, start, observation, resolution} = evidence
  if (state === 'never-started') {
    const proof = pinnedRecord(absence, 'proof noPriorStart independent')
    check(mode === 'reserved' && pin(proof.proof) && proof.noPriorStart === true &&
      proof.independent === true && attempt === null && start === null &&
      observation === null && resolution === null)
  } else {
    check(absence === null && ['started', 'resolved'].includes(state))
    const first = pinnedRecord(attempt, 'receipt durable')
    check(pin(first.receipt) && first.durable === true)
    const result = state === 'resolved'
      ? pinnedRecord(resolution, 'receipt previous outcome settled independent') : null
    if (result) {
      check(['started', 'not-started'].includes(result.outcome) && pin(result.receipt) &&
        result.settled === true && result.independent === true)
    } else {
      check(resolution === null)
    }
    if (state === 'started' || result?.outcome === 'started') {
      const original = pinnedRecord(start, 'receipt previous incarnation durable')
      const observed = pinnedRecord(observation, 'receipt incarnation independent')
      check(mode === 'attached' && original.incarnation === scope.incarnation &&
        observed.incarnation === original.incarnation && original.durable === true &&
        observed.independent === true && pin(original.receipt) &&
        observed.receipt === original.receipt && original.previous === first.receipt &&
        (!result || result.previous === original.receipt))
    } else {
      check(mode === 'reserved' && start === null && observation === null &&
        result.previous === first.receipt)
    }
  }

  check(!previous || (previous.binding === binding && previous.revision === evidence.revision &&
    isDeepStrictEqual(previous, evidence)))
  return evidence
}

function containerView(raw, scope, evidence, spec) {
  const observed = exact(snapshot(raw), observationFields)
  check(observed.version === 1 && observed.claimState === 'current')
  for (const key of ['head', 'operation', 'claim', 'owner', 'session', 'incarnation', 'peer']) {
    check(observed[key] === scope[key])
  }
  if (evidence.start === null) {
    check(observed.state === 'absent' && observed.container === null && observed.effective === null)
  } else {
    check(['running', 'stopped'].includes(observed.state) && pin(observed.container) &&
      isDeepStrictEqual(observed.effective, spec))
  }
  return observed
}

// Port methods are synchronous host capabilities. The host's confirmation
// must compare the exact protected claim, uninterrupted custody, evidence
// revision and independently authenticated observation under its exclusion.
// A prepare confirmation must use the existing host's single decision for
// that claim. It cannot be recovered from container absence or replayed after
// a lost response. An offline return value never authorizes a runtime effect.
export function createComposeLifecycle(plan, lane, ports) {
  try {
    check(arguments.length === 3)
    const source = exact(ports, 'authorization reservation approved spec signal generation now startEvidence observe confirm')
    check(Object.isFrozen(source))
    const {approved, signal, generation, now, startEvidence, observe, confirm} = source
    const inspectStart = field(exact(startEvidence, 'inspect'), 'inspect')
    check(Object.isFrozen(startEvidence) && [now, inspectStart, observe, confirm]
      .every(method => typeof method === 'function'))
    const authorization = snapshot(source.authorization, true)
    const reservation = snapshot(source.reservation, true)
    const spec = snapshot(source.spec, true)
    const scope = bind(snapshot(plan, true), lane, authorization, reservation, spec, approved, generation)

    let heldPermanently = false
    let busy = false
    let attached = false
    let prepared = false
    let last = 0
    let previousEvidence
    let previousObservation
    function active() {
      check(!heldPermanently && Reflect.apply(readAborted, signal, []) === false)
    }
    function clock() {
      active()
      const current = sync(now.call(source))
      active()
      check(positive(current) && current >= last && current >= authorization.issued &&
        current < authorization.expires)
      last = current
      return current
    }
    function decide(action, argumentCount) {
      if (heldPermanently || prepared || (action === 'reattach' && attached)) return held
      if (busy || argumentCount !== 0) {
        heldPermanently = true
        return held
      }
      busy = true
      try {
        const first = clock()
        const evidence = startView(sync(inspectStart.call(startEvidence)), scope, signal,
          authorization.mode, authorization.issued, previousEvidence)
        active()
        check(evidence.issued <= first && first < evidence.expires)
        const observed = containerView(sync(observe.call(source, scope)), scope, evidence, spec)
        const current = clock()
        check(current < evidence.expires)
        if (previousObservation) {
          check(observed.container === previousObservation.container &&
            (previousObservation.state !== 'stopped' || observed.state === 'stopped'))
        }
        if (action === 'prepare') check(evidence.state === 'never-started')
        if (action === 'reattach') check(evidence.state === 'started' && observed.state === 'running')
        if (action === 'reconcile') check(['started', 'resolved'].includes(evidence.state))
        check(sync(confirm.call(source, freeze({
          action, scope, evidence, observation: observed, now: current
        }))) === true)
        const finalTime = clock()
        check(finalTime < evidence.expires)
        previousEvidence = evidence
        previousObservation = observed
        if (action === 'prepare') {
          prepared = true
          return freeze({state: 'prepared', executable: false, spec})
        }
        if (action === 'reattach') attached = true
        const state = {inspect: 'observed', reattach: 'attachable', reconcile: 'reconciled'}[action]
        const status = evidence.state === 'resolved' ? evidence.resolution.outcome : observed.state
        return freeze({state, executable: false, status, container: observed.container})
      } catch {
        heldPermanently = true
        return held
      } finally {
        busy = false
      }
    }
    active()
    return freeze({
      inspect() { return decide('inspect', arguments.length) },
      prepare() { return decide('prepare', arguments.length) },
      reattach() { return decide('reattach', arguments.length) },
      reconcile() { return decide('reconcile', arguments.length) }
    })
  } catch {
    return disabled
  }
}
