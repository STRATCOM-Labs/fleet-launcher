// Synchronous, offline guards for one already-claimed Compose attachment.
// Attach after Host R4 binds the committed claim, before advancing to intent.
// Gate disclosure with the dispatched-disclose checkpoint, inference and
// reply with the original pickup checkpoint, and completion after the host's
// terminal-v1 settlement. R4 retains its four-argument constructor and owns
// every effect, the allocation, and all canonical transitions.
import {isPromise, isProxy} from 'node:util/types'
import {createComposeLifecycle} from './compose-lifecycle.mjs'

const freeze = Object.freeze
const readAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get
const promiseThen = Promise.prototype.then
const denied = freeze({
  attach: () => false, disclose: () => false, infer: () => false,
  reply: () => false, complete: () => false
})
const positive = value => Number.isSafeInteger(value) && value > 0
const pin = (value, length = 64) => typeof value === 'string' &&
  value.length === length && /^[a-f0-9]+$/.test(value) && !/^0+$/.test(value)
const viewFields = 'version head operation claim claimState owner session incarnation peer state container effective'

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

function record(value, fields, immutable = true) {
  const keys = fields.split(' ')
  check(value !== null && typeof value === 'object' && !isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && (!immutable || Object.isFrozen(value)) &&
    Reflect.ownKeys(value).length === keys.length)
  for (const key of keys) field(value, key)
  return value
}

// Compare known frozen trees without getters or a foreign serialization
// method. The evidence's original signal is an opaque identity.
function matches(value, original, signal) {
  check(!isProxy(value))
  if (original === null || typeof original !== 'object' || original === signal) {
    check(Object.is(value, original))
    return
  }
  check(value !== null && typeof value === 'object' && Object.isFrozen(value) &&
    Object.getPrototypeOf(value) === Object.getPrototypeOf(original) &&
    Reflect.ownKeys(value).length === Reflect.ownKeys(original).length)
  if (Array.isArray(original)) check(Array.isArray(value) && value.length === original.length)
  for (const key of Object.keys(original)) matches(field(value, key), field(original, key), signal)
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

// The original provider owns these synchronous ports. observe(window) reads
// an independent protected container observation, separate from startEvidence.
// Its frozen result has generation, entry, journal, binding, and containerView.
// confirm(query) compares that exact observation and evidence against the
// existing canonical checkpoint and uninterrupted original custody, under
// the host's exclusion. now() must apply the host's retained deadlines.
// The host uses each true result only at its matching synchronous gate.
export function createComposeAttachedGuard(plan, enrollment, ports) {
  try {
    check(arguments.length === 3)
    const {reservation, authorization, approved, effective} =
      record(enrollment, 'reservation authorization approved effective')
    const source = record(ports, 'generation signal allocation startEvidence now observe confirm')
    const {generation, signal, allocation, startEvidence, now, observe, confirm} = source
    const inspectStart = record(startEvidence, 'inspect').inspect
    check(positive(generation) && [inspectStart, now, observe, confirm]
      .every(method => typeof method === 'function'))
    const {term, table, head, operation, approval} =
      record(allocation, 'space approval head operation table term')
    check(term !== null && typeof term === 'object' && Object.getPrototypeOf(term) === Object.prototype &&
      !Object.isExtensible(term) && table !== null && typeof table === 'object' && Object.isFrozen(table) &&
      head === field(reservation, 'allocationHead') && operation === field(authorization, 'operation') &&
      approval === field(authorization, 'approval'))
    const issued = field(authorization, 'issued')
    const limits = [field(plan, 'expires'), field(authorization, 'expires'),
      field(reservation, 'expires'), field(table, 'expires')]
    check(positive(issued) && limits.every(positive))
    const expires = Math.min(...limits)
    check(issued < expires)

    let state = 'fresh'
    let checking = false
    let last = 0
    let original
    let delivery
    let retainedCheckpoint
    const heads = new Set()

    function active() {
      const current = Object.getOwnPropertyDescriptor(term, 'current')
      check(state !== 'held' && Reflect.apply(readAborted, signal, []) === false &&
        current?.enumerable === true && current.configurable === true &&
        current.writable === false && current.value === table)
    }

    function clock() {
      active()
      const current = sync(now.call(source))
      active()
      check(positive(current) && current >= issued && current >= last && current < expires)
      last = current
      return current
    }

    function checkpointView(value) {
      // R4 checkpoints are data records. Copy the three digests and retain
      // the original allocation by identity.
      const current = record(value, 'head entry journal allocation', false)
      check(current.allocation === allocation && pin(current.head, 40) &&
        pin(current.entry) && pin(current.journal))
      return freeze({...current})
    }

    function read(window) {
      const observed = record(sync(observe.call(source, window)),
        'generation entry journal binding containerView')
      const c = record(observed.containerView, viewFields)
      check(observed.generation === generation && observed.entry === window.checkpoint.entry &&
        observed.journal === window.checkpoint.journal && observed.binding === window.binding &&
        c.version === 1 && c.head === window.checkpoint.head && c.claimState === 'current' &&
        c.operation === window.scope.operation && c.claim === window.scope.claim &&
        c.owner === window.scope.owner && c.session === window.scope.session &&
        c.incarnation === window.scope.incarnation && c.peer === window.scope.peer &&
        pin(c.container) && (c.state === 'running' || (window.phase === 'complete' && c.state === 'stopped')))
      if (original) {
        check(c.container === original.observation.containerView.container)
        matches(c.effective, original.observation.containerView.effective)
      }
      active()
      return observed
    }

    function decision(expected, next, accept) {
      if (checking || state !== expected) {
        state = 'held'
        return false
      }
      checking = true
      try {
        active()
        accept()
        active()
        state = next
        return true
      } catch {
        state = 'held'
        return false
      } finally {
        checking = false
      }
    }

    function attach(value) {
      return decision('fresh', 'attached', () => {
        check(arguments.length === 1)
        const checkpoint = checkpointView(value)
        let candidate
        let observation
        const lifecycle = createComposeLifecycle(plan, reservation.lane, freeze({
          reservation, authorization, approved, spec: effective, signal, generation,
          startEvidence, now: clock,
          observe(scope) {
            check(checkpoint.head === scope.head && checkpoint.entry === scope.claim)
            const window = freeze({phase: 'attach', scope, checkpoint, binding: null, settlement: null})
            observation = read(window)
            return observation.containerView
          },
          confirm(query) {
            check(query.action === 'reattach' && observation !== undefined)
            matches(observation.containerView, query.observation)
            const confirmed = freeze({
              phase: 'attach', scope: query.scope, checkpoint, binding: null, settlement: null,
              evidence: query.evidence, observation, now: query.now
            })
            check(sync(confirm.call(source, confirmed)) === true)
            candidate = confirmed
            active()
            return true
          }
        }))
        const result = lifecycle.reattach()
        check(result.state === 'attachable' && candidate !== undefined &&
          result.container === candidate.observation.containerView.container)
        original = candidate
        retainedCheckpoint = checkpoint
        heads.add(checkpoint.head)
      })
    }

    function phase(name, value, binding, settlement, argumentCount) {
      const [previous, next] = {
        disclose: ['attached', 'disclosed'],
        infer: ['disclosed', 'inferred'],
        reply: ['inferred', 'replied'],
        complete: ['replied', 'finished']
      }[name]
      return decision(previous, next, () => {
        check(argumentCount === (name === 'complete' ? 3 : 2) && pin(binding) &&
          (name === 'disclose' || delivery === binding))
        const before = clock()
        const evidence = sync(inspectStart.call(startEvidence))
        check(field(evidence, 'binding') === original.evidence.binding)
        matches(evidence, original.evidence, signal)
        active()
        check(evidence.issued <= before && before < evidence.expires)
        const checkpoint = checkpointView(value)
        if (name === 'reply') {
          check(checkpoint.head === retainedCheckpoint.head && checkpoint.entry === retainedCheckpoint.entry &&
            checkpoint.journal === retainedCheckpoint.journal)
        } else {
          check(!heads.has(checkpoint.head) && checkpoint.entry !== retainedCheckpoint.entry &&
            checkpoint.journal !== retainedCheckpoint.journal)
        }
        if (name === 'complete') {
          record(settlement, 'operation owner receipt ack')
          check(settlement.operation === original.scope.operation && settlement.owner === original.scope.owner &&
            pin(settlement.receipt) && pin(settlement.ack))
        }
        const window = freeze({phase: name, scope: original.scope, checkpoint, binding, settlement})
        const observation = read(window)
        const current = clock()
        check(current < evidence.expires &&
          sync(confirm.call(source, freeze({...window, evidence, observation, now: current}))) === true)
        const finalTime = clock()
        check(finalTime < evidence.expires)
        delivery = binding
        retainedCheckpoint = checkpoint
        heads.add(checkpoint.head)
      })
    }

    active()
    return freeze({
      attach,
      disclose(checkpoint, binding) {
        return phase('disclose', checkpoint, binding, null, arguments.length)
      },
      infer(checkpoint, binding) {
        return phase('infer', checkpoint, binding, null, arguments.length)
      },
      reply(checkpoint, binding) {
        return phase('reply', checkpoint, binding, null, arguments.length)
      },
      complete(checkpoint, binding, settlement) {
        return phase('complete', checkpoint, binding, settlement, arguments.length)
      }
    })
  } catch {
    return denied
  }
}
