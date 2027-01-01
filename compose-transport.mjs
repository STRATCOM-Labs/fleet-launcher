// The existing protected host provisions one ACP stdio port per assignment.
// The port correlates observations and commit callbacks to the original
// session and incarnation independently of worker bytes. Its scope records
// carry that correlation. They are never populated from a worker frame.
// This adapter has no authority to authorize inference or certify receipts.
import {Buffer} from 'node:buffer'
import {addAbortListener} from 'node:events'
import {isAsyncFunction, isPromise, isProxy} from 'node:util/types'

const freeze = Object.freeze
const usedBindings = new WeakSet()
const usedPorts = new WeakSet()
const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get
const promiseThen = Promise.prototype.then
const scopeKeys = ['challenge', 'assignment', 'session', 'incarnation']
const mediation = freeze({
  acp: 'stdio',
  inference: 'host-mediated',
  delivery: 'compose-stdio/v1',
  network: 'none',
  fallback: false,
  service: false,
  directNetwork: false
})
const methods = ['ready', 'send', 'event', 'request', 'reply', 'cancel']
const empty = () => null
const refuse = () => false
const disabled = freeze({ready: empty, send: refuse, event: async () => null,
  request: empty, reply: refuse, cancel: empty})

function check(condition) {
  if (condition !== true) throw Error('held')
}

function exact(value, keys) {
  check(value !== null && typeof value === 'object' && !isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Object.isFrozen(value) &&
    Reflect.ownKeys(value).length === keys.length)
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key)
    check(field?.enumerable === true && Object.hasOwn(field, 'value') && !isProxy(field.value))
  }
  return value
}

function pin(value) {
  return typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value) &&
    !/^0+$/.test(value)
}

function ordinaryPromise(value) {
  return Object.getPrototypeOf(value) === Promise.prototype && !Object.hasOwn(value, 'constructor')
}

function sync(value) {
  if (isPromise(value)) {
    if (ordinaryPromise(value)) Reflect.apply(promiseThen, value, [undefined, empty])
    throw Error('held')
  }
  return value
}

function wire(value) {
  return JSON.stringify(value) + '\n'
}

function taskBody(task) {
  check(typeof task === 'string' && task.length <= 128 && !/[^ -~]/.test(task))
  const {version, kind, capability, sample} = JSON.parse(task)
  check(version === 1 && kind === 'synthetic' && ['review', 'propose'].includes(capability) &&
    Number.isSafeInteger(sample) && sample >= 0 && sample <= 65535)
  const body = freeze({version, kind, capability, sample})
  check(JSON.stringify(body) === task)
  return body
}

// binding contains the original coordinates and AbortSignal, the ticket's
// canonical task text and the host policy's maxBytes. The protected port
// contract is ready(scope), send(scope, take), event(scope, kind, digest),
// request(scope, digest), reply(scope, digest, take), and cancel(scope).
// Ready and event return {scope, line}. Request returns {scope, operation,
// binding}. Event may return a native Promise of its observation.
// At the actual write, send invokes take(observedScope). Reply invokes
// take(observedScope, observedDigest). Each accepts only a non-null result
// and acknowledges the same synchronous write with true. The provider owns
// original channel custody, inference, deadlines and the canonical ledger.
export function createComposeTransport(binding, ports) {
  let scope, signal, body, maxBytes
  try {
    check(arguments.length === 2)
    exact(binding, [...scopeKeys, 'signal', 'task', 'maxBytes'])
    exact(ports, [...Object.keys(mediation), ...methods])
    check(!usedBindings.has(binding) && !usedPorts.has(ports))
    for (const [key, value] of Object.entries(mediation)) check(ports[key] === value)
    for (const name of methods) {
      check(typeof ports[name] === 'function' && (name === 'event' || !isAsyncFunction(ports[name])))
    }
    const {challenge, assignment, session, incarnation} = binding
    scope = freeze({challenge, assignment, session, incarnation})
    check(Object.values(scope).every(pin))
    signal = binding.signal
    maxBytes = binding.maxBytes
    check(signal !== null && typeof signal === 'object' &&
      Object.getPrototypeOf(signal) === AbortSignal.prototype &&
      ['aborted', 'addEventListener', 'removeEventListener'].every(key => !Object.hasOwn(signal, key)) &&
      Reflect.apply(aborted, signal, []) === false &&
      Number.isSafeInteger(maxBytes) && maxBytes > 0 && maxBytes <= 4096)
    body = taskBody(binding.task)
  } catch {
    return disabled
  }

  let state = 'fresh'
  let digest, subscription, wakeEvent

  function stop() {
    if (state === 'held') return null
    state = 'held'
    const wake = wakeEvent
    wakeEvent = undefined
    wake?.()
    subscription?.[Symbol.dispose]()
    subscription = undefined
    try {
      sync(ports.cancel(scope))
    } catch {}
    return null
  }

  function active() {
    check(state !== 'held' && Reflect.apply(aborted, signal, []) === false)
  }

  function begin(expected) {
    active()
    check(state === expected)
    state = 'working'
  }

  function match(observed) {
    exact(observed, scopeKeys)
    for (const key of scopeKeys) check(observed[key] === scope[key])
  }

  function observation(raw) {
    const {scope: observed, line} = exact(raw, ['scope', 'line'])
    match(observed)
    return line
  }

  function ready() {
    try {
      check(arguments.length === 0)
      begin('fresh')
      const line = observation(sync(ports.ready(scope)))
      active()
      check(line === wire({version: 1, kind: 'ready', challenge: scope.challenge}))
      state = 'ready'
      return line
    } catch {
      return stop()
    }
  }

  function taskFrame(line) {
    check(typeof line === 'string' && line.length <= 256 && line.endsWith('\n') &&
      !/[^ -~]/.test(line.slice(0, -1)))
    const {binding: candidate} = JSON.parse(line)
    check(pin(candidate) && line === wire({version: 1, kind: 'task', binding: candidate, task: body}))
    digest = candidate
  }

  function disclose(kind, take) {
    const sending = kind === 'send'
    let open = false
    let used = false
    let disclosed = false
    function commit(observed, observedDigest) {
      try {
        check(open && !used && arguments.length === (sending ? 1 : 2))
        used = true
        active()
        match(observed)
        if (!sending) check(observedDigest === digest)
        const value = sync(take())
        active()
        if (sending) taskFrame(value)
        else check(typeof value === 'string' && value.length > 0 && value.length <= maxBytes &&
          value.isWellFormed() && Buffer.byteLength(value) <= maxBytes)
        disclosed = true
        return value
      } catch {
        return stop()
      }
    }

    try {
      begin(sending ? 'ready' : 'reply')
      check(typeof take === 'function' && !isProxy(take) && !isAsyncFunction(take))
      open = true
      const result = sending ? ports.send(scope, commit) : ports.reply(scope, digest, commit)
      open = false
      check(sync(result) === true && disclosed)
      active()
      state = sending ? 'pickup' : 'complete'
      return true
    } catch {
      stop()
      return false
    } finally {
      open = false
    }
  }

  function send(take) {
    if (arguments.length === 1) return disclose('send', take)
    stop()
    return false
  }

  function reply(take) {
    if (arguments.length === 1) return disclose('reply', take)
    stop()
    return false
  }

  function awaitObservation(value) {
    check(ordinaryPromise(value))
    return new Promise(resolve => {
      // Wrap the result so resolving this promise never reads a frame's then.
      Reflect.apply(promiseThen, value, [raw => resolve({raw}), () => resolve({raw: null})])
      if (state === 'held') resolve({raw: null})
      else wakeEvent = () => resolve({raw: null})
    })
  }

  async function event(kind) {
    try {
      check(arguments.length === 1 && (kind === 'pickup' || kind === 'complete'))
      begin(kind)
      const pending = ports.event(scope, kind, digest)
      const raw = isPromise(pending) ? (await awaitObservation(pending)).raw : pending
      wakeEvent = undefined
      active()
      const line = observation(raw)
      check(line === wire({version: 1, kind, binding: digest}))
      state = kind === 'pickup' ? 'request' : 'finished'
      if (kind === 'complete') {
        subscription?.[Symbol.dispose]()
        subscription = undefined
      }
      return line
    } catch {
      return stop()
    }
  }

  function request() {
    try {
      check(arguments.length === 0)
      begin('request')
      const value = exact(sync(ports.request(scope, digest)), ['scope', 'operation', 'binding'])
      match(value.scope)
      check(value.operation === scope.assignment && value.binding === digest)
      active()
      state = 'reply'
      return freeze({operation: scope.assignment, binding: digest})
    } catch {
      return stop()
    }
  }

  try {
    usedBindings.add(binding)
    usedPorts.add(ports)
    subscription = addAbortListener(signal, stop)
    active()
    return freeze({ready, send, event, request, reply, cancel: stop})
  } catch {
    stop()
    return disabled
  }
}
