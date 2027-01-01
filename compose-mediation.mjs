// Protected host binding. Compose Host retains claim, pickup, attached
// guards, budget authorization, reply authorization and terminal settlement.
import {Buffer} from 'node:buffer'
import {addAbortListener} from 'node:events'
import {isAsyncFunction, isPromise, isProxy} from 'node:util/types'
import {createComposeTransport} from './compose-transport.mjs'

const freeze = Object.freeze
const used = new WeakSet()
const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get
const promiseThen = Promise.prototype.then
const nullValue = () => null
const refuse = () => false
const unknown = async () => null
const disabled = freeze({io: freeze({ready: nullValue, send: refuse, event: unknown,
  request: nullValue, reply: refuse, cancel: nullValue}), infer: unknown})
const positive = value => Number.isSafeInteger(value) && value > 0
const pin = (value, length = 64) => typeof value === 'string' && value.length === length &&
  !/[^0-9a-f]/.test(value) && !/^0+$/.test(value)

function check(value) {
  if (value !== true) throw Error('held')
}

function field(value, name) {
  check(value !== null && typeof value === 'object' && !isProxy(value))
  const descriptor = Object.getOwnPropertyDescriptor(value, name)
  check(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value') && !isProxy(descriptor.value))
  return descriptor.value
}

function exact(value, names) {
  const keys = names.split(' ')
  check(value !== null && typeof value === 'object' && !isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Object.isFrozen(value) &&
    Reflect.ownKeys(value).length === keys.length)
  for (const name of keys) field(value, name)
  return value
}

function plainPromise(value) {
  return Object.getPrototypeOf(value) === Promise.prototype && !Object.hasOwn(value, 'constructor')
}

function sync(value) {
  if (isPromise(value)) {
    if (plainPromise(value)) Reflect.apply(promiseThen, value, [undefined, nullValue])
    throw Error('held')
  }
  return value
}

function callable(value) {
  return typeof value === 'function' && !isProxy(value)
}

// For one provider-issued ticket, source is the original {policy, grant,
// challenge, peer, incarnation, task, cost, expires}. Use the returned io as
// that ticket's only channel and route its Host infer(input, gate) here.
// The guarded Host must accept gate(reservation) once, checking the candidate
// against its original enrollment.reservation by identity at the effect.
// The same protected included-only provider supplies:
// - currentReservation(context): the exact original admitted reservation.
// - infer(context, take): at its protected effect, call take(reservation)
//   once and execute only if it returns the original request. Return the
//   retained attempt pin, or null if its disposition is unknown.
// - outcome(context, attempt): separately authenticate the retained original
//   inference outcome. An attempt pin and an ACP frame are insufficient.
// Context carries only correlation pins, the outer ticket expiry and a
// cancellation signal. Host's gate checks the current, narrower deadline.
export function createComposeMediation(source, acp, included) {
  let context, transport, signal, identity, grant, entry, task, cost, maxBytes
  const cancellation = new AbortController()
  try {
    check(arguments.length === 3)
    const {policy, grant: original, challenge, peer, incarnation, expires} =
      exact(source, 'policy grant challenge peer incarnation task cost expires')
    exact(policy, 'identity ledger plan signal issued expires budget maxBytes')
    identity = exact(policy.identity, 'principal signer repository installation owner profile account session generation capability model')
    signal = policy.signal
    maxBytes = policy.maxBytes
    task = source.task
    cost = source.cost
    grant = original
    entry = exact(field(grant, 'entry'), 'id revision task scope queue profile role level lane operation stage owner receipt')
    exact(included, 'profile includedOnly fallback currentReservation infer outcome')
    check(included.profile === 'opencode-go' && included.includedOnly === true && included.fallback === false &&
      [included.currentReservation, included.infer, included.outcome].every(callable) &&
      !isAsyncFunction(included.currentReservation))
    check(!used.has(grant) && Object.isFrozen(grant) &&
      [challenge, peer, incarnation, identity.owner, identity.session, identity.principal,
        entry.operation].every(value => pin(value)) && pin(field(grant, 'head'), 40) &&
      peer !== identity.principal && entry.owner === identity.owner && entry.stage === 'claimed' &&
      entry.profile === identity.profile && identity.profile === included.profile &&
      field(policy.plan, 'profile') === identity.profile && field(policy.plan, 'backend') === 'compose' &&
      field(policy.plan, 'trust') === 'synthetic' && positive(identity.generation) &&
      field(grant, 'generation') === identity.generation &&
      positive(cost) && positive(policy.budget) && cost <= policy.budget &&
      positive(maxBytes) && maxBytes <= 4096 && typeof task === 'string' &&
      positive(policy.issued) && positive(policy.expires) &&
      positive(expires) && expires > policy.issued && expires <= policy.expires &&
      Reflect.apply(aborted, signal, []) === false)
    // The provider observes correlation pins and cancellation only. Keep
    // the original grant and policy in this closure.
    context = freeze({operation: entry.operation, owner: identity.owner, allocationHead: grant.head,
      challenge, peer, session: identity.session, incarnation, generation: identity.generation,
      ticketExpires: expires, signal: cancellation.signal})
    transport = createComposeTransport(freeze({challenge, assignment: entry.operation,
      session: identity.session, incarnation, signal, task, maxBytes}), acp)
    used.add(grant)
  } catch {
    return disabled
  }

  let state = 'idle'
  let delivery, confirmedText, wake, subscription

  function stop() {
    if (state !== 'held') {
      state = 'held'
      confirmedText = undefined
      wake?.()
      subscription?.[Symbol.dispose]()
      subscription = undefined
      cancellation.abort()
      transport.cancel()
    }
    return null
  }

  function active() {
    check(state !== 'held' && Reflect.apply(aborted, signal, []) === false)
  }

  function ready() {
    try {
      check(arguments.length === 0 && state === 'idle')
      active()
      const line = transport.ready()
      check(line !== null)
      active()
      return line
    } catch {
      return stop()
    }
  }

  function send(take) {
    try {
      check(arguments.length === 1 && state === 'idle')
      active()
      check(transport.send(take) === true)
      active()
      return true
    } catch {
      stop()
      return false
    }
  }

  async function event(kind) {
    try {
      check(arguments.length === 1 &&
        ((kind === 'pickup' && state === 'idle') || (kind === 'complete' && state === 'replied')))
      active()
      state = 'event-pending'
      const line = await transport.event(kind)
      active()
      check(line !== null && state === 'event-pending')
      // Host alone decides whether the terminal frame is independently settled.
      state = kind === 'pickup' ? 'picked' : 'terminal-frame'
      return line
    } catch {
      return stop()
    }
  }

  function request() {
    try {
      check(arguments.length === 0 && state === 'picked')
      active()
      const value = exact(transport.request(), 'operation binding')
      check(value.operation === entry.operation && pin(value.binding))
      active()
      delivery = value.binding
      state = 'requested'
      return value
    } catch {
      return stop()
    }
  }

  // Read only ordinary native promises. Wrapping the fulfillment value
  // prevents a then accessor on a returned record from being evaluated.
  function wait(value, close = nullValue) {
    check(plainPromise(value))
    return new Promise(resolve => {
      let finished = false
      function finish(result) {
        if (finished) return
        finished = true
        close()
        wake = undefined
        resolve({result})
      }
      wake = () => finish(null)
      Reflect.apply(promiseThen, value, [finish, () => finish(null)])
      if (state === 'held') wake?.()
    })
  }

  function matchReservation(reservation) {
    check(reservation !== null && typeof reservation === 'object' && !isProxy(reservation) &&
      Object.isFrozen(reservation) && field(reservation, 'entry') === entry &&
      field(reservation, 'allocationHead') === grant.head && field(reservation, 'mode') === 'attached' &&
      field(reservation, 'owner') === identity.owner && field(reservation, 'session') === identity.session &&
      field(reservation, 'incarnation') === context.incarnation)
  }

  async function infer(input, gate) {
    let open = false, consumed = false, accepted
    function close() { open = false }
    function take(reservation) {
      try {
        check(arguments.length === 1 && open && !consumed && state === 'inferring')
        consumed = true
        active()
        check(sync(included.currentReservation(context)) === reservation)
        matchReservation(reservation)
        active()
        // Host compares this exact object with its original enrollment,
        // then rechecks the attached grant and cost at the protected effect.
        check(sync(gate(reservation)) === true)
        active()
        accepted = reservation
        return input
      } catch {
        close()
        return stop()
      }
    }

    try {
      check(arguments.length === 2 && state === 'requested' && callable(gate) && !isAsyncFunction(gate))
      active()
      exact(input, 'operation binding content model capability cost maxBytes')
      check(input.operation === entry.operation && input.binding === delivery && input.content === task &&
        input.model === identity.model && input.capability === identity.capability &&
        input.cost === cost && input.maxBytes === maxBytes)
      state = 'inferring'
      subscription = addAbortListener(signal, stop)
      active()

      open = true
      const invoked = included.infer(context, take)
      const attempt = isPromise(invoked) ? (await wait(invoked, close)).result : invoked
      close()
      active()
      check(accepted !== undefined && pin(attempt))
      const readback = included.outcome(context, attempt)
      const observed = isPromise(readback) ? (await wait(readback)).result : readback
      active()
      const outcome = exact(observed, 'state context reservation attempt operation binding model cost text verified included fallback')
      check(outcome.state === 'confirmed' && outcome.context === context && outcome.reservation === accepted &&
        outcome.attempt === attempt && outcome.operation === entry.operation && outcome.binding === delivery &&
        outcome.model === identity.model && outcome.cost === cost &&
        outcome.verified === true && outcome.included === true && outcome.fallback === false &&
        typeof outcome.text === 'string' && outcome.text.length > 0 && outcome.text.length <= maxBytes &&
        outcome.text.isWellFormed() && Buffer.byteLength(outcome.text) <= maxBytes)
      confirmedText = outcome.text
      state = 'result'
      return freeze({operation: entry.operation, binding: delivery, model: identity.model, text: confirmedText})
    } catch {
      return stop()
    } finally {
      close()
      subscription?.[Symbol.dispose]()
      subscription = undefined
    }
  }

  function reply(take) {
    try {
      check(arguments.length === 1 && state === 'result' && callable(take) && !isAsyncFunction(take))
      active()
      state = 'replying'
      check(transport.reply(() => {
        active()
        const text = sync(take())
        active()
        check(state === 'replying' && text === confirmedText)
        return text
      }) === true)
      active()
      confirmedText = undefined
      state = 'replied'
      return true
    } catch {
      stop()
      return false
    }
  }

  return freeze({io: freeze({ready, send, event, request, reply, cancel: stop}), infer})
}
