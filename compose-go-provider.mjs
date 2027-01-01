// Operator-side mapping to the documented Go Chat Completions route.
// The protected transport owns authorization, transmission, atomic
// included-only enforcement and independent readback. This module owns
// neither the canonical claim nor an ACP channel.
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import {addAbortListener} from 'node:events'
import {isAsyncFunction, isPromise, isProxy} from 'node:util/types'

const freeze = Object.freeze
const goProfile = 'opencode-go'
const goChat = 'https://opencode.ai/inference/go/openai/v1/chat/completions'
const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get
const promiseThen = Promise.prototype.then
const used = new WeakSet()
const none = () => null
const unavailable = async () => null
const disabled = freeze({preflight: () => false, included: freeze({
  profile: goProfile, includedOnly: true, fallback: false,
  currentReservation: none, infer: unavailable, outcome: unavailable
})})

const pin = (value, length = 64) => typeof value === 'string' && value.length === length &&
  !/[^0-9a-f]/.test(value) && !/^0+$/.test(value)
const positive = value => Number.isSafeInteger(value) && value > 0
const amount = value => typeof value === 'number' && Number.isFinite(value) && value >= 0 &&
  !Object.is(value, -0)
const token = value => typeof value === 'string' && value.length > 0 && value.length <= 128 &&
  /^[A-Za-z0-9]/.test(value) && !/[^A-Za-z0-9._:/-]/.test(value)
const digest = value => createHash('sha256').update(value, 'utf8').digest('hex')

function check(condition) {
  if (condition !== true) throw Error('held')
}

function record(value) {
  check(value !== null && typeof value === 'object' && !isProxy(value) &&
    Object.getPrototypeOf(value) === Object.prototype && Object.isFrozen(value))
  return value
}

function field(value, name) {
  check(value !== null && typeof value === 'object' && !isProxy(value) && Object.isFrozen(value))
  const descriptor = Object.getOwnPropertyDescriptor(value, name)
  check(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value') && !isProxy(descriptor.value))
  return descriptor.value
}

function exact(value, names) {
  record(value)
  const keys = names.split(' ')
  check(Reflect.ownKeys(value).length === keys.length)
  for (const name of keys) field(value, name)
  return value
}

function callable(value) {
  return typeof value === 'function' && !isProxy(value)
}

function ordinaryPromise(value) {
  return Object.getPrototypeOf(value) === Promise.prototype && !Object.hasOwn(value, 'constructor')
}

function sync(value) {
  if (isPromise(value)) {
    if (ordinaryPromise(value)) Reflect.apply(promiseThen, value, [undefined, none])
    throw Error('held')
  }
  return value
}

function wait(promise, signal, close = none) {
  check(ordinaryPromise(promise))
  return new Promise(resolve => {
    let finished = false
    let listener
    function finish(value) {
      if (finished) return
      finished = true
      close()
      listener?.[Symbol.dispose]()
      resolve({value})
    }
    listener = addAbortListener(signal, () => finish(null))
    Reflect.apply(promiseThen, promise, [finish, () => finish(null)])
    if (Reflect.apply(aborted, signal, [])) finish(null)
  })
}

function wireRequest(wire, content) {
  return freeze({url: wire.url, method: 'POST',
    headers: freeze({'content-type': 'application/json',
      'user-agent': wire.userAgent, 'x-opencode-session': wire.session}),
    body: freeze({model: wire.model, messages: freeze([freeze({role: 'user', content})]),
      stream: false, max_completion_tokens: wire.maxCompletionTokens})})
}

function responseText(body, wire, maxBytes) {
  record(body)
  check(!Object.hasOwn(body, 'error') && token(field(body, 'id')) &&
    field(body, 'object') === 'chat.completion' && field(body, 'model') === wire.model)
  const choices = field(body, 'choices')
  check(Array.isArray(choices) && Object.getPrototypeOf(choices) === Array.prototype &&
    Object.isFrozen(choices) && choices.length === 1 && Reflect.ownKeys(choices).length === 2)
  const choice = record(field(choices, '0'))
  check(field(choice, 'index') === 0 && field(choice, 'finish_reason') === 'stop')
  const message = record(field(choice, 'message'))
  check(field(message, 'role') === 'assistant')
  for (const key of ['refusal', 'tool_calls', 'function_call']) {
    check(!Object.hasOwn(message, key) || field(message, key) === null)
  }
  const text = field(message, 'content')
  check(typeof text === 'string' && text.length > 0 && text.length <= maxBytes &&
    text.isWellFormed() && Buffer.byteLength(text) <= maxBytes)

  const usage = record(field(body, 'usage'))
  const billing = record(field(usage, 'opencode'))
  const allowance = field(billing, 'allowance')
  check(Object.is(field(usage, 'cost'), 0) && field(billing, 'billing_source') === wire.billingSource &&
    amount(allowance) && allowance <= wire.maxAllowance &&
    (!Object.hasOwn(billing, 'estimated') || field(billing, 'estimated') === false))
  return text
}

// source is the original ticket projection plus its explicitly approved
// wire configuration. The existing provider calls preflight in next before
// publishing the ticket to Host, then gives included to Mediation R2.
//
// The authenticated, operator-only port supplies:
// - inspect(scope, phase): original current authorization and reservation
//   evidence. authMode binds the existing Console API key authorization.
//   routeBound covers the truthful wire identity, model, route,
//   allowed region and supported request limits. atomicIncludedOnly covers
//   the required same-effect remaining allowance and disabled overflow.
// - dispatch(scope, commit, signal): at the protected transmission, call
//   commit(originalReservation) once and transmit only its non-null request
//   unchanged under the existing authorization. Retain the attempt pin.
// - readOutcome(scope, attempt, signal): independently authenticate the
//   original retained request digest and response. Strict JSON decoding
//   and durable receipt provenance belong to this port, not this mapper.
// Neither the provider response nor an aggregate usage meter authorizes
// transmission. An unavailable or uncertain port observation holds.
export function createComposeGoProvider(source, operator) {
  let policy, grant, entry, identity, wire, scope, task, cost
  let earliest, deadline
  try {
    check(arguments.length === 2)
    exact(source, 'policy grant challenge peer incarnation task cost expires wire')
    exact(operator, 'inspect dispatch readOutcome')
    check([operator.inspect, operator.dispatch, operator.readOutcome].every(callable) &&
      !isAsyncFunction(operator.inspect))
    policy = exact(source.policy, 'identity ledger plan signal issued expires budget maxBytes')
    identity = record(policy.identity)
    grant = record(source.grant)
    entry = exact(field(grant, 'entry'), 'id revision task scope queue profile role level lane operation stage owner receipt')
    wire = exact(source.wire, 'url model userAgent session region billingSource maxCompletionTokens maxAllowance')
    task = source.task
    cost = source.cost
    const generation = field(identity, 'generation')
    const session = field(identity, 'session'), owner = field(identity, 'owner')
    const plan = record(policy.plan), issued = field(grant, 'issued')
    const ends = [source.expires, policy.expires, field(plan, 'expires'), field(grant, 'expires')]
    check(!used.has(grant) && field(identity, 'profile') === goProfile &&
      field(plan, 'profile') === goProfile && field(plan, 'trust') === 'synthetic' &&
      field(plan, 'backend') === 'compose' && token(field(identity, 'model')) &&
      ['review', 'propose'].includes(field(identity, 'capability')) &&
      entry.stage === 'claimed' && entry.profile === goProfile && entry.owner === owner &&
      [owner, session, entry.operation, source.challenge, source.peer, source.incarnation].every(value => pin(value)) &&
      pin(field(grant, 'head'), 40) && positive(generation) && field(grant, 'generation') === generation &&
      positive(issued) && positive(policy.issued) && ends.every(positive) &&
      positive(cost) && positive(policy.budget) && cost <= policy.budget &&
      positive(policy.maxBytes) && policy.maxBytes <= 4096 &&
      typeof task === 'string' && task.length <= 128 && !/[^ -~]/.test(task) && digest(task) === entry.task &&
      wire.url === goChat && token(wire.model) && !wire.model.includes('/') &&
      token(wire.session) && token(wire.region) && typeof wire.userAgent === 'string' &&
      /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}\/[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(wire.userAgent) &&
      !/[^A-Za-z0-9._/-]/.test(wire.userAgent) &&
      ['go', 'go-plus'].includes(wire.billingSource) &&
      positive(wire.maxCompletionTokens) && amount(wire.maxAllowance) && wire.maxAllowance > 0 &&
      Reflect.apply(aborted, policy.signal, []) === false)
    const {version, kind, capability, sample} = JSON.parse(task)
    check(version === 1 && kind === 'synthetic' && capability === identity.capability &&
      Number.isSafeInteger(sample) && sample >= 0 && sample <= 65535 &&
      JSON.stringify({version, kind, capability, sample}) === task)
    earliest = Math.max(issued, policy.issued)
    deadline = Math.min(...ends)
    check(earliest < deadline)
    scope = freeze({operation: entry.operation, owner, session, generation,
      allocationHead: grant.head, challenge: source.challenge, peer: source.peer,
      incarnation: source.incarnation, hostModel: identity.model, wire})
    used.add(grant)
  } catch {
    return disabled
  }

  const cancel = new AbortController()
  let phase = 'fresh', last = earliest, authorization, context, signal, presented, accepted
  let taking = false, originalAttempt, requestDigest, delivery

  function stop() {
    if (phase !== 'held') {
      phase = 'held'
      cancel.abort()
    }
    return null
  }

  function active() {
    check(phase !== 'held' && Reflect.apply(aborted, policy.signal, []) === false &&
      (!signal || Reflect.apply(aborted, signal, []) === false))
  }

  function evidence(stage) {
    active()
    const value = exact(sync(operator.inspect(scope, stage)),
      'scope phase reservation authorization now expires allowanceRemaining authenticated authorized authMode modelEligible regionAllowed routeBound paidOverflowDisabled includedOnly atomicIncludedOnly retainedOutcomes')
    check(value.scope === scope && value.phase === stage && pin(value.authorization) &&
      (authorization === undefined || value.authorization === authorization) && value.authMode === 'console-api-key' &&
      positive(value.now) && positive(value.expires) &&
      value.now >= last && value.now < Math.min(deadline, value.expires) &&
      amount(value.allowanceRemaining) &&
      (stage === 'outcome' || value.allowanceRemaining >= wire.maxAllowance))
    for (const name of ['authenticated', 'authorized', 'modelEligible', 'regionAllowed', 'routeBound',
      'paidOverflowDisabled', 'includedOnly', 'atomicIncludedOnly', 'retainedOutcomes']) {
      check(value[name] === true)
    }
    active()
    // A later observation may shorten the original authorization window.
    deadline = Math.min(deadline, value.expires)
    last = value.now
    return value
  }

  function matchReservation(reservation) {
    record(reservation)
    check(field(reservation, 'entry') === entry && field(reservation, 'allocationHead') === scope.allocationHead &&
      field(reservation, 'mode') === 'attached' && field(reservation, 'owner') === scope.owner &&
      field(reservation, 'session') === scope.session && field(reservation, 'incarnation') === scope.incarnation)
  }

  function preflight() {
    try {
      check(arguments.length === 0 && phase === 'fresh')
      phase = 'preflight'
      const original = evidence('preflight')
      check(original.reservation === null)
      authorization = original.authorization
      phase = 'eligible'
      return true
    } catch {
      stop()
      return false
    }
  }

  function currentReservation(originalContext) {
    try {
      check(arguments.length === 1 && taking && phase === 'dispatching' && originalContext === context)
      active()
      return presented
    } catch {
      return stop()
    }
  }

  async function infer(originalContext, take) {
    let open = false, called = false
    function close() { open = false }
    function commit(reservation) {
      try {
        check(arguments.length === 1 && open && !called && phase === 'dispatching')
        called = true
        const current = evidence('effect')
        check(current.reservation === reservation)
        matchReservation(reservation)
        active()
        presented = reservation
        taking = true
        let input
        try {
          // Mediation invokes Host's protected gate with this same object.
          input = sync(take(reservation))
        } finally {
          taking = false
        }
        active()
        exact(input, 'operation binding content model capability cost maxBytes')
        check(input.operation === scope.operation && pin(input.binding) && input.content === task &&
          input.model === scope.hostModel && input.capability === identity.capability &&
          input.cost === cost && input.maxBytes === policy.maxBytes)
        const request = wireRequest(wire, input.content)
        requestDigest = digest(JSON.stringify(request))
        delivery = input.binding
        accepted = reservation
        return request
      } catch {
        close()
        return stop()
      }
    }

    try {
      check(arguments.length === 2 && phase === 'eligible' && callable(take) && !isAsyncFunction(take))
      exact(originalContext, 'operation owner allocationHead challenge peer session incarnation generation ticketExpires signal')
      check(['operation', 'owner', 'allocationHead', 'challenge', 'peer', 'session', 'incarnation', 'generation']
        .every(key => originalContext[key] === scope[key]) && originalContext.ticketExpires === source.expires)
      context = originalContext
      signal = AbortSignal.any([policy.signal, context.signal, cancel.signal])
      active()
      phase = 'dispatching'
      open = true
      const sent = operator.dispatch(scope, commit, signal)
      const attempt = isPromise(sent) ? (await wait(sent, signal, close)).value : sent
      close()
      active()
      check(accepted !== undefined && pin(attempt))
      originalAttempt = attempt
      phase = 'retained'
      return attempt
    } catch {
      return stop()
    } finally {
      close()
    }
  }

  async function outcome(originalContext, attempt) {
    try {
      check(arguments.length === 2 && phase === 'retained' && originalContext === context &&
        attempt === originalAttempt)
      phase = 'reading'
      check(evidence('outcome').reservation === accepted)
      const readback = operator.readOutcome(scope, attempt, signal)
      const raw = isPromise(readback) ? (await wait(readback, signal)).value : readback
      active()
      const observed = exact(raw, 'scope attempt reservation operation binding authorization requestDigest region authenticated original durable independent strictJson status body')
      check(observed.scope === scope && observed.attempt === attempt && observed.reservation === accepted &&
        observed.operation === scope.operation && observed.binding === delivery &&
        observed.authorization === authorization && observed.requestDigest === requestDigest &&
        observed.region === wire.region && observed.authenticated === true && observed.original === true &&
        observed.durable === true && observed.independent === true && observed.strictJson === true &&
        observed.status === 200)
      const text = responseText(observed.body, wire, policy.maxBytes)
      check(evidence('outcome').reservation === accepted)
      active()
      phase = 'finished'
      return freeze({state: 'confirmed', context, reservation: accepted, attempt, operation: scope.operation,
        binding: delivery, model: scope.hostModel, cost, text, verified: true, included: true, fallback: false})
    } catch {
      return stop()
    }
  }

  return freeze({preflight, included: freeze({profile: goProfile, includedOnly: true,
    fallback: false, currentReservation, infer, outcome})})
}
