// Offline decision logic. Only the operator's trusted adapter may access a branch.
// No ambient client, repository discovery, clock-based release or transport.
import { createHash } from 'node:crypto'
import { isProxy } from 'node:util/types'

const freeze = Object.freeze
const held = freeze({ state: 'held' })
const unknown = freeze({ state: 'unknown' })
const conflict = freeze({ state: 'conflict' })
const stages = ['ready', 'claimed', 'intent', 'pickup', 'complete']
const assignment = 'id revision task scope queue profile role level lane operation'
const fields = assignment + ' stage owner receipt'
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b)
const integer = n => Number.isSafeInteger(n) && n > 0
const pin = (s, length = 64) => typeof s === 'string' && s.length === length &&
  /^[0-9a-f]+$/.test(s) && !/^0+$/.test(s)
const label = s => typeof s === 'string' && /^[a-z][a-z0-9-]{0,30}$/.test(s) &&
  !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(s)

function check(ok) {
  if (ok !== true) throw new Error('held')
}

function field(object, key) {
  const d = Object.getOwnPropertyDescriptor(object, key)
  check(d?.enumerable && Object.hasOwn(d, 'value'))
  return d.value
}

function record(input, names) {
  check(input !== null && typeof input === 'object' && !isProxy(input) &&
    Object.getPrototypeOf(input) === Object.prototype)
  const keys = names.split(' ')
  check(Reflect.ownKeys(input).length === keys.length)
  return freeze(Object.fromEntries(keys.map(k => [k, field(input, k)])))
}

function list(input, parse) {
  check(!isProxy(input) && Array.isArray(input) &&
    Object.getPrototypeOf(input) === Array.prototype &&
    Reflect.ownKeys(input).length === input.length + 1)
  const rows = []
  for (let i = 0; i < input.length; i++) rows.push(parse(field(input, i)))
  return freeze(rows)
}

function entry(input) {
  const e = record(input, fields)
  const keys = [e.id, e.task, e.scope, e.queue, e.operation]
  check(keys.every(x => pin(x)) && new Set(keys).size === keys.length)
  check(integer(e.revision) && ['claude-enterprise', 'opencode-go'].includes(e.profile))
  check(label(e.role) && label(e.lane) && ['L1', 'L2', 'L3'].includes(e.level))
  check(stages.includes(e.stage))
  if (e.stage === 'ready') check(e.owner === null && e.receipt === null)
  else check(pin(e.owner) && pin(e.receipt) && e.owner !== e.receipt)
  return e
}

function unique(set, key) {
  check(!set.has(key))
  set.add(key)
}

// Every revision retains the complete event stream. No terminal releases
// an assignment key, an operation ID, a task identity or a prior receipt.
function replay(history) {
  const current = new Map()
  const domains = new Map(), receipts = new Set()
  const lanes = new Set(), owners = new Set()
  for (const e of history) {
    const old = current.get(e.operation)
    if (e.stage === 'ready') {
      check(!old)
      // Scope and queue may recur in their own domains. No identity
      // can be repurposed as an alias in another domain after completion.
      for (const key of ['id', 'task', 'operation', 'scope', 'queue']) {
        const previous = domains.get(e[key])
        check(!previous || (previous === key && (key === 'scope' || key === 'queue')))
        domains.set(e[key], key)
      }
    } else {
      check(!!old && stages[stages.indexOf(old.stage) + 1] === e.stage)
      check(assignment.split(' ').every(k => old[k] === e[k]))
      unique(receipts, e.receipt)
      if (e.stage === 'claimed') {
        unique(lanes, e.lane)
        unique(owners, e.owner)
      } else {
        check(old.owner === e.owner)
        if (e.stage === 'complete') {
          lanes.delete(e.lane)
          owners.delete(e.owner)
        }
      }
    }
    current.set(e.operation, e)
  }
  return freeze([...current.values()])
}

function serialize(revision, history) {
  return JSON.stringify({ version: 1, revision, history })
}

function snapshot(input) {
  const { head, revision, history: raw } = record(input, 'head revision history')
  check(pin(head, 40) && integer(revision))
  const history = list(raw, entry)
  const entries = replay(history)
  const digest = createHash('sha256').update(serialize(revision, history)).digest('hex')
  return freeze({ head, revision, history, entries, digest })
}

function authenticate(input, view, port, transition) {
  const proof = record(input, 'refId owner head digest decision authenticated historyVerified legacyFenced exclusive approved clear products')
  check(proof.refId === port.refId && proof.owner === port.owner &&
    proof.head === view.head && proof.digest === view.digest)
  const decision = JSON.stringify({
    refId: port.refId, owner: port.owner, head: view.head, digest: view.digest, transition
  })
  check(proof.decision === createHash('sha256').update(decision).digest('hex'))
  for (const k of ['authenticated', 'historyVerified', 'legacyFenced', 'exclusive', 'approved']) {
    check(proof[k])
  }
  check(typeof proof.clear === 'boolean')
  const products = list(proof.products, key => {
    check(pin(key))
    return key
  })
  check(products.length === view.entries.length && new Set(products).size === products.length)
  return freeze({ ...view, products, clear: proof.clear })
}

function continuity(old, next) {
  if (!old) return
  if (old.head === next.head || old.revision === next.revision) {
    check(old.head === next.head && old.revision === next.revision && old.digest === next.digest)
  } else {
    check(next.revision > old.revision && next.history.length > old.history.length)
    check(old.history.every((e, i) => equal(e, next.history[i])))
  }
  check(old.products.every((key, i) => key === next.products[i]))
}

// GraphQL CreateCommitOnBranchInput. A pinned ref node selects the existing
// branch. No URL, branch creation, caller-supplied path or auth material.
function commitInput(refId, expectedHeadOid, body) {
  const file = freeze({ path: 'ledger.json', contents: Buffer.from(body, 'utf8').toString('base64') })
  return freeze({
    branch: freeze({ id: refId }), expectedHeadOid,
    message: freeze({ headline: 'Advance task ledger' }),
    fileChanges: freeze({ additions: freeze([file]) })
  })
}

function bind(input) {
  check(input !== null && typeof input === 'object' && !isProxy(input))
  const refId = field(input, 'refId'), owner = field(input, 'owner')
  check(typeof refId === 'string' && /^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(refId) && pin(owner))
  const port = { refId, owner }
  for (const name of ['snapshot', 'verify', 'compareAndSet']) {
    const callback = field(input, name)
    check(typeof callback === 'function' && !isProxy(callback))
    port[name] = callback.bind(input)
  }
  return freeze(port)
}

export function createLedger(input) {
  let port
  try {
    port = bind(input)
  } catch {
    const refuse = async () => held
    return freeze({ read: refuse, advance: refuse, reconcile: refuse })
  }

  let checkpoint
  let busy = false
  let uncertain = false

  async function observe(transition = null) {
    const view = snapshot(await port.snapshot())
    const request = freeze({
      refId: port.refId, owner: port.owner, head: view.head, revision: view.revision,
      digest: view.digest, history: view.history, transition
    })
    const next = authenticate(await port.verify(request), view, port, transition)
    continuity(checkpoint, next)
    checkpoint = next
    return next
  }

  async function read() {
    try {
      if (uncertain) return held
      const { head, revision, entries, clear } = await observe()
      if (!clear || uncertain) return held
      return freeze({ state: 'ok', head, revision, entries })
    } catch {
      return held
    }
  }

  async function reconcile(originalOperation) {
    try {
      check(pin(originalOperation))
      const { head, entries } = await observe()
      const found = entries.find(e => e.operation === originalOperation)
      if (!found) return held
      // An observation can never substitute for winning the intent CAS.
      return freeze({ state: 'ok', head, entry: found })
    } catch {
      return held
    }
  }

  async function advance(expectedHead, transition) {
    if (busy || uncertain) return held
    busy = true
    let attempted = false
    try {
      check(pin(expectedHead, 40))
      const next = entry(transition)
      check(next.owner === port.owner && next.stage !== 'ready')
      const before = await observe(next)
      check(before.clear)
      if (before.head !== expectedHead) return conflict
      const revision = before.revision + 1
      check(integer(revision))
      const history = freeze([...before.history, next])
      replay(history)
      const body = serialize(revision, history)
      const request = commitInput(port.refId, expectedHead, body)

      // The port atomically checks the original grant and branch head.
      // No callback retry. A lost response fences this instance permanently.
      attempted = true
      const response = await port.compareAndSet(request)
      check(response !== null && typeof response === 'object' && !isProxy(response))
      if (field(response, 'state') === 'conflict') {
        record(response, 'state')
        return conflict
      }
      const ack = record(response, 'state head')
      check(ack.state === 'committed' && pin(ack.head, 40) && ack.head !== expectedHead)
      const after = await observe()
      check(after.clear && after.head === ack.head && after.revision === revision)
      check(serialize(after.revision, after.history) === body)
      return freeze({ state: 'committed', head: after.head, entry: next })
    } catch {
      if (!attempted) return held
      uncertain = true
      return unknown
    } finally {
      busy = false
    }
  }
  return freeze({ read, advance, reconcile })
}
