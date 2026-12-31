// Pure queue comparisons. The caller authenticates snapshots and owns all effects.
import { createHash } from 'node:crypto'
import { isProxy } from 'node:util/types'

const held = Object.freeze({ state: 'held' })
const hash = text => createHash('sha256').update(text, 'utf8').digest('hex')
const digest = value => hash(JSON.stringify(value))
const frozen = Object.freeze

function requireFact(ok) {
  if (!ok) throw new Error('inconsistent queue')
}

function integer(value, minimum = 1) {
  requireFact(Number.isSafeInteger(value) && value >= minimum && !Object.is(value, -0))
}

function pin(value) {
  requireFact(typeof value === 'string' && value.length === 64 && /^[0-9a-f]+$/.test(value))
}

function once(index, key) {
  requireFact(!index.has(key))
  index.add(key)
}

// Read only ordinary data fields. Reject extra properties, holes and getters.
// Rebuild objects in wire order without retaining references to caller objects.
function field(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key)
  requireFact(descriptor?.enumerable && Object.hasOwn(descriptor, 'value'))
  return descriptor.value
}

function record(input, names) {
  requireFact(input !== null && typeof input === 'object' && !isProxy(input) &&
    Object.getPrototypeOf(input) === Object.prototype)
  const keys = names.split(' ')
  requireFact(Reflect.ownKeys(input).length === keys.length)
  return Object.fromEntries(keys.map(key => [key, field(input, key)]))
}

function list(input, convert, minimum = 0) {
  requireFact(!isProxy(input) && Array.isArray(input) &&
    Object.getPrototypeOf(input) === Array.prototype && input.length >= minimum &&
    Reflect.ownKeys(input).length === input.length + 1)
  const out = []
  for (let i = 0; i < input.length; i++) out.push(convert(field(input, i)))
  return out
}

function reference(input) {
  const r = record(input, 'id revision task scope repository issue pin authority')
  integer(r.revision)
  integer(r.repository)
  integer(r.issue)
  for (const key of ['id', 'task', 'scope', 'pin', 'authority']) pin(r[key])
  requireFact(r.task !== '0'.repeat(64))
  return r
}

function receipt(input) {
  const e = record(input, 'id sequence assignment revision task actor kind claim')
  integer(e.sequence)
  integer(e.revision)
  for (const key of ['id', 'assignment', 'task', 'actor', 'claim']) pin(e[key])
  requireFact(['claim', 'complete', 'blocked'].includes(e.kind))
  return e
}

function batch(input) {
  const b = record(input, 'id authority label references events')
  pin(b.id)
  pin(b.authority)
  requireFact(typeof b.label === 'string' && b.label.length <= 1024 &&
    !/[\uD800-\uDFFF]/u.test(b.label))
  b.references = list(b.references, reference)
  b.events = list(b.events, receipt)
  return b
}

function bindReferences(index, rows, authority) {
  for (const r of rows) {
    requireFact(r.authority === authority)
    once(index.ids, r.id)
    once(index.tasks, r.task)
    // The host maps aliases and renames to a single immutable repository ID.
    once(index.products, r.repository + '/' + r.issue)
  }
}

function replay(b, index) {
  bindReferences(index, b.references, b.authority)
  const byId = new Map(b.references.map(r => [r.id, r]))
  const claimed = new Set()
  const outstanding = new Map()
  const busy = new Set()
  for (const [i, e] of b.events.entries()) {
    once(index.events, e.id)
    const r = byId.get(e.assignment)
    requireFact(e.sequence === i + 1 && r && r.revision === e.revision && r.task === e.task)
    if (e.kind === 'claim') {
      requireFact(e.claim === e.id)
      once(claimed, r.id)
      once(busy, e.actor)
      outstanding.set(r.id, e)
    } else {
      const first = outstanding.get(r.id)
      requireFact(first && e.actor === first.actor && e.claim === first.id)
      outstanding.delete(r.id)
      busy.delete(e.actor)
    }
  }
  const eligible = b.references.filter(r => !claimed.has(r.id))
  return { eligible, drained: !eligible.length && !outstanding.size }
}

// Check the complete prefix retained by the existing authority. A rotation
// freezes the predecessor first. No additional event on a closed batch is valid.
function verifyCheckpoint(input, batches, revision) {
  const prior = record(input, 'revision root counts')
  integer(prior.revision)
  pin(prior.root)
  const counts = list(prior.counts, v => record(v, 'batch references events'), 1)
  requireFact(prior.revision <= revision && counts.length <= batches.length)
  // Every archived predecessor must already be in the trusted checkpoint.
  requireFact(batches.length <= counts.length + 1)
  if (prior.revision === revision) requireFact(counts.length === batches.length)
  const prefix = counts.map((c, i) => {
    const b = batches[i]
    integer(c.references, 0)
    integer(c.events, 0)
    requireFact(c.batch === b.id && c.references <= b.references.length && c.events <= b.events.length)
    if (i !== batches.length - 1 || prior.revision === revision) {
      requireFact(c.references === b.references.length && c.events === b.events.length)
    }
    const original = { ...b, references: b.references.slice(0, c.references), events: b.events.slice(0, c.events) }
    const ids = new Set(original.references.map(r => r.id))
    requireFact(original.events.every(e => ids.has(e.assignment)))
    return original
  })
  requireFact(digest({ version: 1, revision: prior.revision, batches: prefix }) === prior.root)
}

function inspect(snapshot) {
  const { revision, root, active, batches: raw, checkpoint } =
    record(snapshot, 'revision root active batches checkpoint')
  integer(revision)
  pin(root)
  pin(active)
  const batches = list(raw, batch, 1)
  const current = batches.at(-1)
  requireFact(current.id === active && root === digest({ version: 1, revision, batches }))
  verifyCheckpoint(checkpoint, batches, revision)
  const index = { batches: new Set(), ids: new Set(), tasks: new Set(), products: new Set(), events: new Set() }
  let status
  for (const b of batches) {
    // Rotation changes the batch ID, never the approved envelope.
    requireFact(b.authority === current.authority && b.label === current.label)
    once(index.batches, b.id)
    status = replay(b, index)
    if (b !== current) requireFact(status.drained)
  }
  return { revision, root, current, batches, index, ...status }
}

// Two contiguous streams per batch, oldest first. Even an empty stream has
// one explicit terminal page. No pagination state is inferred from silence.
function comparePages(view, input) {
  const pages = list(input, v => record(v, 'revision root batch stream offset total next items'), 1)
  let cursor = 0
  for (const b of view.batches) {
    for (const stream of ['references', 'events']) {
      const expected = b[stream]
      const parse = stream === 'references' ? reference : receipt
      let offset = 0
      do {
        const page = pages[cursor++]
        requireFact(page && page.revision === view.revision && page.root === view.root &&
          page.batch === b.id && page.stream === stream)
        integer(page.offset, 0)
        integer(page.total, 0)
        requireFact(page.offset === offset && page.total === expected.length)
        const items = list(page.items, parse, expected.length ? 1 : 0)
        requireFact(offset + items.length <= expected.length)
        for (const item of items) {
          requireFact(JSON.stringify(item) === JSON.stringify(expected[offset++]))
        }
        requireFact(page.next === (offset === expected.length ? null : offset))
      } while (offset < expected.length)
    }
  }
  requireFact(cursor === pages.length)
}

export function reconcileBatches(snapshot, pages) {
  try {
    const view = inspect(snapshot)
    comparePages(view, pages)
    const eligible = frozen(view.eligible.map(({ id, revision, task, scope }) =>
      frozen({ id, revision, task, scope })))
    return frozen({ state: 'compared', revision: view.revision, root: view.root, eligible })
  } catch {
    return held
  }
}

function measure(b, references, count) {
  const body = JSON.stringify({ version: 1, batch: b.id, authority: b.authority, label: b.label, references })
  const size = count === 'utf8' ? Buffer.byteLength(body, 'utf8')
    : count === 'utf16' ? body.length : Array.from(body).length
  return { size, bodyDigest: hash(body) }
}

export function planAppend(snapshot, references, limits) {
  try {
    const view = inspect(snapshot)
    const { revision, root, current, index } = view
    requireFact(limits && !isProxy(limits))
    const overrides = ['ceiling', 'nextBatch'].filter(k => Object.hasOwn(limits, k))
    const config = record(limits, ['revision', 'root', 'count', 'headroom', ...overrides].join(' '))
    const { count, headroom, nextBatch } = config
    const ceiling = Object.hasOwn(config, 'ceiling') ? config.ceiling : 48000
    if (Object.hasOwn(config, 'nextBatch')) {
      pin(nextBatch)
      requireFact(!index.batches.has(nextBatch))
    }
    requireFact(config.revision === revision && config.root === root &&
      ['utf8', 'utf16', 'codePoints'].includes(count))
    integer(ceiling)
    integer(headroom)
    requireFact(headroom < ceiling)
    const capacity = ceiling - headroom
    const added = list(references, reference, 1)
    bindReferences(index, added, current.authority)
    const append = measure(current, current.references.concat(added), count)
    const rotate = append.size > capacity
    let target = current.id
    let proposed = append
    if (rotate) {
      requireFact(Object.hasOwn(config, 'nextBatch'))
      target = nextBatch
      proposed = measure({ ...current, id: target }, added, count)
      requireFact(proposed.size <= capacity)
    }
    return frozen({
      state: rotate ? 'rotate' : 'append', revision, root, active: current.id,
      batch: target, count, ceiling, headroom, appendSize: append.size,
      size: proposed.size, bodyDigest: proposed.bodyDigest,
      requiresDrain: rotate && !view.drained,
      ids: frozen(added.map(r => r.id))
    })
  } catch {
    return held
  }
}
