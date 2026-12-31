import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { planAppend, reconcileBatches } from './queue.mjs'

// Fictional immutable records. These fixtures never contact a service.
const pin = text => createHash('sha256').update(text).digest('hex')
const epoch = pin('example authority')
function ref(n, repository = 42) {
  return {
    id: pin('assignment ' + n), revision: 3, task: pin('intent ' + n),
    scope: pin('allowed ' + n), repository, issue: n,
    pin: pin('product revision ' + n), authority: epoch
  }
}

function event(row, sequence, kind, actor, first) {
  const id = pin(row.id + ':' + sequence)
  return {
    id, sequence, assignment: row.id, revision: row.revision, task: row.task,
    actor: pin(actor), kind, claim: first?.id ?? id
  }
}

function batch(n, references = [], events = []) {
  return { id: pin('batch ' + n), authority: epoch, label: 'Unicode \u{1f4cc} "x"\n\\\t\u0000', references, events }
}

function capture(revision, batches, prior) {
  const root = pin(JSON.stringify({ version: 1, revision, batches }))
  const previous = prior ?? { revision, root, batches }
  const counts = previous.batches.map(b => ({
    batch: b.id, references: b.references.length, events: b.events.length
  }))
  return {
    revision, root, active: batches.at(-1).id, batches,
    checkpoint: { revision: previous.revision, root: previous.root, counts }
  }
}

function pages(s, size = 2) {
  const result = []
  for (const b of s.batches) {
    for (const stream of ['references', 'events']) {
      const total = b[stream].length
      for (let offset = 0; offset < Math.max(total, 1); offset += size) {
        result.push({
          revision: s.revision, root: s.root, batch: b.id, stream, offset, total,
          next: offset + size < total ? offset + size : null,
          items: structuredClone(b[stream].slice(offset, offset + size))
        })
      }
    }
  }
  return result
}

function limits(s, extra = {}) {
  return { revision: s.revision, root: s.root, count: 'utf16', headroom: 500, ...extra }
}

function serialize(b, references) {
  return JSON.stringify({ version: 1, batch: b.id, authority: b.authority, label: b.label, references })
}

function terminal(n = 1) {
  const r = ref(n)
  const a = event(r, 1, 'claim', 'lane blue')
  return batch(n, [r], [a, event(r, 2, 'complete', 'lane blue', a)])
}

function example() {
  const a = ref(2), b = ref(3)
  const first = event(a, 1, 'claim', 'provider one')
  const second = event(b, 2, 'claim', 'provider two')
  return capture(15, [terminal(), batch(2, [a, b, ref(4), ref(5), ref(6)], [
    first, second, event(b, 3, 'complete', 'provider two', second)
  ])])
}

const held = result => {
  assert.deepEqual(result, { state: 'held' })
  assert.ok(Object.isFrozen(result))
}
const compare = s => reconcileBatches(s, pages(s))
function both(s) {
  held(compare(s))
  held(planAppend(s, [ref(10)], limits(s)))
}

test('reconciliation returns only frozen eligible identifiers in assignment order', () => {
  const s = example()
  const original = JSON.stringify(s)
  const r = reconcileBatches(s, pages(s, 1))
  assert.equal(r.state, 'compared')
  assert.equal(r.revision, 15)
  assert.equal(r.root, s.root)
  assert.deepEqual(r.eligible, [4, 5, 6].map(n => {
    const { id, revision, task, scope } = ref(n)
    return { id, revision, task, scope }
  }))
  assert.ok(Object.isFrozen(r) && Object.isFrozen(r.eligible) && r.eligible.every(Object.isFrozen))
  assert.throws(() => { r.eligible[0].task = 'other' })
  assert.equal(JSON.stringify(s), original)
  s.batches[1].references[2].id = pin('changed')
  assert.equal(r.eligible[0].id, ref(4).id)
})

test('different page sizes and round-trip restart preserve the same result', () => {
  const s = example()
  const copy = JSON.parse(JSON.stringify(s))
  assert.deepEqual(reconcileBatches(s, pages(s, 1)), reconcileBatches(copy, pages(copy, 7)))
})

test('explicit empty pages prove no work, silence does not', () => {
  const s = capture(1, [batch(1)])
  assert.deepEqual(compare(s).eligible, [])
  held(reconcileBatches(s, []))
  held(reconcileBatches(s, pages(s).slice(0, 1)))
})

test('confirmed completion makes the lane reusable without reoffering prior work', () => {
  const s = example(), next = structuredClone(s.batches)
  const b = next.at(-1)
  b.events.push(event(b.references[0], 4, 'complete', 'provider one', b.events[0]))
  b.events.push(event(b.references[2], 5, 'claim', 'provider one'))
  const t = capture(16, next, s)
  assert.deepEqual(compare(t).eligible.map(r => r.id), [ref(5).id, ref(6).id])
  held(reconcileBatches(t, pages(s)))
  held(planAppend(t, [ref(9)], limits(s)))
})

test('claimed and permanently blocked assignments remain unavailable', () => {
  const r = ref(3), a = event(r, 1, 'claim', 'lane')
  const b = batch(1, [r], [a])
  const s = capture(1, [structuredClone(b)])
  assert.deepEqual(compare(s).eligible, [])
  b.events.push(event(r, 2, 'blocked', 'lane', a))
  const t = capture(2, [b], s)
  assert.deepEqual(compare(t).eligible, [])
  held(planAppend(t, [r], limits(t)))
})

for (const [label, change] of Object.entries({
  'missing first': p => p.shift(),
  'missing last': p => p.pop(),
  'duplicate': p => p.push(p.at(-1)),
  'overlap': p => { p[3].offset-- },
  'wrong total': p => { p[0].total++ },
  'wrong root': p => { p[0].root = pin('other') },
  'wrong stream': p => { p[0].stream = 'events' },
  'wrong batch': p => { p[0].batch = p[3].batch },
  'mixed revisions': p => { p.at(-1).revision-- },
  'wrong next': p => { p[2].next = null },
  'same count replacement': p => { p[2].items[0].pin = pin('changed') },
  'changed historical receipt': p => { p[1].items[1].actor = pin('new actor') },
  'empty progress': p => { p[2].items = [] },
  'extra field': p => { p[0].other = true }
})) test('page refusal: ' + label, () => {
  const s = example(), p = pages(s)
  change(p)
  held(reconcileBatches(s, p))
})

for (const [label, change] of Object.entries({
  'same assignment claimed twice': b => b.events.push(event(b.references[0], 4, 'claim', 'another')),
  'one lane claims twice': b => b.events.push(event(b.references[2], 4, 'claim', 'provider one')),
  'later reclaim after completion': b => b.events.push(event(b.references[1], 4, 'claim', 'provider two')),
  'wrong claim binding': b => { b.events[2].claim = b.events[0].id },
  'wrong lane': b => { b.events[2].actor = pin('provider one') },
  'uncertain delivery': b => { b.events[2].kind = 'uncertain' },
  'missing claim': b => { b.events[0].kind = 'complete' },
  'late terminal': b => b.events.push(event(b.references[1], 4, 'complete', 'provider two', b.events[1])),
  'inconsistent task': b => { b.events[0].task = b.references[1].task },
  'stale assignment revision': b => { b.events[1].revision++ },
  'sequence gap': b => { b.events[2].sequence++ },
  'reused event identity': b => { b.events[2].id = b.events[0].id },
  'historical identity': b => { b.events[2].id = terminal().events[1].id },
  'unbound effect': b => { b.events[2].assignment = pin('unknown') },
  'mixed authority': b => { b.references[0].authority = pin('different') }
})) test('history refusal: ' + label, () => {
  const { batches } = example()
  change(batches[1])
  both(capture(99, batches))
})

for (const [label, change] of Object.entries({
  'prior task': b => { b[0].references[0].pin = pin('new') },
  'prior receipt': b => { b[0].events[1].kind = 'blocked' },
  'batch replacement': b => { b[0].id = pin('different') },
  'active task rewrite': b => { b[1].references[4].scope = pin('changed') },
  'active truncation': b => b[1].events.pop(),
  'late legacy effects': b => {
    const x = ref(33), a = event(x, 3, 'claim', 'old')
    b[0].references.push(x)
    b[0].events.push(a, event(x, 4, 'complete', 'old', a))
  },
  'erased history': b => b.shift()
})) test('pinned restart refusal: ' + label, () => {
  const s = example(), changed = structuredClone(s.batches)
  change(changed)
  both(capture(s.revision + 1, changed, s))
})

test('unsettled predecessor cannot disappear during rotation', () => {
  const s = example()
  both(capture(16, [...s.batches, batch(4)], s))
  both(capture(16, [batch(3, [ref(90)]), batch(4)]))
  const rotated = capture(16, [terminal(1), batch(2, [ref(3)])])
  const s2 = capture(17, [terminal(1), batch(2, [ref(3)]), batch(3)], rotated)
  both(s2)
})

test('old claims cannot complete and rotate in one unobserved step', () => {
  const old = terminal()
  const partial = structuredClone(old)
  partial.events.pop()
  both(capture(9, [old, batch(2)], capture(8, [partial])))
})

test('legitimate rotation seals history, restart rejects duplicates across generations', () => {
  const s = capture(20, [terminal()])
  const next = batch(2, [ref(2)])
  const t = capture(21, [terminal(), next], s)
  assert.deepEqual(compare(t).eligible.map(r => r.id), [ref(2).id])
  held(planAppend(t, [ref(1)], limits(t)))
  held(planAppend(t, [{ ...ref(10), issue: 1, revision: 4 }], limits(t)))
  both(capture(22, [terminal(), batch(2, [ref(1)])]))
  both(capture(22, [terminal(), batch(1)]))
})

test('same issue number on different canonical repositories is distinct', () => {
  const s = example()
  const r = { ...ref(9, 55), issue: 1 }
  assert.equal(planAppend(s, [r], limits(s)).state, 'append')
})

for (const [label, change] of Object.entries({
  'id alias': r => { r.id = ref(3).id },
  'task alias': r => { r.task = ref(1).task },
  'same logical issue': r => { r.issue = 4; r.revision++ },
  'missing scope': r => { delete r.scope },
  'unknown field': r => { r.payload = 'unused' },
  'missing revision pin': r => { r.pin = null },
  'canonical repository required': r => { r.repository = '42' },
  'wrong authority': r => { r.authority = pin('other') },
  'invalid integer': r => { r.revision = Number.MAX_SAFE_INTEGER + 1 },
  'untrimmed digest': r => { r.id += '\n' }
})) test('reference refusal: ' + label, () => {
  const s = example(), r = ref(9)
  change(r)
  held(planAppend(s, [r], limits(s)))
})

test('all-or-nothing additions, no duplication within the proposal', () => {
  const s = example()
  held(planAppend(s, [], limits(s)))
  held(planAppend(s, [ref(9), ref(9)], limits(s)))
  held(planAppend(s, [ref(9), { ...ref(10), issue: 9 }], limits(s)))
  held(planAppend(s, [ref(9), { ...ref(10), task: ref(9).task }], limits(s)))
})

for (const [count, size] of [
  ['utf8', v => Buffer.byteLength(v)], ['utf16', v => v.length], ['codePoints', v => [...v].length]
]) test('full escaped JSON boundary, rotation and oversize: ' + count, () => {
  const s = example(), active = s.batches.at(-1), add = [ref(99), ref(100)]
  const before = JSON.stringify([s, add])
  const nextBatch = pin('unused batch')
  const body = serialize(active, active.references.concat(add))
  const next = serialize({ ...active, id: nextBatch }, add)
  const headroom = 31, ceiling = size(body) + headroom
  const exact = planAppend(s, add, limits(s, { count, ceiling, headroom, nextBatch }))
  assert.equal(exact.state, 'append')
  assert.equal(exact.size, size(body))
  assert.equal(exact.bodyDigest, pin(body))
  assert.ok(Object.isFrozen(exact) && Object.isFrozen(exact.ids))
  const turn = planAppend(s, add, limits(s, { count, ceiling: ceiling - 1, headroom, nextBatch }))
  assert.equal(turn.state, 'rotate')
  assert.equal(turn.appendSize, size(body))
  assert.equal(turn.batch, nextBatch)
  assert.equal(turn.size, size(next))
  assert.equal(turn.bodyDigest, pin(next))
  assert.equal(turn.requiresDrain, true)
  assert.deepEqual(turn.ids, add.map(r => r.id))
  held(planAppend(s, add, limits(s, { count, ceiling: size(next) + headroom - 1, headroom, nextBatch })))
  assert.equal(JSON.stringify([s, add]), before)
  add[0].id = pin('changed')
  assert.equal(turn.ids[0], ref(99).id)
})

test('drained rotation uses the proposed body exactly', () => {
  const s = capture(1, [terminal()])
  const b = batch(2, [ref(2)])
  const args = limits(s, { nextBatch: b.id, headroom: 8, ceiling: serialize(b, b.references).length + 8 })
  const proposal = planAppend(s, b.references, args)
  assert.equal(proposal.state, 'rotate')
  assert.equal(proposal.requiresDrain, false)
  assert.equal(proposal.bodyDigest, pin(serialize(b, b.references)))
  held(planAppend(s, b.references, { ...args, nextBatch: s.active }))
  delete args.nextBatch
  held(planAppend(s, b.references, args))
})

test('default ceiling, explicit reserve and counting contract', () => {
  const s = example(), add = [ref(90)]
  assert.equal(planAppend(s, add, limits(s)).ceiling, 48000)
  for (const extra of [{ headroom: 0 }, { headroom: -1 }, { ceiling: 500 }, { ceiling: undefined },
    { count: null }, { count: 'unknown' }, { revision: 14 }, { root: pin('different') },
    { nextBatch: s.batches[0].id }, { unknown: true }]) held(planAppend(s, add, limits(s, extra)))
  for (const key of ['headroom', 'count', 'revision', 'root']) {
    const l = limits(s)
    delete l[key]
    held(planAppend(s, add, l))
  }
})

test('reject regression, malformed labels and unverified snapshots', () => {
  const s = example()
  both(capture(14, s.batches, s))
  const b = structuredClone(s.batches)
  b[1].references.push(ref(15))
  both(capture(15, b, s))
  both(capture(16, [{ ...batch(8), label: '\ud800' }]))
  both({ ...s, active: s.batches[0].id })
  both({ ...s, root: pin('incorrect') })
  both({ ...s, checkpoint: null })
})

test('getters, proxies and sparse arrays cannot supply implicit inputs', () => {
  const s = example()
  let reads = 0
  const a = ref(20)
  Object.defineProperty(a, 'id', { get() { reads++; return pin('x') } })
  held(planAppend(s, [a], limits(s)))
  held(planAppend(s, [new Proxy(ref(20), { get() { reads++ } })], limits(s)))
  held(planAppend(s, Array(1), limits(s)))
  assert.equal(reads, 0)
})

test('default 48000 ceiling handles a full body, then rotates at one more code unit', () => {
  const b = batch(10), add = [ref(90)]
  const headroom = 700, boundary = 48000 - headroom
  b.label = ''
  while (serialize(b, [...b.references, ...add]).length < boundary) {
    b.references.push(ref(200 + b.references.length))
  }
  b.references.pop()
  const fill = boundary - serialize(b, [...b.references, ...add]).length
  b.label = 'x'.repeat(fill)
  const s = capture(73, [structuredClone(b)])
  const extra = { headroom, nextBatch: pin('rotation') }
  const exact = planAppend(s, add, limits(s, extra))
  assert.equal(exact.state, 'append')
  assert.equal(exact.size + headroom, 48000)
  b.label += 'x'
  const t = capture(74, [b])
  const proposed = planAppend(t, add, limits(t, extra))
  assert.equal(proposed.state, 'rotate')
  assert.equal(proposed.appendSize + headroom, 48001)
  assert.equal(proposed.requiresDrain, true)
  assert.deepEqual(reconcileBatches(t, pages(t, 19)), reconcileBatches(t, pages(t, 31)))
})

test('verified append retains the old active prefix after restart', () => {
  const s = example(), additional = [ref(90), ref(91)], unchanged = structuredClone(s.batches)
  const p = planAppend(s, additional, limits(s))
  const b = unchanged.at(-1)
  b.references.push(...additional)
  const t = capture(s.revision + 1, unchanged, s)
  assert.equal(pin(serialize(b, b.references)), p.bodyDigest)
  const recovered = reconcileBatches(t, pages(t, 3))
  assert.deepEqual(recovered.eligible.map(r => r.id), [4, 5, 6, 90, 91].map(n => ref(n).id))
  held(planAppend(t, additional, limits(t)))
  held(planAppend(t, [ref(92)], limits(s)))
})

test('competing proposals cannot overwrite an accepted revision', () => {
  const s = capture(30, [batch(10)])
  const first = planAppend(s, [ref(90)], limits(s))
  const second = planAppend(s, [ref(91)], limits(s))
  assert.equal(first.root, second.root)
  assert.notEqual(first.bodyDigest, second.bodyDigest)
  const t = capture(31, [batch(10, [ref(90)])], s)
  held(planAppend(t, [ref(91)], limits(s)))
  held(reconcileBatches(t, pages(s)))
  assert.equal(planAppend(t, [ref(91)], limits(t)).state, 'append')
})

test('a provider-independent queue has no hidden scheduler or launch interface', async () => {
  assert.deepEqual(Object.keys(await import('./queue.mjs')), ['planAppend', 'reconcileBatches'])
  const s = example()
  const a = compare(s)
  assert.ok(a.eligible.every(r => Object.keys(r).join(' ') === 'id revision task scope'))
  assert.ok(!JSON.stringify(a).includes('Unicode'))
  assert.ok(!JSON.stringify(planAppend(s, [ref(12)], limits(s))).includes('Unicode'))
})

test('portable public example pins', () => {
  const b = { ...batch(1, [ref(1)]), label: 'example' }
  const s = capture(2, [b])
  assert.equal(s.root, 'f54adb08b980eb1727ba884ba971748708fbe4a8c83f8f681fb035d6536bc176')
  const r = compare(s)
  assert.equal(r.state, 'compared')
  assert.deepEqual(r.eligible.map(t => t.id), [ref(1).id])
  const p = planAppend(s, [ref(2)], limits(s))
  assert.equal(p.state, 'append')
  assert.equal(p.size, 1028)
  assert.equal(p.bodyDigest, '18e70fab8cbb5df80c65855af7876072d835313ac4f0c3743f92dcd21d8df9a8')
})

function acceptsBoth(s, expectedIssues) {
  const compared = compare(s)
  assert.equal(compared.state, 'compared')
  assert.deepEqual(compared.eligible.map(r => r.id), expectedIssues.map(n => ref(n).id))
  const plan = planAppend(s, [ref(99)], limits(s))
  assert.equal(plan.state, 'append')
  assert.equal(plan.root, compared.root)
}

for (const [label, prior, next] of [
  ['completed intermediate', capture(20, [terminal(1)]),
    capture(21, [terminal(1), terminal(2), batch(3, [ref(3)])])],
  ['empty intermediate', capture(20, [terminal(1)]),
    capture(21, [terminal(1), batch(2), batch(3, [ref(3)])])],
  ['multiple rotations across a revision gap', capture(20, [terminal(1), terminal(2)]),
    capture(90, [terminal(1), terminal(2), terminal(3), terminal(4), batch(5, [ref(5)])])]
]) {
  const skipped = capture(next.revision, next.batches, prior)
  test('comparison refuses a skipped checkpoint: ' + label, () => {
    held(reconcileBatches(skipped, pages(skipped, 1)))
  })
  test('append refuses a skipped checkpoint: ' + label, () => {
    held(planAppend(skipped, [ref(99)], limits(skipped)))
  })
}

test('independently verified initial history may include multiple archived batches', () => {
  const initial = capture(21, [terminal(1), terminal(2), batch(3, [ref(3)])])
  acceptsBoth(initial, [3])
  acceptsBoth(JSON.parse(JSON.stringify(initial)), [3])
})

test('successive rotations pass with each drained predecessor checkpointed', () => {
  const first = capture(20, [terminal(1)])
  const second = capture(21, [terminal(1), terminal(2)], first)
  acceptsBoth(second, [])
  const third = capture(22, [terminal(1), terminal(2), batch(3, [ref(3)])], second)
  acceptsBoth(third, [3])
})

test('a single new batch may follow a gap in revision numbers', () => {
  const prior = capture(7, [terminal(1), terminal(2)])
  acceptsBoth(capture(90, [terminal(1), terminal(2), batch(3, [ref(3)])], prior), [3])
})

test('a verified active prefix may grow without rotating', () => {
  const old = capture(7, [terminal(1), batch(2, [ref(2)])])
  const grown = capture(8, [terminal(1), batch(2, [ref(2), ref(3)])], old)
  acceptsBoth(grown, [2, 3])
})

for (const key of ['authority', 'label']) {
  const prior = capture(20, [terminal(1)])
  const successor = batch(2, [ref(2)])
  const proposal = planAppend(prior, successor.references, limits(prior, {
    ceiling: 1400, nextBatch: successor.id
  }))
  const changed = structuredClone(successor)
  changed[key] = key === 'authority' ? pin('other issuer') : changed.label + ' '
  changed.references[0].authority = changed.authority
  const substituted = capture(21, [terminal(1), changed], prior)
  const extra = { ...ref(3), authority: changed.authority }

  test('comparison rejects a rotated ' + key + ' substitution', () => {
    assert.equal(proposal.state, 'rotate')
    assert.equal(proposal.bodyDigest, pin(serialize(successor, successor.references)))
    assert.notEqual(proposal.bodyDigest, pin(serialize(changed, changed.references)))
    held(compare(substituted))
  })
  test('append refuses a new row under a substituted ' + key, () => {
    held(planAppend(substituted, [extra], limits(substituted)))
  })
  test('restart rejects historical drift in ' + key, () => {
    const restored = capture(21, substituted.batches)
    held(compare(restored))
    held(planAppend(restored, [extra], limits(restored)))
  })
}

const missingTask = { ...ref(2), task: '0'.repeat(64) }
const noTask = capture(21, [batch(2, [missingTask])])
test('comparison rejects an all-zero intent task', () => {
  held(compare(noTask))
})
test('append refuses an existing all-zero intent task', () => {
  held(planAppend(noTask, [ref(3)], limits(noTask)))
})
test('append refuses an added all-zero intent task', () => {
  const s = capture(20, [terminal(1)])
  held(planAppend(s, [missingTask], limits(s)))
})
test('a valid nonzero task may start with zeros', () => {
  const r = { ...ref(2), task: '0'.repeat(63) + '1' }
  const old = capture(20, [batch(1)])
  assert.equal(planAppend(old, [r], limits(old)).state, 'append')
  acceptsBoth(capture(21, [batch(1, [r])], old), [2])
})
