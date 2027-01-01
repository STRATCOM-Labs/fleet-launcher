// Static joined Command assertions. All operator and mediation ports are synthetic.
import test from 'node:test'
import assert from 'node:assert/strict'
import process from 'node:process'
import {
  createEntryPathFixture, createImportFixture, inventoryPins, loadReviewedPath, pinnedMember, reviewedR5Bootstrap
} from './compose-entry-path-fixtures.mjs'

const freeze = Object.freeze
const held = {state: 'held', executable: false}
const complete = {state: 'complete', executable: false}
const noEffects = {claims: 0, ledgerWrites: 0, disclosed: 0, inferences: 0, replies: 0}
const commandDigest = 'EE002FB8E778FF9EEB99D4DCB5EF0CE03E484EF51CD7EC252A06811A711110AD'

function createCommandPath(api, options) {
  const fixture = createEntryPathFixture(api, options)
  const signal = fixture.policy.signal
  const opens = {loads: 0, gates: 0, guardSamples: 0}
  let prepared

  const operator = freeze({
    prepare(capture) {
      assert.equal(prepared, undefined)
      prepared = createImportFixture(api.composePreview, api.members, api.runtime, {
        signal, now: () => fixture.ctl.now, capture
      })
      return prepared.port
    },
    observe(context) {
      assert.strictEqual(context.ticket, prepared.ticket)
      assert.strictEqual(context.signal, signal)
      return freeze({
        context, profile: 'opencode-go', signal, host: prepared.ticket.host,
        generation: prepared.ticket.generation, provenance: prepared.ticket.provenance,
        now: fixture.ctl.now, expires: 70, authenticated: true, exclusive: true,
        continuous: true, immutable: true
      })
    },
    async open(context, gate, guard) {
      assert.strictEqual(context.ticket, prepared.ticket)
      assert.strictEqual(context.signal, signal)
      if (gate() !== true) return null
      opens.gates++
      const openComposeEntry = await api.loadEntry(context.image, signal, context.ticket.identity)
      opens.loads++
      const entry = fixture.open({
        openComposeEntry,
        guard(observed) {
          opens.guardSamples++
          return guard(observed)
        }
      })
      return freeze({context, guard, entry})
    }
  })
  return {fixture, opens, create: (profile = 'opencode-go') => api.createComposeCommand(profile, operator)}
}

async function assertNoCommandReplay(api, original, command) {
  const ledger = api.digestValue(original.db)
  const effects = api.effectCounts(original)
  assert.deepEqual(await command.run(), held)
  for (const pick of [0, 1]) {
    const replacement = createCommandPath(api, {
      ledgerState: original.db, retainedEvidence: original.ctl, retainedGuardEvidence: original.guardEvidence
    })
    replacement.fixture.ctl.pick = pick
    assert.deepEqual(replacement.fixture.ctl.acks, original.ctl.acks)
    assert.deepEqual(replacement.fixture.ctl.proofs, original.ctl.proofs)
    assert.deepEqual(replacement.fixture.guardEvidence, original.guardEvidence)
    assert.deepEqual(await replacement.create().run(), held)
    assert.deepEqual(api.effectCounts(replacement.fixture), noEffects)
    assert.equal(api.digestValue(original.db), ledger)
  }
  assert.deepEqual(api.effectCounts(original), effects)
}

// The approving runner supplies the exact reviewed R5 pre-import digest.
// Command is separately pinned and stays outside the 12-source Entry closure.
export function registerJoinedCommandTests(reviewedBootstrapDigest, runtime) {
  assert.equal(reviewedBootstrapDigest, reviewedR5Bootstrap)
  assert.ok(Object.hasOwn(inventoryPins.runtimes, runtime))
  assert.equal(process.versions.node, runtime)
  assert.equal(process.permission?.has('child'), false)
  assert.equal(process.permission?.has('worker'), false)
  const joined = (description, run) => test('joined Command ' + description, run)
  let interfaces
  function load() {
    interfaces ??= (async () => {
      const api = await loadReviewedPath(reviewedBootstrapDigest, runtime)
      pinnedMember('compose-command.mjs', commandDigest)
      const {createComposeCommand} = await import('./compose-command.mjs')
      return {...api, createComposeCommand}
    })()
    return interfaces
  }

  joined('opens verified Entry and independently settles one mediated result', async () => {
    const api = await load()
    const {fixture, opens, create} = createCommandPath(api)
    const command = create()
    assert.deepEqual(await command.run(), complete)
    assert.equal(opens.gates, 1)
    assert.equal(opens.loads, 1)
    assert.ok(opens.guardSamples > 0)
    assert.equal(fixture.entryOpens(), 1)
    const [attempt] = fixture.attempts
    const [mediated] = fixture.mediationAttempts()
    const [request] = fixture.ctl.received
    const [ack] = fixture.ctl.acks
    const proof = fixture.guardEvidence.get(request.operation)
    const history = fixture.db.history.filter(row => row.operation === request.operation)
    assert.deepEqual(history.map(row => row.stage), ['ready', 'claimed', 'intent', 'pickup', 'complete'])
    assert.equal(request.content, api.canonicalTask(1))
    assert.equal(request.capability, fixture.policy.identity.capability)
    assert.strictEqual(mediated.originalReservation, attempt.enrollment.reservation)
    assert.strictEqual(mediated.reservationRead, mediated.originalReservation)
    assert.strictEqual(mediated.candidate, mediated.originalReservation)
    assert.equal(mediated.takeCalls, 1)
    assert.equal(mediated.outcomeCalls, 1)
    assert.equal(mediated.released, true)
    assert.equal(attempt.retentionGateCalls, 1)
    assert.equal(ack.operation, request.operation)
    assert.equal(ack.receipt, history.at(-1).receipt)
    assert.equal(ack.previous, history[3].receipt)
    assert.equal(ack.acknowledged, true)
    assert.equal(proof.ack, api.digestValue(ack))
    assert.equal(proof.journal, ack.journal)
    assert.equal(proof.positive, true)
    assert.equal(proof.durable, true)
    assert.equal(fixture.guardEvidence.size, 1)
    assert.deepEqual(api.effectCounts(fixture), {claims: 1, ledgerWrites: 4, disclosed: 1, inferences: 1, replies: 1})
  })

  joined('does not open task authorization before the original claim commits', async () => {
    const api = await load()
    const {fixture, create} = createCommandPath(api)
    fixture.ctl.fail = 'before-claimed'
    assert.deepEqual(await create().run(), held)
    assert.ok(fixture.ctl.trace.includes('before-claimed'))
    assert.ok(!fixture.ctl.trace.includes('after-claimed'))
    const [attempt] = fixture.attempts
    const [mediated] = fixture.mediationAttempts()
    assert.equal(attempt.attachedLookups, 0)
    assert.equal(mediated.originalReservation, undefined)
    assert.equal(mediated.reservationRead, undefined)
    assert.equal(mediated.takeCalls, 0)
    assert.equal(mediated.outcomeCalls, 0)
    assert.deepEqual(api.effectCounts(fixture), {...noEffects, claims: 1})
  })

  joined('rejects an agreed reservation substitute at pickup with zero charge', async () => {
    const api = await load()
    const {fixture, create} = createCommandPath(api, {substituteReservation: true})
    const command = create()
    assert.deepEqual(await command.run(), held)
    const [mediated] = fixture.mediationAttempts()
    assert.strictEqual(mediated.originalReservation, fixture.attempts[0].enrollment.reservation)
    assert.notStrictEqual(mediated.candidate, mediated.originalReservation)
    assert.deepEqual(mediated.candidate, mediated.originalReservation)
    assert.strictEqual(mediated.reservationRead, mediated.candidate)
    assert.equal(mediated.takeCalls, 1)
    assert.equal(mediated.outcomeCalls, 0)
    assert.equal(mediated.released, false)
    assert.equal(fixture.db.history.at(-1).stage, 'pickup')
    assert.equal(fixture.ctl.uses, 0)
    assert.deepEqual(fixture.ctl.received, [])
    assert.deepEqual(fixture.ctl.responses, [])
    assert.equal(fixture.ctl.acks.length, 0)
    assert.equal(fixture.guardEvidence.size, 0)
    assert.deepEqual(api.effectCounts(fixture), {...noEffects, claims: 1, ledgerWrites: 3, disclosed: 1})
    await assertNoCommandReplay(api, fixture, command)
  })

  for (const [label, fault, stage, ledgerWrites] of [
    ['uncertain task delivery', {interruptDelivery: true}, 'intent', 2],
    ['withdrawal after pickup', {fault: 'pre-inference-withdrawal'}, 'pickup', 3]
  ]) {
    joined('withholds inference and replay after ' + label, async () => {
      const api = await load()
      const {fixture, create} = createCommandPath(api, fault)
      const command = create()
      assert.deepEqual(await command.run(), held)
      assert.equal(fixture.db.history.at(-1).stage, stage)
      const [mediated] = fixture.mediationAttempts()
      assert.equal(mediated.takeCalls, 0)
      assert.equal(mediated.outcomeCalls, 0)
      assert.equal(mediated.released, false)
      assert.deepEqual(fixture.ctl.received, [])
      assert.deepEqual(fixture.ctl.responses, [])
      assert.equal(fixture.ctl.acks.length, 0)
      assert.equal(fixture.guardEvidence.size, 0)
      assert.deepEqual(api.effectCounts(fixture), {...noEffects, claims: 1, ledgerWrites, disclosed: 1})
      await assertNoCommandReplay(api, fixture, command)
    })
  }

  joined('rejects the other profile before opening Entry or selecting a task', async () => {
    const api = await load()
    const {fixture, opens, create} = createCommandPath(api)
    assert.deepEqual(await create('claude-enterprise').run(), held)
    assert.deepEqual(opens, {loads: 0, gates: 0, guardSamples: 0})
    assert.equal(fixture.entryOpens(), 0)
    assert.deepEqual(fixture.attempts, [])
    assert.deepEqual(api.effectCounts(fixture), noEffects)
  })
}
