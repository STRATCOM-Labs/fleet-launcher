// Static source until replay in a separately reviewed, immutable offline assembly.
import test from 'node:test'
import assert from 'node:assert/strict'
import process from 'node:process'
import {
  createEntryPathFixture, inventoryPins, loadReviewedPath, makeBootstrapFixture, reviewedR5Bootstrap
} from './compose-entry-path-fixtures.mjs'

const held = {state: 'held', executable: false}
const complete = {state: 'complete', executable: false}
const noEffects = {claims: 0, ledgerWrites: 0, disclosed: 0, inferences: 0, replies: 0}
const frozenBootstrap = '1106E600DF90FCF3717CF28040E71BA1843792EC1C50310539BCB4B2574D083F'

test('the frozen ten-source pre-import verifier withholds the R5 closure', async () => {
  const fixture = await makeBootstrapFixture(frozenBootstrap, '22.20.0', {legacyTicket: true})
  assert.deepEqual(fixture.simulateImport(fixture.port), held)
  assert.equal(fixture.captures.length, 0)
})

async function loadReviewedEntry(reviewedDigest, runtime) {
  const path = await loadReviewedPath(reviewedDigest, runtime)
  const openComposeEntry = await path.loadEntry(path.image, path.signal, path.identity)
  return {...path, openComposeEntry}
}

function assertOrdered(trace, stages) {
  let index = 0
  for (const stage of stages) {
    const found = trace.indexOf(stage, index)
    assert.ok(found >= index, 'Missing or out-of-order stage ' + stage)
    index = found + 1
  }
}

async function assertNoReplay(api, original, entry) {
  const ledger = api.digestValue(original.db)
  const effects = api.effectCounts(original)
  assert.deepEqual(await entry.run(), held)
  for (const pick of [0, 1]) {
    const replacement = createEntryPathFixture(api, {
      ledgerState: original.db, retainedEvidence: original.ctl, retainedGuardEvidence: original.guardEvidence
    })
    replacement.ctl.pick = pick
    assert.deepEqual(replacement.ctl.acks, original.ctl.acks)
    assert.deepEqual(replacement.ctl.proofs, original.ctl.proofs)
    assert.deepEqual(replacement.guardEvidence, original.guardEvidence)
    assert.deepEqual(await replacement.open().run(), held)
    assert.equal(replacement.entryOpens(), 1)
    assert.deepEqual(api.effectCounts(replacement), noEffects)
    assert.equal(api.digestValue(original.db), ledger)
  }
  assert.deepEqual(api.effectCounts(original), effects)
}

// The approving runner supplies the independently reviewed digest of the
// R4-closure bootstrap in the joined assembly and selects the joined Entry
// cases. The default negative uses only the frozen bootstrap pin above.
export function registerJoinedEntryTests(reviewedBootstrapDigest, runtime) {
  assert.equal(reviewedBootstrapDigest, reviewedR5Bootstrap)
  assert.ok(Object.hasOwn(inventoryPins.runtimes, runtime))
  assert.equal(process.versions.node, runtime)
  assert.equal(process.permission?.has('child'), false)
  assert.equal(process.permission?.has('worker'), false)
  const joined = (description, run) => test('joined Entry ' + description, run)
  let interfaces
  function load() {
    interfaces ??= loadReviewedEntry(reviewedBootstrapDigest, runtime)
    return interfaces
  }

  joined('rejects a stale deployment ticket and inconsistent observations before import', async () => {
    const stale = await makeBootstrapFixture(reviewedBootstrapDigest, runtime, {legacyTicket: true})
    assert.deepEqual(stale.simulateImport(stale.port), held)
    assert.equal(stale.captures.length, 0)

    const staleClosure = await makeBootstrapFixture(reviewedBootstrapDigest, runtime, {staleClosure: true})
    assert.deepEqual(staleClosure.simulateImport(staleClosure.port), held)
    assert.equal(staleClosure.captures.length, 0)

    const staleGuide = await makeBootstrapFixture(reviewedBootstrapDigest, runtime, {staleGuideApproval: true})
    assert.equal(staleGuide.ticket.bootstrapPin, 'e052c89f6f65c542e32e2bcb88cda4583ec567652476851e87cd8a419430fa01')
    assert.deepEqual(staleGuide.simulateImport(staleGuide.port), held)
    assert.equal(staleGuide.captures.length, 0)

    const fixture = await makeBootstrapFixture(reviewedBootstrapDigest, runtime)
    const observed = fixture.port.observe()
    for (const changes of [
      {inventoryPin: observed.bootstrapPin},
      {bootstrapPin: observed.inventoryPin},
      {provenance: observed.inventoryPin}
    ]) {
      const port = Object.freeze({...fixture.port, observe: () => Object.freeze({...observed, ...changes})})
      assert.deepEqual(fixture.simulateImport(port), held)
    }
    assert.equal(fixture.captures.length, 0)
  })

  joined('rejects a foreign pre-import profile before any candidate is loaded', async () => {
    const fixture = await makeBootstrapFixture(reviewedBootstrapDigest, runtime, {observedProfile: 'claude-enterprise'})
    assert.deepEqual(fixture.simulateImport(fixture.port), held)
    assert.equal(fixture.captures.length, 0)
  })

  joined('performs two distinct pickups and original terminal settlements on one entry', async () => {
    const api = await load()
    const fixture = createEntryPathFixture(api)
    const entry = fixture.open()
    assert.equal(fixture.entryOpens(), 1)
    assert.deepEqual(api.effectCounts(fixture), noEffects)

    for (const sample of [1, 2]) {
      const start = fixture.ctl.trace.length
      assert.deepEqual(await entry.run(), complete)
      assertOrdered(fixture.ctl.trace.slice(start), [
        'transport-ready', 'after-claimed', 'guard-confirm-attach', 'durable-consume',
        'guard-confirm-disclose', 'sent', 'event-pickup', 'after-pickup', 'guard-confirm-infer',
        'inferred', 'guard-confirm-reply', 'transport-reply', 'after-complete',
        'acknowledgment-retained', 'guard-confirm-complete', 'attached-settlement-retained',
        'attached-settlement-readback'
      ])

      const {identity} = fixture.policy
      const request = fixture.ctl.received.at(-1)
      const operation = request.operation
      const attempt = fixture.attempts.at(-1)
      const mediated = fixture.mediationAttempts().at(-1)
      const acknowledgment = fixture.ctl.acks.at(-1)
      const positive = fixture.guardEvidence.get(operation)
      const history = fixture.db.history.filter(row => row.operation === operation)
      assert.deepEqual(history.map(row => row.stage), ['ready', 'claimed', 'intent', 'pickup', 'complete'])
      assert.equal(request.content, api.canonicalTask(sample))
      assert.equal(request.binding, attempt.workerBinding)
      assert.equal(attempt.attachedLookups, 1)
      assert.strictEqual(mediated.originalReservation, attempt.enrollment.reservation)
      assert.strictEqual(mediated.candidate, mediated.originalReservation)
      assert.strictEqual(mediated.reservationRead, mediated.originalReservation)
      assert.equal(mediated.released, true)
      assert.equal(mediated.takeCalls, 1)
      assert.equal(mediated.outcomeCalls, 1)
      assert.equal(attempt.retainRequests, 1)
      assert.equal(attempt.retentionGateCalls, 1)
      assert.equal(acknowledgment.operation, operation)
      assert.equal(acknowledgment.receipt, history.at(-1).receipt)
      assert.equal(acknowledgment.previous, history[3].receipt)
      assert.equal(positive.receipt, acknowledgment.receipt)
      assert.equal(positive.ack, api.digestValue(acknowledgment))
      assert.equal(positive.journal, acknowledgment.journal)
      assert.equal(positive.owner, identity.owner)
      assert.equal(positive.session, identity.session)
      assert.equal(positive.generation, identity.generation)
    }

    assert.equal(new Set(fixture.ctl.received.map(request => request.operation)).size, 2)
    assert.equal(new Set(fixture.ctl.received.map(request => request.binding)).size, 2)
    assert.equal(fixture.guardEvidence.size, 2)
    assert.equal(fixture.entryOpens(), 1)
    assert.deepEqual(api.effectCounts(fixture), {claims: 2, ledgerWrites: 8, disclosed: 2, inferences: 2, replies: 2})
  })

  joined('excludes the losing contender at one canonical ledger', async () => {
    const api = await load()
    const loser = createEntryPathFixture(api)
    const winner = createEntryPathFixture(api, {ledgerState: loser.db})
    winner.ctl.pick = 1
    const arrived = Promise.withResolvers()
    const release = Promise.withResolvers()
    loser.ctl.pauseBeforeCompare = stage => {
      assert.equal(stage, 'claimed')
      arrived.resolve()
      return release.promise
    }
    const losingEntry = loser.open()
    const pending = losingEntry.run()
    try {
      await Promise.race([arrived.promise, pending.then(() => assert.fail('Losing entry missed the original CAS'))])
      assert.deepEqual(await winner.open().run(), complete)
    } finally {
      release.resolve()
    }
    assert.deepEqual(await pending, held)
    assert.deepEqual(await losingEntry.run(), held)
    assert.deepEqual(api.effectCounts(loser), {...noEffects, claims: 1})
    assert.equal(loser.attempts[0].attachedLookups, 0)
    assert.equal(loser.attempts[0].mediationCalls, 0)
    assert.equal(loser.guardEvidence.size, 0)
    assert.equal(winner.ctl.received[0].content, api.canonicalTask(2))
    assert.equal(winner.guardEvidence.size, 1)
    assert.deepEqual(api.effectCounts(winner), {claims: 1, ledgerWrites: 4, disclosed: 1, inferences: 1, replies: 1})
  })

  joined('withholds inference after withdrawal at pickup and prevents replay', async () => {
    const api = await load()
    const fixture = createEntryPathFixture(api, {fault: 'pre-inference-withdrawal'})
    const entry = fixture.open()
    assert.deepEqual(await entry.run(), held)
    assert.equal(fixture.policy.signal.aborted, true)
    assert.equal(fixture.db.history.at(-1).stage, 'pickup')
    assert.equal(fixture.attempts[0].mediationCalls, 0)
    assert.equal(fixture.guardEvidence.size, 0)
    assert.deepEqual(api.effectCounts(fixture), {...noEffects, claims: 1, ledgerWrites: 3, disclosed: 1})
    await assertNoReplay(api, fixture, entry)
  })

  for (const fault of ['terminal-veto', 'uncertain-retention']) {
    joined('withholds replay and a successor after ' + fault, async () => {
      const api = await load()
      const fixture = createEntryPathFixture(api, {fault})
      const entry = fixture.open()
      assert.deepEqual(await entry.run(), held)
      assert.equal(fixture.db.history.at(-1).stage, 'complete')
      assert.equal(fixture.ctl.acks.length, 1)
      assert.equal(fixture.ctl.proofs.size, 1)
      assert.equal(fixture.guardEvidence.size, 0)
      assert.equal(fixture.attempts[0].retainRequests, fault === 'terminal-veto' ? 0 : 1)
      assert.deepEqual(api.effectCounts(fixture), {claims: 1, ledgerWrites: 4, disclosed: 1, inferences: 1, replies: 1})
      await assertNoReplay(api, fixture, entry)
    })
  }

  joined('holds at pickup when both mediation callbacks offer the same substituted object', async () => {
    const api = await load()
    const fixture = createEntryPathFixture(api, {substituteReservation: true})
    const entry = fixture.open()
    assert.deepEqual(await entry.run(), held)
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
    await assertNoReplay(api, fixture, entry)
  })

  joined('rejects a mismatched Entry profile with zero effects', async () => {
    const api = await load()
    const fixture = createEntryPathFixture(api, {observedProfile: 'claude-enterprise'})
    const entry = fixture.open()
    assert.deepEqual(await entry.run(), held)
    assert.equal(fixture.entryOpens(), 1)
    assert.equal(fixture.ctl.selected, 0)
    assert.deepEqual(fixture.attempts, [])
    assert.deepEqual(fixture.ctl.trace, [])
    assert.deepEqual(api.effectCounts(fixture), noEffects)
  })
}
