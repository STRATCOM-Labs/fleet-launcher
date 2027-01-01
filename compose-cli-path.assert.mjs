// In-process registry case. The approving runner binds the exact module digest.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {lstatSync, readFileSync} from 'node:fs'
import process from 'node:process'

const freeze = Object.freeze
const argv = freeze(['compose', 'opencode-go'])
const held = freeze({state: 'held', executable: false, exitCode: 2})
const complete = freeze({state: 'complete', executable: false, exitCode: 0})
const zero = {claims: 0, ledgerWrites: 0, disclosed: 0, inferences: 0, replies: 0}
const fixtureFileDigest = '9E8AD67E73CBA02AB4A08045A4C00C6939065F4AC09CDC4805FA67CF1DDB5972'
const caseNames = freeze([
  'unavailable-authorization', 'joined-cli-provider', 'interrupted-effect',
  'missing-worker-completion', 'mismatched-worker-completion'
])
const used = new Set()
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex').toUpperCase()
const pin = value => typeof value === 'string' && /^[A-F0-9]{64}$/.test(value) && !/^0+$/.test(value)

function pinnedFile(name, expected) {
  const url = new URL(name, import.meta.url)
  const status = lstatSync(url, {throwIfNoEntry: false})
  assert.ok(status?.isFile() && status.nlink === 1)
  assert.equal(createHash('sha256').update(readFileSync(url)).digest('hex').toUpperCase(), expected)
}

function contextView(context, runnerPins, reviewedBoundaryDigest) {
  const keys = [
    'planDigest', 'proofDigest', 'baseline', 'manifestDigest', 'closureDigest', 'candidate',
    'assembly', 'pathCases', 'joinedCases', 'runtime', 'binary', 'check', 'fixtureDigest', 'joinRequest'
  ]
  assert.ok(Object.isFrozen(context) && Object.getPrototypeOf(context) === Object.prototype)
  assert.equal(Reflect.ownKeys(context).length, keys.length)
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(context, key)
    assert.ok(field?.enumerable === true && Object.hasOwn(field, 'value'), key)
  }
  assert.equal(context.pathCases, null)
  assert.ok(Object.isFrozen(context.joinedCases))
  assert.deepEqual(context.joinedCases, caseNames)
  assert.equal(context.check, 'cli-provider')
  assert.equal(context.baseline, runnerPins.baseline)
  assert.equal(context.manifestDigest, runnerPins.manifest)
  assert.equal(context.closureDigest, runnerPins.closure)
  for (const key of ['planDigest', 'proofDigest', 'fixtureDigest', 'joinRequest']) assert.ok(pin(context[key]))
  assert.equal(context.assembly.joinedFixture, context.fixtureDigest)
  assert.equal(context.assembly.wiring, fixtureFileDigest)
  assert.ok(Object.isFrozen(context.candidate))
  assert.equal(context.candidate.baseline, context.baseline)
  assert.equal(context.candidate.manifestDigest, context.manifestDigest)
  assert.equal(context.candidate.closureDigest, context.closureDigest)
  assert.equal(context.assembly.boundary, reviewedBoundaryDigest)
  assert.equal(context.runtime, process.versions.node)
  assert.ok(Object.hasOwn(runnerPins.runtimes, context.runtime))
  assert.equal(context.binary, runnerPins.runtimes[context.runtime])
  for (const [member, expected] of Object.entries(runnerPins.assembly)) {
    assert.equal(context.assembly[member], expected, member)
  }
  assert.equal(process.permission?.has('child'), false)
  assert.equal(process.permission?.has('worker'), false)
}

async function unavailableBeforeClaim(api, joinRequest) {
  const x = api.createCliPathFixture(api, {joinRequest, fault: 'unavailable-authorization'})
  assert.deepEqual(await x.run(argv), held)
  assert.deepEqual(api.effectCounts(x.path), zero)
  const [go] = x.goAttempts()
  assert.deepEqual(go.observations, ['preflight'])
  assert.equal(go.dispatchCalls, 0)
  assert.equal(go.outcomeReads, 0)
  assert.equal(x.registrations(), 0)
  assert.equal(x.receipt(), null)
  return {state: 'held', observations: go.observations, effects: api.effectCounts(x.path)}
}

async function performJoin(api, joinRequest, proofDigest) {
  const x = api.createCliPathFixture(api, {joinRequest})
  const outcome = await x.run(argv)
  assert.deepEqual(outcome, complete)
  const [go] = x.goAttempts()
  const [input] = x.path.ctl.received
  const proof = x.receipt()
  assert.ok(proof)
  assert.equal(x.path.ctl.uses, input.cost)
  assert.deepEqual(api.effectCounts(x.path), {claims: 1, ledgerWrites: 4, disclosed: 1, inferences: 1, replies: 1})
  assert.equal(go.observations[0], 'preflight')
  assert.equal(go.observations.filter(stage => stage === 'effect').length, 1)
  assert.equal(go.dispatchCalls, 1)
  assert.equal(go.outcomeReads, 1)
  assert.ok(go.originalReservation)
  assert.strictEqual(go.effectReservation, go.originalReservation)
  assert.equal(go.binding, input.binding)
  assert.equal(proof.operation, input.operation)
  assert.equal(proof.operation, go.operation)
  assert.equal(input.content, api.canonicalTask(1))
  assert.equal(x.path.db.history.at(-1).stage, 'complete')
  assert.equal(x.path.guardEvidence.size, 1)
  assert.equal(x.registrations(), 1)
  const originals = x.originalReferences()
  assert.strictEqual(originals.registration.ticket, originals.ticket)
  assert.strictEqual(originals.registration.provider, originals.provider)
  assert.strictEqual(originals.observedRegistration, originals.registration)
  assert.ok(proof.independent && proof.durable && proof.settled)
  assert.equal(proof.workerResult, go.workerCompletion.receipt)
  assert.notEqual(proof.workerResult, go.outgoingReply)
  assert.equal(go.workerCompletion.operation, input.operation)
  assert.equal(go.workerCompletion.owner, x.path.policy.identity.owner)
  assert.equal(go.workerCompletion.session, x.path.policy.identity.session)
  assert.equal(go.workerCompletion.generation, x.path.policy.identity.generation)
  assert.equal(go.workerCompletion.binding, input.binding)
  assert.equal(new Set([proof.writeAck, proof.pickup, proof.workerResult, proof.terminal, proof.finalInspection]).size, 5)
  assert.deepEqual(await x.run(argv), held)
  assert.equal(x.registrations(), 1)
  assert.deepEqual(api.effectCounts(x.path), {claims: 1, ledgerWrites: 4, disclosed: 1, inferences: 1, replies: 1})

  return freeze({
    state: 'confirmed',
    cli: freeze({state: outcome.state, exitCode: outcome.exitCode, request: joinRequest, proofDigest,
      digest: digest([joinRequest, proofDigest, outcome, proof.operation, proof.terminal, proof.finalInspection])}),
    provider: freeze({state: 'confirmed', request: joinRequest, proofDigest,
      digest: digest([joinRequest, proofDigest, proof.operation, go.retainedAttempt, go.requestDigest,
        proof.writeAck, proof.pickup, proof.workerResult, proof.terminal, proof.finalInspection])})
  })
}

async function interruptedEffect(api, joinRequest) {
  const original = api.createCliPathFixture(api, {joinRequest, fault: 'lost-dispatch-ack'})
  assert.deepEqual(await original.run(argv), held)
  const ledger = api.digestValue(original.path.db)
  const effect = {claims: 1, ledgerWrites: 3, disclosed: 1, inferences: 1, replies: 0}
  assert.deepEqual(api.effectCounts(original.path), effect)
  assert.equal(original.path.db.history.at(-1).stage, 'pickup')
  assert.equal(original.path.ctl.acks.length, 0)
  assert.equal(original.path.guardEvidence.size, 0)
  assert.equal(original.receipt(), null)
  const [first] = original.goAttempts()
  assert.equal(first.dispatchCalls, 1)
  assert.ok(first.retainedAttempt)
  assert.equal(first.outcomeReads, 0)

  await assertReplacementHolds(api, original, joinRequest)
  assert.equal(api.digestValue(original.path.db), ledger)
  assert.deepEqual(api.effectCounts(original.path), effect)
  return {state: 'held', stage: 'pickup', effects: effect, replacementSelections: 2}
}

async function assertReplacementHolds(api, original, joinRequest) {
  const effects = api.effectCounts(original.path)
  const canonical = api.digestValue(original.path.db)
  assert.deepEqual(await original.run(argv), held)
  for (const pick of [0, 1]) {
    const replacement = api.createCliPathFixture(api, {
      joinRequest, ledgerState: original.path.db, retainedEvidence: original.path.ctl,
      retainedGuardEvidence: original.path.guardEvidence, retainedWorkerEvidence: original.workerEvidence(),
      selectionIndex: pick
    })
    assert.deepEqual(replacement.path.ctl.acks, original.path.ctl.acks)
    assert.deepEqual(replacement.path.guardEvidence, original.path.guardEvidence)
    assert.deepEqual(replacement.workerEvidence(), original.workerEvidence())
    assert.deepEqual(await replacement.run(argv), held)
    assert.deepEqual(api.effectCounts(replacement.path), zero)
    assert.ok(replacement.goAttempts().every(go => go.dispatchCalls === 0 && go.outcomeReads === 0))
    assert.equal(replacement.receipt(), null)
    assert.equal(replacement.registrations(), 0)
    assert.equal(api.digestValue(original.path.db), canonical)
  }
  assert.deepEqual(api.effectCounts(original.path), effects)
}

async function unconfirmedCompletion(api, joinRequest, fault) {
  const original = api.createCliPathFixture(api, {joinRequest, fault})
  assert.deepEqual(await original.run(argv), held)
  const [go] = original.goAttempts()
  assert.ok(go.outgoingReply)
  assert.equal(go.outcomeReads, 1)
  assert.equal(original.path.db.history.at(-1).stage, 'complete')
  assert.equal(original.path.ctl.acks.length, 1)
  assert.equal(original.path.guardEvidence.size, 1)
  assert.equal(original.receipt(), null)
  if (fault === 'missing-worker-completion') {
    assert.equal(go.workerCompletion, undefined)
  } else {
    assert.ok(go.workerCompletion)
    assert.notEqual(go.workerCompletion.session, original.path.policy.identity.session)
    assert.notEqual(go.workerCompletion.receipt, go.outgoingReply)
  }
  assert.deepEqual(api.effectCounts(original.path), {claims: 1, ledgerWrites: 4, disclosed: 1, inferences: 1, replies: 1})
  await assertReplacementHolds(api, original, joinRequest)
  return {state: 'held', outgoingReply: go.outgoingReply, independentCompletion: fault, replacementSelections: 2}
}

// The issuer pins the assertion file, its companion and the corrected
// Boundary before supplying this callback as the cli-provider registry entry.
export function createJoinedCliProviderCheck({reviewedOperatorDigest, reviewedBoundaryDigest}) {
  assert.ok(pin(reviewedOperatorDigest) && pin(reviewedBoundaryDigest))
  return async function run(context) {
    assert.ok(Object.isFrozen(context) && pin(context.fixtureDigest))
    pinnedFile('./compose-cli-path.assert.mjs', context.fixtureDigest)
    pinnedFile('./compose-cli-path-fixtures.mjs', fixtureFileDigest)
    const {createCliPathFixture, loadCliPath, runnerPins} = await import('./compose-cli-path-fixtures.mjs')
    contextView(context, runnerPins, reviewedBoundaryDigest)
    assert.equal(reviewedOperatorDigest, runnerPins.assembly.operator)

    const identity = digest([context.planDigest, context.proofDigest, context.runtime, context.fixtureDigest, context.joinRequest])
    assert.equal(used.has(identity), false)
    used.add(identity)
    const api = freeze({...(await loadCliPath(context.runtime, reviewedOperatorDigest, reviewedBoundaryDigest)),
      createCliPathFixture})
    const handlers = freeze({
      'unavailable-authorization': unavailableBeforeClaim,
      'joined-cli-provider': performJoin,
      'interrupted-effect': interruptedEffect,
      'missing-worker-completion': (ports, request) => unconfirmedCompletion(ports, request, 'missing-worker-completion'),
      'mismatched-worker-completion': (ports, request) => unconfirmedCompletion(ports, request, 'mismatched-worker-completion')
    })
    assert.deepEqual(Object.keys(handlers), caseNames)
    assert.equal(new Set(caseNames).size, 5)
    const outcomes = []
    let joined = null
    for (const name of caseNames) {
      try {
        const observed = await handlers[name](api, context.joinRequest, context.proofDigest)
        if (name === 'joined-cli-provider') joined = observed
        const evidence = name === 'joined-cli-provider' ? digest(observed) : digest([name, observed])
        assert.ok(!outcomes.some(row => row.evidence === evidence))
        outcomes.push(freeze({name, state: 'passed', evidence}))
      } catch {
        outcomes.push(freeze({name, state: 'failed'}))
      }
    }
    freeze(outcomes)
    assert.deepEqual(outcomes.map(outcome => outcome.name), caseNames)
    const passed = outcomes.filter(row => row.state === 'passed').length
    const failed = outcomes.length - passed
    return freeze({
      planDigest: context.planDigest, proofDigest: context.proofDigest, runtime: context.runtime, binary: context.binary,
      check: context.check, fixtureDigest: context.fixtureDigest,
      state: failed ? 'failed' : 'passed', executed: true, passed, failed, skipped: 0,
      evidenceDigest: digest([context.proofDigest, outcomes]),
      joined: failed ? null : joined, coverage: null, outcomes
    })
  }
}
