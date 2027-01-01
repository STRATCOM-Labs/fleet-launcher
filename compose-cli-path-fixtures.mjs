// External ports for the in-process CLI/Go assertion. No port performs I/O
// beyond reading the independently approved assembly at its import boundary.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {lstatSync, readFileSync} from 'node:fs'

const freeze = Object.freeze
const profile = 'opencode-go'
const route = 'https://opencode.ai/inference/go/openai/v1/chat/completions'
const sha = value => createHash('sha256').update(value).digest('hex').toUpperCase()

export const runnerPins = freeze({
  baseline: 'fb170a8044151d6855522fa76e66908e6681b543',
  manifest: '27C4C7CC0007AACED41D696FF2ED495EE589D5D8BBEFD55D50541B14174766C3',
  closure: '85512B4CAFAE472C604B386B41E6547FC7DA3D07C955114A53E1942E95549809',
  runtimes: freeze({
    '22.20.0': 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
    '22.22.2': 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
  }),
  assembly: freeze({
    loader: 'D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12',
    historicalLoader: '1106E600DF90FCF3717CF28040E71BA1843792EC1C50310539BCB4B2574D083F',
    selector: '581D0FEFE1903D00D3C9DA42F24E1BAA1586D8888071C3D27CB999B3BD4E8C75',
    cli: 'D1D8F6A17C0F5C0C3F28A25F075CD06BCF7CD7D13C7B50FB09F60C3A348F5447',
    command: 'EE002FB8E778FF9EEB99D4DCB5EF0CE03E484EF51CD7EC252A06811A711110AD',
    operator: '83B2AE4530982D9BE4B145169FD5F68B5F9A3B54647250A15A0A941799987F2D',
    mediation: '3047534AAE7CE1ED9DBFCEF024D1FBF5EE57216F2BF0EDC59262D55430092202',
    access: '9D77922E26DB7D5225CE7D424C689FA8A47A88DA7CE58DC0499E3D567C080E87',
    fleet: 'A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398',
    boundary: '75F3E7A0693DE74995065CC272FFA2EB23A863064C8D2BDBE846B9836404A1F6',
    goProvider: '63466546700DECCDD3A8D41B0FC915AAF2DF90703ACEAB4C89107E1CCADBB18C',
    entryPath: 'E54D5B97F47404C0995066D5A14BD9D5B869C071C42B719ED0C4EB3AD5E12AA5',
    commandPath: '3A86B793D28FC08BF4DAE2027C54C7F3B6928497322EEFCAD1B57F1AF87119DC',
    pathFixtures: 'ABF99DD12E6C7A3A1F5F054800F20BC21CADDDDE27EEBB02FCFF4C31260EE602'
  })
})

function pinned(name, digest) {
  const url = new URL(name, import.meta.url)
  const status = lstatSync(url, {throwIfNoEntry: false})
  assert.ok(status?.isFile() && status.nlink === 1)
  assert.equal(sha(readFileSync(url)), digest)
}

export async function loadCliPath(runtime, reviewedOperatorDigest, reviewedBoundaryDigest) {
  pinned('compose-entry-path-fixtures.mjs', 'ABF99DD12E6C7A3A1F5F054800F20BC21CADDDDE27EEBB02FCFF4C31260EE602')
  const {createImportFixture, loadReviewedPath} = await import('./compose-entry-path-fixtures.mjs')
  const reviewed = await loadReviewedPath(runnerPins.assembly.loader, runtime)
  pinned('compose-cli.mjs', runnerPins.assembly.cli)
  pinned('compose-command.mjs', runnerPins.assembly.command)
  assert.equal(reviewedOperatorDigest, runnerPins.assembly.operator)
  pinned('compose-operator.mjs', reviewedOperatorDigest)
  pinned('compose-access.mjs', runnerPins.assembly.access)
  pinned('compose-go-provider.mjs', runnerPins.assembly.goProvider)
  pinned('queue.mjs', '2EC7D5D9545A06D676B222B2C4C768841B07D9C2F3F40D9F48A9EF84192A28A5')
  pinned('fleet.mjs', runnerPins.assembly.fleet)
  assert.equal(reviewedBoundaryDigest, runnerPins.assembly.boundary)
  pinned('compose-boundary.mjs', reviewedBoundaryDigest)
  const [{cli}, {createComposeBoundary}] = await Promise.all([
    import('./fleet.mjs'), import('./compose-boundary.mjs')
  ])
  return freeze({...reviewed, createImportFixture, cli, createComposeBoundary})
}

function lastEntry(path, operation) {
  return path.db.history.findLast(row => row.operation === operation)
}

function enrolledReservation(path, link) {
  assert.strictEqual(link.source.policy, path.policy)
  return link.enrollment?.reservation
}

function goPort(api, path, link, joinRequest, fault) {
  const {source} = link
  const operation = source.grant.entry.operation
  const authorization = api.digestValue(['synthetic included allowance attestation', joinRequest, operation])
  return freeze({
    inspect(scope, phase) {
      link.observations.push(phase)
      if (phase === 'preflight') {
        assert.ok(lastEntry(path, operation))
        assert.equal(enrolledReservation(path, link), undefined)
      } else {
        assert.equal(lastEntry(path, operation)?.stage, 'pickup')
        assert.ok(enrolledReservation(path, link))
      }
      return freeze({
        scope, phase, reservation: phase === 'preflight' ? null : enrolledReservation(path, link), authorization,
        now: path.ctl.now, expires: 70, allowanceRemaining: source.policy.budget - path.ctl.uses,
        authenticated: true, authorized: fault !== 'unavailable-authorization', authMode: 'console-api-key',
        modelEligible: true, regionAllowed: true, routeBound: true, paidOverflowDisabled: true,
        includedOnly: true, atomicIncludedOnly: true, retainedOutcomes: true
      })
    },
    dispatch(scope, commit, signal) {
      link.dispatchCalls++
      assert.equal(signal.aborted, false)
      assert.equal(lastEntry(path, operation)?.stage, 'pickup')
      assert.equal(scope.operation, operation)
      const reservation = enrolledReservation(path, link)
      assert.ok(reservation)
      assert.strictEqual(reservation.entry, source.grant.entry)
      const request = commit(reservation)
      if (!request) return null
      assert.equal(request.url, source.wire.url)
      assert.equal(request.method, 'POST')
      assert.deepEqual(Object.keys(request.headers).sort(), ['content-type', 'user-agent', 'x-opencode-session'])
      assert.equal(request.body.model, source.wire.model)
      assert.deepEqual(request.body.messages, [{role: 'user', content: source.task}])
      assert.equal(request.body.stream, false)
      assert.equal(request.body.max_completion_tokens, source.wire.maxCompletionTokens)
      assert.ok(link.sentBinding)
      assert.equal(link.retained, undefined)
      assert.ok(path.ctl.uses + source.cost <= source.policy.budget)
      const requestDigest = api.digestValue(request)
      const attempt = api.digestValue(['synthetic original Go dispatch', joinRequest, operation, requestDigest])
      // Account for exactly one in-process effect on the existing fixture.
      // No request leaves this process, including the uncertain-write case.
      path.ctl.uses += source.cost
      path.ctl.invocations++
      path.ctl.received.push(freeze({
        operation, binding: link.sentBinding, content: request.body.messages[0].content,
        model: scope.hostModel, capability: source.policy.identity.capability, cost: source.cost,
        maxBytes: source.policy.maxBytes
      }))
      link.retained = freeze({scope, reservation, requestDigest, attempt, binding: link.sentBinding})
      return fault === 'lost-dispatch-ack' ? null : attempt
    },
    readOutcome(scope, attempt, signal) {
      link.outcomeReads++
      const original = link.retained
      if (!original || original.scope !== scope || original.attempt !== attempt ||
        original.reservation !== enrolledReservation(path, link) || signal.aborted ||
        lastEntry(path, operation)?.stage !== 'pickup') return null
      const choice = freeze({
        index: 0, finish_reason: 'stop', message: freeze({role: 'assistant', content: 'synthetic answer'})
      })
      const body = freeze({
        id: 'synthetic-completion', object: 'chat.completion', model: source.wire.model, choices: freeze([choice]),
        usage: freeze({cost: 0, opencode: freeze({billing_source: source.wire.billingSource, allowance: 1})})
      })
      return freeze({
        scope, attempt, reservation: original.reservation, operation, binding: original.binding,
        authorization, requestDigest: original.requestDigest, region: source.wire.region,
        authenticated: true, original: true, durable: true, independent: true, strictJson: true, status: 200, body
      })
    }
  })
}

function retainWorkerCompletion(api, link, observed, worker, joinRequest, fault) {
  if (fault === 'missing-worker-completion') return
  const {policy, grant, challenge, incarnation} = link.source
  const operation = grant.entry.operation
  const {owner, session, generation} = policy.identity
  assert.ok(link.outgoingReply && link.retained)
  assert.equal(observed.line, JSON.stringify({version: 1, kind: 'complete', binding: link.sentBinding}) + '\n')
  assert.deepEqual(observed.scope, {challenge, assignment: operation, session, incarnation})
  assert.equal(worker.has(operation), false)
  const observedSession = fault === 'mismatched-worker-completion'
    ? api.digestValue(['different synthetic worker session', joinRequest])
    : observed.scope.session
  const completion = freeze({
    operation, owner, session: observedSession, generation, incarnation: observed.scope.incarnation,
    binding: link.sentBinding, receipt: api.digestValue(['independent synthetic worker completion',
      joinRequest, operation, owner, observedSession, generation, observed.scope.incarnation, observed.line]),
    verified: true, independent: true, durable: true
  })
  worker.set(operation, completion)
}

function acpPort(api, link, worker, joinRequest, fault) {
  // Access constructs the one mediation adapter before asking for the Host
  // ticket. Path3 supplies the inert ACP endpoints during ticket binding.
  return freeze({
    acp: 'stdio', inference: 'host-mediated', delivery: 'compose-stdio/v1',
    network: 'none', fallback: false, service: false, directNetwork: false,
    ready: scope => link.externalAcp.ready(scope),
    send(scope, take) {
      let line
      const accepted = link.externalAcp.send(scope, observed => {
        line = take(observed)
        return line
      })
      if (accepted === true) {
        assert.equal(typeof line, 'string')
        link.sentBinding = JSON.parse(line).binding
        link.writeAck = api.digestValue(['synthetic ACP write acknowledgment', joinRequest, link.operation, line])
      }
      return accepted
    },
    async event(scope, kind, binding) {
      const observed = await link.externalAcp.event(scope, kind, binding)
      if (kind === 'complete' && observed) retainWorkerCompletion(api, link, observed, worker, joinRequest, fault)
      return observed
    },
    request: (scope, binding) => link.externalAcp.request(scope, binding),
    reply(scope, binding, take) {
      let response
      const accepted = link.externalAcp.reply(scope, binding, (observed, digest) => {
        response = take(observed, digest)
        return response
      })
      if (accepted === true) {
        assert.equal(typeof response, 'string')
        link.outgoingReply = api.digestValue(['synthetic outgoing reply', joinRequest, link.operation, binding, response])
      }
      return accepted
    },
    cancel: () => link.externalAcp.cancel()
  })
}

function matchesWorker(path, completion, operation) {
  const {owner, session, generation} = path.policy.identity
  return completion?.operation === operation && completion.owner === owner &&
    completion.session === session && completion.generation === generation &&
    completion.verified === true && completion.independent === true && completion.durable === true
}

function priorReconciled(path, worker, selection) {
  const selected = selection?.ticket.grant.entry.operation
  const latest = new Map(path.db.history.map(row => [row.operation, row]))
  return [...latest.values()].every(row => {
    if (row.operation === selected || row.stage === 'ready') return true
    const positive = path.guardEvidence.get(row.operation)
    const ack = path.ctl.acks.find(value => value.operation === row.operation)
    const completion = worker.get(row.operation)
    return row.stage === 'complete' && positive?.receipt === row.receipt &&
      positive.verified === true && positive.positive === true && positive.durable === true &&
      positive.pending === false && positive.disputed === false &&
      ack?.original === true && ack.durable === true && ack.acknowledged === true &&
      ack.receipt === row.receipt && completion?.binding === ack.binding &&
      matchesWorker(path, completion, row.operation)
  })
}

function observeStages(api, path, context, selection, link, completion, joinRequest) {
  const operation = selection.ticket.grant.entry.operation
  const {owner, session, generation} = path.policy.identity
  const history = path.db.history.filter(row => row.operation === operation)
  const [pickup, terminal] = history.slice(-2)
  const ack = path.ctl.acks.find(value => value.operation === operation)
  const retained = path.guardEvidence.get(operation)
  const storage = selection.ticket.storage.inspect()
  if (pickup?.stage !== 'pickup' || terminal?.stage !== 'complete' || terminal.owner !== owner ||
    !ack || ack.original !== true || ack.acknowledged !== true || ack.durable !== true ||
    ack.owner !== owner || ack.session !== session || ack.generation !== generation ||
    ack.previous !== pickup.receipt || ack.receipt !== terminal.receipt ||
    !retained || retained.positive !== true || retained.durable !== true || retained.verified !== true ||
    retained.pending !== false || retained.disputed !== false || retained.ack !== api.digestValue(ack) ||
    retained.owner !== owner || retained.session !== session || retained.generation !== generation ||
    retained.operation !== operation || retained.receipt !== terminal.receipt ||
    retained.journal !== ack.journal || retained.entry !== api.digestValue(terminal) ||
    !link.writeAck || !link.outgoingReply || !link.retained || link.outcomeReads !== 1 ||
    !matchesWorker(path, completion, operation) || completion.incarnation !== link.source.incarnation ||
    completion.binding !== link.retained.binding || completion.binding !== ack.binding ||
    completion.receipt === link.outgoingReply ||
    storage.grant !== selection.ticket.grant || storage.generation !== generation ||
    storage.original !== true || storage.continuous !== true || storage.authenticated !== true ||
    storage.exclusive !== true || storage.durable !== true || storage.clear !== true) return null
  const digests = [
    link.writeAck, pickup.receipt, completion.receipt, terminal.receipt,
    api.digestValue(['synthetic final inspection', joinRequest, path.db.head,
      terminal.receipt, retained.ack, completion.receipt])
  ]
  assert.equal(new Set(digests).size, digests.length)
  const stages = ['write', 'pickup', 'worker-result', 'terminal', 'final-inspection']
  return freeze({
    context, selection, reservation: link.retained.reservation, attempt: link.retained.attempt,
    operation, binding: completion.binding, owner, session, generation, head: path.db.head,
    stages: freeze(stages.map((stage, index) => freeze({
      stage, digest: digests[index], previous: digests[index - 1] ?? null,
      verified: true, independent: true, durable: true
    }))),
    verified: true, settled: true, uncertain: false
  })
}

// The guard observations below reuse the reviewed Path3 fixture shapes.
// They read the original package ledger, journal and evidence for this ticket.
const protectedStages = freeze({
  attach: 'claimed', disclose: 'intent', infer: 'pickup', reply: 'pickup', complete: 'complete'
})
const attachedSettlementFields = freeze([
  'version', 'head', 'refId', 'owner', 'operation', 'generation', 'session', 'receipt',
  'ack', 'entry', 'journal', 'verified', 'positive', 'durable', 'pending', 'disputed'
])

function attachmentInputs(api, fixture, enrollment, expires) {
  const {digestValue} = api
  const {authorization, reservation, approved, effective} = enrollment
  const {identity, signal} = fixture.policy
  const {owner, operation, session, spec, claim, peer, incarnation} = authorization
  const {lane, head} = reservation
  const binding = freeze({
    owner, generation: identity.generation, reservation: authorization.reservation,
    operation, lane, session, image: effective.image.slice(-64), spec
  })
  const anchor = freeze({
    version: 1, binding, revision: 1, issued: authorization.issued, expires: authorization.expires, signal
  })
  const attemptReceipt = digestValue(['synthetic start attempt', operation])
  const startReceipt = digestValue(['synthetic start observation', operation])
  const protectedEvidence = freeze({
    ...anchor, expires: expires ?? anchor.expires,
    authenticated: true, exclusive: true, complete: true, state: 'started', absence: null,
    attempt: freeze({binding, receipt: attemptReceipt, durable: true}),
    start: freeze({binding, receipt: startReceipt, previous: attemptReceipt, incarnation, durable: true}),
    observation: freeze({binding, receipt: startReceipt, incarnation, independent: true}),
    resolution: null
  })
  const now = () => fixture.ctl.now
  const startEvidence = api.createStartEvidence(freeze({
    now,
    inspect: original => original === anchor ? protectedEvidence : null
  }), anchor)
  const observed = freeze({
    version: 1, head, operation, claim, claimState: 'current', owner, session,
    incarnation,
    peer, state: 'running', container: digestValue(['synthetic container observation', operation]),
    effective
  })
  return {binding, startReceipt, protectedEvidence, startEvidence, observed, now}
}

function attachedCheckpoint(api, fixture, attempt) {
  const {enrollment, allocation} = attempt
  const {authorization, reservation, approved} = enrollment
  const {identity, signal} = fixture.policy
  const {operation} = authorization
  const {generation} = identity
  const {startEvidence, protectedEvidence, observed} =
    attachmentInputs(api, fixture, enrollment, 60)
  const job = attempt.job
  const checkpoint = freeze(job.checkpoint())
  assert.equal(checkpoint.head, reservation.head)
  assert.equal(checkpoint.entry, authorization.claim)
  assert.equal(checkpoint.allocation, allocation)
  assert.equal(fixture.db.history.at(-1).stage, 'claimed')
  let originalObservation

  function canonical() {
    const row = fixture.db.history.findLast(entry => entry.operation === operation)
    return {
      stage: row.stage, head: fixture.db.head, entry: api.digestValue(row),
      journal: api.digestValue(job.rows)
    }
  }

  // Rebuild the protected delivery digest from the original enrollment and
  // durable intent. The worker frame and the requested window supply no fields.
  function delivery() {
    const intent = fixture.db.history.find(entry => entry.operation === operation && entry.stage === 'intent')
    const a = authorization
    const r = reservation
    return api.digestValue(['compose-delivery/v1', {
      channel: 'compose-stdio/v1', approved, reservation: a.reservation, claim: a.claim,
      claimHead: r.head, allocationHead: r.allocationHead, principal: a.principal,
      peer: a.peer, incarnation: a.incarnation, session: a.session, challenge: a.challenge,
      operation, task: r.entry.task, lane: r.lane, intent: intent.receipt
    }])
  }

  function observe({phase}) {
    const current = canonical()
    originalObservation = freeze({
      generation, entry: current.entry, journal: current.journal,
      binding: phase === 'attach' ? null : delivery(),
      containerView: freeze({...observed, head: current.head})
    })
    return originalObservation
  }

  function confirm(query) {
    const {phase, checkpoint: currentCheckpoint, scope, evidence, observation, settlement, now} = query
    const current = canonical()
    const valid = current.stage === protectedStages[phase] &&
      currentCheckpoint.allocation === allocation && currentCheckpoint.head === current.head &&
      currentCheckpoint.entry === current.entry && currentCheckpoint.journal === current.journal &&
      scope.operation === operation && scope.approved === approved && scope.head === reservation.head &&
      scope.owner === identity.owner && scope.session === identity.session && scope.generation === generation &&
      evidence.binding === protectedEvidence.binding && evidence.start === protectedEvidence.start &&
      evidence.observation === protectedEvidence.observation && observation === originalObservation &&
      now === fixture.ctl.now && !signal.aborted
    if (!valid) return false

    if (phase === 'complete') {
      const proof = attempt.terminalProof
      const ack = fixture.ctl.acks.find(value => value.operation === operation)
      if (!proof || !ack || !settlement || proof.verified !== true || proof.settled !== true ||
        proof.exclusive !== true || proof.fenced !== false || proof.pending !== false || proof.disputed !== false ||
        proof.head !== current.head || proof.journal !== current.journal || ack.journal !== current.journal ||
        ack.owner !== identity.owner || ack.session !== identity.session || ack.generation !== generation ||
        settlement.operation !== operation || settlement.owner !== identity.owner ||
        settlement.receipt !== ack.receipt || settlement.receipt !== proof.receipt ||
        settlement.ack !== api.digestValue(ack) || settlement.ack !== proof.ack) return false
    } else if (settlement !== null) {
      return false
    }

    attempt.guardConfirmations.push(query)
    fixture.ctl.trace.push('guard-confirm-' + phase)
    return true
  }

  return freeze({checkpoint, startEvidence, observe, confirm})
}

function frozenFields(record, fields) {
  return record !== null && typeof record === 'object' && Object.getPrototypeOf(record) === Object.prototype &&
    Object.isFrozen(record) && Reflect.ownKeys(record).length === fields.length &&
    fields.every(key => {
      const field = Object.getOwnPropertyDescriptor(record, key)
      return field?.enumerable === true && Object.hasOwn(field, 'value')
    })
}

function terminalOriginal(api, fixture, operation) {
  const terminal = fixture.db.history.findLast(row => row.operation === operation)
  const acknowledgment = fixture.ctl.acks.find(value => value.operation === operation)
  const proof = fixture.ctl.proofs.get(operation)
  if (terminal?.stage !== 'complete' || !acknowledgment || !proof ||
    acknowledgment.original !== true || acknowledgment.durable !== true || acknowledgment.acknowledged !== true ||
    terminal.owner !== acknowledgment.owner || terminal.receipt !== acknowledgment.receipt ||
    proof.operation !== operation || proof.owner !== terminal.owner || proof.receipt !== terminal.receipt ||
    proof.generation !== acknowledgment.generation || proof.session !== acknowledgment.session ||
    proof.ack !== api.digestValue(acknowledgment) || proof.journal !== acknowledgment.journal) return null
  return {terminal, acknowledgment, proof}
}

function retainAttachedSettlement(api, fixture, attempt, guardEvidence, request, gate) {
  if (!frozenFields(request, ['checkpoint', 'settlement']) || typeof gate !== 'function') return false
  const {checkpoint, settlement} = request
  if (!frozenFields(checkpoint, ['head', 'entry', 'journal', 'allocation']) ||
    !frozenFields(settlement, ['operation', 'owner', 'receipt', 'ack'])) return false

  const {operation} = attempt.job.ticket.grant.entry
  const {identity, ledger} = fixture.policy
  const confirmed = attempt.guardConfirmations.at(-1)
  const original = terminalOriginal(api, fixture, operation)
  const observation = attempt.terminalProof
  if (!original || !observation || confirmed?.phase !== 'complete' ||
    settlement !== confirmed.settlement || guardEvidence.has(operation)) return false
  const {terminal, acknowledgment, proof} = original
  const checked = confirmed.checkpoint
  const job = attempt.job
  if (checkpoint.allocation !== attempt.allocation || checkpoint.allocation !== checked.allocation ||
    checkpoint.head !== fixture.db.head || checkpoint.head !== checked.head || checkpoint.head !== observation.head ||
    checkpoint.entry !== api.digestValue(terminal) || checkpoint.entry !== checked.entry ||
    checkpoint.journal !== api.digestValue(job.rows) || checkpoint.journal !== checked.journal ||
    checkpoint.journal !== acknowledgment.journal ||
    settlement.operation !== operation || settlement.owner !== identity.owner || settlement.owner !== terminal.owner ||
    settlement.receipt !== terminal.receipt || settlement.ack !== proof.ack ||
    acknowledgment.generation !== identity.generation || acknowledgment.session !== identity.session ||
    observation.operation !== operation || observation.owner !== terminal.owner ||
    observation.generation !== acknowledgment.generation || observation.session !== acknowledgment.session ||
    observation.receipt !== settlement.receipt || observation.ack !== settlement.ack ||
    observation.pending !== false || observation.disputed !== false ||
    observation.verified !== true || observation.settled !== true || observation.exclusive !== true) return false

  const record = freeze({
    version: 1, head: checkpoint.head, refId: ledger.refId, owner: terminal.owner, operation,
    generation: acknowledgment.generation, session: acknowledgment.session, receipt: settlement.receipt,
    ack: settlement.ack, entry: checkpoint.entry, journal: checkpoint.journal,
    verified: true, positive: true, durable: true, pending: false, disputed: false
  })
  attempt.retentionGateCalls++
  if (gate() !== true) return false
  guardEvidence.set(operation, record)
  fixture.ctl.trace.push('attached-settlement-retained')
  return true
}

function readAttachedSettlement(api, fixture, guardEvidence, operation) {
  const retained = guardEvidence.get(operation)
  if (!frozenFields(retained, attachedSettlementFields) || retained.version !== 1 ||
    retained.refId !== fixture.policy.ledger.refId ||
    retained.operation !== operation || retained.verified !== true || retained.positive !== true ||
    retained.durable !== true || retained.pending !== false || retained.disputed !== false) return null

  const original = terminalOriginal(api, fixture, operation)
  if (!original) return null
  const {terminal, acknowledgment, proof} = original
  if (retained.entry !== api.digestValue(terminal) || retained.owner !== terminal.owner ||
    retained.generation !== acknowledgment.generation || retained.session !== acknowledgment.session ||
    retained.receipt !== terminal.receipt || retained.ack !== proof.ack || retained.journal !== proof.journal) return null
  fixture.ctl.trace.push('attached-settlement-readback')
  return freeze({...retained, head: fixture.db.head})
}

function rawAcp(link) {
  const {challenge, incarnation, grant, io} = link.draft
  const scope = freeze({
    challenge, assignment: grant.entry.operation, session: link.source.policy.identity.session, incarnation
  })
  return freeze({
    ready() { return freeze({scope, line: io.ready()}) },
    send(_scope, take) { return io.send(() => take(scope)) },
    async event(_scope, kind) { return freeze({scope, line: await io.event(kind)}) },
    request() { return freeze({scope, ...io.request()}) },
    reply(_scope, binding, take) { return io.reply(() => take(scope, binding)) },
    cancel() { return io.cancel() }
  })
}

function originalEnrollment(api, path, link, hooks) {
  const {policy, ctl, db} = path
  const {identity} = policy
  const {grant, challenge, incarnation} = link.source
  const {operation} = grant.entry
  const provider = freeze({
    next: hooks.next,
    infer: hooks.infer,
    nonce: path.provider.nonce,
    prove: path.provider.prove,
    verify(nonce, proof) {
      if (!link.ticket || nonce !== proof.n) return null
      return freeze({
        nonce, policy, identity, ticket: link.ticket, ledger: policy.ledger, now: ctl.now,
        signed: true, possessed: true, compatible: true, exclusive: true, legacyFenced: true,
        clear: true, included: true, mediated: true, isolated: true, fallback: false,
        remaining: policy.budget - ctl.uses, acks: freeze([...ctl.acks]), head: db.head,
        enrollment: link.enrollment ?? null
      })
    },
    bind(ticket, allocation) {
      assert.strictEqual(ticket, link.ticket)
      assert.equal(link.enrollment, undefined)
      link.allocation = allocation
      link.enrollment = link.job.bind(allocation)
      return link.enrollment
    },
    confirm: path.provider.confirm,
    checkpoint(ticket, phase, argument, gate) {
      assert.strictEqual(ticket, link.ticket)
      if (phase === 'attached-v1') {
        if (argument !== operation || !link.enrollment || link.guardOpened) return null
        link.guardOpened = true
        return attachedCheckpoint(api, path, link)
      }
      if (phase === 'retain-attached-v1') {
        return retainAttachedSettlement(api, path, link, path.guardEvidence, argument, gate)
      }
      if (phase === 'attached-terminal-v1') {
        return readAttachedSettlement(api, path, path.guardEvidence, argument)
      }
      if (phase === 'terminal-v1') {
        const original = ctl.proofs.get(argument)
        if (!original) return null
        const evidence = freeze({...original, head: db.head})
        if (argument === operation) link.terminalProof = evidence
        return evidence
      }
      // The package fixture retains the synthetic original acknowledgment
      // from its durable journal. It receives the actual issued ticket.
      return freeze(path.provider.checkpoint(ticket, phase))
    }
  })
  const registration = freeze({
    provider, policy, variant: api.inventory.variant,
    register(invalidate) {
      assert.ok(link.ticket)
      assert.equal(link.registrationRecord, undefined)
      ctl.revoke = invalidate
      link.registrations++
      link.registrationRecord = freeze({
        version: 2, identity, ledger: policy.ledger, policy, provider, ticket: link.ticket,
        owner: identity.owner, generation: identity.generation, issued: 35, expires: 70,
        variant: api.inventory.variant, approval: grant.approval
      })
      return link.registrationRecord
    },
    inspect(nonce, proof) {
      const record = link.registrationRecord
      assert.ok(record)
      const enrollment = link.enrollment
      link.observedRegistration = record
      return freeze({
        registration: record, nonce, proof, head: db.head, enrollment: enrollment ?? null,
        reservation: enrollment?.authorization.reservation ?? null, approved: enrollment?.approved ?? null,
        challenge, session: identity.session, incarnation, assignment: operation,
        verified: true, possessed: true, exclusive: true, variantApproved: true, now: ctl.now
      })
    }
  })

  function inspect() {
    return freeze({
      variant: api.inventory.variant, profile, platform: 'win32', arch: 'x64',
      target: 'linux/amd64', network: 'none', profileDigest: api.inventory.profileDigest,
      acp: 'stdio', inference: 'host-mediated', delivery: 'compose-stdio/v1',
      authenticated: true, signed: true, approved: true, exclusive: true, immutable: true,
      continuous: true, included: true, legacyFenced: true, fallback: false, service: false, directNetwork: false,
      identity, provider, policy, registration, generation: identity.generation, now: ctl.now,
      issued: 30, expires: 70, files: api.inventory.files, runtime: api.runtime,
      binary: api.inventory.runtimes[api.runtime], signal: policy.signal
    })
  }
  return freeze({provider, registration, inspect})
}

export function createCliPathFixture(api, {
  joinRequest, fault, ledgerState, retainedEvidence, retainedGuardEvidence, retainedWorkerEvidence, selectionIndex
}) {
  const worker = new Map(retainedWorkerEvidence)
  const raw = api.createPackageFixture(api, {ledgerState, retainedEvidence})
  const path = {...raw, guardEvidence: new Map(retainedGuardEvidence)}
  const {policy, ctl} = path
  const {signal, identity} = policy
  if (selectionIndex !== undefined) ctl.pick = selectionIndex
  const draft = raw.provider.next(null)
  assert.ok(draft)
  const {grant, challenge, peer, incarnation, task, cost, expires, storage, journal} = draft
  const job = ctl.issued.at(-1)
  assert.strictEqual(job.ticket, draft)
  const clock = () => ctl.now
  const seed = api.createImportFixture(api.composePreview, api.members, api.runtime, {signal, now: clock})
  const deployment = freeze({
    profile, host: seed.ticket.host, principal: identity.principal, generation: identity.generation,
    signal, ticket: seed.ticket
  })
  const wire = freeze({
    url: route, model: 'synthetic-go-wire', userAgent: 'synthetic-test/1.0', session: identity.session,
    region: 'synthetic-region', billingSource: 'go', maxCompletionTokens: 32, maxAllowance: 1
  })
  const source = freeze({policy, grant, challenge, peer, incarnation, task, cost, expires, wire})
  const link = {source, draft, job, operation: grant.entry.operation, registrations: 0,
    observations: [], guardConfirmations: [], dispatchCalls: 0, outcomeReads: 0, retentionGateCalls: 0}
  link.externalAcp = rawAcp(link)
  const assignment = freeze({
    source, storage, journal, acp: acpPort(api, link, worker, joinRequest, fault),
    goPort: goPort(api, path, link, joinRequest, fault), expires: 70
  })
  const config = freeze({deployment, selector: seed.port.selector, assignment})
  const view = seed.port.observe()
  let enrolled, lastStages, lastReceipt

  function retainSelection(selection) {
    if (link.selection) {
      assert.strictEqual(selection, link.selection)
      assert.strictEqual(selection.ticket, link.ticket)
      return
    }
    assert.ok(enrolled)
    const {ticket} = selection
    for (const key of ['grant', 'storage', 'journal', 'challenge', 'peer', 'incarnation', 'task', 'cost', 'expires']) {
      assert.strictEqual(ticket[key], draft[key])
    }
    // Boundary issues this exact ticket after enrollment and before the
    // operator releases it. All later observations use the same reference.
    link.selection = selection
    link.ticket = ticket
  }

  const custody = freeze({
    inspect(original, context, selection) {
      assert.strictEqual(original, deployment)
      if (context !== null) assert.strictEqual(context.ticket, deployment.ticket)
      if (selection !== null) retainSelection(selection)
      return freeze({
        deployment, context, selection, principal: deployment.principal, host: deployment.host,
        generation: deployment.generation, signal, now: clock(), expires: 70, objects: view.objects,
        reservation: selection === null ? null : enrolledReservation(path, link) ?? null,
        authenticated: true, signed: true, approved: true, exclusive: true, continuous: true,
        immutable: true, storage: true, entitled: true, priorClear: priorReconciled(path, worker, selection),
        includedOnly: true, paidOverflowDisabled: true, fallback: false, legacyFenced: true,
        service: false, directNetwork: false, platform: 'win32', arch: 'x64', target: 'linux/amd64',
        network: 'none', delivery: 'compose-stdio/v1', inference: 'host-mediated', acp: 'stdio',
        runtime: view.runtime, binary: view.binary, provenance: view.provenance
      })
    },
    async load(image) {
      const openComposeEntry = await api.loadEntry(image, signal, deployment.ticket.identity)
      return freeze({image, openComposeEntry})
    },
    enroll(context, hooks) {
      assert.strictEqual(context.ticket, deployment.ticket)
      assert.equal(enrolled, undefined)
      enrolled = originalEnrollment(api, path, link, hooks)
      return freeze({context, ...enrolled})
    },
    readStages(context, selection) {
      assert.strictEqual(context.ticket, deployment.ticket)
      assert.strictEqual(link.selection, selection)
      lastStages = observeStages(api, path, context, selection, link, worker.get(link.operation), joinRequest)
      return lastStages
    }
  })
  const boundary = api.createComposeBoundary(config, custody)
  async function run(argv) {
    const verdict = await api.cli(argv, boundary)
    if (verdict.state === 'complete') {
      assert.ok(lastStages)
      const [write, pickup, workerResult, terminal, finalInspection] = lastStages.stages
      lastReceipt = freeze({
        operation: lastStages.operation, writeAck: write.digest, pickup: pickup.digest,
        workerResult: workerResult.digest, terminal: terminal.digest, finalInspection: finalInspection.digest,
        independent: workerResult.independent, durable: lastStages.stages.every(stage => stage.durable),
        settled: lastStages.settled
      })
    }
    return verdict
  }
  return {
    run, path, receipt: () => lastReceipt ?? null, workerEvidence: () => new Map(worker),
    registrations: () => link.registrations,
    originalReferences: () => freeze({
      ticket: link.ticket, provider: enrolled?.provider, registration: link.registrationRecord,
      observedRegistration: link.observedRegistration
    }),
    goAttempts: () => [freeze({
      operation: link.operation, observations: freeze([...link.observations]),
      dispatchCalls: link.dispatchCalls, outcomeReads: link.outcomeReads,
      originalReservation: enrolledReservation(path, link), effectReservation: link.retained?.reservation,
      retainedAttempt: link.retained?.attempt, requestDigest: link.retained?.requestDigest,
      binding: link.retained?.binding, outgoingReply: link.outgoingReply, workerCompletion: worker.get(link.operation)
    })]
  }
}
