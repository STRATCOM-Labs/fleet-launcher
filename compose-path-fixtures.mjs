// Join the accepted adapters over synthetic protected ports. The package
// fixture supplies the sole in-memory ledger and the original checkpoint ports.
import assert from 'node:assert/strict'

const freeze = Object.freeze
const protectedStages = freeze({
  attach: 'claimed', disclose: 'intent', infer: 'pickup', reply: 'pickup', complete: 'complete'
})
const evidenceExpiry = 60
const attachedSettlementFields = freeze([
  'version', 'head', 'refId', 'owner', 'operation', 'generation', 'session', 'receipt',
  'ack', 'entry', 'journal', 'verified', 'positive', 'durable', 'pending', 'disputed'
])
const mediation = freeze({
  acp: 'stdio', inference: 'host-mediated', delivery: 'compose-stdio/v1',
  network: 'none', fallback: false, service: false, directNetwork: false
})

function joinedTransport(api, fixture, attempt, interruptDelivery) {
  const {original} = attempt
  const {io, challenge, grant, incarnation, task} = original
  const {identity, signal, maxBytes} = fixture.policy
  const scope = freeze({challenge, assignment: grant.entry.operation, session: identity.session, incarnation})
  const binding = freeze({...scope, signal, task, maxBytes})
  function checkScope(requested) {
    assert.deepEqual(requested, scope)
  }

  return api.createComposeTransport(binding, freeze({
    ...mediation,
    ready(requested) {
      checkScope(requested)
      fixture.ctl.trace.push('transport-ready')
      return freeze({scope, line: io.ready()})
    },
    send(requested, commit) {
      checkScope(requested)
      if (!attempt.guarded && !attempt.legacy && attempt.attachment?.state !== 'attachable') return false
      const sent = io.send(() => {
        const line = commit(scope)
        if (typeof line === 'string') attempt.workerBinding = JSON.parse(line).binding
        return line
      })
      if (sent && interruptDelivery) {
        fixture.ctl.trace.push('transport-delivery-interrupted')
        throw Error('synthetic delivery acknowledgment lost')
      }
      return sent
    },
    async event(requested, kind, digest) {
      checkScope(requested)
      assert.equal(digest, attempt.workerBinding)
      return freeze({scope, line: await io.event(kind)})
    },
    request(requested, digest) {
      checkScope(requested)
      assert.equal(digest, attempt.workerBinding)
      if (attempt.fault === 'pre-inference-withdrawal') fixture.signal.abort()
      return freeze({scope, ...io.request()})
    },
    reply(requested, digest, commit) {
      checkScope(requested)
      assert.equal(digest, attempt.workerBinding)
      const accepted = io.reply(() => commit(scope, attempt.workerBinding))
      if (accepted) fixture.ctl.trace.push('transport-reply')
      return accepted
    },
    cancel(requested) {
      checkScope(requested)
      attempt.cancels++
      io.cancel()
    }
  }))
}

function attachmentInputs(api, fixture, enrollment, mismatchedContainer, expires) {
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
    incarnation: mismatchedContainer ? digestValue('different synthetic incarnation') : incarnation,
    peer, state: 'running', container: digestValue(['synthetic container observation', operation]),
    effective
  })
  return {binding, startReceipt, protectedEvidence, startEvidence, observed, now}
}

function attachedDecision(api, fixture, enrollment, mismatchedContainer) {
  const {digestValue} = api
  const {authorization, reservation, approved, effective} = enrollment
  const {identity, plan, signal} = fixture.policy
  const {operation, claim, incarnation} = authorization
  const {lane, head} = reservation
  const {binding, startReceipt, startEvidence, observed, now} =
    attachmentInputs(api, fixture, enrollment, mismatchedContainer)
  const lifecycle = api.createComposeLifecycle(plan, lane, freeze({
    authorization, reservation, approved, spec: effective, signal, generation: identity.generation,
    now, startEvidence,
    observe: () => observed,
    confirm({action, scope, evidence, observation, now: observedAt}) {
      const ledgerEntry = fixture.db.history.at(-1)
      const current = action === 'reattach' && scope.approved === approved &&
        scope.operation === operation && scope.head === head && fixture.db.head === head &&
        ledgerEntry.stage === 'claimed' && digestValue(ledgerEntry) === claim &&
        evidence.binding === binding && evidence.start.receipt === startReceipt &&
        observation.container === observed.container && observation.incarnation === incarnation &&
        observedAt === now() && !signal.aborted
      if (current) fixture.ctl.trace.push('lifecycle-confirmed')
      return current
    }
  }))
  return lifecycle.reattach()
}

// The synthetic protected provider exposes only the frozen attached-v1
// response. The reviewed Host owns guard construction and every gate.
function attachedCheckpoint(api, fixture, attempt, withdrawAt, mismatchedContainer) {
  const {enrollment, allocation} = attempt
  const {authorization, reservation, approved} = enrollment
  const {identity, signal} = fixture.policy
  const {operation} = authorization
  const {generation} = identity
  const {startEvidence, protectedEvidence, observed} =
    attachmentInputs(api, fixture, enrollment, mismatchedContainer, evidenceExpiry)
  const job = fixture.ctl.issued.find(candidate => candidate.ticket === attempt.original)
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
    const container = attempt.fault === 'replacement' && phase === 'infer'
      ? api.digestValue('replacement synthetic container')
      : observed.container
    originalObservation = freeze({
      generation, entry: current.entry, journal: current.journal,
      binding: phase === 'attach' ? null : delivery(),
      containerView: freeze({...observed, head: current.head, container})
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
    if (phase === withdrawAt) fixture.signal.abort()
    if ((attempt.fault === 'expiry-equality' && phase === 'infer') ||
      (attempt.fault === 'terminal-expiry' && phase === 'complete')) fixture.ctl.now = evidenceExpiry
    if (attempt.fault === 'late-inference-budget' && phase === 'infer') attempt.budgetWithdrawn = true
    return !(attempt.fault === 'terminal-veto' && phase === 'complete')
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

  const {operation} = attempt.original.grant.entry
  const {identity, ledger} = fixture.policy
  const confirmed = attempt.guardConfirmations.at(-1)
  const original = terminalOriginal(api, fixture, operation)
  const observation = attempt.terminalProof
  if (!original || !observation || confirmed?.phase !== 'complete' ||
    settlement !== confirmed.settlement || guardEvidence.has(operation)) return false
  const {terminal, acknowledgment, proof} = original
  const checked = confirmed.checkpoint
  const job = fixture.ctl.issued.find(value => value.ticket === attempt.original)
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
  const uncertain = attempt.fault === 'uncertain-retention'
  attempt.retentionGateCalls++
  if (gate() !== true) return false
  if (uncertain) return true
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

export function createPathFixture(api, {
  ledgerState, retainedEvidence, retainedGuardEvidence,
  interruptDelivery = false, loseAcknowledgment = false, mismatchedContainer = false,
  guarded = false, legacy = false, withdrawAt, fault
} = {}) {
  const fixture = api.createPackageFixture(api, {ledgerState, retainedEvidence})
  const {provider: originalProvider, registration: originalRegistration, ctl} = fixture
  assert.ok(!guarded || !legacy)
  const policy = legacy ? freeze({
    ...fixture.policy, identity: freeze({...fixture.policy.identity, account: 'windows-virtual-service'})
  }) : fixture.policy
  const guardEvidence = new Map(retainedGuardEvidence)
  const attempts = []
  let current
  if (loseAcknowledgment) ctl.fail = 'acknowledge'

  // Carry the original simulated observation through the changed ticket and
  // registration references. The only substituted ticket field is the I/O port.
  const provider = freeze({
    ...originalProvider,
    next(previous) {
      const original = originalProvider.next(previous)
      if (!original) return original
      const attempt = {
        original, guarded, legacy, fault, attachment: null, workerBinding: null, cancels: 0,
        attachedLookups: 0, guardConfirmations: [], mediationCalls: 0,
        retainRequests: 0, retentionGateCalls: 0, budgetWithdrawn: false
      }
      const io = joinedTransport(api, fixture, attempt, interruptDelivery)
      attempt.ticket = freeze({...original, io})
      current = attempt
      attempts.push(attempt)
      return attempt.ticket
    },
    verify(nonce, proof) {
      const observation = originalProvider.verify(nonce, proof)
      if (!observation || !current || observation.ticket !== current.original) return null
      return freeze({
        ...observation, ticket: current.ticket, policy, identity: policy.identity,
        enrollment: legacy ? current.enrollment ?? null : observation.enrollment,
        remaining: current.budgetWithdrawn ? 0 : observation.remaining
      })
    },
    bind(ticket, allocation) {
      if (ticket !== current?.ticket) return null
      const enrollment = originalProvider.bind(current.original, allocation)
      if (!enrollment) return null
      if (guarded) {
        current.enrollment = enrollment
        current.allocation = allocation
        return enrollment
      }
      if (legacy) {
        const authorization = freeze({...enrollment.authorization, version: 1, account: policy.identity.account})
        current.enrollment = freeze({...enrollment, authorization, approved: api.digestValue(authorization)})
        return current.enrollment
      }
      current.attachment = attachedDecision(api, fixture, enrollment, mismatchedContainer)
      if (current.attachment.state !== 'attachable' || current.attachment.executable !== false) return null
      ctl.trace.push('lifecycle-attached')
      return enrollment
    },
    checkpoint(ticket, phase, operation, gate) {
      if (!current || ticket !== current.ticket) return null
      const selected = current.original.grant.entry.operation
      if (phase === 'attached-v1') {
        if (!guarded || operation !== selected || !current.enrollment) return null
        current.attachedLookups++
        if (current.attachedLookups !== 1 || fault === 'missing-attachment') return null
        return attachedCheckpoint(api, fixture, current, withdrawAt, mismatchedContainer)
      }
      if (phase === 'retain-attached-v1') {
        if (!guarded) return false
        current.retainRequests++
        return retainAttachedSettlement(api, fixture, current, guardEvidence, operation, gate)
      }
      if (phase === 'attached-terminal-v1') {
        return readAttachedSettlement(api, fixture, guardEvidence, operation)
      }
      // No legacy-mode attestation is available for this guarded history.
      if (legacy && operation !== undefined && phase !== 'terminal-v1') return null
      const before = ctl.acks.length
      const observation = originalProvider.checkpoint(current.original, phase, operation)
      if (ctl.acks.length > before) ctl.trace.push('acknowledgment-retained')
      if (guarded && phase === 'terminal-v1' && operation === selected) current.terminalProof = observation
      return guarded && observation ? freeze(observation) : observation
    },
    async infer(request, gate) {
      current.mediationCalls++
      const result = await originalProvider.infer(request, gate)
      if (fault === 'malformed-reply' && result) return freeze({...result, text: ''})
      return result
    }
  })

  let originalRegistrationRecord, registrationRecord
  const registration = freeze({
    ...originalRegistration,
    provider,
    register(invalidate) {
      const record = originalRegistration.register(invalidate)
      assert.equal(record.ticket, current.original)
      originalRegistrationRecord = record
      registrationRecord = freeze({...record, provider, ticket: current.ticket})
      return registrationRecord
    },
    inspect(nonce, proof) {
      const view = originalRegistration.inspect(nonce, proof)
      if (view.registration !== originalRegistrationRecord) return null
      return freeze({...view, registration: registrationRecord})
    }
  })

  const source = freeze({
    provider, policy, registration, signal: policy.signal,
    inspect: () => freeze({...fixture.source.inspect(), provider, registration})
  })
  return {
    ctl, db: fixture.db, policy, attempts, guardEvidence,
    open: () => {
      assert.ok(!guarded && !legacy, 'Joined and legacy cases use the direct Host export')
      return api.openComposeEntry(source)
    },
    // A direct host test uses the same fixed synthetic clock. Entry tests
    // above reach the real host through Entry R3's own guarded constructor.
    openLegacyHost: () => {
      assert.equal(legacy, true)
      return api.createComposeHost(provider, policy)
    },
    openHost: () => api.createComposeHost(provider, policy, registration, observed => {
      if (policy.signal.aborted || observed !== ctl.now) throw Error('held')
      return ctl.now
    })
  }
}
