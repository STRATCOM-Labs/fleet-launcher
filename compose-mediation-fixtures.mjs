// Fixture seam extracted from the sealed seven-case mediation join.
// Supply the verified pass-through Path factory already pinned by Entry.
// Each seam wraps one package fixture and can follow successive tickets.
import assert from 'node:assert/strict'

const freeze = Object.freeze

export function createComposeMediationFixture(api, {createPassThroughPathFixture, substituteReservation = false}) {
  for (const callback of [api.createPackageFixture, api.createComposeMediation,
    api.digestValue, createPassThroughPathFixture]) assert.equal(typeof callback, 'function')
  assert.equal(typeof substituteReservation, 'boolean')

  const links = []
  let raw
  let current

  function createPackageFixture(requested, options) {
    assert.equal(raw, undefined)
    // Keep the Entry-supplied constructor and the original fixture options.
    raw = api.createPackageFixture(requested, options)
    const provider = raw.provider
    return {
      ...raw,
      provider: freeze({
        ...provider,
        next(previous) {
          const ticket = provider.next(previous)
          if (!ticket) return ticket
          current = {ticket, takeCalls: 0, outcomeCalls: 0, released: false}
          links.push(current)
          return ticket
        },
        bind(ticket, allocation) {
          assert.strictEqual(ticket, current?.ticket)
          const enrollment = provider.bind(ticket, allocation)
          if (enrollment) {
            assert.equal(current.enrollment, undefined)
            current.enrollment = enrollment
            current.candidate = substituteReservation
              ? freeze({...enrollment.reservation})
              : enrollment.reservation
          }
          return enrollment
        },
        infer(input, gate) {
          const link = current
          assert.ok(link?.mediation && link.input === undefined)
          link.input = input
          return link.mediation.infer(input, gate)
        }
      })
    }
  }

  function createComposeTransport(binding, acp) {
    const link = current
    assert.ok(link && link.mediation === undefined)
    const {policy, ctl, db} = raw
    const {grant, challenge, peer, incarnation, task, cost, expires} = link.ticket
    assert.deepEqual(binding, {
      challenge, assignment: grant.entry.operation, session: policy.identity.session,
      incarnation, signal: policy.signal, task, maxBytes: policy.maxBytes
    })
    const included = freeze({
      profile: policy.identity.profile,
      includedOnly: true,
      fallback: false,
      currentReservation(context) {
        assert.equal(context.allocationHead, grant.head)
        assert.equal(context.operation, grant.entry.operation)
        link.reservationRead = link.candidate
        return link.reservationRead
      },
      async infer(context, take) {
        const {input, candidate} = link
        assert.ok(link.enrollment)
        assert.equal(input.operation, context.operation)
        assert.equal(input.cost, cost)
        const before = ctl.uses
        const index = ctl.received.length
        const recorded = await raw.provider.infer(input, () => {
          link.takeCalls++
          // Both provider observations present this same candidate.
          // Mediation and Host retain responsibility for the identity check.
          const request = take(candidate)
          link.released = request === input
          return link.released
        })
        if (!recorded) return null
        assert.equal(ctl.uses, before + input.cost)
        assert.strictEqual(ctl.received[index], input)
        const attempt = api.digestValue(['synthetic included attempt', input.operation, input.binding])
        link.effect = freeze({context, reservation: candidate, attempt, input, recorded, index, before})
        return attempt
      },
      outcome(context, attempt) {
        link.outcomeCalls++
        const effect = link.effect
        const entry = db.history.findLast(row => row.operation === grant.entry.operation)
        if (!effect || context !== effect.context || attempt !== effect.attempt ||
          ctl.received[effect.index] !== effect.input || ctl.uses !== effect.before + effect.input.cost ||
          entry?.stage !== 'pickup' || entry.owner !== policy.identity.owner ||
          effect.recorded.operation !== effect.input.operation || effect.recorded.binding !== effect.input.binding ||
          effect.recorded.model !== effect.input.model) return null
        return freeze({state: 'confirmed', context, reservation: effect.reservation, attempt,
          operation: effect.recorded.operation, binding: effect.recorded.binding,
          model: effect.recorded.model, cost: effect.input.cost, text: effect.recorded.text,
          verified: true, included: true, fallback: false})
      }
    })
    link.mediation = api.createComposeMediation(freeze({
      policy, grant, challenge, peer, incarnation, task, cost, expires
    }), acp, included)
    return link.mediation.io
  }

  function attempts() {
    return freeze(links.map(link => freeze({
      operation: link.ticket.grant.entry.operation,
      originalReservation: link.enrollment?.reservation,
      candidate: link.candidate,
      reservationRead: link.reservationRead,
      takeCalls: link.takeCalls,
      outcomeCalls: link.outcomeCalls,
      released: link.released
    })))
  }

  return freeze({api: freeze({...api, createPathFixture: createPassThroughPathFixture,
    createPackageFixture, createComposeTransport}), attempts})
}
