// Advisory scheduling for the existing protected host. The caller supplies
// authenticated planning evidence. This module owns no claims or queue.
import {createHash} from 'node:crypto'
import {isProxy} from 'node:util/types'
import {reconcileBatches} from './queue.mjs'
import {createLedger} from './claim-ledger.mjs'

const freeze = Object.freeze
const profiles = ['claude-enterprise', 'opencode-go']
const families = {'claude-enterprise': 'CLAUDE', 'opencode-go': 'GO'}
const developers = ['writer', 'helper']
const alternatives = 3
const held = reason => freeze({state: 'held', reason, executable: false})
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex')
const count = n => Number.isSafeInteger(n) && n >= 0 && !Object.is(n, -0)
const positive = n => count(n) && n > 0
const pin = (s, length = 64) => typeof s === 'string' && s.length === length &&
  !/[^0-9a-f]/.test(s) && !/^0+$/.test(s)
const token = s => typeof s === 'string' && s.length <= 96 && /^[a-zA-Z0-9]/.test(s) &&
  !/[^a-zA-Z0-9._/-]/.test(s)
const label = s => typeof s === 'string' && s.length <= 31 && /^[a-z]/.test(s) &&
  !/[^a-z0-9-]/.test(s)
const bounded = (n, limit) => positive(n) && n <= limit
const nullableCount = n => n === null || count(n)
const difference = (start, end) => start === null || end === null ? null : end - start

function check(ok) {
  if (ok !== true) throw Error('unverified schedule')
}

function own(value, key) {
  const descriptor = Object.getOwnPropertyDescriptor(value, key)
  check(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value'))
  return descriptor.value
}

// Copy once before any asynchronous observation. Accessors, aliases with
// custom prototypes, thenables and mutable caller objects cannot enter a plan.
function snapshot(raw) {
  let remaining = 250000
  function visit(value, depth) {
    check(--remaining >= 0 && depth <= 12 && !isProxy(value))
    if (value === null || typeof value === 'boolean' || count(value)) return value
    if (typeof value === 'string') {
      check(value.length <= 4096 && value.isWellFormed())
      return value
    }
    check(!!value && typeof value === 'object')
    const keys = Reflect.ownKeys(value)
    if (Array.isArray(value)) {
      check(Object.getPrototypeOf(value) === Array.prototype &&
        value.length <= 4096 && keys.length === value.length + 1)
      return freeze(Array.from({length: value.length}, (_, index) => visit(own(value, index), depth + 1)))
    }
    check(Object.getPrototypeOf(value) === Object.prototype && keys.length <= 64 &&
      keys.every(key => typeof key === 'string' && key.length <= 64 && key !== 'toJSON'))
    return freeze(Object.fromEntries(keys.map(key => [key, visit(own(value, key), depth + 1)])))
  }
  return visit(raw, 0)
}

function exact(value, names) {
  const keys = names.split(' ')
  check(!!value && Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)))
  return value
}

function list(value, limit = 64) {
  check(Array.isArray(value) && value.length <= limit)
  return value
}

function unique(values, valid) {
  return list(values).every(value => valid(value)) && new Set(values).size === values.length
}

function index(rows, key) {
  const result = new Map(rows.map(row => [row[key], row]))
  check(result.size === rows.length)
  return result
}

function overlaps(a, b) {
  return a.some(unit => b.includes(unit))
}

function planning(source, parseHint) {
  exact(source, 'authenticated capacityVerified packageVerified approvalCurrent trust authority packageDigest revision root ledgerHead ledgerRevision queue pages cursor capacity caps helperLimit budget developersPerAdvisor maxWait pressure lanes items events integrations')
  for (const flag of ['authenticated', 'capacityVerified', 'packageVerified', 'approvalCurrent']) {
    check(source[flag] === true)
  }
  check(source.trust === 'synthetic' && pin(source.authority) && pin(source.packageDigest) &&
    positive(source.revision) && pin(source.root) && pin(source.ledgerHead, 40) &&
    positive(source.ledgerRevision) && bounded(source.capacity, 64) &&
    count(source.helperLimit) && source.helperLimit <= 64 && count(source.budget) &&
    bounded(source.developersPerAdvisor, 64) && positive(source.maxWait))
  const caps = exact(source.caps, profiles.join(' '))
  check(profiles.every(profile => count(caps[profile]) && caps[profile] <= 64))
  const pressure = exact(source.pressure, 'review integration low high paused')
  check([pressure.review, pressure.integration, pressure.low, pressure.high].every(count) &&
    pressure.low < pressure.high && typeof pressure.paused === 'boolean')
  const depth = Math.max(pressure.review, pressure.integration)
  const paused = depth >= pressure.high || (pressure.paused && depth > pressure.low)

  const lanes = list(source.lanes).map(raw => {
    const lane = exact(raw, 'id actor profile role competency capabilities models efforts units riskLimit workload workLimit')
    check(label(lane.id) && pin(lane.actor) && profiles.includes(lane.profile) &&
      [...developers, 'advisor'].includes(lane.role) && bounded(lane.competency, 3) &&
      unique(lane.capabilities, pin) && unique(lane.models, token) && unique(lane.efforts, token) &&
      unique(lane.units, pin) && bounded(lane.riskLimit, 3) && count(lane.workload) &&
      count(lane.workLimit))
    return lane
  })
  index(lanes, 'id')
  index(lanes, 'actor')

  const scopes = new Map()
  const teams = new Map()
  const hints = new Map()
  const items = list(source.items).map(raw => {
    const item = exact(raw, 'id revision operation task scope units slice head title capability model effort writer approver manager requestedBy dependencies budget risk wait blocker')
    const team = [item.writer, item.approver, item.manager, item.requestedBy]
    check([item.id, item.operation, item.task, item.scope, item.slice, item.capability, ...team].every(value => pin(value)) &&
      new Set(team).size === 4 && positive(item.revision) && pin(item.head, 40) &&
      unique(item.units, pin) && item.units.length > 0 && token(item.model) && token(item.effort) &&
      positive(item.budget) && bounded(item.risk, 3) && nullableCount(item.wait) &&
      typeof item.blocker === 'boolean' && typeof item.title === 'string')
    const prerequisites = list(item.dependencies).map(raw => {
      const dependency = exact(raw, 'id revision')
      check(pin(dependency.id) && dependency.id !== item.id && positive(dependency.revision))
      return dependency
    })
    index(prerequisites, 'id')
    const hint = exact(snapshot(parseHint(item.title)), 'tag kind family level minimum')
    check(typeof hint.tag === 'string' && ['DEV', 'REVIEW'].includes(hint.kind) &&
      ['ANY', 'CLAUDE', 'GO', 'CODEX'].includes(hint.family) && bounded(hint.level, 3) &&
      typeof hint.minimum === 'boolean')
    hints.set(item.id, hint)
    const units = digest([...item.units].sort())
    check(!scopes.has(item.scope) || scopes.get(item.scope) === units)
    scopes.set(item.scope, units)
    const teamPin = digest(team)
    check(!teams.has(item.slice) || teams.get(item.slice) === teamPin)
    teams.set(item.slice, teamPin)
    return item
  })
  const byId = index(items, 'id')
  index(items, 'operation')
  check(count(source.cursor) && source.cursor < Math.max(items.length, 1))
  return {lanes, items, byId, hints, paused}
}

function queueView(source, prior) {
  const result = reconcileBatches(source.queue, source.pages)
  check(result.state === 'compared' && result.revision === source.revision && result.root === source.root)
  if (prior) {
    const retained = reconcileBatches({...source.queue, checkpoint: prior}, source.pages)
    check(retained.state === 'compared' && retained.root === result.root)
  }
  const eligible = index(result.eligible, 'id')
  const references = new Map()
  const latest = new Map()
  for (const batch of source.queue.batches) {
    check(batch.authority === source.authority)
    for (const ref of batch.references) references.set(ref.id, {ref, batch: batch.id})
    for (const event of batch.events) latest.set(event.assignment, event)
  }
  const checkpoint = freeze({revision: result.revision, root: result.root,
    counts: freeze(source.queue.batches.map(batch => freeze({
      batch: batch.id, references: batch.references.length, events: batch.events.length
    })))})
  return {eligible, references, latest, checkpoint}
}

function eventView(source, byId) {
  const seen = new Map(), complete = new Map(), reviews = []
  for (const raw of list(source.events, 4096)) {
    const event = exact(raw, 'id kind assignment revision operation actor receipt at costMicros')
    const item = byId.get(event.assignment)
    check(!!item && item.revision === event.revision && item.operation === event.operation &&
      pin(event.id) && pin(event.actor) && nullableCount(event.at) && nullableCount(event.costMicros))
    const fields = [event.kind, event.assignment, event.revision, event.operation,
      event.actor, event.receipt, event.at, event.costMicros]
    // Keep the original review target when the authenticated snapshot and
    // the same event are observed at a later queue revision.
    if (event.kind !== 'complete') fields.push(item.head, item.slice)
    const fingerprint = digest(fields)
    if (seen.has(event.id)) {
      check(seen.get(event.id) === fingerprint)
      continue
    }
    seen.set(event.id, fingerprint)
    if (event.kind === 'complete') {
      check(pin(event.receipt))
      const list = complete.get(item.id) ?? []
      list.push(event)
      complete.set(item.id, list)
    } else {
      check(event.receipt === null)
      reviews.push(freeze({...event, head: item.head, slice: item.slice}))
    }
  }
  return {seen, complete, reviews}
}

function eligibility(items, byId, view, history, queue, events) {
  const canonical = index(view.entries, 'id')
  const claims = index(history.filter(row => row.stage === 'claimed'), 'id')
  const states = new Map(), heldRows = [], occupied = []
  const disputedSlices = new Set(), disputedActors = new Set()
  const latestRevision = new Map()
  const completeEvents = []
  // A partial planning projection can hide a newer ready revision even
  // when its older completed prerequisite is present and authentic.
  for (const entry of view.entries) check(byId.has(entry.id))
  for (const id of queue.eligible.keys()) check(byId.has(id) && canonical.has(id))
  for (const [id, event] of queue.latest) {
    check(!['claim', 'blocked'].includes(event.kind) || byId.has(id))
  }
  for (const item of items) {
    const row = canonical.get(item.id)
    const reference = queue.references.get(item.id)
    check(!!row && !!reference && row.queue === reference.batch &&
      ['id', 'revision', 'task', 'scope', 'operation'].every(key => row[key] === item[key]) &&
      ['id', 'revision', 'task', 'scope'].every(key => reference.ref[key] === item[key]))
    latestRevision.set(item.slice, Math.max(item.revision, latestRevision.get(item.slice) ?? 0))
    const event = queue.latest.get(item.id)
    const claim = claims.get(item.id)
    const terminals = events.get(item.id) ?? []
    const sameClaim = !!event && !!claim && event.claim === claim.receipt && event.actor === claim.owner
    const terminal = terminals[0]
    const entry = {item, row, phase: 'held'}
    if (row.stage === 'ready' && queue.eligible.has(item.id) && !terminals.length) {
      entry.phase = 'ready'
    } else if (row.stage === 'complete' && sameClaim && event.kind === 'complete' &&
      terminals.length === 1 && terminal.id === event.id && terminal.actor === row.owner &&
      terminal.receipt === row.receipt) {
      entry.phase = 'complete'
      completeEvents.push(terminal)
    } else if (['claimed', 'intent', 'pickup'].includes(row.stage) &&
      sameClaim && event.kind === 'claim' && !terminals.length) {
      entry.phase = 'active'
      occupied.push(entry)
    } else {
      occupied.push(entry)
      disputedSlices.add(item.slice)
      // Only the authenticated queue and canonical ledger can identify an
      // actor to fence. A disputed synthetic notification cannot name one.
      const actors = [event?.actor, claim?.owner, row.owner].filter(actor => pin(actor))
      check(actors.length > 0)
      for (const actor of actors) disputedActors.add(actor)
      heldRows.push(freeze({id: item.id, reason: 'terminal-evidence'}))
    }
    states.set(item.id, entry)
  }
  for (const {item, phase} of states.values()) {
    if (phase !== 'held' && disputedSlices.has(item.slice)) {
      heldRows.push(freeze({id: item.id, reason: 'disputed-slice'}))
    }
  }
  return {states, occupied, heldRows, completeEvents, disputedSlices, disputedActors, latestRevision}
}

function measurements(samples) {
  const knownMs = samples.reduce((sum, sample) => sum + (sample.ms ?? 0), 0)
  const unknown = samples.filter(sample => sample.ms === null).length
  check(count(knownMs))
  return freeze({samples: freeze(samples), knownMs, unknown, totalMs: unknown ? null : knownMs})
}

function reviewHistory(events, byId) {
  const memory = new Map()
  const approved = new Map(), corrections = new Map(), openCorrections = new Set()
  const waits = [], repairs = [], costs = []
  for (const event of events) {
    const item = byId.get(event.assignment)
    const state = memory.get(event.slice) ?? {phase: 'fresh', last: 0}
    check(event.at === null || event.at >= state.last)
    if (event.at !== null) state.last = event.at
    if (event.kind === 'review-ready') {
      check(event.actor === item.requestedBy && event.costMicros === null &&
        (state.phase === 'fresh' || (state.phase === 'repaired' && item.revision === state.revision &&
          event.head === state.head)))
      Object.assign(state, {phase: 'waiting', id: event.assignment, revision: event.revision,
        head: event.head, at: event.at})
    } else if (event.kind === 'repair-complete') {
      check(event.actor === item.writer && state.phase === 'repair' &&
        event.revision === state.revision + 1 && event.head !== state.head)
      repairs.push(freeze({slice: item.slice, revision: item.revision, ms: difference(state.at, event.at)}))
      costs.push(event.costMicros)
      Object.assign(state, {phase: 'repaired', revision: event.revision, head: event.head})
    } else {
      check(['approved', 'changes-requested'].includes(event.kind) &&
        event.actor === item.approver && state.phase === 'waiting' &&
        state.id === event.assignment && state.revision === event.revision && state.head === event.head)
      waits.push(freeze({slice: item.slice, revision: item.revision, ms: difference(state.at, event.at)}))
      costs.push(event.costMicros)
      if (event.kind === 'approved') {
        approved.set(event.assignment, freeze({revision: event.revision, operation: event.operation,
          head: event.head, slice: event.slice}))
        openCorrections.delete(event.slice)
        state.phase = 'approved'
      } else {
        corrections.set(item.slice, item.revision + 1)
        openCorrections.add(item.slice)
        Object.assign(state, {phase: 'repair', at: event.at})
      }
    }
    memory.set(event.slice, state)
  }
  const pending = [...memory.values()].filter(row => row.phase === 'waiting').length
  return {approved, corrections, openCorrections, costs, reviewWait: freeze({...measurements(waits), pending}),
    rework: measurements(repairs)}
}

function integrationReport(rows, states, approved, summarizeIntegrations) {
  const receipts = new Map(), assignments = new Set()
  const integrations = new Map(), deployments = []
  const measured = [], unmeasured = []
  for (const raw of list(rows, 4096)) {
    const deployment = raw.kind === 'deployment'
    const row = exact(raw, deployment ? 'kind receipt integration verified' :
      'kind receipt assignment head reviewedHead base liveBase branch verified approved checksPassed startedMs integratedMs defects')
    check(pin(row.receipt) && row.verified === true)
    const fingerprint = digest(Object.entries(row).sort(([a], [b]) => a < b ? -1 : a === b ? 0 : 1))
    if (receipts.has(row.receipt)) {
      check(receipts.get(row.receipt) === fingerprint)
      continue
    }
    receipts.set(row.receipt, fingerprint)
    if (deployment) {
      check(pin(row.integration))
      deployments.push(row)
      continue
    }
    const state = states.get(row.assignment)
    const approval = approved.get(row.assignment)
    check(row.kind === 'integration' && state?.phase === 'complete' && !!approval &&
      row.head === state.item.head && row.reviewedHead === approval.head && row.head === approval.head &&
      approval.slice === state.item.slice && approval.revision === state.item.revision &&
      approval.operation === state.item.operation && !assignments.has(row.assignment))
    assignments.add(row.assignment)
    integrations.set(row.receipt, row)
    if (row.startedMs === null) {
      // The Fleet summary requires a known start. Keep this original
      // receipt separate and validate its non-duration evidence directly.
      check(row.approved === true && row.checksPassed === true &&
        pin(row.head, 40) && row.head === row.reviewedHead && pin(row.base, 40) &&
        row.base === row.liveBase && row.head !== row.base && token(row.branch) &&
        count(row.integratedMs) && list(row.defects).every(value => pin(value)))
      unmeasured.push(row)
    } else {
      check(count(row.startedMs) && count(row.integratedMs) && row.startedMs <= row.integratedMs)
      measured.push(row)
    }
  }

  const deployed = new Set()
  const measuredDeployments = []
  for (const row of deployments) {
    const original = integrations.get(row.integration)
    check(!!original && !deployed.has(row.integration))
    deployed.add(row.integration)
    if (original.startedMs !== null) measuredDeployments.push(row)
  }
  const fleet = exact(snapshot(summarizeIntegrations(freeze([...measured, ...measuredDeployments]))),
    'state days defectsResolved latencyMs deployments')
  check(fleet.state === 'summary' && count(fleet.defectsResolved) &&
    fleet.deployments === measuredDeployments.length && list(fleet.latencyMs, 4096).length === measured.length)
  const days = new Map()
  for (const row of list(fleet.days, 4096)) {
    exact(row, 'day integrations')
    check(typeof row.day === 'string' && positive(row.integrations) && !days.has(row.day))
    days.set(row.day, row.integrations)
  }
  check([...days.values()].reduce((sum, value) => sum + value, 0) === measured.length)
  for (const row of unmeasured) {
    const day = new Date(row.integratedMs).toISOString().split('T')[0]
    days.set(day, (days.get(day) ?? 0) + 1)
  }

  const originals = [...integrations.values()]
  const defects = new Set(originals.flatMap(row => list(row.defects)))
  return freeze({state: 'summary', count: originals.length,
    days: freeze([...days.keys()].sort().map(day => freeze({day, integrations: days.get(day)}))),
    defectsResolved: defects.size, deployments: deployed.size,
    latencyMs: freeze(originals.map(row => difference(row.startedMs, row.integratedMs)))})
}

function metricReport(source, eligible, reviews, summarizeIntegrations) {
  const {states, completeEvents, disputedSlices} = eligible
  const integrations = integrationReport(source.integrations, states, reviews.approved, summarizeIntegrations)
  const costs = reviews.costs.concat(completeEvents.map(event => event.costMicros))
  const knownMicros = costs.reduce((sum, cost) => sum + (cost ?? 0), 0)
  const unknown = costs.filter(cost => cost === null).length
  check(count(knownMicros))
  const waiting = [...states.values()].filter(({phase, item}) => phase === 'ready' && !disputedSlices.has(item.slice))
  return freeze({
    integrations,
    reviewWait: reviews.reviewWait,
    rework: reviews.rework,
    starvation: freeze({aged: waiting.filter(({item}) => item.wait !== null && item.wait >= source.maxWait).length,
      unknown: waiting.filter(({item}) => item.wait === null).length}),
    cost: freeze({knownMicros, unknown, totalMicros: unknown ? null : knownMicros})
  })
}

function candidatesFor(source, plan, combined, reviews) {
  const {states, occupied, heldRows, disputedSlices, latestRevision} = combined
  const activeLanes = new Set(occupied.map(({row}) => row.lane))
  const activeWrites = occupied.filter(({row}) => developers.includes(row.role))
  const out = []
  for (const [position, item] of plan.items.entries()) {
    const {row, phase} = states.get(item.id)
    if (phase !== 'ready' || disputedSlices.has(item.slice)) continue
    let reason
    const correctionRevision = reviews.corrections.get(item.slice)
    const superseded = item.revision < latestRevision.get(item.slice) ||
      (correctionRevision !== undefined && item.revision < correctionRevision)
    if (superseded) reason = 'superseded-review'
    else if (item.dependencies.some(dependency => {
      const original = states.get(dependency.id)
      if (original?.phase !== 'complete' || original.item.revision !== dependency.revision) return true
      const {slice} = original.item
      return dependency.revision !== latestRevision.get(slice) ||
        disputedSlices.has(slice) || reviews.openCorrections.has(slice)
    })) reason = 'dependency'
    else if (activeLanes.has(row.lane) ||
      (developers.includes(row.role) && activeWrites.some(({item: current}) => overlaps(item.units, current.units)))) {
      reason = 'scope-occupied'
    }
    if (reason) {
      heldRows.push(freeze({id: item.id, reason}))
      continue
    }

    const hint = plan.hints.get(item.id)
    const review = row.role === 'advisor'
    const level = Number(row.level.slice(1))
    if ((hint.kind === 'REVIEW' ? !review : !developers.includes(row.role)) ||
      (hint.family !== 'ANY' && hint.family !== families[row.profile]) ||
      (hint.minimum ? level < hint.level : level !== hint.level)) continue
    const aged = item.wait !== null && item.wait >= source.maxWait
    const correction = correctionRevision === item.revision
    const intake = !review && !correction && !item.blocker
    if (plan.paused && intake && !aged) continue
    const distance = (position - source.cursor + plan.items.length) % plan.items.length
    out.push({item, row, review, level, aged, correction, intake, distance})
  }
  return out
}

function qualify(lane, candidate) {
  const {item, row, review, level} = candidate
  if (lane.role !== row.role || lane.profile !== row.profile || lane.competency < level ||
    item.risk > lane.riskLimit || !lane.capabilities.includes(item.capability) ||
    !lane.models.includes(item.model) || !lane.efforts.includes(item.effort)) return false
  if (lane.actor === item.manager || lane.actor === item.requestedBy || lane.actor === item.approver ||
    (lane.role === 'writer') !== (lane.actor === item.writer)) return false
  return review || item.units.every(unit => lane.units.includes(unit))
}

function remaining(source, occupied, disputedSlices) {
  const slots = {...source.caps}
  let budget = source.budget
  let helpers = source.helperLimit
  let activeDevelopers = 0, activeReviewers = 0
  for (const {item, row, phase} of occupied) {
    slots[row.profile]--
    budget -= item.budget
    check(Number.isSafeInteger(budget))
    if (row.role === 'helper') helpers--
    if (phase === 'active' && !disputedSlices.has(item.slice)) {
      if (developers.includes(row.role)) activeDevelopers++
      if (row.role === 'advisor') activeReviewers++
    }
  }
  return {slots, budget, helpers, activeDevelopers, activeReviewers,
    free: source.capacity - occupied.length}
}

function allocate(source, plan, combined, reviews) {
  const available = remaining(source, combined.occupied, combined.disputedSlices)
  const pool = candidatesFor(source, plan, combined, reviews)
  const activeOwners = new Set(combined.occupied.map(({row}) => row.owner))
  const choices = new Map(), owners = new Map()
  const byLane = plan.lanes.map(lane => {
    let reason = null
    if (combined.disputedActors.has(lane.actor)) reason = 'disputed-actor'
    else if (lane.workload >= lane.workLimit || activeOwners.has(lane.actor)) reason = 'lane-occupied'
    else if (available.free <= 0 || available.slots[lane.profile] <= 0 ||
      (lane.role === 'helper' && available.helpers <= 0)) reason = 'capacity'
    else if (available.budget <= 0) reason = 'budget'
    const edges = reason ? [] : pool.filter(candidate => candidate.item.budget <= available.budget &&
      qualify(lane, candidate))
    return {lane, edges, reason}
  })

  function priority(candidate, reviewDue) {
    if (plan.paused && candidate.intake) return 5
    if (candidate.aged) return 0
    if (candidate.correction) return 1
    if (candidate.item.blocker) return 2
    if (candidate.review && (plan.paused || reviewDue)) return 3
    return 4
  }

  function place(slot, candidate) {
    choices.set(slot, candidate)
    owners.set(candidate, slot)
  }

  function remove(slot, candidate) {
    choices.delete(slot)
    owners.delete(candidate)
  }

  function fits(slot, candidate) {
    const budget = new Map([[slot.lane, candidate.item.budget]])
    const agedIntake = new Set()
    if (candidate.intake) agedIntake.add(slot.lane)
    for (const [other, choice] of choices) {
      if (other.lane !== slot.lane && (candidate.row.lane === choice.row.lane ||
        (!candidate.review && !choice.review && overlaps(candidate.item.units, choice.item.units)))) return false
      budget.set(other.lane, Math.max(budget.get(other.lane) ?? 0, choice.item.budget))
      if (choice.intake) agedIntake.add(other.lane)
    }
    if (budget.size > available.free || (plan.paused && agedIntake.size > 1)) return false
    const usage = {'claude-enterprise': 0, 'opencode-go': 0}
    let total = 0, helpers = 0
    for (const [lane, maximum] of budget) {
      if (++usage[lane.profile] > available.slots[lane.profile]) return false
      if (lane.role === 'helper' && ++helpers > available.helpers) return false
      if (maximum > available.budget - total) return false
      total += maximum
    }
    return true
  }

  // An occupied candidate can move to a more constrained lane if its
  // displaced slot can be filled. Roll back each unsuccessful path.
  let steps = 0
  function match(slot, visited) {
    for (const taken of [false, true]) {
      for (const candidate of slot.edges) {
        check(++steps <= 2000000)
        const old = owners.get(candidate)
        if (!!old !== taken || old?.lane === slot.lane || visited.has(candidate)) continue
        visited.add(candidate)
        if (old) remove(old, candidate)
        if (fits(slot, candidate)) {
          place(slot, candidate)
          if (!old || match(old, visited)) return true
          remove(slot, candidate)
        }
        if (old) place(old, candidate)
      }
    }
    return false
  }

  for (let round = 0; round < alternatives; round++) {
    const before = choices.size
    const pending = byLane.filter(slot => slot.edges.length)
    while (pending.length && choices.size < pool.length) {
      const represented = new Set([...choices.keys()].map(slot => slot.lane))
      const plannedDevelopers = [...represented].filter(lane => developers.includes(lane.role)).length
      const plannedReviewers = [...represented].filter(lane => lane.role === 'advisor').length
      const reviewDue = available.activeDevelopers + plannedDevelopers >=
        source.developersPerAdvisor * (available.activeReviewers + plannedReviewers + 1)
      const compare = (a, b) => priority(a, reviewDue) - priority(b, reviewDue) ||
        (a.aged && b.aged ? b.item.wait - a.item.wait : 0) || a.distance - b.distance
      for (const {edges} of pending) edges.sort(compare)
      pending.sort((a, b) => priority(a.edges[0], reviewDue) - priority(b.edges[0], reviewDue) ||
        a.edges.length - b.edges.length || compare(a.edges[0], b.edges[0]))
      const {lane, edges} = pending.shift()
      match({lane, edges}, new Set())
    }
    if (choices.size === before || choices.size === pool.length) break
  }

  return freeze(byLane.map(({lane, edges, reason}) => {
    const rows = freeze(edges.filter(candidate => owners.get(candidate)?.lane === lane).map(({item, row}) =>
      freeze({id: item.id, revision: item.revision, task: item.task, scope: item.scope,
        operation: item.operation, canonicalLane: row.lane, budget: item.budget})))
    return freeze({id: lane.id, role: lane.role, profile: lane.profile, eligible: reason === null,
      alternatives: rows, shortfall: alternatives - rows.length,
      reason: reason ?? (rows.length === alternatives ? null : 'shortfall')})
  }))
}

// The protected embedding supplies the existing pure parseHint and
// summarizeIntegrations exports. Passing functions keeps the Windows entry
// module out of this module's import graph. The original host independently
// authenticates each evidence snapshot before calling propose.
// Only the canonical ledger's read methods are bound.
export function createFleetScheduler(originalLedger, fleetPlanning) {
  const refuse = async () => held('planning-evidence')
  const disabled = freeze({propose: refuse})
  let ledger, history, parseHint, summarizeIntegrations
  try {
    check(arguments.length === 2 && !!originalLedger && typeof originalLedger === 'object' &&
      !isProxy(originalLedger))
    check(fleetPlanning !== null && typeof fleetPlanning === 'object' && !isProxy(fleetPlanning))
    parseHint = own(fleetPlanning, 'parseHint')
    summarizeIntegrations = own(fleetPlanning, 'summarizeIntegrations')
    const snapshotPort = own(originalLedger, 'snapshot')
    const verifyPort = own(originalLedger, 'verify')
    check([snapshotPort, verifyPort, parseHint, summarizeIntegrations]
      .every(method => typeof method === 'function' && !isProxy(method)))
    ledger = createLedger(freeze({
      refId: own(originalLedger, 'refId'),
      owner: own(originalLedger, 'owner'),
      async snapshot() {
        const view = snapshot(await Reflect.apply(snapshotPort, originalLedger, []))
        history = view.history
        return view
      },
      async verify(query) {
        const proof = snapshot(await Reflect.apply(verifyPort, originalLedger, [query]))
        check(['authenticated', 'historyVerified', 'legacyFenced', 'exclusive', 'approved']
          .every(flag => proof[flag] === true))
        return proof
      },
      compareAndSet() { throw Error('advisory scheduler') }
    }))
  } catch {
    return disabled
  }

  let previous, active, stopped = false

  async function propose(raw) {
    if (stopped) return held('authority-changed')
    if (active) {
      active.invalid = true
      return held('overlap')
    }
    const turn = active = {invalid: false}
    try {
      check(arguments.length === 1)
      const source = snapshot(raw)
      const plan = planning(source, parseHint)
      if (previous && source.authority !== previous.authority) {
        stopped = true
        return held('authority-changed')
      }
      const fingerprint = digest(source)
      if (previous && (source.revision < previous.revision ||
        (source.revision === previous.revision && fingerprint !== previous.fingerprint))) {
        return held('planning-revision')
      }
      const queue = queueView(source, previous?.checkpoint)
      const evidence = eventView(source, plan.byId)
      const view = await ledger.read()
      check(!turn.invalid && view.state === 'ok' && view.head === source.ledgerHead &&
        view.revision === source.ledgerRevision)
      const combined = eligibility(plan.items, plan.byId, view, history, queue, evidence.complete)
      const stable = new Map([...evidence.reviews, ...combined.completeEvents]
        .map(event => [event.id, evidence.seen.get(event.id)]))
      if (previous) {
        for (const [id, fingerprint] of previous.events) check(stable.get(id) === fingerprint)
        // Moving either end of a dependency to a different slice must not
        // discard the original assignment's supersession history.
        for (const [id, slice] of previous.slices) check(plan.byId.get(id)?.slice === slice)
      }
      const reviews = reviewHistory(evidence.reviews, plan.byId)
      const metrics = metricReport(source, combined, reviews, summarizeIntegrations)
      const lanes = allocate(source, plan, combined, reviews)
      previous = {authority: source.authority, revision: source.revision, fingerprint,
        checkpoint: queue.checkpoint, events: stable,
        slices: new Map(plan.items.map(item => [item.id, item.slice]))}
      return freeze({state: 'proposed', executable: false, authority: source.authority,
        packageDigest: source.packageDigest, revision: source.revision, root: source.root,
        planningDigest: fingerprint,
        ledgerHead: view.head, ledgerRevision: view.revision, cursor: source.cursor, paused: plan.paused,
        lanes, held: freeze(combined.heldRows), metrics})
    } catch {
      return held(turn.invalid ? 'overlap' : 'planning-evidence')
    } finally {
      active = undefined
    }
  }

  return freeze({propose})
}
