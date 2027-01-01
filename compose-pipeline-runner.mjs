// Compare an independently accepted offline plan with a fixed, protected
// fixture registry. Only a fixture bound to the current Node runtime is
// invoked. A different runtime requires an independently retained result.
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import {versions} from 'node:process'
import {isPromise, isProxy} from 'node:util/types'
import {verifyComposePipeline} from './compose-pipeline.mjs'

const freeze = Object.freeze
const sha = value => createHash('sha256').update(JSON.stringify(value)).digest('hex').toUpperCase()
const baseline = 'fb170a8044151d6855522fa76e66908e6681b543'
const manifestPin = '27C4C7CC0007AACED41D696FF2ED495EE589D5D8BBEFD55D50541B14174766C3'
const closurePin = '85512B4CAFAE472C604B386B41E6547FC7DA3D07C955114A53E1942E95549809'
const fleetPin = 'A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398'
const pendingBoundary = 'BA3F4EC2CF36A8BA0F0EFE4B0EEECA457110AA899614673840EF46B09E7BBA07'
const directCliWiring = '8D510AA41D2F3389DBC930B1073E4EE153CF155C7AF2549F5A7C619A50B263A8'
const aggregateOnlyAssertion = '23CC5EFE50ADCCA79B2EE6BA1D42C9E0EF3048131256710B7989D648658C72FA'
const joinedCases = freeze([
  'unavailable-authorization', 'joined-cli-provider', 'interrupted-effect',
  'missing-worker-completion', 'mismatched-worker-completion'
])
const assemblyPins = freeze({
  loader: 'D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12',
  historicalLoader: '1106E600DF90FCF3717CF28040E71BA1843792EC1C50310539BCB4B2574D083F',
  selector: '581D0FEFE1903D00D3C9DA42F24E1BAA1586D8888071C3D27CB999B3BD4E8C75',
  cli: 'D1D8F6A17C0F5C0C3F28A25F075CD06BCF7CD7D13C7B50FB09F60C3A348F5447',
  command: 'EE002FB8E778FF9EEB99D4DCB5EF0CE03E484EF51CD7EC252A06811A711110AD',
  mediation: '3047534AAE7CE1ED9DBFCEF024D1FBF5EE57216F2BF0EDC59262D55430092202',
  operator: '83B2AE4530982D9BE4B145169FD5F68B5F9A3B54647250A15A0A941799987F2D',
  access: '9D77922E26DB7D5225CE7D424C689FA8A47A88DA7CE58DC0499E3D567C080E87',
  goProvider: '63466546700DECCDD3A8D41B0FC915AAF2DF90703ACEAB4C89107E1CCADBB18C',
  entryPath: 'E54D5B97F47404C0995066D5A14BD9D5B869C071C42B719ED0C4EB3AD5E12AA5',
  commandPath: '3A86B793D28FC08BF4DAE2027C54C7F3B6928497322EEFCAD1B57F1AF87119DC',
  pathFixtures: 'ABF99DD12E6C7A3A1F5F054800F20BC21CADDDDE27EEBB02FCFF4C31260EE602',
  pipeline: '91501895F0AFD04FD65ADB7AAD6465446E3455E577A36B4E5DAC15F6088C8F25'
})
const path5 = freeze({
  entry: freeze({fixtureDigest: assemblyPins.entryPath, loaderDigest: assemblyPins.loader, count: 9}),
  command: freeze({fixtureDigest: assemblyPins.commandPath, loaderDigest: assemblyPins.loader, count: 6}),
  historical: freeze({fixtureDigest: assemblyPins.entryPath, loaderDigest: assemblyPins.historicalLoader, count: 1})
})
const suitePins = freeze({
  inventory: 'B558C5F3C7321C812164528E584656BA0B1F0552815DCC2A4C4D1C27ABFD116F',
  entry: sha(path5),
  host: '74F301FAC973B2BC3077E3C5E74292CB5552E882686D2F2B85A5DE2C8B78D3E0',
  'attached-guard': '5A5DC08223DD52BE11F47FC3D0DD031CE4F1A5AD77478B3B522172A4E67E46C5',
  lifecycle: '1E989A614D8E6B54B4533CD01D9E8FB781E5EECAF1775B28E758C6A7BFC85A8E',
  bootstrap: '5DFD346240FF14C3040317A2D020F53EC334D8A95FF63A6453FE2146446FE0D4'
})
const standalonePins = new Set([
  'CDA786A9DDB6F6C3E8323D8CF95219C10647088B59F80B0664B412465BF7D923',
  'E8E67383478812323C3DF6F5F2070D6F2E3CFFAC753A3E7C09D5F51140EDC550',
  'C582B6F2417DC475E087193F3E503656FD8E5E803ECDA9223FDDB398AD8D76F8'
])
const runtimePins = freeze({
  '22.20.0': 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2': 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
})
const runtimes = freeze(Object.keys(runtimePins))
const suites = freeze(['inventory', 'entry', 'host', 'attached-guard', 'lifecycle', 'bootstrap', 'cli-provider'])
const currentRuntime = versions.node
const promiseThen = Promise.prototype.then
const used = new WeakSet()
const pin = value => typeof value === 'string' && /^[A-F0-9]{64}$/.test(value) && !/^0+$/.test(value)
const count = value => Number.isSafeInteger(value) && !Object.is(value, -0) && value >= 0 && value <= 1000000
const key = (runtime, check) => runtime + '/' + check

function requireTrue(condition) {
  if (condition !== true) throw Error('held')
}

function field(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key)
  requireTrue(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value') &&
    !isProxy(descriptor.value))
  return descriptor.value
}

function record(input, names) {
  requireTrue(input !== null && typeof input === 'object' && !isProxy(input) &&
    Object.getPrototypeOf(input) === Object.prototype && Object.isFrozen(input) &&
    Reflect.ownKeys(input).length === names.length)
  return Object.fromEntries(names.map(name => [name, field(input, name)]))
}

function list(input, limit) {
  requireTrue(Array.isArray(input) && !isProxy(input) && Object.getPrototypeOf(input) === Array.prototype &&
    Object.isFrozen(input) && input.length <= limit && Reflect.ownKeys(input).length === input.length + 1)
  return Array.from({length: input.length}, (_, index) => field(input, String(index)))
}

function planView(original) {
  const plan = record(original, ['version', 'baseline', 'manifestDigest', 'closureDigest', 'assembly', 'runtimes'])
  const matrix = list(plan.runtimes, runtimes.length)
  const assembly = freeze(record(plan.assembly, [...Object.keys(assemblyPins), 'wiring', 'joinedFixture', 'fleet', 'boundary']))
  requireTrue(plan.version === 1 && plan.baseline === baseline && plan.manifestDigest === manifestPin &&
    plan.closureDigest === closurePin && matrix.length === runtimes.length &&
    Object.keys(assemblyPins).every(name => assembly[name] === assemblyPins[name]) &&
    assembly.fleet === fleetPin && pin(assembly.boundary) && assembly.boundary !== pendingBoundary &&
    pin(assembly.wiring) && assembly.wiring !== directCliWiring &&
    pin(assembly.joinedFixture) && assembly.joinedFixture !== aggregateOnlyAssertion &&
    assembly.wiring !== assembly.joinedFixture && !standalonePins.has(assembly.joinedFixture))
  const groups = matrix.map((row, index) => {
    const group = record(row, ['runtime', 'binary', 'joinRequest', 'checks'])
    const checks = list(group.checks, suites.length)
    requireTrue(group.runtime === runtimes[index] && group.binary === runtimePins[group.runtime] &&
      pin(group.joinRequest) && checks.length === suites.length)
    return {
      runtime: group.runtime, binary: group.binary, joinRequest: group.joinRequest,
      checks: checks.map((spec, position) => {
        const check = record(spec, ['check', 'fixtureDigest'])
        requireTrue(check.check === suites[position] && pin(check.fixtureDigest))
        const fixed = check.check === 'cli-provider' ? assembly.joinedFixture : suitePins[check.check]
        requireTrue(check.fixtureDigest === fixed)
        return check
      })
    }
  })
  return {groups, assembly, manifestDigest: plan.manifestDigest, closureDigest: plan.closureDigest, digest: sha(original)}
}

function defaultGroups() {
  return runtimes.map(runtime => ({
    runtime, binary: runtimePins[runtime],
    checks: suites.map(check => ({check, fixtureDigest: null}))
  }))
}

function verifiedBytes(base64, expected) {
  requireTrue(typeof base64 === 'string' && base64.length > 0 && base64.length <= 2 * 1024 * 1024 &&
    base64.length % 4 === 0)
  const bytes = Buffer.from(base64, 'base64')
  requireTrue(bytes.toString('base64') === base64 &&
    createHash('sha256').update(bytes).digest('hex').toUpperCase() === expected)
}

function registryView(input, original, plan, report) {
  let registry, rows
  try {
    registry = record(input, [
      'acceptedPlan', 'planDigest', 'source', 'expected', 'proof', 'proofDigest', 'artifacts', 'bindings'
    ])
    requireTrue(registry.acceptedPlan === original && registry.planDigest === plan.digest)
    rows = list(registry.bindings, runtimes.length * suites.length + 16)
  } catch {
    report('unaccepted-plan')
    return {matches: new Map()}
  }

  let candidate
  try {
    const verification = verifyComposePipeline(registry.source, registry.expected)
    requireTrue(verification.state === 'matched' && verification.candidate.baseline === baseline &&
      verification.candidate.manifestDigest === plan.manifestDigest &&
      verification.candidate.closureDigest === plan.closureDigest &&
      verification.candidate.bootstrap[0].sha256 === plan.assembly.loader &&
      verification.candidate.bootstrap[1].sha256 === plan.assembly.selector)
    candidate = verification.candidate
  } catch {
    report('static-candidate-mismatch')
  }
  let proofDigest
  try {
    const proof = record(registry.proof, [
      'version', 'planDigest', 'manifestDigest', 'closureDigest', 'assemblyDigest', 'evidenceDigest'
    ])
    requireTrue(proof.version === 1 && proof.planDigest === plan.digest &&
      proof.manifestDigest === plan.manifestDigest && proof.closureDigest === plan.closureDigest &&
      proof.assemblyDigest === sha(plan.assembly) && pin(proof.evidenceDigest) &&
      registry.proofDigest === sha(registry.proof))
    proofDigest = registry.proofDigest
  } catch {
    report('unmatched-proof')
  }
  try {
    const artifacts = record(registry.artifacts, ['wiring', 'joinedFixture', 'access', 'fleet', 'boundary'])
    verifiedBytes(artifacts.wiring, plan.assembly.wiring)
    verifiedBytes(artifacts.joinedFixture, plan.assembly.joinedFixture)
    verifiedBytes(artifacts.access, plan.assembly.access)
    verifiedBytes(artifacts.fleet, plan.assembly.fleet)
    verifiedBytes(artifacts.boundary, plan.assembly.boundary)
  } catch {
    report('unmatched-joined-artifacts')
  }
  const specs = new Map(plan.groups.flatMap(group => group.checks.map(check =>
    [key(group.runtime, check.check), {binary: group.binary, fixtureDigest: check.fixtureDigest}])))
  const supplied = new Set()
  const matches = new Map()
  for (const [index, raw] of rows.entries()) {
    let binding
    try {
      binding = record(raw, ['runtime', 'binary', 'check', 'fixtureDigest', 'run', 'retained', 'resultPin'])
      requireTrue(runtimes.includes(binding.runtime) && suites.includes(binding.check))
    } catch {
      report('unapproved-binding', {index})
      continue
    }
    const {runtime, check, run, retained, resultPin} = binding
    const id = key(runtime, check)
    if (supplied.has(id)) {
      report('duplicate-binding', {runtime, check})
      continue
    }
    supplied.add(id)
    const expected = specs.get(id)
    const live = typeof run === 'function' && retained === null && resultPin === null
    const past = run === null && retained !== null && typeof retained === 'object' && pin(resultPin)
    if (binding.binary !== expected.binary || binding.fixtureDigest !== expected.fixtureDigest || (!live && !past)) {
      report('binding-mismatch', {runtime, check})
      continue
    }
    if (live && runtime !== currentRuntime) {
      report('runtime-unavailable', {runtime, check})
      continue
    }
    matches.set(id, binding)
  }
  for (const group of plan.groups) {
    for (const {check} of group.checks) {
      if (!supplied.has(key(group.runtime, check))) report('missing-binding', {runtime: group.runtime, check})
    }
  }
  return {matches, candidate, proofDigest}
}

function joinedView(value, request, proofDigest) {
  const joined = record(value, ['state', 'cli', 'provider'])
  const cli = record(joined.cli, ['state', 'exitCode', 'request', 'proofDigest', 'digest'])
  const provider = record(joined.provider, ['state', 'request', 'proofDigest', 'digest'])
  requireTrue(joined.state === 'confirmed' && cli.state === 'complete' && cli.exitCode === 0 &&
    provider.state === 'confirmed' && cli.request === request && provider.request === request &&
    cli.proofDigest === proofDigest && provider.proofDigest === proofDigest &&
    pin(cli.digest) && pin(provider.digest) && cli.digest !== provider.digest)
  return freeze({state: 'confirmed', cli: freeze(cli), provider: freeze(provider)})
}

function pathView(raw, totals) {
  const cases = record(raw, Object.keys(path5))
  const coverage = Object.fromEntries(Object.entries(path5).map(([name, expected]) => {
    const suite = record(cases[name], ['fixtureDigest', 'loaderDigest', 'passed', 'failed', 'skipped'])
    requireTrue(suite.fixtureDigest === expected.fixtureDigest && suite.loaderDigest === expected.loaderDigest &&
      [suite.passed, suite.failed, suite.skipped].every(count) &&
      suite.passed + suite.failed + suite.skipped === expected.count)
    return [name, freeze(suite)]
  }))
  for (const name of ['passed', 'failed', 'skipped']) {
    requireTrue(Object.values(coverage).reduce((sum, suite) => sum + suite[name], 0) === totals[name])
  }
  return freeze(coverage)
}

function outcomeView(raw, result, joined) {
  const rows = list(raw, joinedCases.length)
  requireTrue(rows.length === joinedCases.length && result.skipped === 0)
  const names = new Set()
  const evidence = new Set()
  let passed = 0
  for (const row of rows) {
    const failed = row !== null && typeof row === 'object' && !isProxy(row) && Reflect.ownKeys(row).length === 2
    const outcome = record(row, failed ? ['name', 'state'] : ['name', 'state', 'evidence'])
    requireTrue(joinedCases.includes(outcome.name) && !names.has(outcome.name) &&
      outcome.state === (failed ? 'failed' : 'passed'))
    names.add(outcome.name)
    if (!failed) {
      requireTrue(pin(outcome.evidence) && !evidence.has(outcome.evidence))
      if (joined && outcome.name === 'joined-cli-provider') requireTrue(outcome.evidence === sha(joined))
      evidence.add(outcome.evidence)
      passed += 1
    }
  }
  requireTrue(passed === result.passed && rows.length - passed === result.failed &&
    result.evidenceDigest === sha([result.proofDigest, raw]))
  return raw
}

function resultView(raw, context, joinRequest) {
  const providerCheck = context.check === 'cli-provider'
  const fields = [
    'planDigest', 'proofDigest', 'runtime', 'binary', 'check', 'fixtureDigest', 'state', 'executed',
    'passed', 'failed', 'skipped', 'evidenceDigest', 'joined', 'coverage'
  ]
  if (providerCheck) fields.push('outcomes')
  const found = record(raw, fields)
  for (const name of ['planDigest', 'proofDigest', 'runtime', 'binary', 'check', 'fixtureDigest']) {
    requireTrue(found[name] === context[name])
  }
  const {state, executed, passed, failed, skipped, evidenceDigest} = found
  requireTrue([passed, failed, skipped].every(count) && pin(evidenceDigest) &&
    executed === (passed + failed > 0) && ['passed', 'failed', 'skipped'].includes(state))
  const outcome = failed > 0 ? 'failed' : skipped > 0 ? 'skipped' : 'passed'
  requireTrue(state === outcome && (state !== 'passed' || passed > 0))
  const needsJoin = providerCheck && state === 'passed'
  requireTrue((needsJoin ? passed === joinedCases.length : found.joined === null) &&
    (context.check === 'entry' || found.coverage === null))
  const joined = needsJoin ? joinedView(found.joined, joinRequest, context.proofDigest) : null
  return freeze({
    state, executed, passed, failed, skipped, evidenceDigest, joined,
    coverage: context.check === 'entry' ? pathView(found.coverage, found) : null,
    ...(providerCheck ? {outcomes: outcomeView(found.outcomes, found, found.joined)} : {}),
    resultDigest: sha(raw)
  })
}

async function invoke(run, context) {
  const value = Reflect.apply(run, undefined, [context])
  if (!isPromise(value)) return {value}
  requireTrue(Object.getPrototypeOf(value) === Promise.prototype && !Object.hasOwn(value, 'constructor'))
  return new Promise((resolve, reject) => {
    Reflect.apply(promiseThen, value, [result => resolve({value: result}), reject])
  })
}

function unresolved(spec, state, origin, executed) {
  return freeze({
    check: spec.check, fixtureDigest: spec.fixtureDigest, state, origin, executed,
    passed: 0, failed: 0, skipped: 0, evidenceDigest: null, resultDigest: null, joined: null, coverage: null
  })
}

function runtimeReport(group, checks) {
  const summary = {passed: 0, failed: 0, skipped: 0, notRun: 0}
  for (const row of checks) summary[row.state === 'not-run' ? 'notRun' : row.state] += 1
  return freeze({
    runtime: group.runtime, binary: group.binary, checks: freeze(checks),
    summary: freeze(summary), joined: checks.find(row => row.check === 'cli-provider')?.joined ?? null
  })
}

// acceptedPlan is an opaque identity retained by the independently trusted
// registry issuer. Bindings and resultPin are provisioned by that issuer,
// not discovered from the candidate or callback results. Supply the immutable
// source projection and independent pipeline expectations, the approved proof
// plus its digest, and canonical base64 bytes for wiring, the joined fixture,
// Access, Boundary and canonical fleet.mjs. The load owner establishes
// artifact custody outside this runner. The joined fixture must expose its
// named outcomes, including the original independently confirmed receipt.
// A retained result is a separately observed execution on its pinned runtime.
// The Entry binding selects only Path5's nine Entry and six Command cases on
// R5. It supplies the one default refusal separately under the historical
// 1106E600 loader. A positive stage never loads that historical artifact.
export async function runOfflinePlan(verifiedPlan, approvedChecks) {
  const discrepancies = []
  const report = (code, fields = {}) => discrepancies.push(freeze({code, ...fields}))
  let plan
  try {
    requireTrue(arguments.length === 2)
    plan = planView(verifiedPlan)
  } catch {
    report('invalid-plan')
  }
  const approved = plan ? registryView(approvedChecks, verifiedPlan, plan, report) : {matches: new Map()}
  const {matches: bindings, candidate, proofDigest} = approved
  if (discrepancies.length === 0 && [...bindings.values()].some(binding => binding.run !== null)) {
    if (used.has(verifiedPlan)) report('plan-already-run')
    else used.add(verifiedPlan)
  }
  const ready = discrepancies.length === 0
  const runtimeReports = []
  for (const group of plan?.groups ?? defaultGroups()) {
    const checks = []
    for (const spec of group.checks) {
      if (!ready) {
        checks.push(unresolved(spec, 'not-run', null, false))
        continue
      }
      const {runtime, binary, joinRequest} = group
      const {check, fixtureDigest} = spec
      const binding = bindings.get(key(runtime, check))
      const context = freeze({
        planDigest: plan.digest, proofDigest, baseline, manifestDigest: plan.manifestDigest,
        closureDigest: plan.closureDigest, candidate, assembly: plan.assembly,
        pathCases: check === 'entry' ? path5 : null,
        joinedCases: check === 'cli-provider' ? joinedCases : null,
        runtime, binary, check, fixtureDigest, joinRequest: check === 'cli-provider' ? joinRequest : null
      })
      const origin = binding.run === null ? 'retained' : 'in-process'
      let raw = binding.retained
      if (binding.run !== null) {
        try {
          raw = (await invoke(binding.run, context)).value
        } catch {
          report('check-threw', {runtime, check})
          checks.push(unresolved(spec, 'failed', origin, null))
          continue
        }
      }
      let observed
      try {
        observed = resultView(raw, context, joinRequest)
      } catch {
        report('invalid-result', {runtime, check})
        checks.push(unresolved(spec, 'failed', origin, null))
        continue
      }
      if (origin === 'retained' && observed.resultDigest !== binding.resultPin) {
        report('result-pin', {runtime, check, expected: binding.resultPin, actual: observed.resultDigest})
        checks.push(unresolved(spec, 'failed', origin, null))
        continue
      }
      if (observed.state !== 'passed') report('check-' + observed.state, {runtime, check})
      checks.push(freeze({check, fixtureDigest, origin, ...observed}))
    }
    runtimeReports.push(runtimeReport(group, checks))
  }

  const complete = discrepancies.length === 0 && runtimeReports.every(group =>
    group.summary.passed === suites.length && group.joined?.state === 'confirmed')
  const body = freeze({
    state: complete ? 'confirmed' : 'held', executable: false, baseline,
    planDigest: plan?.digest ?? null, proofDigest: proofDigest ?? null,
    manifestDigest: plan?.manifestDigest ?? null,
    closureDigest: plan?.closureDigest ?? null, assembly: plan?.assembly ?? null, runtimes: freeze(runtimeReports),
    discrepancies: freeze(discrepancies)
  })
  return freeze({...body, digest: sha(body)})
}
