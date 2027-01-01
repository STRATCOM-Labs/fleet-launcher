// Run only in the independently reviewed offline staging assembly. The
// protected ports are inert unit fixtures. They never report a passing run.
import assert from 'node:assert/strict'
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import process from 'node:process'
import {test} from 'node:test'
import {runComposeAggregate} from './compose-pipeline-registry.mjs'
import {runOfflinePlan} from './compose-pipeline-runner.mjs'
import {verifyComposePipeline} from './compose-pipeline.mjs'
import {pinnedMember, releasePins} from './compose-entry-path-fixtures.mjs'

const freeze = Object.freeze
const sha = value => createHash('sha256').update(JSON.stringify(value)).digest('hex').toUpperCase()
const baseline = 'fb170a8044151d6855522fa76e66908e6681b543'
const manifestDigest = '27C4C7CC0007AACED41D696FF2ED495EE589D5D8BBEFD55D50541B14174766C3'
const closureDigest = '85512B4CAFAE472C604B386B41E6547FC7DA3D07C955114A53E1942E95549809'
const staleAssertion = '93650DAA0B57818913E9C88606A09256CD9B05834B63E9F70AB7AFBC530EAC3E'
const runtimes = freeze({
  '22.20.0': 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2': 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
})
const known = freeze({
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
  entry: freeze({fixtureDigest: known.entryPath, loaderDigest: known.loader, count: 9}),
  command: freeze({fixtureDigest: known.commandPath, loaderDigest: known.loader, count: 6}),
  historical: freeze({fixtureDigest: known.entryPath, loaderDigest: known.historicalLoader, count: 1})
})
const suites = freeze({
  inventory: 'B558C5F3C7321C812164528E584656BA0B1F0552815DCC2A4C4D1C27ABFD116F',
  entry: sha(path5),
  host: '74F301FAC973B2BC3077E3C5E74292CB5552E882686D2F2B85A5DE2C8B78D3E0',
  'attached-guard': '5A5DC08223DD52BE11F47FC3D0DD031CE4F1A5AD77478B3B522172A4E67E46C5',
  lifecycle: '1E989A614D8E6B54B4533CD01D9E8FB781E5EECAF1775B28E758C6A7BFC85A8E',
  bootstrap: '5DFD346240FF14C3040317A2D020F53EC334D8A95FF63A6453FE2146446FE0D4'
})
const correctedWiring = '9E8AD67E73CBA02AB4A08045A4C00C6939065F4AC09CDC4805FA67CF1DDB5972'
const correctedAssertion = '5005F72BFAFC8F21217ABC266733EBFDFCF43713DE46812950AE39CB88B08875'
const inputEvidence = 'C7DBECE68BE42BE03FC0B9F1554B1937939B75C713BECD48CCD417DB89CD2D58'
const fixedModules = freeze({
  'compose-pipeline-runner.mjs': 'D0937C8353ACD47717D15EECC4C6B6E4350435189E9C890367F6EB76E6AD90AB',
  'compose-pipeline.mjs': known.pipeline,
  'compose-boundary.mjs': '75F3E7A0693DE74995065CC272FFA2EB23A863064C8D2BDBE846B9836404A1F6',
  'fleet.mjs': 'A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398',
  'compose-access.mjs': known.access,
  'compose-cli.mjs': known.cli,
  'compose-command.mjs': known.command,
  'compose-operator.mjs': known.operator,
  'compose-go-provider.mjs': known.goProvider,
  'compose-mediation.mjs': known.mediation,
  'compose-start-evidence.mjs': '2E4D4B0130E7A9F933B87D1D29FBCC4FC7035C7C6558B856E115376AD437A877',
  'compose-transport.mjs': '1384A1C763967D3666B778284C3242250595658099C9ECC92CA2752D99F1EC8C',
  'compose-fixtures.mjs': 'DB621DF37FB85A7CE6DA70E6141F5C155FD7486A666EB6942EAC20C3F8F2106E',
  'compose-path-fixtures.mjs': '3747F70A41DA9E29430E3993DA66154D0CA1CF6E26976F5597268FC5AAE7E50C',
  'compose-mediation-fixtures.mjs': '224564ADB4C8D8C2C56E5A2F77EBD7C02C172416F29A403CF327F0F63C78B3F7',
  'queue.mjs': '2EC7D5D9545A06D676B222B2C4C768841B07D9C2F3F40D9F48A9EF84192A28A5',
  'compose-entry-path-fixtures.mjs': known.pathFixtures,
  'compose-entry-path.test.mjs': known.entryPath,
  'compose-command-path.test.mjs': known.commandPath,
  'compose-inventory.test.mjs': suites.inventory,
  'compose-host.test.mjs': suites.host,
  'compose-attached-guard.test.mjs': suites['attached-guard'],
  'compose-lifecycle.test.mjs': suites.lifecycle,
  'bootstrap-import.test.mjs': suites.bootstrap,
  'historical/bootstrap-import.mjs': known.historicalLoader,
  'historical/bootstrap-profile.mjs': known.selector
})
const assembly = freeze({
  ...known, wiring: correctedWiring,
  joinedFixture: correctedAssertion,
  fleet: fixedModules['fleet.mjs'], boundary: fixedModules['compose-boundary.mjs']
})
const allPins = freeze({...fixedModules, 'compose-cli-path-fixtures.mjs': assembly.wiring,
  'compose-cli-path.assert.mjs': assembly.joinedFixture})
const sort = entries => entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
const bytes = entries => freeze(entries.map(([name, sha256]) => freeze({
  name, base64: pinnedMember(name, sha256).toString('base64')
})))
const pins = entries => freeze(entries.map(([name, sha256]) => freeze({name, sha256})))

let staged
function staging() {
  if (staged) return staged
  const files = sort(Object.entries(releasePins))
  const bootstrap = [['bootstrap-import.mjs', known.loader], ['bootstrap-profile.mjs', known.selector]]
  const extra = sort(Object.entries(allPins))
  staged = freeze({
    source: freeze({baseline, files: bytes(files), bootstrap: bytes(bootstrap)}),
    expected: freeze({baseline, entries: pins(files), bootstrap: pins(bootstrap), manifestDigest, closureDigest}),
    modules: bytes(extra), modulePins: pins(extra)
  })
  return staged
}

const joinedCases = freeze([
  'unavailable-authorization', 'joined-cli-provider', 'interrupted-effect',
  'missing-worker-completion', 'mismatched-worker-completion'
])
function failedResult({planDigest, proofDigest, runtime, binary, check, fixtureDigest}) {
  const coverage = check === 'entry' ? freeze(Object.fromEntries(Object.entries(path5).map(([name, row]) =>
    [name, freeze({fixtureDigest: row.fixtureDigest, loaderDigest: row.loaderDigest,
      passed: 0, failed: row.count, skipped: 0})]))) : null
  const outcomes = check === 'cli-provider' ? freeze(joinedCases.map(name => freeze({name, state: 'failed'}))) : null
  return freeze({
    planDigest, proofDigest, runtime, binary, check, fixtureDigest,
    state: 'failed', executed: true, passed: 0,
    failed: coverage ? 16 : outcomes ? outcomes.length : 1, skipped: 0,
    evidenceDigest: outcomes ? sha([proofDigest, outcomes]) : sha([runtime, check, 'synthetic held evidence']),
    joined: null, coverage, ...(outcomes ? {outcomes} : {})
  })
}

// Shape-only unit evidence. The test registry never presents it as collected evidence.
function retainedCliFixture(identity, request) {
  const {runtime, proofDigest} = identity
  const joined = freeze({
    state: 'confirmed',
    cli: freeze({state: 'complete', exitCode: 0, request, proofDigest, digest: sha([runtime, 'test CLI'])}),
    provider: freeze({state: 'confirmed', request, proofDigest, digest: sha([runtime, 'test worker'])})
  })
  const outcomes = freeze(joinedCases.map(name => freeze({
    name, state: 'passed', evidence: name === 'joined-cli-provider' ? sha(joined) : sha([runtime, name, 'test'])
  })))
  return freeze({
    ...identity, state: 'passed', executed: true, passed: 5, failed: 0, skipped: 0,
    evidenceDigest: sha([proofDigest, outcomes]), joined, coverage: null, outcomes
  })
}

function rig(planChange = value => value) {
  const runtime = process.versions.node
  assert.ok(Object.hasOwn(runtimes, runtime), 'Use an independently approved Node runtime')
  const matrix = freeze(Object.entries(runtimes).map(([name, binary]) => freeze({
    runtime: name, binary, joinRequest: sha([name, 'fixture join']),
    checks: freeze(Object.entries({...suites, 'cli-provider': assembly.joinedFixture})
      .map(([check, fixtureDigest]) => freeze({check, fixtureDigest})))
  })))
  const plan = freeze(planChange({version: 1, baseline, manifestDigest, closureDigest, assembly, runtimes: matrix}))
  const planDigest = sha(plan)
  const proof = freeze({
    version: 1, planDigest, manifestDigest, closureDigest, assemblyDigest: sha(plan.assembly),
    evidenceDigest: inputEvidence
  })
  const proofDigest = sha(proof)
  function reports(group) {
    return freeze(group.checks.map(spec => {
      const identity = {
        planDigest, proofDigest, runtime: group.runtime, binary: group.binary,
        check: spec.check, fixtureDigest: spec.fixtureDigest
      }
      const result = spec.check === 'cli-provider' ? retainedCliFixture(identity, group.joinRequest) : failedResult(identity)
      return freeze({result, resultPin: sha(result)})
    }))
  }
  const current = reports(matrix.find(group => group.runtime === runtime))
  const prior = reports(matrix.find(group => group.runtime !== runtime))
  const abort = new AbortController()
  const calls = []
  const approved = freeze({
    acceptedPlan: plan, planDigest, runtime, binary: runtimes[runtime], proof, proofDigest,
    ...staging(), current, prior, signal: abort.signal,
    retain: () => true,
    load(request) {
      calls.push(request)
      throw Error('synthetic loader remains held')
    }
  })
  return {plan, approved, calls, abort}
}

test('the frozen R4 runner and pipeline bytes are checked before any protected import', async () => {
  const f = rig()
  const changed = freeze(f.approved.modules.map(row => row.name === 'compose-pipeline-runner.mjs'
    ? freeze({...row, base64: Buffer.from('export const substituted = true\n').toString('base64')}) : row))
  const result = await runComposeAggregate(f.plan, freeze({...f.approved, modules: changed}))
  assert.equal(result.state, 'held')
  assert.equal(result.code, 'source-pin-mismatch')
  assert.deepEqual(f.calls, [])
})

test('the supplied mismatched public assertion cannot enter the protected loader', async () => {
  const f = rig(plan => ({...plan, assembly: freeze({...plan.assembly, joinedFixture: staleAssertion})}))
  const result = await runComposeAggregate(f.plan, f.approved)
  assert.equal(result.state, 'held')
  assert.equal(result.code, 'joined-fixture-unapproved')
  assert.deepEqual(f.calls, [])
})

test('a prior runtime result must match both the accepted plan and protected proof', async () => {
  for (const field of ['planDigest', 'proofDigest']) {
    const f = rig()
    const result = freeze({...f.approved.prior[0].result, [field]: sha('substitute')})
    const prior = freeze([freeze({result, resultPin: sha(result)}), ...f.approved.prior.slice(1)])
    const held = await runComposeAggregate(f.plan, freeze({...f.approved, prior}))
    assert.equal(held.state, 'held')
    assert.equal(held.code, 'prior-result-mismatch')
    assert.deepEqual(f.calls, [])
  }
})

test('a checked source projection reaches only the approved pipeline load gate', async () => {
  const f = rig()
  const result = await runComposeAggregate(f.plan, f.approved)
  assert.equal(result.state, 'held')
  assert.equal(result.code, 'pipeline-load-held')
  assert.equal(f.calls.length, 1)
  assert.equal(f.calls[0].exportName, 'verifyComposePipeline')
  assert.deepEqual(f.calls[0].roots, ['compose-pipeline.mjs'])
  assert.strictEqual(f.calls[0].scope.proof, f.approved.proof)
  assert.strictEqual(f.calls[0].scope.acceptedPlan, f.plan)
})

test('custody loss when loading a pinned module prevents any later binding', async () => {
  const f = rig()
  const approved = freeze({...f.approved, load(request) {
    f.calls.push(request)
    f.abort.abort()
    return freeze({request, callable: () => { throw Error('must not invoke') }})
  }})
  const result = await runComposeAggregate(f.plan, approved)
  assert.equal(result.state, 'held')
  assert.equal(f.calls.length, 1)
})

test('a substituted plan object cannot acquire the accepted registry', async () => {
  const f = rig()
  const result = await runComposeAggregate(freeze({...f.plan}), f.approved)
  assert.equal(result.state, 'held')
  assert.equal(result.code, 'unaccepted-plan')
  assert.deepEqual(f.calls, [])
})

function loadCore(f, resolveSuite) {
  return request => {
    f.calls.push(request)
    let callable
    if (request.exportName === 'verifyComposePipeline') callable = verifyComposePipeline
    if (request.exportName === 'runOfflinePlan') callable = runOfflinePlan
    if (request.kind === 'suite' && resolveSuite) callable = resolveSuite(request)
    assert.equal(typeof callable, 'function', 'Unexpected fixture load')
    return freeze({request, callable})
  }
}

test('all fourteen original retained results reach R4 without any check callback or suite load', async () => {
  const f = rig()
  let captured
  const load = request => {
    const prepared = loadCore(f)(request)
    if (request.exportName !== 'runOfflinePlan') return prepared
    return freeze({request, callable: (plan, registry) => {
      captured = registry.bindings
      return prepared.callable(plan, registry)
    }})
  }
  const outcome = await runComposeAggregate(f.plan, freeze({...f.approved, load}))
  assert.equal(outcome.state, 'held')
  assert.equal(outcome.code, null)
  assert.equal(outcome.report.planDigest, '4C4B329B6EB5D86291325126E903C10CB94F4235A8FB2E86627126CE6D35B9BF')
  assert.equal(outcome.report.proofDigest, 'B02D887E16CA60028E19722CBBC5A2E412CBAC15EC291F54FB645EFD80E40D49')
  assert.equal(captured.length, 14)
  const originals = [...f.approved.current, ...f.approved.prior]
  for (const binding of captured) {
    const row = originals.find(row => row.result.runtime === binding.runtime && row.result.check === binding.check)
    assert.ok(row)
    assert.strictEqual(binding.retained, row.result)
    assert.equal(binding.resultPin, row.resultPin)
    assert.equal(binding.run, null)
  }
  for (const group of outcome.report.runtimes) {
    assert.ok(group.checks.every(check => check.origin === 'retained'))
    const cli = group.checks.find(check => check.check === 'cli-provider')
    assert.equal(cli.passed, 5)
    assert.equal(cli.joined.state, 'confirmed')
  }
  assert.deepEqual(f.calls.map(request => request.exportName), ['verifyComposePipeline', 'runOfflinePlan'])
  assert.strictEqual(f.calls[0].scope.currentResults, f.approved.current)
})

test('the same accepted retained plan is not replayed', async () => {
  const f = rig()
  const registry = freeze({...f.approved, load: loadCore(f)})
  assert.equal((await runComposeAggregate(f.plan, registry)).code, null)
  const before = f.calls.length
  assert.equal((await runComposeAggregate(f.plan, registry)).code, 'custody-unavailable')
  assert.equal(f.calls.length, before)
})

test('only an explicitly approved non-CLI suite can run with retained current checks', async () => {
  const f = rig()
  const live = freeze({mode: 'live', check: 'inventory', fixtureDigest: suites.inventory})
  const current = freeze([live, ...f.approved.current.slice(1)])
  const executed = []
  const load = loadCore(f, request => {
    assert.equal(request.check, 'inventory')
    return context => {
      executed.push(context.check)
      return failedResult(context)
    }
  })
  const outcome = await runComposeAggregate(f.plan, freeze({...f.approved, current, load}))
  assert.equal(outcome.code, null)
  assert.deepEqual(executed, ['inventory'])
  assert.deepEqual(f.calls.map(request => request.exportName ?? request.check),
    ['verifyComposePipeline', 'inventory', 'runOfflinePlan'])
})

test('missing, duplicate or explicitly live CLI rows hold before loading', async () => {
  const f = rig()
  const original = f.approved.current
  const liveCli = freeze({mode: 'live', check: 'cli-provider', fixtureDigest: assembly.joinedFixture})
  for (const current of [
    freeze(original.slice(1)),
    freeze([original[1], ...original.slice(1)]),
    freeze([...original.slice(0, -1), liveCli])
  ]) {
    const result = await runComposeAggregate(f.plan, freeze({...f.approved, current}))
    assert.equal(result.code, 'current-result-mismatch')
    assert.deepEqual(f.calls, [])
  }
})

test('substituted current runtime, source pin, plan or proof is held before import', async () => {
  const f = rig()
  const original = f.approved.current
  for (const [field, value] of [
    ['runtime', f.approved.prior[0].result.runtime],
    ['fixtureDigest', sha('different fixture')],
    ['planDigest', sha('different plan')],
    ['proofDigest', sha('different proof')]
  ]) {
    const result = freeze({...original[0].result, [field]: value})
    const current = freeze([freeze({result, resultPin: sha(result)}), ...original.slice(1)])
    const outcome = await runComposeAggregate(f.plan, freeze({...f.approved, current}))
    assert.equal(outcome.code, 'current-result-mismatch')
    assert.deepEqual(f.calls, [])
  }
  const current = freeze([freeze({...original[0], resultPin: sha('different retained bytes')}), ...original.slice(1)])
  assert.equal((await runComposeAggregate(f.plan, freeze({...f.approved, current}))).code,
    'current-result-mismatch')
  assert.deepEqual(f.calls, [])
})

test('a stale input evidence pin cannot approve even perfectly matched retained records', async () => {
  const f = rig()
  const proof = freeze({...f.approved.proof, evidenceDigest: sha('different offline input manifest')})
  const outcome = await runComposeAggregate(f.plan, freeze({...f.approved, proof, proofDigest: sha(proof)}))
  assert.equal(outcome.code, 'proof-mismatch')
  assert.deepEqual(f.calls, [])
})
