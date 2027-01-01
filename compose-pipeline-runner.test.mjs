// Run only in the independently reviewed, immutable offline source assembly.
import assert from 'node:assert/strict'
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import {versions} from 'node:process'
import {test} from 'node:test'
import {runOfflinePlan} from './compose-pipeline-runner.mjs'
import {pinnedMember, releasePins} from './compose-entry-path-fixtures.mjs'

const freeze = Object.freeze
const sha = value => createHash('sha256').update(JSON.stringify(value)).digest('hex').toUpperCase()
const suiteNames = ['inventory', 'entry', 'host', 'attached-guard', 'lifecycle', 'bootstrap', 'cli-provider']
const runtimes = [
  ['22.20.0', 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D'],
  ['22.22.2', 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3']
]

const manifestPin = '27C4C7CC0007AACED41D696FF2ED495EE589D5D8BBEFD55D50541B14174766C3'
const closurePin = '85512B4CAFAE472C604B386B41E6547FC7DA3D07C955114A53E1942E95549809'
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

const shaBytes = bytes => createHash('sha256').update(bytes).digest('hex').toUpperCase()
const wiring = Buffer.from('export const syntheticWiring = true\n')
const joinedFixture = Buffer.from('export const syntheticJoinedFixture = true\n')
const fleetPin = 'A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398'
const fleet = pinnedMember('fleet.mjs', fleetPin)
const boundary = Buffer.from('export const syntheticBoundary = true\n')
const caseNames = freeze([
  'unavailable-authorization', 'joined-cli-provider', 'interrupted-effect',
  'missing-worker-completion', 'mismatched-worker-completion'
])
const artifacts = freeze({
  wiring: wiring.toString('base64'), joinedFixture: joinedFixture.toString('base64'),
  access: pinnedMember('compose-access.mjs', assemblyPins.access).toString('base64'),
  fleet: fleet.toString('base64'), boundary: boundary.toString('base64')
})
const selectedAssembly = freeze({
  ...assemblyPins, wiring: shaBytes(wiring), joinedFixture: shaBytes(joinedFixture),
  fleet: fleetPin, boundary: shaBytes(boundary)
})
let staticInputs
function matchedInputs() {
  if (staticInputs) return staticInputs
  const baseline = 'fb170a8044151d6855522fa76e66908e6681b543'
  const controls = [
    ['bootstrap-import.mjs', assemblyPins.loader], ['bootstrap-profile.mjs', assemblyPins.selector]
  ]
  const pins = Object.entries(releasePins).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
  const bytes = entries => freeze(entries.map(([name, expected]) =>
    freeze({name, base64: pinnedMember(name, expected).toString('base64')})))
  const expectedRows = entries => freeze(entries.map(([name, sha256]) => freeze({name, sha256})))
  staticInputs = freeze({
    source: freeze({baseline, files: bytes(pins), bootstrap: bytes(controls)}),
    expected: freeze({baseline, entries: expectedRows(pins), bootstrap: expectedRows(controls),
      manifestDigest: manifestPin, closureDigest: closurePin})
  })
  return staticInputs
}

function pathCoverage() {
  return freeze(Object.fromEntries(Object.entries(path5).map(([name, spec]) => [name, freeze({
    fixtureDigest: spec.fixtureDigest, loaderDigest: spec.loaderDigest,
    passed: spec.count, failed: 0, skipped: 0
  })])))
}

function fixture(modify = () => ({}), alterPlan = plan => plan) {
  const plan = freeze(alterPlan({
    version: 1, baseline: 'fb170a8044151d6855522fa76e66908e6681b543',
    manifestDigest: manifestPin, closureDigest: closurePin, assembly: selectedAssembly,
    runtimes: freeze(runtimes.map(([runtime, binary]) => freeze({
      runtime, binary, joinRequest: sha([runtime, 'joined request']),
      checks: freeze(suiteNames.map(check => freeze({check, fixtureDigest: suitePins[check] ?? selectedAssembly.joinedFixture})))
    })))
  }))
  const planDigest = sha(plan)
  const proof = freeze({
    version: 1, planDigest, manifestDigest: plan.manifestDigest, closureDigest: plan.closureDigest,
    assemblyDigest: sha(plan.assembly), evidenceDigest: sha('synthetic independently supplied evidence')
  })
  const proofDigest = sha(proof)
  const bindings = []
  const f = {calls: []}
  for (const group of plan.runtimes) {
    for (const row of group.checks) {
      const {runtime, binary, joinRequest} = group
      const {check, fixtureDigest} = row
      const joined = check === 'cli-provider' ? freeze({
        state: 'confirmed',
        cli: freeze({state: 'complete', exitCode: 0, request: joinRequest, proofDigest, digest: sha([runtime, 'cli'])}),
        provider: freeze({state: 'confirmed', request: joinRequest, proofDigest, digest: sha([runtime, 'provider'])})
      }) : null
      const outcomes = joined ? freeze(caseNames.map(name => freeze({
        name, state: 'passed',
        evidence: name === 'joined-cli-provider' ? sha(joined) : sha([runtime, name, 'observation'])
      }))) : null
      const result = freeze({
        planDigest, proofDigest, runtime, binary, check, fixtureDigest, state: 'passed', executed: true,
        passed: check === 'entry' ? 16 : check === 'cli-provider' ? 5 : 1, failed: 0, skipped: 0,
        evidenceDigest: outcomes ? sha([proofDigest, outcomes]) : sha([runtime, check, 'result']), joined,
        coverage: check === 'entry' ? pathCoverage() : null,
        ...(outcomes ? {outcomes} : {})
      })
      const change = modify({runtime, check, result, f}) ?? {}
      const retained = change.result ?? result
      const run = change.run ?? null
      bindings.push(freeze({
        runtime, binary, check, fixtureDigest,
        run, retained: run ? null : retained, resultPin: run ? null : (change.resultPin ?? sha(retained)),
        ...change.binding
      }))
    }
  }
  return {...f, plan, planDigest, proofDigest, registry: freeze({
    acceptedPlan: plan, planDigest, ...matchedInputs(), proof, proofDigest, artifacts, bindings: freeze(bindings)
  })}
}

function issue(report, code) {
  return report.discrepancies.some(row => row.code === code)
}

test('joins independently retained executions into one immutable two-runtime report', async () => {
  const {plan, registry, planDigest, proofDigest} = fixture()
  const report = await runOfflinePlan(plan, registry)
  assert.equal(report.state, 'confirmed')
  assert.equal(report.planDigest, planDigest)
  assert.equal(report.proofDigest, proofDigest)
  assert.equal(report.executable, false)
  assert.ok(Object.isFrozen(report) && Object.isFrozen(report.runtimes))
  for (const [index, group] of report.runtimes.entries()) {
    assert.equal(group.runtime, runtimes[index][0])
    assert.equal(group.summary.passed, suiteNames.length)
    assert.equal(group.joined.state, 'confirmed')
    assert.ok(Object.isFrozen(group.joined.cli))
    const joined = group.checks.find(row => row.check === 'cli-provider')
    assert.deepEqual(joined.outcomes.map(row => row.name), caseNames)
    assert.equal(joined.outcomes.find(row => row.name === 'joined-cli-provider').evidence, sha(joined.joined))
    const path = group.checks.find(row => row.check === 'entry').coverage
    assert.deepEqual([path.entry.passed, path.command.passed, path.historical.passed], [9, 6, 1])
    assert.ok(group.checks.every(row => row.executed === true && row.origin === 'retained' && row.resultDigest))
  }
  assert.match(report.digest, /^[A-F0-9]{64}$/)
})

test('the external registry must retain the exact plan identity and pin', async () => {
  const f = fixture()
  const substituted = await runOfflinePlan(freeze({...f.plan}), f.registry)
  assert.equal(substituted.state, 'held')
  assert.ok(issue(substituted, 'unaccepted-plan'))
  const mixed = await runOfflinePlan(f.plan, freeze({...f.registry, planDigest: sha('other plan')}))
  assert.ok(issue(mixed, 'unaccepted-plan'))
  assert.ok(mixed.runtimes.every(group => group.summary.notRun === suiteNames.length))
})

test('missing, duplicate, foreign and mismatched bindings fail before execution', async () => {
  const f = fixture()
  const original = f.registry.bindings
  for (const [bindings, code] of [
    [original.slice(1), 'missing-binding'],
    [[...original, original[0]], 'duplicate-binding'],
    [[...original, freeze({...original[0], check: 'foreign'})], 'unapproved-binding'],
    [[freeze({...original[0], fixtureDigest: sha('changed fixture')}), ...original.slice(1)], 'binding-mismatch']
  ]) {
    const report = await runOfflinePlan(f.plan, freeze({...f.registry, bindings: freeze(bindings)}))
    assert.equal(report.state, 'held')
    assert.ok(issue(report, code))
    assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
  }
})

test('missing actual bindings and a foreign execution runtime fail closed', async () => {
  const other = runtimes.find(([runtime]) => runtime !== versions.node)[0]
  const f = fixture(({runtime, check}) => runtime === other && check === 'inventory'
    ? {run: () => { throw Error('must not execute') }} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'runtime-unavailable'))

  const missing = fixture(({check}) => check === 'entry'
    ? {binding: {run: null, retained: null, resultPin: null}} : {})
  assert.ok(issue(await runOfflinePlan(missing.plan, missing.registry), 'binding-mismatch'))
})

test('actual failures and skips remain distinguishable in each runtime report', async () => {
  const f = fixture(({runtime, check, result}) => {
    if (runtime === '22.20.0' && check === 'host') {
      return {result: freeze({...result, state: 'failed', passed: 0, failed: 1})}
    }
    if (runtime === '22.22.2' && check === 'lifecycle') {
      return {result: freeze({...result, state: 'skipped', executed: false, passed: 0, skipped: 1})}
    }
  })
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.equal(report.runtimes[0].summary.failed, 1)
  assert.equal(report.runtimes[1].summary.skipped, 1)
  assert.ok(report.runtimes.every(group => group.joined.state === 'confirmed'))
})

test('unexecuted pass reports and substituted result pins are rejected', async () => {
  const f = fixture(({runtime, check, result}) =>
    runtime === '22.20.0' && check === 'entry'
      ? {result: freeze({...result, executed: false})} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.ok(issue(report, 'invalid-result'))
  const swapped = fixture(({runtime, check}) =>
    runtime === '22.22.2' && check === 'entry' ? {resultPin: sha('wrong result')} : {})
  assert.ok(issue(await runOfflinePlan(swapped.plan, swapped.registry), 'result-pin'))
})

test('a CLI and provider confirmation must join the same approved request', async () => {
  const f = fixture(({runtime, check, result}) =>
    runtime === '22.20.0' && check === 'cli-provider' ? {result: freeze({
      ...result, joined: freeze({...result.joined,
        provider: freeze({...result.joined.provider, request: sha('different request')})})
    })} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.equal(report.runtimes[0].joined, null)
  assert.ok(issue(report, 'invalid-result'))
})

test('a bound in-process fixture runs once at its actual approved runtime', async () => {
  const current = runtimes.find(([runtime]) => runtime === versions.node)
  assert.ok(current, 'Run on one of the two independently accepted Node versions')
  const f = fixture(({runtime, check, result, f}) => runtime === current[0] && check === 'inventory'
    ? {run: async context => {
      assert.equal(context.runtime, versions.node)
      assert.equal(context.candidate.closureDigest, closurePin)
      assert.equal(context.proofDigest, result.proofDigest)
      f.calls.push(context.check)
      return result
    }} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'confirmed')
  assert.deepEqual(f.calls, ['inventory'])
  const group = report.runtimes.find(row => row.runtime === current[0])
  assert.equal(group.checks[0].origin, 'in-process')
  assert.equal(group.checks[0].executed, true)
})

test('a thrown check reports uncertain execution without retrying its binding', async () => {
  const current = runtimes.find(([runtime]) => runtime === versions.node)
  assert.ok(current, 'Run on one of the two independently accepted Node versions')
  const f = fixture(({runtime, check, f}) => runtime === current[0] && check === 'inventory'
    ? {run: () => { f.calls.push(check); throw Error('synthetic uncertainty') }} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'check-threw'))
  assert.deepEqual(f.calls, ['inventory'])
  const group = report.runtimes.find(row => row.runtime === current[0])
  assert.equal(group.checks[0].executed, null)
})

test('the legacy importer cannot be promoted into the positive plan binding', async () => {
  const f = fixture(undefined, plan => ({
    ...plan, assembly: freeze({...plan.assembly, loader: plan.assembly.historicalLoader})
  }))
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'invalid-plan'))
  assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
})

test('a supported CLI exit and independently confirmed provider are both required', async () => {
  const f = fixture(({runtime, check, result}) =>
    runtime === '22.20.0' && check === 'cli-provider' ? {result: freeze({
      ...result, joined: freeze({...result.joined,
        cli: freeze({...result.joined.cli, state: 'held', exitCode: 2})})
    })} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.equal(report.runtimes[0].joined, null)
  assert.ok(issue(report, 'invalid-result'))
})

test('a stale runtime report cannot follow an independently accepted changed plan', async () => {
  const prior = fixture()
  const original = prior.registry.bindings.find(row => row.runtime === '22.20.0' && row.check === 'inventory')
  const changed = fixture(({runtime, check}) =>
    runtime === '22.20.0' && check === 'inventory' ? {result: original.retained, resultPin: original.resultPin} : {},
  plan => ({
    ...plan, runtimes: freeze(plan.runtimes.map((group, index) => index === 0
      ? freeze({...group, joinRequest: sha('changed planned request')}) : group))
  }))
  assert.notEqual(changed.planDigest, prior.planDigest)
  const report = await runOfflinePlan(changed.plan, changed.registry)
  assert.equal(report.state, 'held')
  assert.ok(report.discrepancies.some(row =>
    row.code === 'invalid-result' && row.runtime === '22.20.0' && row.check === 'inventory'))
})

test('same-plan retained results cannot substitute the underlying independent proof', async () => {
  const f = fixture()
  const proof = freeze({...f.registry.proof, evidenceDigest: sha('new independent evidence')})
  const report = await runOfflinePlan(f.plan, freeze({...f.registry, proof, proofDigest: sha(proof)}))
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'invalid-result'))
  assert.ok(report.runtimes.every(group => group.joined === null))
})

test('the absence of a joined outcome on either runtime keeps the report held', async () => {
  const f = fixture(({runtime, check, result}) =>
    runtime === '22.22.2' && check === 'cli-provider' ? {result: freeze({...result, joined: null})} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.equal(report.runtimes[0].joined.state, 'confirmed')
  assert.equal(report.runtimes[1].joined, null)
  assert.ok(issue(report, 'invalid-result'))
})

test('the distinct Path5 historical refusal cannot substitute the guide importer', async () => {
  const f = fixture(({runtime, check, result}) =>
    runtime === '22.20.0' && check === 'entry' ? {result: freeze({
      ...result, coverage: freeze({...result.coverage, historical: freeze({
        ...result.coverage.historical,
        loaderDigest: 'B7B25F6E6674E3E7B7CEBFDC63FD3C1619B90317FB6DF9289AA79D30EB4AD9E8'
      })})
    })} : {})
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'invalid-result'))
})

test('missing source bytes, joined wiring or proof never reach the aggregate bindings', async () => {
  const f = fixture()
  const {source} = f.registry
  for (const [changes, code] of [
    [{source: freeze({...source, files: freeze(source.files.slice(1))})}, 'static-candidate-mismatch'],
    [{artifacts: freeze({...artifacts, joinedFixture: null})}, 'unmatched-joined-artifacts'],
    [{proof: null}, 'unmatched-proof']
  ]) {
    const report = await runOfflinePlan(f.plan, freeze({...f.registry, ...changes}))
    assert.equal(report.state, 'held')
    assert.ok(issue(report, code))
    assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
  }
})

test('Operator R1 remains held even with the reviewed Access pin and a matching stale proof', async () => {
  const priorOperator = '7FB5F0A171A852B72B797D008AE09BFDC396A03B02282C376CACDDF3C9CA9071'
  const f = fixture(undefined, plan => ({
    ...plan, assembly: freeze({...plan.assembly, operator: priorOperator})
  }))
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'invalid-plan'))
  assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
})

test('the pinned Operator R2 plan requires actual reviewed Access source bytes', async () => {
  const f = fixture()
  for (const supplied of [
    freeze({wiring: artifacts.wiring, joinedFixture: artifacts.joinedFixture, fleet: artifacts.fleet,
      boundary: artifacts.boundary}),
    freeze({...artifacts, access: Buffer.from('export const staleAccess = true\n').toString('base64')})
  ]) {
    const report = await runOfflinePlan(f.plan, freeze({...f.registry, artifacts: supplied}))
    assert.equal(report.state, 'held')
    assert.ok(issue(report, 'unmatched-joined-artifacts'))
    assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
  }
})

test('a proof which omits Access cannot authorize the corrected plan', async () => {
  const f = fixture()
  const withoutAccess = {...f.plan.assembly}
  delete withoutAccess.access
  const proof = freeze({...f.registry.proof, assemblyDigest: sha(withoutAccess)})
  const report = await runOfflinePlan(f.plan, freeze({...f.registry, proof, proofDigest: sha(proof)}))
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'unmatched-proof'))
  assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
})

test('a joined CLI-provider outcome requires exactly five successful cases', async () => {
  for (const passed of [4, 6]) {
    const f = fixture(({runtime, check, result}) =>
      runtime === '22.20.0' && check === 'cli-provider' ? {result: freeze({...result, passed})} : {})
    const report = await runOfflinePlan(f.plan, f.registry)
    assert.equal(report.state, 'held')
    assert.ok(issue(report, 'invalid-result'))
    assert.equal(report.runtimes[0].joined, null)
  }
})

test('the canonical fleet source bytes must match the independent assembly pin', async () => {
  const f = fixture()
  for (const supplied of [null, Buffer.from('export const differentFleetEntry = true\n').toString('base64')]) {
    const report = await runOfflinePlan(f.plan, freeze({
      ...f.registry, artifacts: freeze({...artifacts, fleet: supplied})
    }))
    assert.equal(report.state, 'held')
    assert.ok(issue(report, 'unmatched-joined-artifacts'))
    assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
  }
})

test('a stale three-case summary cannot stand in for five named outcomes', async () => {
  const f = fixture(({runtime, check, result}) => {
    if (runtime !== '22.20.0' || check !== 'cli-provider') return {}
    const {outcomes, ...summary} = result
    const old = freeze(outcomes.slice(0, 3))
    return {result: freeze({...summary, passed: 3, evidenceDigest: sha([result.proofDigest, old])})}
  })
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'invalid-result'))
  assert.equal(report.runtimes[0].joined, null)
})

test('duplicating an outcome in place of a mandatory completion case holds at total five', async () => {
  const f = fixture(({runtime, check, result}) => {
    if (runtime !== '22.20.0' || check !== 'cli-provider') return {}
    const replacement = freeze({...result.outcomes[3], evidence: sha('different duplicate evidence')})
    const outcomes = freeze([...result.outcomes.slice(0, 4), replacement])
    return {result: freeze({...result, outcomes, evidenceDigest: sha([result.proofDigest, outcomes])})}
  })
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'invalid-result'))
  assert.equal(report.runtimes[0].joined, null)
})

test('a skipped joined case or substituted independent receipt digest holds', async () => {
  for (const fault of ['skip', 'receipt']) {
    const f = fixture(({runtime, check, result}) => {
      if (runtime !== '22.22.2' || check !== 'cli-provider') return {}
      const rows = [...result.outcomes]
      if (fault === 'skip') rows[4] = freeze({name: caseNames[4], state: 'skipped'})
      else rows[1] = freeze({...rows[1], evidence: sha('unrelated receipt')})
      const outcomes = freeze(rows)
      return {result: freeze({...result, outcomes, evidenceDigest: sha([result.proofDigest, outcomes])})}
    })
    const report = await runOfflinePlan(f.plan, f.registry)
    assert.equal(report.state, 'held')
    assert.ok(issue(report, 'invalid-result'))
    assert.equal(report.runtimes[1].joined, null)
  }
})

test('a proof for the uncorrected Boundary cannot be promoted into the aggregate', async () => {
  const f = fixture(undefined, plan => ({
    ...plan, assembly: freeze({...plan.assembly,
      boundary: 'BA3F4EC2CF36A8BA0F0EFE4B0EEECA457110AA899614673840EF46B09E7BBA07'})
  }))
  const report = await runOfflinePlan(f.plan, f.registry)
  assert.equal(report.state, 'held')
  assert.ok(issue(report, 'invalid-plan'))
  assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
})

test('Boundary bytes and the retained proof must both bind the reviewed Boundary', async () => {
  const f = fixture()
  const withoutBoundary = {...f.plan.assembly}
  delete withoutBoundary.boundary
  const proof = freeze({...f.registry.proof, assemblyDigest: sha(withoutBoundary)})
  for (const [changes, code] of [
    [{artifacts: freeze({...artifacts, boundary: null})}, 'unmatched-joined-artifacts'],
    [{proof, proofDigest: sha(proof)}, 'unmatched-proof']
  ]) {
    const report = await runOfflinePlan(f.plan, freeze({...f.registry, ...changes}))
    assert.equal(report.state, 'held')
    assert.ok(issue(report, code))
    assert.ok(report.runtimes.every(group => group.summary.notRun === suiteNames.length))
  }
})
