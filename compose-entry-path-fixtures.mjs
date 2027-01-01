// Approved source pins and synthetic ports for the R4-inventory/R7 Entry suite.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {lstatSync, readFileSync} from 'node:fs'

const freeze = Object.freeze
const variant = 'compose-windows-host/v2'
const entryName = 'compose-entry.mjs'
const inventoryName = 'compose-inventory.mjs'
const reviewedClosure = '85512b4cafae472c604b386b41e6547fc7da3d07c955114a53e1942e95549809'
const previousClosure = '03cb90dc998815d5cd5126157fa1494f005a8e02a69bd9fc117a36b24ed3c7be'
const canonicalPromptDigest = 'E33B9F0998879B6E5ED0C512DF37150DA1C0030C73FC73E25C189EF92BDBEEFE'
export const reviewedR5Bootstrap = 'D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12'
const staleGuideDigest = 'e052c89f6f65c542e32e2bcb88cda4583ec567652476851e87cd8a419430fa01'
export const profileName = 'compose/home.json'

export const inventoryPins = freeze({
  variant,
  profileDigest: '7AF56A48F4B0348D7C19FFB1E6C14B962700B779FD36899D345FA4B961229EA2',
  runtimes: freeze({
    '22.20.0': 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
    '22.22.2': 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
  }),
  files: freeze({
    'claim-ledger.mjs': '7C923CC21536EC8E875ABF65665AB5D85506A035D53D16A320474A210DA38FDE',
    'compose-attached-guard.mjs': 'BA3EB3483E8C9A2927F0CCFBC33AC744358C02F7D265C0AB1D693C3005A10717',
    'compose-backend.mjs': 'EC6B5BA20AE1F07DC4396840C32A1A1302B8C45775A3995B2DF9DE844CEE2626',
    'compose-composition.mjs': '86C9B09891CA3B695503C5D7FD43A7D7B85975B7A27A529A2214F3BA6C53DFD0',
    'compose-custody.mjs': '93B1FBC27FD8049849DFF8E37D06596A31DAD748FC95966AE491E1B95C1E706C',
    'compose-entry.mjs': 'E90584413FD8FCDCD0E97196C00369097C9311EC19E969C2100038FF004D5B7A',
    'compose-handoff.mjs': '73263CA3A0918D7F3B999C79E6C74A40A94449053039D631D3E9B4F6F75BC100',
    'compose-host.mjs': '1AE7C0AA6820CA74025F8DF691295F9098A4975AECD7395E5412289A098765CE',
    'compose-identity.mjs': '561F9D907D86BEFF17942C768813B95BB3F031661BFFFB5BAFF385C627F168C3',
    'compose-isolation.mjs': '90B314A4A5A5F937DB76617C95CA667F8EAE6B7DB9F545069A441450C1CF26B3',
    'compose-lifecycle.mjs': '7DCCE2B85B5537A5373F322F649D612088C98B1C306A52839B5F16A1858FC380',
    'storage.mjs': '118F92A68775289A32D3ED55AA96DED1953D858EADE6F62E2FD9A9A9AEA2F50E'
  })
})
export const releasePins = freeze({
  ...inventoryPins.files,
  [inventoryName]: '2F58D1495487EC52833D7D76C676A81742A5BA44D56020F0F99C8F2EFC50F43C',
  [profileName]: inventoryPins.profileDigest,
  'BOOTSTRAP.md': 'A7187FC0F47043E50CA617AB3E8E80FE1F230D215D61221D2295757A738D714A'
})

const sha = bytes => createHash('sha256').update(bytes).digest('hex')
const json = value => Buffer.from(JSON.stringify(value) + '\n')
const pin = value => sha(json(value))
const profile = 'opencode-go'
const commonView = freeze({
  variant, profile, platform: 'win32', arch: 'x64', target: 'linux/amd64',
  network: 'none', delivery: 'compose-stdio/v1', inference: 'host-mediated', acp: 'stdio',
  authenticated: true, signed: true, approved: true, exclusive: true, immutable: true,
  continuous: true, included: true, legacyFenced: true, fallback: false, service: false, directNetwork: false
})

// The trusted bootstrap's existing synthetic seam uses an independently pinned
// closure and read-only observations. The callback only retains inert bytes.
export function createImportFixture(composePreview, sources, runtime, {
  observedProfile = profile, legacyTicket = false, staleGuideApproval = false, staleClosure = false,
  signal = new AbortController().signal, now = () => 50, capture
} = {}) {
  assert.ok(Object.hasOwn(inventoryPins.runtimes, runtime))
  const names = Object.keys(releasePins).sort()
  assert.deepEqual([...sources.keys()].sort(), names)
  const files = names.map(name => {
    const bytes = sources.get(name)
    assert.equal(sha(bytes).toUpperCase(), releasePins[name], name)
    return [name, bytes]
  })
  const version = '0.12.0'
  const commit = sha('synthetic R4 inventory revision').slice(0, 40)
  const preview = composePreview(version, commit, files)
  assert.equal(preview.state, 'preview')
  const {name, bytes: archive, index: manifest, tree, identity} = preview
  const source = freeze({name, archive, manifest, files})
  const profilePin = releasePins[profileName].toLowerCase()
  const checks = sha('synthetic reviewed checks')
  const publication = sha('synthetic publication record')
  const review = {
    backend: 'compose', profile, profilePin, version, commit, tree, entry: entryName,
    archive: preview.archive, manifest: preview.manifest, identity, checks, publication
  }
  const policy = freeze({
    backend: 'compose', profile, profilePin, host: 'win32', site: 'home', provider: 'opencode',
    worker: 'linux', network: 'none', includedOnly: true, fallback: false, main: commit,
    latest: version, minimum: version, approval: pin(review), projection: pin([entryName, ...names]),
    issued: 20, expires: 90, signal
  })
  const ids = freeze(Object.fromEntries(names.map(member => [member, sha('synthetic member identity ' + member)])))
  const actualClosure = pin([variant, entryName, ...[entryName, inventoryName, 'compose-host.mjs']
    .map(member => releasePins[member].toLowerCase())])
  assert.equal(actualClosure, reviewedClosure)
  const closure = staleClosure ? previousClosure : actualClosure
  const deploymentPins = legacyTicket ? {} : {
    inventoryPin: releasePins[inventoryName].toLowerCase(),
    bootstrapPin: staleGuideApproval ? staleGuideDigest : releasePins['BOOTSTRAP.md'].toLowerCase()
  }
  const scope = {
    version, commit, identity, profilePin, checks, publication, ...deploymentPins, closure,
    host: sha('synthetic protected host'), generation: 7, runtime, binary: inventoryPins.runtimes[runtime],
    ids, issued: 30, expires: 80
  }
  const deploymentVersion = legacyTicket ? 'deployment/v1' : 'deployment/v2'
  const pinFields = legacyTicket ? [] : [scope.inventoryPin, scope.bootstrapPin]
  const provenance = pin([
    deploymentVersion, version, commit, identity, checks, publication, profilePin, ...pinFields,
    closure, scope.host, scope.generation, runtime, scope.binary, scope.issued, scope.expires,
    names.map(member => [member, ids[member]])
  ])
  const ticket = freeze({...scope, provenance})
  const objects = freeze(Object.fromEntries(files.map(([member, body]) =>
    [member, freeze({id: ids[member], bytes: body})])))
  const captures = []
  const simulate = capture ?? (image => {
    captures.push(image)
    return true
  })
  const view = freeze({
    ...commonView, profile: observedProfile, ticket, signal, host: scope.host,
    generation: scope.generation, runtime, binary: scope.binary, provenance, ...deploymentPins, objects, simulate
  })
  const selector = freeze({
    signal, inspect: () => policy, review: () => json(review), compose: () => source, now,
    approved: (candidate, record) => candidate === policy && record.identity === identity,
    current: (candidate, record, observed) => candidate === policy && record.identity === identity && observed === source
  })
  return {port: freeze({selector, ticket, observe: () => view, simulate}), captures, ticket}
}

export function pinnedMember(name, expected) {
  const url = new URL(name, import.meta.url)
  const status = lstatSync(url, {throwIfNoEntry: false})
  assert.ok(status?.isFile() && status.nlink === 1, 'Missing or nonregular member ' + name)
  const bytes = readFileSync(url)
  assert.equal(sha(bytes).toUpperCase(), expected, 'Digest of ' + name)
  return bytes
}

function closureMembers() {
  const members = new Map(Object.entries(releasePins).map(([name, hash]) => [name, pinnedMember(name, hash)]))
  assert.equal(Object.keys(inventoryPins.files).length, 12)
  const guide = members.get('BOOTSTRAP.md').toString('utf8')
  const prompts = [...guide.matchAll(/^## One request for either machine\r?\n\r?\n(> [^\r\n]+)\r?$/gm)]
  assert.equal(prompts.length, 1)
  assert.equal(sha(prompts[0][1]).toUpperCase(), canonicalPromptDigest)
  return members
}

export async function makeBootstrapFixture(reviewedDigest, runtime, options) {
  const members = closureMembers()
  pinnedMember('bootstrap-profile.mjs', '581D0FEFE1903D00D3C9DA42F24E1BAA1586D8888071C3D27CB999B3BD4E8C75')
  pinnedMember('bootstrap-import.mjs', reviewedDigest)
  const [{composePreview}, {simulateImport}] = await Promise.all([
    import('./bootstrap-profile.mjs'), import('./bootstrap-import.mjs')
  ])
  return {members, composePreview, simulateImport, ...createImportFixture(composePreview, members, runtime, options)}
}

export async function loadReviewedPath(reviewedDigest, runtime) {
  assert.equal(reviewedDigest, reviewedR5Bootstrap)
  const bootstrap = await makeBootstrapFixture(reviewedDigest, runtime)
  assert.deepEqual(bootstrap.simulateImport(bootstrap.port), {state: 'simulated', executable: false})
  assert.equal(bootstrap.captures.length, 1)
  const [image] = bootstrap.captures
  const codeMembers = [...Object.keys(inventoryPins.files), inventoryName].sort()
  const signal = bootstrap.port.selector.signal
  const identity = bootstrap.ticket.identity

  function checkImage(candidate, candidateSignal, candidateIdentity) {
    assert.ok(Object.isFrozen(candidate) && Object.isFrozen(candidate.modules))
    assert.equal(candidate.entry, entryName)
    assert.strictEqual(candidate.signal, candidateSignal)
    assert.equal(candidate.identity, candidateIdentity)
    assert.equal(candidateSignal.aborted, false)
    assert.deepEqual(Object.keys(candidate.modules).sort(), codeMembers)

    for (const [member, hash] of Object.entries(releasePins)) {
      const bytes = pinnedMember(member, hash)
      assert.ok(bytes.equals(bootstrap.members.get(member)), member)
      if (member.endsWith('.mjs')) assert.equal(candidate.modules[member], bytes.toString('utf8'), member)
    }
  }

  checkImage(image, signal, identity)
  for (const [member, hash] of Object.entries({
    'compose-fixtures.mjs': 'DB621DF37FB85A7CE6DA70E6141F5C155FD7486A666EB6942EAC20C3F8F2106E',
    'compose-path-fixtures.mjs': '3747F70A41DA9E29430E3993DA66154D0CA1CF6E26976F5597268FC5AAE7E50C',
    'compose-mediation-fixtures.mjs': '224564ADB4C8D8C2C56E5A2F77EBD7C02C172416F29A403CF327F0F63C78B3F7',
    'compose-mediation.mjs': '3047534AAE7CE1ED9DBFCEF024D1FBF5EE57216F2BF0EDC59262D55430092202',
    'compose-start-evidence.mjs': '2E4D4B0130E7A9F933B87D1D29FBCC4FC7035C7C6558B856E115376AD437A877',
    'compose-transport.mjs': '1384A1C763967D3666B778284C3242250595658099C9ECC92CA2752D99F1EC8C'
  })) pinnedMember(member, hash)

  const [
    {inventory}, {createPathFixture}, packageFixture, {planBackend}, {createSpaceGuard}, {workerSpec},
    {createStartEvidence}, {createComposeLifecycle}, {createComposeTransport},
    {createComposeMediationFixture}, {createComposeMediation}
  ] = await Promise.all([
    import('./compose-inventory.mjs'), import('./compose-path-fixtures.mjs'), import('./compose-fixtures.mjs'),
    import('./compose-backend.mjs'), import('./storage.mjs'), import('./compose-isolation.mjs'),
    import('./compose-start-evidence.mjs'), import('./compose-lifecycle.mjs'), import('./compose-transport.mjs'),
    import('./compose-mediation-fixtures.mjs'), import('./compose-mediation.mjs')
  ])
  assert.deepEqual(inventory, inventoryPins)

  // Command supplies its own verified image, original signal and load gate.
  // Entry, in turn, loads and constructs Host on its normal entry path.
  async function loadEntry(candidate, candidateSignal, candidateIdentity) {
    checkImage(candidate, candidateSignal, candidateIdentity)
    const {openComposeEntry} = await import('./compose-entry.mjs')
    assert.equal(candidateSignal.aborted, false)
    return openComposeEntry
  }

  return {
    ...packageFixture, inventory, createPathFixture, planBackend, createSpaceGuard, workerSpec,
    createStartEvidence, createComposeLifecycle, createComposeTransport, createComposeMediationFixture,
    createComposeMediation, runtime, image, signal, identity, loadEntry,
    composePreview: bootstrap.composePreview, members: bootstrap.members,
    profile: JSON.parse(bootstrap.members.get(profileName).toString('utf8'))
  }
}

export function createEntryPathFixture(api, {observedProfile = profile, substituteReservation = false, ...options} = {}) {
  const {inventory, runtime} = api
  assert.deepEqual(inventory, inventoryPins)
  let path, entryBinding
  let entryOpens = 0

  // Path3 exposes only the original protected ports through its constructor
  // seam. Route them to Entry, never to a replacement Host constructor.
  function openFromOriginalPorts(provider, policy, registration) {
    const {openComposeEntry, guard} = entryBinding
    entryOpens++
    const source = freeze({
      provider, policy, registration, signal: policy.signal,
      inspect: () => {
        const observed = path.ctl.now
        const now = guard ? guard(observed) : observed
        return freeze({
          ...commonView, profile: observedProfile, profileDigest: inventory.profileDigest,
          identity: policy.identity, provider, policy, registration, generation: policy.identity.generation,
          files: inventory.files, runtime, binary: inventory.runtimes[runtime], now, issued: 30, expires: 70
        })
      }
    })
    return openComposeEntry(source)
  }

  const mediation = api.createComposeMediationFixture(api, {
    createPassThroughPathFixture: api.createPathFixture, substituteReservation
  })
  const boundApi = freeze({...mediation.api, createComposeHost: openFromOriginalPorts})
  path = boundApi.createPathFixture(boundApi, {...options, guarded: true})

  function open({openComposeEntry = api.openComposeEntry, guard} = {}) {
    assert.equal(typeof openComposeEntry, 'function')
    assert.equal(entryBinding, undefined)
    entryBinding = {openComposeEntry, guard}
    try {
      return path.openHost()
    } finally {
      entryBinding = undefined
    }
  }

  return {
    ctl: path.ctl, db: path.db, policy: path.policy, attempts: path.attempts,
    guardEvidence: path.guardEvidence, open,
    mediationAttempts: mediation.attempts, entryOpens: () => entryOpens
  }
}
