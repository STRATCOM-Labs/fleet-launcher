// Focused checks of the pinned Windows media using disposable, synthetic data.
import * as fs from 'node:fs'
import path from 'node:path'
import process from 'node:process'
import {createHash} from 'node:crypto'

const freeze = Object.freeze
const sha = data => createHash('sha256').update(data).digest('hex')
const digest = value => sha(JSON.stringify(value))
const sourceHash = '97caab4584394c6e772b7676cf6d2d81b6e39edd12102cecbb352aec5720df2f'
const slot = digest(['fleet-home-outer-pilot/v1', 'G2-HOME-GO-PILOT-01'])
const intentKey = digest(['fleet-home-journal/v1', slot, 'intent'])
const commitKey = digest(['fleet-home-journal/v1', slot, 'commit'])
const value = freeze({example: 'isolated and inert'})
const intent = JSON.stringify({slot, value: digest(value)})
const commit = JSON.stringify({slot, intent: digest(intent), value})
const stages = ['intent-created', 'intent-published', 'commit-created', 'commit-published']
const payloads = [intent, intent, commit, commit]
const blockSize = 20480
const images = [Buffer.alloc(4 * blockSize)]
for (const [index, stage] of stages.entries()) {
  const next = Buffer.from(images[index])
  const payload = Buffer.from(JSON.stringify({stage, bytes: payloads[index]}))
  next.writeUInt32BE(payload.length, index * blockSize)
  payload.copy(next, index * blockSize + 4)
  images.push(next)
}
const imagePins = images.map(sha)
const fields = ['dev', 'ino', 'birthtimeNs']
const identity = stat => freeze(Object.fromEntries(fields.map(key => [key, stat[key]])))
const identityStrings = stat => fields.map(key => stat[key].toString())

function check(condition, label) {
  if (condition !== true) throw Error(label)
}

function diagnostic(error) {
  if (/^[A-Z][A-Z_0-9]{1,39}$/.test(error?.code ?? '')) return error.code
  if (/^[a-z0-9 -]{1,90}$/.test(error?.message ?? '')) return error.message
  return 'unexpected failure'
}

function verifyDirectory(directory) {
  const root = path.win32.parse(directory).root
  check(/^[A-Z]:\\$/.test(root) && path.win32.normalize(directory) === directory,
    'runner scratch path')
  const components = [root]
  for (const part of directory.slice(root.length).split('\\')) {
    check(/^[A-Za-z0-9._ -]+$/.test(part) && !/[. ]$/.test(part), 'runner scratch component')
    components.push(path.win32.join(components.at(-1), part))
  }
  for (const component of components) {
    const stat = fs.lstatSync(component)
    check(stat.isDirectory() && !stat.isSymbolicLink() &&
      fs.realpathSync.native(component) === component, 'runner scratch directory identity')
  }
}

function fixture(scratch, name) {
  const file = path.join(scratch, name + '.bin')
  const marker = file + '.occupied'
  fs.writeFileSync(file, images[0], {flag: 'wx', mode: 0o600})
  const originalIdentity = identity(fs.lstatSync(file, {bigint: true}))
  const namespace = identity(fs.lstatSync(scratch, {bigint: true}))
  const signal = new AbortController().signal
  const markerBytes = Buffer.from(JSON.stringify({
    slot, file: identityStrings(originalIdentity), namespace: identityStrings(namespace)
  }))
  let time = 0

  function binding(mode, denyFence = false) {
    let bound
    const custody = freeze({
      current() { return bound },
      inspect() {
        const image = fs.readFileSync(file)
        const phase = images.findIndex(expected => expected.equals(image))
        check(phase >= 0, 'unexpected synthetic image')
        let fencePin = null
        if (fs.existsSync(marker)) {
          const fd = fs.openSync(marker, 'r')
          try {
            const stat = fs.fstatSync(fd, {bigint: true})
            const seen = fs.readFileSync(fd)
            check(seen.equals(markerBytes), 'unexpected synthetic marker')
            fencePin = digest([identityStrings(stat), sha(seen)])
          } finally {
            fs.closeSync(fd)
          }
        }
        if (denyFence && fencePin !== null) return null
        return freeze({binding: bound, identity: originalIdentity, namespace, signal,
          phase, imagePin: imagePins[phase], fencePin, now: ++time, expires: 10000})
      }
    })
    bound = freeze({file, identity: originalIdentity, namespace, signal, custody, mode})
    return bound
  }
  return {file, marker, binding}
}

let failures = 0
function run(label, action) {
  try {
    action()
    console.log('Passed: ' + label)
  } catch (error) {
    failures++
    console.error('Failed: ' + label + ' (' + diagnostic(error) + ')')
  }
}

try {
  check(process.platform === 'win32' && process.arch === 'x64' &&
    process.versions.node === '22.22.2', 'pinned windows runtime')
  const scratchParent = process.argv[2]
  check(process.argv.length === 3 && typeof process.env.RUNNER_TEMP === 'string' &&
    path.win32.dirname(scratchParent) === path.win32.normalize(process.env.RUNNER_TEMP) &&
    /^fleet-permit-media-[0-9]+$/.test(path.win32.basename(scratchParent)), 'dedicated runner scratch')
  verifyDirectory(scratchParent)
  const source = new URL('./compose-home-installed-permit-media.mjs', import.meta.url)
  const original = fs.readFileSync(source)
  check(sha(original) === sourceHash, 'reviewed media source hash')
  const {openInstalledPermitMedia: open} = await import(
    'data:text/javascript;base64,' + original.toString('base64')
  )
  const scratch = fs.mkdtempSync(path.join(scratchParent, 'checks-'))
  verifyDirectory(scratch)

  run('guard refusal before marker', () => {
    const test = fixture(scratch, 'refused')
    const writer = open(test.binding('writer'), fs)
    check(writer !== null, 'initial plain scratch writer admission')
    let calls = 0
    let originalArguments = false
    check(writer.create(intentKey, intent, (key, bytes, prior) => {
      calls++
      originalArguments = key === intentKey && bytes === intent && prior === null
      return false
    }) === false, 'guard did not refuse')
    check(calls === 1 && originalArguments, 'initial guard arguments or count')
    check(!fs.existsSync(test.marker) && fs.readFileSync(test.file).equals(images[0]),
      'refusal left a marker or image change')
  })

  run('contended exclusive writer and reopened observer', () => {
    const test = fixture(scratch, 'contended')
    const first = open(test.binding('writer'), fs)
    const second = open(test.binding('writer'), fs)
    check(first !== null && second !== null, 'two contenders did not see original empty state')
    let loserCalls = 0
    let winnerCalls = 0
    let won = false
    const lost = first.create(intentKey, intent, () => {
      loserCalls++
      // Let the second writer win the exclusive create while both have seen absence.
      won = second.create(intentKey, intent, (key, bytes, prior) => {
        winnerCalls++
        return key === intentKey && bytes === intent && prior === null
      })
      return won
    })
    check(won && lost === false && loserCalls === 1 && winnerCalls === 1,
      'exclusive write or callback count')
    check(fs.existsSync(test.marker) && fs.readFileSync(test.file).equals(images[1]),
      'loser modified winning image')
    const authorize = (expectedKey, expected) => (key, bytes, prior) =>
      key === expectedKey && bytes === expected && prior === intent
    check(second.flush(intentKey, intent, authorize(intentKey, intent)), 'intent flush')
    check(second.create(commitKey, commit, authorize(commitKey, commit)), 'commit create')
    check(second.flush(commitKey, commit, authorize(commitKey, commit)), 'commit flush')
    const observer = open(test.binding('observer'), fs)
    check(observer !== null, 'fresh observer admission')
    for (const [key, bytes] of [[intentKey, intent], [commitKey, commit]]) {
      const record = observer.read(key)
      check(Object.isFrozen(record) && record?.key === key && record.state === 'present' &&
        record.bytes === bytes && record.authenticated === true && record.durable === true,
      'observer exact published bytes')
    }
    check(open(test.binding('writer'), fs) === null, 'reopened writer replay refusal')
    check(fs.readFileSync(test.file).equals(images[4]), 'final image mismatch')
  })

  run('interrupted publication holds on reopening', () => {
    const test = fixture(scratch, 'interrupted')
    const writer = open(test.binding('writer', true), fs)
    check(writer !== null, 'initial writer admission')
    let calls = 0
    check(writer.create(intentKey, intent, () => { calls++; return true }) === false,
      'missing witness did not hold')
    check(calls === 1 && fs.existsSync(test.marker) && fs.readFileSync(test.file).equals(images[0]),
      'expected only occupied fence before journal write')
    const observer = open(test.binding('observer'), fs)
    check(observer !== null && observer.read(intentKey) === null && observer.read(commitKey) === null,
      'incomplete publication was exposed')
    check(open(test.binding('writer'), fs) === null, 'interrupted fence allowed replay')
  })

  check(sha(fs.readFileSync(source)) === sourceHash, 'reviewed media source changed')
  if (failures !== 0) process.exitCode = 1
} catch (error) {
  console.error('Windows permit media checks held (' + diagnostic(error) + ')')
  process.exitCode = 1
}
