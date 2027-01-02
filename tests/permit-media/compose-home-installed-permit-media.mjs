// Physical media for the original HOME pilot's two fixed journal cells.
// The installed owner must independently qualify the preallocated file, its
// exclusive lifetime custody and the retained rollback observation.
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import path from 'node:path'
import process from 'node:process'
import {isAsyncFunction, isProxy} from 'node:util/types'

const freeze = Object.freeze
const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get
const blockSize = 20480
const fileSize = blockSize * 4
const writeContract = 'home-pilot/write-once-v1'
const sha = value => createHash('sha256').update(value).digest('hex')
const digest = value => sha(JSON.stringify(value))
const slot = digest(['fleet-home-outer-pilot/v1', 'G2-HOME-GO-PILOT-01'])
const intentKey = digest(['fleet-home-journal/v1', slot, 'intent'])
const commitKey = digest(['fleet-home-journal/v1', slot, 'commit'])
const identities = 'dev ino birthtimeNs'
const stages = freeze(['intent-created', 'intent-published', 'commit-created', 'commit-published'])

function check(ok) {
  if (ok !== true) throw Error('held')
}

function own(value, key) {
  check(value !== null && typeof value === 'object' && !isProxy(value) && Object.isFrozen(value))
  const field = Object.getOwnPropertyDescriptor(value, key)
  check(field?.enumerable === true && Object.hasOwn(field, 'value') && !isProxy(field.value))
  return field.value
}

function exact(value, fields) {
  const keys = fields.split(' ')
  for (const key of keys) own(value, key)
  check(Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === keys.length)
  return value
}

function sameIdentity(stat, identity) {
  return identities.split(' ').every(key => stat[key] === identity[key])
}

function components(file) {
  const root = path.win32.parse(file).root
  check(/^[A-Z]:\\$/.test(root) && path.win32.normalize(file) === file)
  let current = root
  const parents = [root]
  for (const part of file.slice(root.length).split('\\')) {
    check(/^[A-Za-z0-9._ -]+$/.test(part) && !part.endsWith('.') && !part.endsWith(' ') &&
      !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(part))
    current = path.win32.join(current, part)
    parents.push(current)
  }
  check(parents.length >= 3)
  return parents
}

function inspectPath(parents, identity, fs) {
  for (const [index, name] of parents.entries()) {
    const stat = fs.lstatSync(name, {bigint: true})
    const leaf = index === parents.length - 1
    check(!stat.isSymbolicLink() && fs.realpathSync.native(name) === name &&
      stat.dev === identity.dev && (leaf ? stat.isFile() && sameIdentity(stat, identity) &&
        stat.nlink === 1n && stat.size === BigInt(fileSize) : stat.isDirectory()))
  }
}

function readFileImage(fd, read) {
  const image = Buffer.alloc(fileSize)
  check(read(fd, image, 0, image.length, 0) === image.length)
  return image
}

function parseImage(image) {
  const records = []
  for (const [index, stage] of stages.entries()) {
    const offset = index * blockSize
    const block = image.subarray(offset, offset + blockSize)
    const length = block.readUInt32BE(0)
    if (length === 0) {
      check(!block.some(byte => byte !== 0))
      continue
    }
    check(records.length === index && length <= blockSize - 4 &&
      !block.subarray(length + 4).some(byte => byte !== 0))
    const payload = block.subarray(4, length + 4)
    const text = payload.toString('utf8')
    check(Buffer.from(text).equals(payload))
    const record = JSON.parse(text)
    check(typeof record?.bytes === 'string' && record.bytes.length <= 16384 &&
      JSON.stringify({stage, bytes: record.bytes}) === text)
    if (index === 0) {
      const intent = JSON.parse(record.bytes)
      check(intent?.slot === slot && typeof intent.value === 'string' &&
        /^[a-f0-9]{64}$/.test(intent.value) && JSON.stringify({slot, value: intent.value}) === record.bytes)
    } else if (index === 1 || index === 3) {
      check(record.bytes === records[index - 1])
    } else {
      const commit = JSON.parse(record.bytes)
      check(commit?.slot === slot && commit.intent === digest(records[0]) &&
        digest(commit.value) === JSON.parse(records[0]).value &&
        JSON.stringify({slot, intent: commit.intent, value: commit.value}) === record.bytes)
    }
    records.push(record.bytes)
  }
  return {records, imagePin: sha(image)}
}

// Input is an independently verified, compartment-local file binding.
// A writer lease covers one original process lifetime, is durably occupied
// before it is returned, and cannot be reissued on replacement. Custody
// excludes other writers and rollback through the synchronous write/barrier.
// inspect() is the independent retained observation of this same file image.
export function openInstalledPermitMedia(binding, nativeFs) {
  if (arguments.length !== 2 || process.platform !== 'win32') return null
  try {
    // Only the installed operator imports the genuine node:fs namespace.
    const {closeSync, fstatSync, fsyncSync, lstatSync, openSync, readSync, realpathSync, writeSync} = nativeFs
    check([closeSync, fstatSync, fsyncSync, lstatSync, openSync, readSync, realpathSync, writeSync,
      realpathSync?.native].every(method => typeof method === 'function' && !isProxy(method)))
    const fs = freeze({lstatSync, realpathSync})
    exact(binding, 'file identity namespace signal custody mode')
    const {file, identity, namespace, signal, custody, mode} = binding
    exact(identity, identities)
    exact(namespace, identities)
    exact(custody, 'current inspect')
    check(typeof custody.current === 'function' && typeof custody.inspect === 'function' &&
      typeof file === 'string' && ['writer', 'observer'].includes(mode) &&
      [identity, namespace].every(record => identities.split(' ').every(key =>
        typeof record[key] === 'bigint' && record[key] > 0n)) && identity.dev === namespace.dev)
    const parents = components(file)
    let held = false, busy = false, last = 0, limit = Number.MAX_SAFE_INTEGER
    let retainedPin, retainedPhase, retainedFence

    const reservation = file + '.occupied'
    const reservationBytes = Buffer.from(JSON.stringify({
      slot, file: identities.split(' ').map(key => identity[key].toString()),
      namespace: identities.split(' ').map(key => namespace[key].toString())
    }), 'utf8')

    function sameNamespace() {
      inspectPath(parents, identity, fs)
      check(sameIdentity(lstatSync(parents.at(-2), {bigint: true}), namespace))
    }

    function readReservation() {
      sameNamespace()
      let before
      try {
        before = lstatSync(reservation, {bigint: true})
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error
        sameNamespace()
        return null
      }
      check(before.isFile() && !before.isSymbolicLink() && before.dev === namespace.dev &&
        before.ino > 0n && before.birthtimeNs > 0n && before.nlink === 1n &&
        before.size === BigInt(reservationBytes.length) && realpathSync.native(reservation) === reservation)
      const fd = openSync(reservation, 'r')
      try {
        const bytes = Buffer.alloc(reservationBytes.length)
        check(sameIdentity(fstatSync(fd, {bigint: true}), before) &&
          readSync(fd, bytes, 0, bytes.length, 0) === bytes.length && bytes.equals(reservationBytes))
        const after = lstatSync(reservation, {bigint: true})
        check(sameIdentity(after, before) && after.nlink === 1n && after.size === before.size &&
          sameIdentity(fstatSync(fd, {bigint: true}), before))
        sameNamespace()
        return digest([identities.split(' ').map(key => before[key].toString()), sha(bytes)])
      } finally {
        closeSync(fd)
      }
    }

    function reserve(key, bytes, authorize) {
      sameNamespace()
      passive()
      // The create-if-absent syscall excludes other processes. Never unlink
      // or repair this entry, even if creation, fsync or readback is uncertain.
      check(authorize(key, bytes, null) === true)
      passive()
      const fd = openSync(reservation, 'wx', 0o600)
      let created
      try {
        created = fstatSync(fd, {bigint: true})
        check(created.isFile() && created.dev === namespace.dev && created.ino > 0n &&
          created.birthtimeNs > 0n && created.nlink === 1n && created.size === 0n &&
          realpathSync.native(reservation) === reservation &&
          sameIdentity(lstatSync(reservation, {bigint: true}), created))
        check(writeSync(fd, reservationBytes, 0, reservationBytes.length, 0) === reservationBytes.length)
        fsyncSync(fd)
      } finally {
        closeSync(fd)
      }
      const pin = readReservation()
      check(pin === digest([identities.split(' ').map(key => created[key].toString()), sha(reservationBytes)]))
      return pin
    }

    function freshImage() {
      sameNamespace()
      const fd = openSync(file, 'r')
      try {
        const stat = fstatSync(fd, {bigint: true})
        check(stat.isFile() && stat.nlink === 1n && stat.size === BigInt(fileSize) && sameIdentity(stat, identity))
        const image = readFileImage(fd, readSync)
        sameNamespace()
        check(sameIdentity(fstatSync(fd, {bigint: true}), identity))
        return image
      } finally {
        closeSync(fd)
      }
    }


    function passive() {
      check(!held && !Reflect.apply(aborted, signal, []))
    }

    function live(image, phase, fencePin) {
      passive()
      check(custody.current() === binding)
      // An observed fence is insufficient until the independent custody
      // reader attests its durable namespace publication and retained identity.
      const seen = exact(custody.inspect(), 'binding identity namespace signal phase imagePin fencePin now expires')
      check(seen.binding === binding && seen.identity === identity && seen.namespace === namespace && seen.signal === signal &&
        seen.imagePin === image && seen.phase === phase && seen.fencePin === fencePin &&
        Number.isSafeInteger(seen.now) && Number.isSafeInteger(seen.expires) &&
        seen.now > 0 && seen.now >= last && seen.now < Math.min(limit, seen.expires))
      last = seen.now
      limit = Math.min(limit, seen.expires)
      passive()
    }

    function fileOperation(write, operation) {
      if (held || busy) { held = true; return null }
      busy = true
      try {
        passive()
        check(custody.current() === binding)
        sameNamespace()
        const fd = openSync(file, write ? 'r+' : 'r')
        try {
          const stat = fstatSync(fd, {bigint: true})
          check(stat.isFile() && stat.nlink === 1n && stat.size === BigInt(fileSize) && sameIdentity(stat, identity))
          sameNamespace()
          const state = parseImage(readFileImage(fd, readSync))
          const fencePin = readReservation()
          check(retainedPin === undefined || (retainedPin === state.imagePin &&
            retainedPhase === state.records.length && retainedFence === fencePin))
          live(state.imagePin, state.records.length, fencePin)
          return operation(fd, state, fencePin)
        } finally {
          closeSync(fd)
        }
      } catch {
        held = true
        return null
      } finally {
        busy = false
      }
    }

    const admitted = fileOperation(false, (_fd, state, fencePin) => {
      if (mode === 'writer') check(state.records.length === 0 && fencePin === null)
      else check(state.records.length === 0 || fencePin !== null)
      retainedPin = state.imagePin
      retainedPhase = state.records.length
      retainedFence = fencePin
      return true
    })
    if (admitted !== true) return null

    function read(key) {
      if (arguments.length !== 1 || (key !== intentKey && key !== commitKey)) return null
      return fileOperation(false, (_fd, state) => {
        const {records} = state
        const index = key === intentKey ? 1 : 3
        if (records[index] === undefined && (records.length !== 0 || mode === 'observer')) return null
        const bytes = records[index] ?? null
        return freeze({key, state: bytes === null ? 'absent' : 'present', bytes,
          authenticated: true, durable: true})
      })
    }

    function mutate(key, bytes, authorize, flush) {
      if (mode !== 'writer' || held) return false
      return fileOperation(true, (fd, state, fencePin) => {
        const isIntent = key === intentKey
        const index = (isIntent ? 0 : 2) + (flush ? 1 : 0)
        check((isIntent || key === commitKey) && state.records.length === index &&
          typeof bytes === 'string' && bytes.length <= 16384 && typeof authorize === 'function' &&
          !isProxy(authorize) && !isAsyncFunction(authorize))
        const observedIntent = state.records[0] ?? null
        const payload = Buffer.from(JSON.stringify({stage: stages[index], bytes}), 'utf8')
        check(payload.length <= blockSize - 4)
        const block = Buffer.alloc(blockSize)
        block.writeUInt32BE(payload.length, 0)
        payload.copy(block, 4)
        const image = readFileImage(fd, readSync)
        check(sha(image) === state.imagePin)
        block.copy(image, index * blockSize)
        const expected = parseImage(image)
        if (index === 0) {
          check(fencePin === null && readReservation() === null)
          live(state.imagePin, index, null)
          retainedFence = reserve(key, bytes, authorize)
          // Reconcile under the won exclusion. Only a durably attested fence
          // over the unchanged original image lets the initial write proceed.
          check(readReservation() === retainedFence && sha(freshImage()) === state.imagePin)
          live(state.imagePin, index, retainedFence)
        } else {
          check(fencePin !== null && fencePin === retainedFence)
          live(state.imagePin, index, retainedFence)
          check(authorize(key, bytes, observedIntent) === true)
        }
        passive()
        // The retained physical lease, including its exclusion against
        // replacement, must cover this exact descriptor through the barrier.
        check(writeSync(fd, block, 0, block.length, index * blockSize) === block.length)
        fsyncSync(fd)
        check(freshImage().equals(image) && readReservation() === retainedFence)
        live(expected.imagePin, expected.records.length, retainedFence)
        retainedPin = expected.imagePin
        retainedPhase = expected.records.length
        return true
      }) === true
    }

    function create(key, bytes, authorize) {
      return arguments.length === 3 && mutate(key, bytes, authorize, false)
    }

    function flush(key, bytes, authorize) {
      return arguments.length === 3 && mutate(key, bytes, authorize, true)
    }

    for (const method of [create, flush]) {
      Object.defineProperty(method, 'permitWriteContract', {value: writeContract})
    }
    return freeze({read, create, flush})
  } catch {
    return null
  }
}
