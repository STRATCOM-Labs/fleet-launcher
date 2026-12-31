// Trusted parent only. No configuration is loaded from an issue or from a child.
import { createHash } from 'node:crypto'
import { isProxy } from 'node:util/types'
import { spawn } from 'node:child_process'
import { readFileSync, lstatSync, realpathSync } from 'node:fs'
import { win32 } from 'node:path'
import { createAuthority } from './authority.mjs'

const freeze = Object.freeze
const held = freeze({ state: 'held' })
const json = JSON.stringify
const hash = x => createHash('sha256').update(json(x)).digest('hex')
const same = (a, b) => json(a) === json(b)
const pin = (s, n = 64) => typeof s === 'string' && s.length === n &&
  /^[0-9a-f]+$/.test(s) && !/^0+$/.test(s)
const nodeId = x => typeof x === 'string' && /^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(x)
const pos = x => Number.isSafeInteger(x) && x > 0
const label = x => typeof x === 'string' && /^[a-z][a-z0-9-]{0,30}$/.test(x) &&
  !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(x)

function check(ok) {
  if (ok !== true) throw Error('held')
}

function field(o, k) {
  const d = Object.getOwnPropertyDescriptor(o, k)
  check(d?.enumerable && Object.hasOwn(d, 'value'))
  return d.value
}

// Snapshot untrusted data before the first await. No getters or coercion.
function copy(x, depth = 0) {
  check(depth < 16)
  if (x === null || typeof x === 'boolean' || typeof x === 'string' ||
      (Number.isSafeInteger(x) && !Object.is(x, -0))) return x
  check(typeof x === 'object' && !isProxy(x))
  const keys = Reflect.ownKeys(x)
  if (Array.isArray(x)) {
    check(Object.getPrototypeOf(x) === Array.prototype && keys.length === x.length + 1)
    return freeze(Array.from({ length: x.length }, (_, i) => copy(field(x, i), depth + 1)))
  }
  check(Object.getPrototypeOf(x) === Object.prototype)
  return freeze(Object.fromEntries(keys.map(k => {
    check(typeof k === 'string')
    return [k, copy(field(x, k), depth + 1)]
  })))
}

function shape(x, keys) {
  check(x !== null && typeof x === 'object' && !Array.isArray(x) &&
    Object.keys(x).join(' ') === keys)
  return x
}

const readRef = 'query LedgerRef($id:ID!){node(id:$id){... on Ref{id prefix repository{id isPrivate} target{oid}}}}'
const readFile = 'query LedgerFile($id:ID!,$expression:String!){node(id:$id){... on Repository{id isPrivate object(expression:$expression){... on Blob{isBinary isTruncated text}}}}}'
const writeCommit = 'mutation LedgerCommit($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){commit{oid} ref{id}}}'


// Only the existing operator may qualify the client binary, its protected
// ancestors and credential manager. No shell, stored token or inherited env.
function nativeClient(spec) {
  const { executable, sha256 } = shape(copy(spec), 'executable sha256')
  check(typeof executable === 'string' && pin(sha256) &&
    /^[A-Z]:\\(?:[A-Za-z0-9._ -]+\\)*gh\.exe$/.test(executable) &&
    win32.normalize(executable) === executable)
  return async (query, variables) => {
    check(process.platform === 'win32' && realpathSync.native(executable) === executable)
    let path = executable
    while (path !== win32.dirname(path)) {
      const file = lstatSync(path)
      check(!file.isSymbolicLink() && (path === executable
        ? file.isFile() && file.nlink === 1 && file.size <= 268435456 : file.isDirectory()))
      path = win32.dirname(path)
    }
    check(createHash('sha256').update(readFileSync(executable)).digest('hex') === sha256)
    const input = json({ query, variables })
    return new Promise((resolve, reject) => {
      const child = spawn(executable,
        ['api', 'graphql', '--hostname', 'github.com', '--input', '-'], {
          stdio: ['pipe', 'pipe', 'ignore'], shell: false, windowsHide: true,
          cwd: win32.dirname(executable), env: { SystemRoot: 'C:\\Windows',
            GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1', GH_NO_EXTENSION_UPDATE_NOTIFIER: '1' }
        })
      const fail = () => reject(Error('held'))
      let size = 0
      const chunks = []
      child.once('error', fail)
      child.stdin.once('error', fail)
      child.stdout.once('error', fail)
      child.stdout.on('data', chunk => {
        size += chunk.length
        if (size <= 8388608) chunks.push(chunk)
        else fail()
      })
      child.once('close', code => {
        try {
          check(code === 0 && size <= 8388608)
          resolve(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))))
        } catch { fail() }
      })
      child.stdin.end(input)
    })
  }
}

const standingKeys = 'profile role level lane queue policy config boot generation limit emptyLimit budget issued expires capability scope repository capacity cost'
const routeKeys = ['profile', 'role', 'level', 'lane', 'queue']
const bound = 'profile role level lane queue owner policy session config boot generation limit emptyLimit budget'
const entryKeys = 'id revision task scope queue profile role level lane operation stage owner receipt'
const evidenceKeys = 'owner approval standing now session attachment authenticated exclusive legacyFenced historyVerified approved reviewed supported included fallback quota capacity paused clear goActive predecessor observation'
const admitted = (e, s) => routeKeys.every(k => e[k] === s[k]) && e.scope === s.scope
const positive = (o, keys) => keys.split(' ').every(k => pos(o[k]))
const stages = ['ready', 'claimed', 'intent', 'pickup', 'complete']
const distinct = pins => pins.every(x => pin(x)) && new Set(pins).size === pins.length

function policy(input) {
  const p = shape(copy(input), 'refId journalRefId repositoryId approval standing')
  const ids = [p.refId, p.journalRefId, p.repositoryId]
  check(ids.every(nodeId) && new Set(ids).size === 3)
  const pull = Object.hasOwn(p.standing, 'channel')
  const s = shape(p.standing, standingKeys + (pull ? ' channel' : ''))
  if (pull) check(s.channel === (s.profile === 'opencode-go' ? 'opencode-stdio' : 'claude-stdio'))
  check(distinct([p.approval, s.queue, s.policy, s.config, s.boot, s.scope]))
  check(['claude-enterprise', 'opencode-go'].includes(s.profile) &&
    ['review', 'propose'].includes(s.capability) && ['L1', 'L2', 'L3'].includes(s.level) &&
    label(s.role) && label(s.lane) && !['b', 'g'].includes(s.lane))
  check(positive(s, 'generation limit emptyLimit budget issued expires repository capacity cost') &&
    s.limit <= 64 && s.emptyLimit <= 8 && s.issued < s.expires &&
    s.capacity <= (s.profile === 'opencode-go' ? 3 : 64) && s.cost <= s.budget)
  return p
}

// Canonical data frames only. The client never receives issue prose,
// credentials, URLs, paths, arbitrary tool arguments or a capability upgrade.
function content(row) {
  const { entry, repository, issue, revision, capability } = row
  return json({ version: 1, capability, repository, issue, revision, scope: entry.scope })
}

function bytesDigest(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

function register(body, ledger) {
  shape(body, 'version assignments')
  shape(ledger, 'version revision history')
  check(body.version === 1 && ledger.version === 1 && pos(ledger.revision) &&
    Array.isArray(ledger.history) && Array.isArray(body.assignments) && body.assignments.length <= 4096)
  const rows = new Map(), products = [], other = new Set(), receipts = new Set()
  const lanes = new Set(), owners = new Set()
  let cursor = 0
  for (const e of ledger.history) {
    shape(e, entryKeys)
    if (e.stage === 'ready') {
      const row = shape(body.assignments[cursor++], 'entry repository issue revision capability')
      check(same(e, row.entry) && pos(row.repository) && pos(row.issue) && pin(row.revision, 40))
      check(['review', 'propose'].includes(row.capability) && ['claude-enterprise', 'opencode-go'].includes(e.profile))
      check(positive(e, 'revision') && e.owner === null && e.receipt === null &&
        distinct([e.id, e.scope, e.task, e.operation, e.queue]) && label(e.lane) && label(e.role) &&
        ['L1', 'L2', 'L3'].includes(e.level))
      const product = hash([row.repository, row.issue])
      for (const key of [product, e.id, e.operation, e.task]) {
        check(!other.has(key))
        other.add(key)
      }
      check(bytesDigest(content(row)) === e.task)
      products.push(product)
      rows.set(e.operation, { row, current: e })
    } else {
      const record = rows.get(e.operation)
      check(!!record && pin(e.owner) && pin(e.receipt) && !receipts.has(e.receipt))
      const old = record.current
      check(stages[stages.indexOf(old.stage) + 1] === e.stage &&
        same(e, { ...old, stage: e.stage, owner: e.owner, receipt: e.receipt }))
      if (e.stage === 'claimed') {
        check(!lanes.has(e.lane) && !owners.has(e.owner))
        lanes.add(e.lane)
        owners.add(e.owner)
      } else {
        check(old.owner === e.owner)
        if (e.stage === 'complete') {
          lanes.delete(e.lane)
          owners.delete(e.owner)
        }
      }
      receipts.add(e.receipt)
      record.current = e
    }
  }
  check(cursor === body.assignments.length)
  return { rows, products }
}

// Every physical request is charged before IO. The shared host callback
// owns account-wide limits, secondary throttling and admission across hosts.
const allowances = new WeakMap()
function metered(io, send) {
  const options = field(io, 'requests')
  check(!!options && typeof options === 'object' && !isProxy(options))
  let pool = allowances.get(options)
  if (!pool) {
    const [limit, writes, points, floor] = ['limit', 'writes', 'points', 'floor'].map(k => field(options, k))
    check([limit, writes, points, floor].every(pos) && writes <= limit && floor >= 1)
    pool = { left: limit, writes, points, floor, remaining: null, resetAt: null,
      blocked: false, reserve: field(options, 'reserve').bind(options) }
    allowances.set(options, pool)
  }
  return async (doc, vars, idleMs = 0, beforeSend = null) => {
    const write = doc === writeCommit
    const weight = write ? 5 : 1
    check(!pool.blocked && pool.left > 0 && pool.points >= weight &&
      (!write || pool.writes > 0) && (pool.remaining === null || pool.remaining > pool.floor + weight))
    pool.left--
    pool.points -= weight
    if (write) pool.writes--
    if (pool.remaining !== null) pool.remaining -= weight
    try {
      check(await pool.reserve(freeze({ write, weight, idleMs, remaining: pool.remaining,
        resetAt: pool.resetAt, floor: pool.floor, left: pool.left, writes: pool.writes, points: pool.points })))
      if (write) await beforeSend()
      const reply = shape(copy(await send(doc, copy(vars))), 'data')
      if (!write) {
        const rate = shape(reply.data.rateLimit, 'remaining cost resetAt')
        // Exhaustion survives owner replacement even if other fields fail.
        if (rate.remaining === 0) {
          pool.remaining = 0
          pool.blocked = true
          throw Error('held')
        }
        check(pos(rate.remaining) && pos(rate.cost) &&
          typeof rate.resetAt === 'string' && Number.isFinite(Date.parse(rate.resetAt)))
        pool.remaining = rate.remaining
        pool.resetAt = rate.resetAt
        pool.points -= rate.cost - 1
        check(pool.remaining > pool.floor && pool.points >= 0)
      }
      return reply
    } catch {
      if (pool.remaining !== null && pool.remaining <= pool.floor) pool.blocked = true
      throw Error('held')
    }
  }
}

const fragment = '... on Ref{id prefix repository{id isPrivate} target{oid}}'
function batchDocument(keys) {
  const extra = keys.length ? ',$repo:ID!' + keys.map(k => ',$' + k + ':String!').join('') : ''
  const blobs = keys.map(k => k + ':object(expression:$' + k + '){... on Blob{isBinary isTruncated text}}').join(' ')
  return 'query AuthorityView($ledger:ID!,$journal:ID!' + extra + '){' +
    'ledger:node(id:$ledger){' + fragment + '} journal:node(id:$journal){' + fragment + '}' +
    (keys.length ? ' repo:node(id:$repo){... on Repository{id isPrivate ' + blobs + '}}' : '') +
    ' rateLimit{remaining cost resetAt}}'
}

// R4 sees its original wire shapes. Only immutable OID-addressed bytes
// survive exclusion. Every new protected scope obtains fresh ref identities.
function github(p, send, canWrite) {
  const paths = new Map([[p.refId, 'ledger.json'], [p.journalRefId, 'authority.json']])
  const objects = new Map()
  let frame = null, hint = null, idle = 0
  function reset() { frame = null; hint = null }
  function checked(node, id) {
    check(node.id === id && node.prefix === 'refs/heads/' &&
      node.repository.id === p.repositoryId && node.repository.isPrivate === true && pin(node.target.oid, 40))
    return node.target.oid
  }
  async function poll(extra = {}) {
    const keys = Object.keys(extra)
    const variables = { ledger: p.refId, journal: p.journalRefId, ...(keys.length ? { repo: p.repositoryId, ...extra } : {}) }
    const delay = idle
    idle = 0
    const { data } = await send(batchDocument(keys), variables, delay)
    const h = checked(data.ledger, p.refId), j = checked(data.journal, p.journalRefId)
    if (keys.length) {
      check(data.repo.id === p.repositoryId && data.repo.isPrivate === true)
      for (const k of keys) {
        const blob = data.repo[k]
        check(blob.isBinary === false && blob.isTruncated === false && typeof blob.text === 'string')
        const body = copy(JSON.parse(blob.text))
        check(json(body) === blob.text && body.version === 1)
        check(extra[k].startsWith((k === 'log' ? j : h) + ':'))
        objects.set(extra[k], { blob, body })
      }
    }
    return { h, j, ledger: data.ledger, journal: data.journal }
  }
  async function current() {
    if (frame) return frame
    const initial = hint ?? await poll()
    const { h, j } = initial
    const files = { work: h + ':ledger.json', tasks: h + ':assignments.json', log: j + ':authority.json' }
    const missing = Object.fromEntries(Object.entries(files).filter(([, path]) => !objects.has(path)))
    const fresh = Object.keys(missing).length || hint ? await poll(missing) : null
    if (fresh) check(fresh.h === h && fresh.j === j)
    for (const path of objects.keys()) if (!Object.values(files).includes(path)) objects.delete(path)
    frame = { h, j, files, refs: fresh ?? initial }
    hint = null
    return frame
  }
  async function graphql(doc, raw) {
    const vars = copy(raw)
    const { h, j, files, refs } = await current()
    if (doc === readRef) {
      shape(vars, 'id')
      check(paths.has(vars.id))
      return copy({ data: { node: vars.id === p.refId ? refs.ledger : refs.journal } })
    }
    if (doc === readFile) {
      shape(vars, 'id expression')
      check(vars.id === p.repositoryId && Object.values(files).includes(vars.expression))
      return copy({ data: { node: { id: p.repositoryId, isPrivate: true,
        object: objects.get(vars.expression).blob } } })
    }
    check(doc === writeCommit)
    const { input } = shape(vars, 'input')
    const { branch, expectedHeadOid, message, fileChanges } =
      shape(input, 'branch expectedHeadOid message fileChanges')
    const { id } = shape(branch, 'id')
    check(paths.has(id) && expectedHeadOid === (id === p.refId ? h : j))
    check(shape(message, 'headline').headline ===
      (id === p.refId ? 'Advance task ledger' : 'Preserve operator decision'))
    const { additions } = shape(fileChanges, 'additions')
    check(Array.isArray(additions) && additions.length === 1)
    const { path, contents } = shape(additions[0], 'path contents')
    check(path === paths.get(id) && typeof contents === 'string')
    const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(contents, 'base64'))
    check(Buffer.from(text).toString('base64') === contents)
    const body = copy(JSON.parse(text))
    check(json(body) === text)
    const fresh = await poll()
    check(fresh.h === h && fresh.j === j)
    frame = null
    const reply = await send(doc, vars, 0, () => canWrite(id, expectedHeadOid, body))
    const next = reply.data.createCommitOnBranch.commit.oid
    check(pin(next, 40) && next !== expectedHeadOid)
    hint = id === p.refId ? { h: next, j } : { h, j: next }
    return reply
  }
  async function read() {
    const { h, j, files } = await current()
    const ledger = objects.get(files.work).body, tasks = objects.get(files.tasks).body
    const log = shape(objects.get(files.log).body, 'version events')
    check(Array.isArray(log.events))
    return { head: h, journal: j, ledger, tasks, events: log.events, ...register(tasks, ledger) }
  }
  return { graphql, read, reset, pace(ms) { idle = ms } }
}

function open(p, io) {
  const { refId, repositoryId, journalRefId, approval, standing: s } = p
  const standing = hash(p)
  const owner = field(io, 'owner')
  check(pin(owner))
  const run = field(io, 'exclusive').bind(io)
  const attest = field(io, 'evidence').bind(io)
  const source = field(io, 'graphql')
  const send = typeof source === 'function' ? source.bind(io) : nativeClient(source)
  let original = null, session = null, grant = null, issued = false, consumed = null
  let attached = null
  let busy = false, stopped = false, last = null, clock = 0, pending = null
  const challenges = new Set()

  async function exclusive(work) {
    check(!busy)
    busy = true
    let entered = false, result
    try {
      const answer = await run(async () => {
        check(!entered)
        entered = true
        result = await work()
        return result
      })
      check(entered && answer === result && result !== undefined)
      return result
    } catch {
      stopped = true
      throw Error('held')
    } finally {
      client.reset()
      busy = false
      pending = null
    }
  }

  async function evidence(action, payload) {
    const facts = shape(copy(await attest(copy({ action, owner, approval, standing, payload }))), evidenceKeys + (s.channel ? ' channel' : ''))
    if (s.channel) check(facts.channel === s.channel)
    check(facts.owner === owner && facts.approval === approval && facts.standing === standing)
    check(pos(facts.now) && facts.now >= clock && facts.now >= s.issued && facts.now < s.expires)
    clock = facts.now
    for (const k of ['authenticated', 'exclusive', 'legacyFenced', 'historyVerified',
      'approved', 'reviewed', 'supported', 'included', 'quota', 'capacity']) check(facts[k])
    check(!stopped || action === 'reconcile')
    check(facts.fallback === false && typeof facts.paused === 'boolean' &&
      typeof facts.clear === 'boolean' && Number.isSafeInteger(facts.goActive) &&
      facts.goActive >= 0 && facts.goActive <= 3 &&
      (facts.predecessor === null || pin(facts.predecessor)))
    if (s.profile === 'opencode-go') check(facts.goActive < 3)
    check((facts.session === null && facts.attachment === null) ||
      (pin(facts.session) && pin(facts.attachment)))
    if (session !== null) check(facts.session === session && facts.attachment === attached)
    return facts
  }

  function eligible(row) {
    return admitted(row.entry, s) && row.repository === s.repository &&
      row.capability === s.capability
  }

  async function observe() {
    const v = await client.read()
    if (last) {
      for (const [before, after] of [[last.tasks.assignments, v.tasks.assignments],
        [last.ledger.history, v.ledger.history], [last.events, v.events]]) {
        check(before.every((r, i) => same(r, after[i])))
      }
      if (last.head === v.head) check(same(last.ledger, v.ledger))
      else check(v.ledger.revision > last.ledger.revision &&
        v.ledger.history.length > last.ledger.history.length)
      if (last.journal === v.journal) check(same(last.events, v.events))
      else check(v.events.length > last.events.length)
    }
    // Account once at the original reservation, including an unresolved
    // write. A new owner, policy cost or queue may not reset this debit.
    let spent = 0, active = 0, count = 0
    const charges = new Map()
    for (const event of v.events) {
      if (!['reserve', 'commit'].includes(event.kind)) continue
      const { entry, cost } = event.data
      check(pos(cost))
      if (event.kind === 'reserve' && entry.stage === 'claimed') {
        check(!charges.has(entry.operation))
        charges.set(entry.operation, { entry, cost })
        if (entry.lane === s.lane) {
          spent += cost
          count++
        }
      } else {
        const original = charges.get(entry.operation)
        check(original?.cost === cost && original.entry.owner === entry.owner &&
          original.entry.lane === entry.lane)
      }
    }
    const claims = new Map(v.ledger.history.filter(e => e.stage === 'claimed').map(e => [e.operation, e]))
    for (const [op, e] of claims) check(same(charges.get(op)?.entry, e))
    for (const [op, charge] of charges) {
      if (!claims.has(op)) {
        const tail = v.events.at(-1)
        check(tail.kind === 'reserve' && same(tail.data, charge))
      }
    }
    for (const { row, current } of v.rows.values()) {
      if (current.stage !== 'ready' && current.stage !== 'complete') active++
      if (current.lane === s.lane && current.stage !== 'complete') check(eligible(row))
      if (current.owner === owner) check(eligible(row))

    }
    check(Number.isSafeInteger(spent) && spent <= s.budget && count <= s.limit && active <= s.capacity)
    last = v
    return { ...v, spent, count, active }
  }

  function selected(v, entry, beforeClaim = false) {
    const r = v.rows.get(entry.operation)
    check(!!r && eligible(r.row) && same(r.current, entry))
    if (beforeClaim) {
      check(entry.stage === 'ready' && v.spent <= s.budget - s.cost &&
        v.count < s.limit && v.active < s.capacity)
    } else check(entry.owner === owner)
    return r.row
  }

  async function guardWrite(id, head, body) {
    check(busy && pending !== null && !stopped && original !== null)
    const { request: q, view: v, predecessor } = pending
    pending = null
    const facts = await evidence(q.action, q)
    check(facts.clear && !facts.paused)
    if (q.action === 'admit' || q.action === 'attach') check(facts.predecessor === predecessor)
    if (q.action === 'attach') check(facts.attachment === q.payload.receipt)
    if (id === refId) {
      check(q.action === 'reserved' && head === v.head && same(body, {
        version: 1, revision: v.ledger.revision + 1, history: [...v.ledger.history, q.payload]
      }))
    } else {
      const kinds = { admit: 'admit', attach: 'attach', commit: 'reserve',
        confirm: 'commit', record: 'record', consume: 'consume' }
      check(id === journalRefId && head === v.journal && Object.hasOwn(kinds, q.action))
      const event = body.events.at(-1)
      check(same(body, { version: 1, events: [...v.events, event] }))
      shape(event, 'previous kind owner approval head session data')
      check(event.previous === (v.events.length ? hash(v.events.at(-1)) : null) &&
        event.kind === kinds[q.action] && event.owner === owner && event.approval === approval &&
        event.head === v.head && event.session === facts.session)
      if (q.action === 'commit' || q.action === 'confirm') {
        check(same(event.data, { entry: q.payload, cost: s.cost }))
      } else if (q.action === 'record') {
        check(same(event.data, { entry: q.payload.query.entry, ...q.payload }) &&
          facts.observation === hash(q.payload))
      } else check(same(event.data, q.payload))
    }
  }

  const client = github(p, metered(io, send), guardWrite)

  let sequence = 0
  let completed = 0
  const allowed = { claimed: 'ready', intent: 'claimed', deliver: 'intent',
    'observe-pickup': 'intent', pickup: 'intent', 'observe-complete': 'pickup', complete: 'pickup' }

  function requireGrant(step, entry) {
    check(grant?.step === step && grant.session === session && same(grant.entry, entry))
  }

  async function inspect(input) {
    const q = copy(input)
    check(busy && q.owner === owner && q.refId === refId && q.repositoryId === repositoryId &&
      q.approval === approval && (same(q.admission, original) ||
        (q.action === 'reconcile' && q.admission === null)))
    const { action, payload } = q
    const v = await observe()
    check(q.head === v.head && q.revision === v.ledger.revision &&
      q.digest === hash(v.ledger) && same(q.history, v.ledger.history) &&
      q.journalHead === v.journal && q.journalDigest === hash(v.events))
    const facts = await evidence(action, q)
    if (action === 'verify' && payload.transition === null && grant?.step === 'read') {
      emptyHead = [...v.rows.values()].some(x => x.current.lane === s.lane &&
        x.current.stage !== 'complete') ? null : v.head
    }
    if (action !== 'reconcile') {
      check(original !== null)
      if (action === 'attach') {
        check(payload.session === facts.session && payload.receipt === facts.attachment)
      } else if (action === 'finalize' && payload.kind === 'attach') {
        check(facts.session === payload.data.session && facts.attachment === payload.data.receipt)
        session = facts.session
        attached = facts.attachment
      } else check(facts.session === session && facts.attachment === attached)
      if (action === 'admit') check(same(original, payload))
      const next = action === 'verify' ? payload.transition :
        ['commit', 'reserved'].includes(action) ? payload : null
      if (next !== null) {
        const old = v.rows.get(next.operation)?.current
        check(!!old && grant?.head === v.head && next.owner === owner)
        requireGrant(next.stage, old)
        if (action === 'reserved' && next.stage === 'claimed') {
          check(same(v.events.at(-1)?.data.entry, next) && v.active < s.capacity)
        } else selected(v, old, next.stage === 'claimed')
      }
      if (action === 'consume') {
        requireGrant('deliver', payload.entry)
        check(grant.head === v.head && payload.head === v.head && payload.session === session)
        selected(v, payload.entry)
      }
      if (action === 'record' || (action === 'finalize' && payload.kind === 'record')) {
        const pair = action === 'record' ? payload :
          { query: payload.data.query, proof: payload.data.proof }
        check(issued && consumed?.entry.operation === pair.query.entry.operation)
        requireGrant('observe-' + pair.query.stage, pair.query.entry)
        selected(v, pair.query.entry)
        check(facts.observation === hash(pair))
      }
      if (action === 'finalize' && payload.kind === 'consume') {
        requireGrant('deliver', payload.data.entry)
        check(consumed === null && payload.data.head === v.head && facts.clear && !facts.paused)
        consumed = payload.data
        issued = false
      }
      if (action === 'finalize' && payload.kind === 'commit' && payload.data.entry.stage === 'complete') {
        check(issued && consumed?.entry.operation === payload.data.entry.operation)
        consumed = null
        completed++
      }
    }
    pending = { request: q, view: v, predecessor: facts.predecessor }
    return freeze({
      decision: hash(q), authenticated: facts.authenticated, historyVerified: facts.historyVerified,
      exclusive: facts.exclusive, legacyFenced: facts.legacyFenced, approved: facts.approved,
      included: facts.included, quota: facts.quota, capacity: facts.capacity, reviewed: facts.reviewed,
      supported: facts.supported, clear: facts.clear, paused: facts.paused, fallback: facts.fallback,
      session: facts.session, products: freeze(v.products), challenge: grant?.challenge ?? null,
      cost: s.cost, goActive: facts.goActive, predecessor: facts.predecessor,
      ...(s.channel ? { channel: facts.channel } : {})
    })
  }

  const config = freeze({ refId, journalRefId, repositoryId, owner, approval,
    graphql: async (doc, vars) => {
      check(busy)
      return client.graphql(doc, vars)
    }, exclusive, inspect, ...(s.channel ? { channel: s.channel } : {}) })

  async function bind(raw) {
    const a = shape(copy(raw), 'approval channel owner binding')
    return exclusive(async () => {
      check(!original && a.approval === approval && a.owner === owner &&
        a.channel === (s.channel ?? (s.profile === 'opencode-go' ? 'opencode-session' : 'claude-channel')))
      const b = shape(a.binding, bound)
      check(b.owner === owner && bound.split(' ').every(k =>
        k === 'owner' || k === 'session' || b[k] === s[k]))
      const facts = await evidence('bind', a)
      check(facts.clear && !facts.paused && b.session === facts.session)
      const v = await observe()
      check(!v.events.some(e => e.owner === owner || e.approval === approval))
      check(![...v.rows.values()].some(({ current: e }) => e.owner === owner ||
        (e.lane === s.lane && !['ready', 'complete'].includes(e.stage))))
      original = a
      session = b.session
      attached = facts.attachment
      return config
    })
  }

  let idleMs = 0, pendingDelay = 0
  let emptyHead = null, signalled = null
  async function authorize(raw) {
    const q = shape(copy(raw), 'owner session step head entry challenge')
    return exclusive(async () => {
      check(!!original && pin(session) && session === q.session && owner === q.owner &&
        pin(q.challenge) && !challenges.has(q.challenge))
      // Read authorizes only the imminent authenticated snapshot. No
      // eligibility is derived from a stale or cached read grant.
      const v = q.step === 'read' ? null : await observe()
      const facts = await evidence('authorize', q)
      check(facts.attachment === attached && facts.clear)
      const binding = { ...original.binding, session }
      const remaining = s.budget - completed * s.cost
      check(q.challenge === hash(['delivery/v1', 'approval', binding, ++sequence, q.head,
        q.entry, q.step, remaining]))
      if (q.entry === null) {
        check(['read', 'wait', 'extend'].includes(q.step))
        if (q.step === 'read') {
          // Only a real wait arms one delay. An extension reread still
          // consumes a fresh authenticated request at the normal rate.
          if (pendingDelay) client.pace(pendingDelay)
          pendingDelay = 0
        } else {
          check(emptyHead === q.head && facts.clear && !facts.paused && v.events.at(-1)?.kind !== 'reserve')
          const relevant = [...v.rows.values()].filter(x => x.current.lane === s.lane)
          check(relevant.every(x => ['ready', 'complete'].includes(x.current.stage)))
          const ready = relevant.find(x => x.current.stage === 'ready')
          if (ready) {
            selected(v, ready.current, true)
            idleMs = 0
            // The original consumer calls wait immediately after an approved
            // extension. One observed ready head needs only one wake signal.
            if (signalled !== v.head && (q.step === 'extend' || io.ready !== undefined)) {
              check(await field(io, 'ready').call(io, freeze({
                owner, head: v.head, revision: v.ledger.revision, step: q.step, challenge: q.challenge
              })))
              signalled = v.head
            }
          } else if (q.step === 'wait') {
            idleMs = idleMs ? Math.min(4000, idleMs * 2) : 250
            pendingDelay = idleMs
          }
        }
      } else {
        idleMs = 0
        emptyHead = signalled = null
        check(Object.hasOwn(allowed, q.step) && allowed[q.step] === q.entry.stage &&
          remaining >= s.cost && completed < s.limit && pin(q.head, 40))
        selected(v, q.entry, q.step === 'claimed')
        if (q.step.startsWith('observe-')) {
          check(issued && consumed?.entry.operation === q.entry.operation)
        } else check(q.head === v.head)
        if (q.step === 'claimed') check(!consumed)
      }
      challenges.add(q.challenge)
      grant = q
      return freeze({ current: true, authorized: facts.approved, exclusive: facts.exclusive,
        legacyClear: facts.legacyFenced, authenticated: facts.authenticated,
        included: facts.included, fallback: facts.fallback, capacity: facts.capacity,
        quota: facts.quota, supported: facts.supported, paused: facts.paused, cost: s.cost })
    })
  }

  async function resolve(raw) {
    const q = shape(copy(raw), 'entry head binding session')
    return exclusive(async () => {
      check(!issued && !!consumed && same(consumed, q) && q.session === session)
      issued = true
      requireGrant('deliver', q.entry)
      const v = await observe()
      check(v.head === q.head)
      const row = selected(v, q.entry)
      const event = v.events.at(-1)
      check(event?.kind === 'consume' && event.owner === owner && event.approval === approval &&
        event.head === q.head && event.session === session && same(event.data, q))
      const facts = await evidence('resolve', q)
      check(facts.attachment === attached && facts.clear && !facts.paused)
      const text = content(row)
      check(text.length <= 65536 && bytesDigest(text) === q.entry.task)
      return freeze({ session, operation: q.entry.operation, task: q.entry.task,
        binding: q.binding, approved: true, content: text, digest: bytesDigest(text) })
    })
  }

  const recovery = createAuthority(config)
  async function reconcile(op) {
    try {
      check(pin(op))
      await evidence('reconcile', op)
      const reply = await recovery.reconcile(op)
      if (reply.state !== 'ok' || !admitted(reply.entry, s)) return held
      const item = last?.rows.get(op)
      return item && eligible(item.row) && same(reply.entry, item.current) ? reply : held
    } catch { return held }
  }
  return freeze({ bind, authorize, resolve, reconcile })
}

export function createOperatorAuthority(input, io) {
  try {
    const target = open(policy(input), io)
    const guard = fn => async value => {
      try { return await fn(value) } catch { throw Error('held') }
    }
    return freeze({ bind: guard(target.bind), authorize: guard(target.authorize),
      resolve: guard(target.resolve), reconcile: target.reconcile })
  } catch {
    const refuse = async () => { throw Error('held') }
    return freeze({ bind: refuse, authorize: refuse, resolve: refuse, reconcile: async () => held })
  }
}
