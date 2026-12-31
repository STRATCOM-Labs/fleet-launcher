import { createNativePull, invocationSpec } from './native-pull.mjs'
import { createOperatorAuthority } from './operator-authority.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createAuthority } from './authority.mjs'
import { createLedger } from './claim-ledger.mjs'
import { runLoop } from './delivery.mjs'

const pin = x => createHash('sha256').update(JSON.stringify(x)).digest('hex')
const oid = x => pin(x).slice(0, 40)
const refId = 'REF_queue01', journalRefId = 'REF_journal01', repositoryId = 'R_example001'
const claude = 'claude-enterprise', go = 'opencode-go'
const ready = (i, profile = claude, lane = 'blue') => ({
  id: pin('id' + i), revision: 1, task: pin('task' + i), scope: pin('scope'),
  queue: pin('queue'), profile, role: 'review', level: 'L1', lane,
  operation: pin('operation' + i), stage: 'ready', owner: null, receipt: null
})
function row(i, profile = claude) {
  const entry = ready(i, profile)
  const repository = 123, issue = i, revision = oid('revision' + i), capability = 'review'
  const text = JSON.stringify({ version: 1, capability, repository, issue, revision, scope: entry.scope })
  const content = text
  entry.task = createHash('sha256').update(content).digest('hex')
  return { entry, repository, issue, revision, capability }
}

function database(assignments = [row(1)]) {
  const rows = assignments.map(r => structuredClone(r.entry))
  const branch = (id, body) => ({ id, body, head: oid(id), writes: 0 })
  const db = {
    charges: [], signals: [],
    requests: { limit: 400, writes: 60, points: 600, floor: 100,
      reserve: async ticket => { db.charges.push(ticket); return !db.deny } },
    ledger: branch(refId, { version: 1, revision: 1, history: rows }),
    log: branch(journalRefId, { version: 1, events: [] }),
    tasks: { version: 1, assignments }, tail: Promise.resolve(), delivered: [], observations: [], queries: 0,
    exclusive: async fn => {
      const current = db.tail.then(fn)
      db.tail = current.catch(() => {})
      return current
    },
    graphql: async (doc, vars) => {
      db.queries++
      const repo = { id: repositoryId, isPrivate: !db.public }
      if (doc.startsWith('query AuthorityView(')) {
        const ref = r => ({ id: r.id, prefix: 'refs/heads/', repository: repo, target: { oid: r.head } })
        const data = { ledger: ref(db.ledger), journal: ref(db.log),
          rateLimit: { remaining: db.remaining ?? 4500 - db.queries, cost: 1, resetAt: '2027-01-01T10:00:00Z' } }
        assert.equal(vars.ledger, refId)
        assert.equal(vars.journal, journalRefId)
        if (vars.repo) {
          assert.equal(vars.repo, repositoryId)
          data.repo = { ...repo }
          for (const [k, body, path, r] of [
            ['work', db.ledger.body, 'ledger.json', db.ledger],
            ['tasks', db.tasks, 'assignments.json', db.ledger],
            ['log', db.log.body, 'authority.json', db.log]
          ]) if (vars[k]) {
            assert.equal(vars[k], r.head + ':' + path)
            data.repo[k] = { isBinary: false, isTruncated: !!db.cut, text: JSON.stringify(body) + (db.extra ?? '') }
          }
        }
        if (db.interference && vars.repo) data.journal.target.oid = oid('unexpected')
        return { data }
      }
      assert.ok(doc.includes('createCommitOnBranch(input:$input)'))
      const { input } = vars
      const r = input.branch.id === refId ? db.ledger : db.log
      assert.equal(input.branch.id, r.id)
      assert.equal(input.fileChanges.additions.length, 1)
      const file = input.fileChanges.additions[0]
      assert.equal(file.path, r === db.ledger ? 'ledger.json' : 'authority.json')
      const body = JSON.parse(Buffer.from(file.contents, 'base64').toString('utf8'))
      const key = r === db.ledger ? 'branch' : body.events.at(-1).kind
      if (db.stale === key) r.head = oid('concurrent writer')
      if (r.head !== input.expectedHeadOid) return { errors: [{ message: 'conflict' }] }
      if (db.before === key) throw Error('unavailable')
      r.body = body
      r.head = oid([r.id, ++r.writes])
      if (db.after === key) throw Error('lost acknowledgement')
      if (db.wrong === key) return { data: { createCommitOnBranch: { commit: { oid: oid('wrong') }, ref: { id: r.id } } } }
      return { data: { createCommitOnBranch: { commit: { oid: r.head }, ref: { id: r.id } } } }
    }
  }
  return db
}


function operator(db, options = {}) {
  const { profile = claude, key = 1, cold = false } = options
  const owner = pin('incarnation' + key), approval = pin('approval' + key)
  const session = pin('session' + (options.origin ?? key)), receipt = pin('receipt' + (options.origin ?? key))
  const binding = {
    profile, role: 'review', level: 'L1', lane: 'blue', queue: options.queue ?? pin('queue'), owner,
    policy: pin('policy'), session, config: pin('config'), boot: pin('boot'),
    generation: key, limit: 2, emptyLimit: 1, budget: options.budget ?? 4
  }
  const { owner: unused, session: target, ...base } = binding
  const standing = { ...base, issued: 10, expires: 100, capability: 'review', scope: pin('scope'),
    repository: 123, capacity: 2, cost: 2, ...options.rules }
  const policy = { refId, journalRefId, repositoryId, approval, standing }
  const admission = { approval, channel: standing.channel ?? (profile === claude ? 'claude-channel' : 'opencode-session'),
    owner, binding: { ...binding, session: cold ? null : session } }
  const state = { session: admission.binding.session, now: 50, observation: null }
  const io = { owner, exclusive: db.exclusive, graphql: db.graphql,
    requests: db.requests, ready: async signal => { db.signals.push(signal); return true },
    evidence: async req => ({
      owner, approval, standing: pin(policy), now: state.now, session: state.session,
      attachment: state.session ? receipt : null,
      authenticated: true, exclusive: true, legacyFenced: true, historyVerified: true,
      approved: true, reviewed: true, supported: true, included: true, fallback: false,
      quota: true, capacity: true, paused: false, clear: true, goActive: 0,
      predecessor: null, observation: state.observation,
      ...(standing.channel ? { channel: standing.channel } : {}), ...db.flags, ...db.adjust?.(req)
    }) }
  const op = createOperatorAuthority(policy, io)
  let auth, ledger
  async function start() {
    const config = await op.bind(admission)
    auth = createAuthority(config)
    assert.equal(await auth.admit(admission), true)
    ledger = createLedger({ refId, owner, snapshot: () => auth.snapshot(null),
      verify: auth.verify, compareAndSet: auth.compareAndSet })
    assert.equal((await ledger.read()).state, 'ok')
    state.session = session
    assert.equal(await auth.attach({ owner, approval, session, receipt }), true)
  }
  const host = {
    binding: () => binding,
    async authorize(q) {
      if (db.inject === q.step) {
        db.inject = null
        const fresh = row(9, profile)
        db.tasks.assignments.push(fresh)
        db.ledger.body.history.push(fresh.entry)
        db.ledger.body.revision++
        db.ledger.head = oid('added')
      }
      const { cost, ...flags } = await op.authorize(q)
      return { ...flags, challenge: q.challenge, cost }
    },
    async deliver(q) {
      state.last = q
      assert.equal(await auth.consume(q), true)
      const task = await op.resolve(db.replace ? db.replace(q) : q)
      db.delivered.push(task)
      if (db.lost) throw Error('uncertain')
      return { state: 'queued', binding: q.binding }
    },
    async observe(query) {
      const proof = { stage: query.stage, binding: query.binding, previous: query.previous,
        authenticated: true, durable: true, independent: true, receipt: pin(['receipt', query]),
        result: query.stage === 'complete' ? pin(['separate result',query.entry.operation]) : null }
      // Keep the independent observation separate from the proposed report.
      state.observation = pin({ query, proof })
      const report = db.alter ? db.alter(structuredClone({query,proof})) : {query,proof}
      assert.equal(await auth.record(report), true)
      db.observations.push(proof)
      return proof
    },
    async wait(q) {
      db.waitCalls ??= []
      db.waitCalls.push(db.queries)
      if (db.add) {
        db.tasks.assignments.push(db.add)
        db.ledger.body.history.push(db.add.entry)
        db.ledger.head = oid('refill')
        db.ledger.body.revision++
        db.add = null
      }
      return { state: 'awake', ...q }
    }
  }
  return { op, policy, io, admission, state, host, start, reconcileNative: id => auth.reconcileNative(id), run: () => runLoop(ledger, host) }
}


// Synthetic controller drives the actual ledger, operator and delivery
// loop. Independent outputs are fixed before any worker tool call.
function bridge(profile, db, options = {}) {
  const channel = profile === go ? 'opencode-stdio' : 'claude-stdio'
  const x = operator(db, { profile, ...options, rules: { channel } })
  const { owner, binding: { session, lane }, approval } = x.admission
  let finished = false, pending = null, advance = null, report, loop, sent = 0, closed = false
  let gate = Promise.withResolvers()
  const send = async (value) => {
    const next = Promise.withResolvers()
    pending = next
    gate.resolve(value)
    await next.promise
    if (closed) throw Error('closed')
  }
  const authorize = x.host.authorize
  const observe = x.host.observe
  const deliver = x.host.deliver
  x.host.authorize = async q => {
    if (advance && report && report.query.stage === (q.step === 'observe-complete' ? 'pickup' : q.step === 'read' ? 'complete' : '')) {
      const current = advance
      advance = null
      const value = report
      report = null
      current.resolve(value)
      pending = Promise.withResolvers()
      await pending.promise
      if (closed) throw Error('closed')
    }
    return authorize(q)
  }
  x.host.deliver = async q => {
    const ack = await deliver(q)
    await send({ state: 'ready', delivery: q, task: db.delivered.at(-1) })
    return ack
  }
  x.host.observe = async query => {
    if (!advance) await send({ waiting: query.stage })
    const proof = await observe(query)
    report = { query, proof }
    return proof
  }
  function stop() {
    closed = true
    pending?.resolve()
    gate.resolve(null)
  }
  const actions = []
  const port = { owner, session, lane, approval, async exchange(r) {
    actions.push(r.action)
    assert.equal(r.owner, owner)
    assert.equal(r.serial, ++sent)
    assert.ok(Object.isFrozen(r))
    if (r.action === 'disconnect') { stop(); return }
    if (closed) throw Error('closed')
    if (r.action === 'check') return { owner, session, approval, authenticated: true, exclusive: true, current: true }
    if (r.action === 'reconcile') return x.reconcileNative(r.operation)
    if (r.action === 'pull') {
      if (finished) throw Error('bounded')
      gate = Promise.withResolvers()
      if (loop) pending.resolve()
      else loop = x.run().then(out => {
        finished = true
        advance?.resolve(out.state === 'bounded' ? report : null)
        gate.resolve(out.state === 'idle' ? { state: 'empty' } : null)
        return out
      })
      return gate.promise
    }
    assert.equal(r.action, 'observe')
    assert.equal(r.result, null)
    const done = Promise.withResolvers()
    advance = done
    pending.resolve()
    const committed = await done.promise
    // Simulate the trusted parent comparing its outbound reply with
    // independently retained evidence, including the terminal result.
    const outbound = db.outbound ? db.outbound(structuredClone(committed)) : committed
    if (!outbound || pin(outbound) !== x.state.observation) throw Error('held')
    return outbound
  } }
  return { port, x, actions, finish: () => loop }
}

const rpc = (id, method, params = {}) => ({ jsonrpc: '2.0', id, method, params })
const tool = (id, name, args = {}) => rpc(id, 'tools/call', { name: 'fleet_' + name, arguments: args })
const hello = rpc(0, 'initialize', { protocolVersion: '2025-11-25', capabilities: {},
  clientInfo: { name: 'fixture', version: '1' } })
async function connect(profile, port) {
  const server = createNativePull(profile, port)
  const init = await server.handle(hello)
  assert.equal(init.result.protocolVersion, '2025-11-25')
  assert.equal(await server.handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null)
  const list = await server.handle(rpc(1, 'tools/list'))
  assert.deepEqual(list.result.tools.map(t => t.name), ['fleet_pull','fleet_pickup','fleet_complete'])
  return server
}
const data = (reply, n = 0) => JSON.parse(reply.result.content[n].text)
const refused = r => assert.ok(r === null || r.error || r.result?.isError)
const uuid = '550e8400-e29b-41d4-a716-446655440000'
const command = ['C:\\Fixture\\node.exe', 'C:\\Fixture\\worker.mjs']
for (const profile of [claude, go]) {
  const make = () => database([row(1,profile), row(2,profile)])
  const config = { sessionId: profile === claude ? uuid : null, command }
  test(profile + ' invocation stays on the approved path', () => {
    const spec = invocationSpec(profile,config)
    assert.ok(Object.isFrozen(spec.argv))
    assert.match(spec.prompt,/fleet_complete with operation and binding only/)
    assert.doesNotMatch(spec.prompt,/result digest/)
    if (profile === go) {
      assert.deepEqual(spec.argv, [])
      assert.deepEqual(spec.server, { type: 'local', command })
    } else {
      assert.deepEqual(spec.argv.slice(0,4), ['--session-id',uuid,spec.prompt,'--mcp-config'])
      assert.deepEqual(JSON.parse(spec.argv[4]), { mcpServers: { fleet: spec.server } })
      assert.deepEqual(spec.server, { type: 'stdio', command: command[0], args: [command[1]] })
    }
    for (const bad of [['node',command[1]], [...command,'--extra'], [command[0],'C:\\..\\x.mjs'],
      ['C:\\con\\node.exe',command[1]], [command[0],'C:\\x.mjs:foo'], ['C:\\cmd.exe',command[1]]]) {
      assert.throws(() => invocationSpec(profile,{ ...config, command: bad }))
    }
    assert.throws(() => invocationSpec(profile,{ ...config, grant: true }))
    assert.throws(() => invocationSpec(profile,{ ...config, sessionId: 'auto' }))
  })
  test(profile + ' two actual operator receipt cycles on the same connection', async () => {
    const db = make(), b = bridge(profile, db)
    await b.x.start()
    const worker = await connect(profile, b.port)
    for (const id of [2,5]) {
      const response = await worker.handle(tool(id, 'pull'))
      assert.equal(response.result.content[0].text, db.delivered.at(-1).content)
      assert.equal(db.log.body.events.at(-1).kind, 'consume')
      const target = data(response, 1)
      assert.equal(target.operation, db.delivered.at(-1).operation)
      assert.equal(data(await worker.handle(tool(id+1,'pickup',target))).state, 'pickup')
      assert.equal(data(await worker.handle(tool(id+2,'complete',target))).state, 'complete')
      assert.equal(db.ledger.body.history.at(-1).stage, 'complete')
      assert.equal(db.log.body.events.at(-1).kind, 'commit')
    }
    assert.equal((await b.finish()).completed, 2)
    assert.equal(db.ledger.writes, 8)
    await worker.disconnect()
    await worker.disconnect()
    assert.equal(b.actions.filter(a => a === 'disconnect').length,1)
  })
  test(profile + ' competing consumer and interrupted intent survive replacement', async () => {
    const db = make(), a = bridge(profile,db), b = bridge(profile,db,{key:2})
    const races = await Promise.allSettled([a.x.start(),b.x.start()])
    assert.equal(races.filter(x => x.status === 'fulfilled').length,1)
    const win = races[0].status === 'fulfilled' ? a : b
    const worker = await connect(profile,win.port)
    db.after = 'consume'
    refused(await worker.handle(tool(2,'pull')))
    assert.equal(db.delivered.length,0)
    assert.equal(db.log.body.events.at(-1).kind,'consume')
    const restart = bridge(profile,db,{key:3})
    db.flags = { predecessor: win.port.owner }
    await assert.rejects(restart.x.start())
    assert.equal(db.ledger.writes,2)
  })
  test(profile + ' empty queue and exhausted quota', async () => {
    const db = database([]), b = bridge(profile,db)
    await b.x.start()
    const w = await connect(profile,b.port)
    assert.equal(data(await w.handle(tool(2,'pull'))).state,'empty')
    await w.disconnect()
    const db2 = make(), c = bridge(profile,db2)
    await c.x.start()
    db2.remaining = 0
    refused(await (await connect(profile,c.port)).handle(tool(2,'pull')))
    assert.equal(db2.delivered.length,0)
  })
  for (const change of ['session','approval','content','lane','intent','owner','held','proof','receipt','withdraw','terminal','prior']) {
    test(profile + ' refuses ' + change + ' mismatch', async () => {
      const db = make(), b = bridge(profile,db)
      await b.x.start()
      const original = b.port.exchange
      b.port.exchange = async r => {
        const v = await original(r)
        if (r.action === 'check' && ['session','approval','owner'].includes(change)) return { ...v, [change]: pin('other') }
        if (r.action === 'check' && change === 'withdraw' && db.delivered.length) return { ...v,current:false }
        if (r.action === 'pull' && change === 'content') return { ...v, task: { ...v.task,content:'untrusted' } }
        if (r.action === 'pull' && change === 'lane') return { ...v, delivery: { ...v.delivery,entry:{ ...v.delivery.entry,lane:'other' } } }
        if (r.action === 'reconcile' && change === 'held') return { state:'held' }
        if (r.action === 'reconcile' && change === 'intent') return { ...v,head:oid('stale') }
        if (r.action === 'observe' && change === 'proof') return { ...v, proof:{ ...v.proof,independent:false } }
        if (r.action === 'observe' && change === 'prior') return { ...v, proof:{ ...v.proof,previous:pin('late') } }
        if (r.action === 'reconcile' && change === 'receipt' && v.entry.stage === 'pickup') return { ...v,entry:{...v.entry,receipt:pin('late')} }
        if (r.action === 'observe' && change === 'terminal' && r.stage === 'complete') return { ...v,proof:{...v.proof,binding:pin('mismatch')} }
        return v
      }
      const w = await connect(profile,b.port)
      let reply = await w.handle(tool(2,'pull'))
      if (['prior','proof','receipt','terminal'].includes(change)) {
        const target = data(reply,1)
        reply = await w.handle(tool(3,'pickup',target))
        if (change === 'terminal') reply = await w.handle(tool(4,'complete',target))
      }
      refused(reply)
      refused(await w.handle(tool(5,'pull')))
      await w.disconnect()
      assert.equal(b.actions.filter(x=>x==='pull').length <= 1,true)
    })
  }
  for (const bad of ['pull','duplicate','late','wrong','early','extra','disconnect']) {
    test(profile + ' blocks replay or ambiguity ' + bad, async () => {
      const db = make(), b = bridge(profile,db)
      await b.x.start()
      const w = await connect(profile,b.port)
      const target = data(await w.handle(tool(2,'pull')),1)
      if (bad === 'late') await w.handle(tool(3,'pickup',target))
      if (bad === 'disconnect') await w.disconnect()
      const request = bad === 'pull' ? tool(4,'pull') : bad === 'early' ?
        tool(4,'complete',target) : tool(bad === 'duplicate'?2:4,'pickup',
          bad === 'extra' ? { ...target,text:'ignored' } : bad === 'wrong' ? { ...target,binding:pin('wrong') } : target)
      refused(await w.handle(request))
      await w.disconnect()
      assert.equal(b.actions.filter(a=>a==='pull').length,1)
      assert.equal(db.delivered.length,1)
    })
  }
}

test('uninitialized and malformed inputs never reach intake', async () => {
  for (const request of [tool(1,'pull'), [], null, { ...hello,id:0.1 }, { ...hello, jsonrpc:'1.0' }]) {
    const b = bridge(claude,database())
    const w = createNativePull(claude,b.port)
    refused(await w.handle(request))
    assert.ok(!b.actions.includes('pull'))
  }
})
test('overlapping frames and late native response never disclose work',async () => {
  const b = bridge(claude,database())
  const pause = Promise.withResolvers()
  const exchange = b.port.exchange
  b.port.exchange = async r => {
    if (r.action === 'check') await pause.promise
    return exchange(r)
  }
  const w = await connect(claude,b.port)
  const first = w.handle(tool(2,'pull'))
  const second = w.handle(tool(3,'pull'))
  pause.resolve()
  for (const result of await Promise.all([first,second])) refused(result)
  assert.ok(!b.actions.includes('pull'))
})

for (const profile of [claude,go]) {
  test(profile + ' confirmed quiet handover preserves origin and retires predecessor',async () => {
    const db = database([row(1,profile)]), a = bridge(profile,db)
    await a.x.start()
    db.flags = { predecessor:a.port.owner }
    const b = bridge(profile,db,{key:2,origin:1})
    await b.x.start()
    const old = await connect(profile,a.port)
    refused(await old.handle(tool(2,'pull')))
    assert.equal(db.ledger.writes,0)
    const w = await connect(profile,b.port)
    const task = data(await w.handle(tool(2,'pull')),1)
    assert.equal(task.operation, db.tasks.assignments[0].entry.operation)
    assert.equal(db.delivered.length,1)
    await w.disconnect()
    await b.finish()
  })
  test(profile + ' budget ends the loop before another claim', async () => {
    const db = database([row(1,profile),row(2,profile)])
    const b = bridge(profile,db,{budget:2})
    await b.x.start()
    const w = await connect(profile,b.port)
    const task = data(await w.handle(tool(2,'pull')),1)
    assert.equal(data(await w.handle(tool(3,'pickup',task))).state,'pickup')
    assert.equal(data(await w.handle(tool(4,'complete',task))).state,'complete')
    assert.deepEqual(await b.finish(),{state:'bounded',completed:1})
    refused(await w.handle(tool(5,'pull')))
    assert.equal(db.delivered.length,1)
    assert.equal(db.ledger.writes,4)
  })
  test(profile + ' interrupted canonical write cannot leak an assignment',async () => {
    const db = database([row(1,profile)]), b = bridge(profile,db)
    await b.x.start()
    db.after = 'branch'
    const w = await connect(profile,b.port)
    refused(await w.handle(tool(2,'pull')))
    assert.equal(db.log.body.events.at(-1).kind,'reserve')
    assert.equal(db.delivered.length,0)
    assert.equal(db.ledger.writes,1)
    refused(await w.handle(tool(3,'pull')))
    assert.equal(db.ledger.writes,1)
  })
  test(profile + ' a worker result cannot replace the independent outcome',async () => {
    const db = database([row(1,profile)]), b = bridge(profile,db)
    await b.x.start()
    const w = await connect(profile,b.port)
    const task = data(await w.handle(tool(2,'pull')),1)
    assert.equal(data(await w.handle(tool(3,'pickup',task))).state,'pickup')
    refused(await w.handle(tool(4,'complete',{...task,result:pin('invented')})))
    assert.equal(db.ledger.body.history.at(-1).stage,'pickup')
    assert.equal(db.observations.length,1)
    assert.equal(b.actions.filter(a=>a==='observe').length,1)
  })
}

test('valid MCP progress metadata is inert and never forwarded',async () => {
  const b = bridge(claude,database([]))
  await b.x.start()
  const w = await connect(claude,b.port)
  const frame = tool('request-id','pull')
  frame.params._meta = {progressToken:42}
  assert.equal(data(await w.handle(frame)).state,'empty')
  await w.disconnect()
})
test('unnegotiated worker metadata cannot select a session or scope',async () => {
  const b = bridge(go,database([]))
  const w = await connect(go,b.port)
  const frame = tool('request-id','pull')
  frame.params._meta = {session:pin('spoof')}
  refused(await w.handle(frame))
  assert.ok(!b.actions.includes('pull'))
})

for (const profile of [claude,go]) {
  for (const bad of ['changed','absent','uncertain']) {
    test(profile + ' retained evidence refuses ' + bad + ' completion before commit',async () => {
      const db = database([row(1,profile)]), b = bridge(profile,db)
      await b.x.start()
      const w = await connect(profile,b.port)
      const task = data(await w.handle(tool(2,'pull')),1)
      assert.equal(data(await w.handle(tool(3,'pickup',task))).state,'pickup')
      db.alter = record => {
        if (bad === 'changed') record.proof.result = pin('changed after independent observation')
        if (bad === 'absent') delete record.proof.result
        if (bad === 'uncertain') record.proof.independent = false
        return record
      }
      refused(await w.handle(tool(4,'complete',task)))
      refused(await w.handle(tool(5,'pull')))
      assert.equal(db.ledger.body.history.at(-1).stage,'pickup')
      assert.equal(db.observations.length,1)
      assert.equal(b.actions.filter(a=>a==='observe').length,2)
      assert.equal(db.delivered.length,1)
    })
  }
  for (const kind of ['not-null-at-pickup','zero','missing','receipt','scope','queue','reused','operation','old-proof']) {
    test(profile + ' terminal reply guard ' + kind, async () => {
      const db = database([row(1,profile),row(2,profile)]), b = bridge(profile,db)
      await b.x.start()
      const exchange = b.port.exchange
      let first
      b.port.exchange = async r => {
        const v = await exchange(r)
        if (r.action !== 'observe') return v
        if (r.stage === 'pickup') return kind === 'not-null-at-pickup' ?
          {...v,proof:{...v.proof,result:pin('unexpected')}} : v
        if (['reused','old-proof'].includes(kind) && !first) { first = v; return v }
        if (kind === 'old-proof') return first
        const bad = {zero:'0'.repeat(64),missing:null,receipt:v.proof.receipt,
          scope:v.query.entry.scope,queue:v.query.entry.queue,reused:first?.proof.result,
          operation:r.operation}
        return {...v,proof:{...v.proof,result:bad[kind]}}
      }
      const w = await connect(profile,b.port)
      const count = ['reused','old-proof'].includes(kind) ? 2 : 1
      for (let i=0;i<count;i++) {
        const id = 2+3*i
        const task = data(await w.handle(tool(id,'pull')),1)
        const ack = await w.handle(tool(id+1,'pickup',task))
        if (kind === 'not-null-at-pickup') { refused(ack); break }
        assert.equal(data(ack).state,'pickup')
        const end = await w.handle(tool(id+2,'complete',task))
        if (i===count-1) refused(end)
        else assert.equal(data(end).state,'complete')
      }
      refused(await w.handle(tool(9,'pull')))
      assert.equal(b.actions.filter(a=>a==='pull').length,count)
    })
  }
  for (const value of [null,'correct']) {
    test(profile + ' rejects worker result property even when ' + value,async () => {
      const db = database([row(1,profile)]), b = bridge(profile,db)
      await b.x.start()
      const w = await connect(profile,b.port)
      const task = data(await w.handle(tool(2,'pull')),1)
      assert.equal(data(await w.handle(tool(3,'pickup',task))).state,'pickup')
      const result = value === null ? null : pin(['separate result', task.operation])
      refused(await w.handle(tool(4,'complete',{...task,result})))
      assert.equal(b.actions.filter(a=>a==='observe').length,1)
      assert.equal(db.ledger.body.history.at(-1).stage,'pickup')
    })
  }
}

test('completion schema has only correlation pins', async () => {
  const b = bridge(claude,database([]))
  const w = await connect(claude,b.port)
  const list = await w.handle(rpc(2,'tools/list'))
  const schema = list.result.tools[2].inputSchema
  assert.deepEqual(Object.keys(schema.properties), ['operation','binding'])
  assert.deepEqual(schema.required, ['operation','binding'])
  assert.equal(schema.additionalProperties, false)
  await w.disconnect()
})
for (const profile of [claude,go]) {
  test(profile + ' pending pull permits distinct pings and absent empty arguments',async () => {
    const db = database([row(1,profile)]), b = bridge(profile,db)
    await b.x.start()
    const original = b.port.exchange
    const release = Promise.withResolvers(), entered = Promise.withResolvers()
    b.port.exchange = async r => {
      if (r.action === 'pull') { entered.resolve(); await release.promise }
      return original(r)
    }
    const w = await connect(profile,b.port)
    const pending = w.handle(rpc(2,'tools/call',{name:'fleet_pull'}))
    assert.equal(await Promise.race([entered.promise.then(()=>true),pending.then(()=>false)]),true)
    const actions = b.actions.slice()
    const calls = db.queries
    for (const id of ['health', 3]) {
      assert.deepEqual(await w.handle({jsonrpc:'2.0',id,method:'ping'}),{jsonrpc:'2.0',id,result:{}})
    }
    assert.equal(db.queries,calls)
    assert.deepEqual(b.actions,actions)
    release.resolve()
    const p = await pending
    assert.equal(p.id,2)
    const target = data(p,1)
    assert.equal(data(await w.handle(tool(4,'pickup',target))).state,'pickup')
    assert.equal(data(await w.handle(tool(5,'complete',target))).state,'complete')
    await w.disconnect()
    assert.equal(db.ledger.writes,4)
  })
  for (const bad of [rpc(2,'ping'),rpc(3,'ping',{extra:true}),tool(3,'pull')]) {
    test(profile + ' concurrent ' + JSON.stringify(bad) + ' cannot pass',async () => {
      const db = database([row(1,profile)]), b = bridge(profile,db)
      await b.x.start()
      const original = b.port.exchange
      const release = Promise.withResolvers(), entered = Promise.withResolvers()
      b.port.exchange = async r => {
        if (r.action === 'pull') { entered.resolve(); await release.promise; throw Error('interrupted') }
        return original(r)
      }
      const w = await connect(profile,b.port)
      const pending = w.handle(tool(2,'pull'))
      await entered.promise
      refused(await w.handle(bad))
      assert.equal(b.actions.at(-1),'disconnect')
      release.resolve()
      refused(await pending)
      assert.equal(db.ledger.writes,0)
    })
  }
  for (const args of [null, [], {unexpected:true}]) {
    test(profile + ' invalid pull arguments ' + JSON.stringify(args),async () => {
      const b = bridge(profile,database([])), w = await connect(profile,b.port)
      refused(await w.handle(tool(2,'pull',args)))
      assert.equal(b.actions.includes('pull'),false)
    })
  }
  test(profile + ' ping alone during a normal pending pull', async () => {
    const db = database([]), b = bridge(profile,db)
    await b.x.start()
    const w = await connect(profile,b.port)
    const pending = w.handle(tool(2,'pull'))
    const ping = await w.handle(rpc(3,'ping'))
    assert.deepEqual(ping,{jsonrpc:'2.0',id:3,result:{}})
    assert.equal(data(await pending).state,'empty')
    assert.equal(b.actions.includes('disconnect'),false)
    await w.disconnect()
  })
}

for (const profile of [claude,go]) {
  test(profile + ' authenticated parent rejects substitution after record',async () => {
    const db = database([row(1,profile)]), b = bridge(profile,db)
    await b.x.start()
    const w = await connect(profile,b.port)
    const target = data(await w.handle(tool(2,'pull')),1)
    assert.equal(data(await w.handle(tool(3,'pickup',target))).state,'pickup')
    db.outbound = reply => {
      reply.proof.result = pin('substitution')
      return reply
    }
    refused(await w.handle(tool(4,'complete',target)))
    assert.equal(db.ledger.body.history.at(-1).stage,'complete')
    assert.equal(db.observations[1].result,pin(['separate result',target.operation]))
    refused(await w.handle(tool(5,'pull')))
    assert.equal(db.ledger.writes,4)
  })
  for (const stage of ['pickup','complete']) {
    test(profile + ' omitted arguments forbidden on ' + stage,async () => {
      const db = database([row(1,profile)]), b = bridge(profile,db)
      await b.x.start()
      const w = await connect(profile,b.port)
      const task = data(await w.handle(tool(2,'pull')),1)
      if (stage === 'complete') assert.equal(data(await w.handle(tool(3,'pickup',task))).state,'pickup')
      refused(await w.handle(rpc(4,'tools/call',{name:'fleet_'+stage})))
      assert.equal(b.actions.filter(a=>a==='observe').length, stage === 'pickup'?0:1)
      await b.finish()
    })
  }
}

for (const profile of [claude,go]) {
  test(profile + ' result altered after authenticated parent return fences refill',async () => {
    const db = database([row(1,profile),row(2,profile)])
    const b = bridge(profile,db)
    await b.x.start()
    const original = b.port.exchange
    let tampered = false
    b.port.exchange = async r => {
      const v = await original(r)
      if (r.action !== 'observe' || r.stage !== 'complete') return v
      assert.equal(pin(v), b.x.state.observation)
      assert.equal(v.proof.result, db.observations[1].result)
      tampered = true
      return {...v,proof:{...v.proof,result:pin('only substituted field')}}
    }
    const w = await connect(profile,b.port)
    const target = data(await w.handle(tool(2,'pull')),1)
    assert.equal(data(await w.handle(tool(3,'pickup',target))).state,'pickup')
    const end = await w.handle(tool(4,'complete',target))
    const after = await w.handle(tool(5,'pull'))
    await w.disconnect()
    assert.equal(tampered,true)
    assert.equal(db.delivered.length,1)
    assert.equal(b.actions.filter(a=>a==='pull').length,1)
    assert.equal(db.ledger.writes,4)
    assert.equal(db.ledger.body.history.at(-1).stage,'complete')
    assert.equal(db.observations[1].result,pin(['separate result',target.operation]))
    refused(end)
    refused(after)
  })
}

for (const profile of [claude,go]) {
  for (const change of ['missing','other','pickup','head','session']) {
    test(profile + ' authenticated final comparison rejects ' + change,async () => {
      const db = database([row(1,profile),row(2,profile)])
      const b = bridge(profile,db)
      await b.x.start()
      const original = b.port.exchange
      let pickup, observed = false
      b.port.exchange = async r => {
        const v = await original(r)
        if (r.action==='observe' && r.stage==='complete' && change==='head')
          return {...v,query:{...v.query,head:oid('substituted')}}
        if (r.action!=='reconcile') return v
        if (v.entry.stage==='pickup') pickup=v.correlation
        if (v.entry.stage!=='complete') return v
        observed=true
        if (change==='missing') return {state:v.state,head:v.head,entry:v.entry}
        if (change==='other') return {...v,correlation:pin('other')}
        if (change==='pickup') return {...v,correlation:pickup}
        if (change==='session') {
          const {query:q,proof:p} = db.log.body.events.at(-3).data
          const digest = pin(['native-evidence/v1',profile,b.port.lane,b.port.owner,pin('other session'),
            b.port.approval,r.operation,'complete',q.head,p.binding,p.previous,p.receipt,p.result])
          return {...v,correlation:digest}
        }
        return v
      }
      const w = await connect(profile,b.port)
      const task = data(await w.handle(tool(2,'pull')),1)
      assert.equal(data(await w.handle(tool(3,'pickup',task))).state,'pickup')
      refused(await w.handle(tool(4,'complete',task)))
      assert.equal(observed,true)
      refused(await w.handle(tool(5,'pull')))
      assert.equal(db.delivered.length,1)
      assert.equal(db.ledger.writes,4)
    })
  }
}
