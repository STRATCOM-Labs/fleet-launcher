// Linux image entry point for the attached OpenCode ACP and loopback carrier.
import {spawn} from 'node:child_process'
import {createHash} from 'node:crypto'
import {lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {Buffer} from 'node:buffer'
import {decode, decoder, inferenceBody, line, maxFrame, maxReply, maxRequest, maxRequests, model,
  object, replyChunk, requireThat, shape, testCommand, workdir} from './fleet-opencode-wire.mjs'

const cli = '/usr/local/bin/opencode'
const childInput = decoder()
const hostInput = decoder()
const seen = new Set()
let phase = 'boot', child, exited, active, requestId = 0, server, deadline
let acpBytes = 0

function stop(failed) {
  if (phase === 'held' || phase === 'closed') return
  phase = failed ? 'held' : 'closed'
  clearTimeout(deadline)
  active?.response.destroy()
  server?.closeAllConnections()
  server?.close()
  child?.kill('SIGKILL')
  process.stdin.destroy()
  if (failed) process.exitCode = 1
}

function send(frame, callback) {
  const bytes = line(frame)
  requireThat(process.stdout.writableLength + bytes.length <= 2 * maxFrame)
  process.stdout.write(bytes, callback)
}

function writeChild(frame) {
  const bytes = line(frame)
  requireThat(child.stdin.writableLength + bytes.length <= 2 * maxFrame)
  child.stdin.write(bytes)
}

async function serve(request, response) {
  try {
    requireThat(phase === 'active' && active === undefined &&
      request.method === 'POST' && request.url === '/v1/chat/completions' &&
      request.headers.host === '127.0.0.1:' + server.address().port &&
      /^application\/json(?:;|$)/i.test(request.headers['content-type'] ?? '') &&
      !Object.hasOwn(request.headers, 'content-encoding') && requestId < maxRequests)
    const pending = {response, id: ++requestId, index: 0, received: 0}
    active = pending
    response.once('close', () => { if (!response.writableFinished) stop(true) })
    const parts = []
    let size = 0
    for await (const chunk of request) {
      size += chunk.length
      requireThat(size <= maxRequest && phase === 'active')
      parts.push(chunk)
    }
    const bytes = Buffer.concat(parts, size)
    const body = inferenceBody(bytes)
    const canonical = Buffer.from(JSON.stringify(body))
    requireThat(canonical.length <= maxRequest)
    const digest = createHash('sha256').update(canonical).digest('hex')
    requireThat(!seen.has(digest))
    seen.add(digest)
    send({type: 'infer', id: pending.id, data: canonical.toString('base64')})
  } catch {
    response.destroy()
    stop(true)
  }
}

async function startCli() {
  requireThat(phase === 'boot')
  phase = 'starting'
  server = createServer({requestTimeout: 5000, headersTimeout: 4000, maxHeaderSize: 16384}, serve)
  server.maxConnections = 2
  server.on('clientError', (_error, socket) => { socket.destroy(); stop(true) })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  server.on('error', () => stop(true))
  requireThat(phase === 'starting')
  const config = {
    agent: {title: {disable: true}},
    default_agent: 'build', model: 'fleet/' + model, small_model: 'fleet/' + model,
    enabled_providers: ['fleet'], share: 'disabled', autoupdate: false,
    permission: {'*': 'deny', read: 'allow',
      edit: {'*': 'deny', 'sum.mjs': 'allow', 'work/sample/sum.mjs': 'allow', '/work/sample/sum.mjs': 'allow'},
      bash: {'*': 'deny', [testCommand]: 'allow'}},
    provider: {fleet: {name: 'Protected included route', npm: '@ai-sdk/openai-compatible',
      options: {baseURL: 'http://127.0.0.1:' + server.address().port + '/v1', includeUsage: false},
      models: {[model]: {name: 'Approved assignment model', tool_call: true,
        limit: {context: 32768, output: 1024}}}}},
  }
  child = spawn(cli, ['acp'], {shell: false, cwd: workdir, stdio: ['pipe', 'pipe', 'ignore'], env: {
    PATH: '/usr/local/bin:/usr/bin:/bin', HOME: '/tmp/opencode-home',
    XDG_CONFIG_HOME: '/tmp/opencode-home/config', XDG_CACHE_HOME: '/tmp/opencode-home/cache',
    XDG_DATA_HOME: '/tmp/opencode-home/data', XDG_STATE_HOME: '/tmp/opencode-home/state',
    OPENCODE_CONFIG_CONTENT: JSON.stringify(config), OPENCODE_DISABLE_PROJECT_CONFIG: '1',
    OPENCODE_DISABLE_AUTOUPDATE: '1', OPENCODE_DISABLE_MODELS_FETCH: '1', npm_config_offline: 'true',
  }})
  child.stdin.on('error', () => stop(true))
  child.stdout.on('error', () => stop(true))
  child.once('error', () => stop(true))
  exited = new Promise(resolve => child.once('close', (code, signal) => {
    resolve(phase === 'finishing' && code === 0 && signal === null)
    if (phase !== 'finishing') stop(true)
  }))
  child.stdout.on('data', chunk => {
    try {
      acpBytes += chunk.length
      requireThat(acpBytes <= 256 * 1024 && phase === 'active')
      for (let offset = 0; offset < chunk.length; offset += maxFrame) {
        for (const message of childInput.push(chunk.subarray(offset, offset + maxFrame))) {
          requireThat(message.jsonrpc === '2.0')
          send({type: 'acp', message})
        }
      }
    } catch { stop(true) }
  })
  phase = 'active'
  send({type: 'running'})
}

async function accept(frame) {
  if (phase === 'boot') {
    requireThat(shape(frame, ['type']) && frame.type === 'start')
    await startCli()
    return
  }
  requireThat(phase === 'active')
  if (frame.type === 'acp') {
    requireThat(shape(frame, ['type', 'message']) && object(frame.message) &&
      frame.message.jsonrpc === '2.0')
    writeChild(frame.message)
    return
  }
  if (frame.type === 'finish') {
    requireThat(shape(frame, ['type']) && active === undefined && requestId > 0)
    phase = 'finishing'
    child.stdin.end()
    requireThat(await exited === true && phase === 'finishing')
    childInput.end()
    child = undefined
    await new Promise((resolve, reject) => send({type: 'closed'}, error => error ? reject(error) : resolve()))
    stop(false)
    return
  }
  requireThat(active !== undefined && frame.id === active.id)
  const {response} = active
  if (frame.type === 'data') {
    requireThat(shape(frame, ['type', 'id', 'index', 'data']) && frame.index === active.index++)
    const bytes = decode(frame.data, replyChunk)
    active.received += bytes.length
    requireThat(active.received <= maxReply && response.writableLength + bytes.length <= maxReply)
    if (frame.index === 0) response.writeHead(200, {'Content-Type': 'text/event-stream; charset=utf-8'})
    response.write(bytes)
  } else {
    requireThat(frame.type === 'end' && shape(frame, ['type', 'id', 'index']) &&
      frame.index === active.index && active.received > 0)
    active = undefined
    response.end()
  }
}

try {
  // The signed image must carry the actual owner-approved disposable
  // project in its read-only layer. This entry point has no fixture fallback.
  const source = '/opt/fleet/project'
  requireThat(lstatSync(source).isDirectory())
  const files = readdirSync(source).sort()
  requireThat(files.length === 2 && files[0] === 'sum.mjs' && files[1] === 'sum.test.mjs')
  mkdirSync(workdir, {mode: 0o700})
  for (const name of files) {
    const path = source + '/' + name
    const original = lstatSync(path)
    requireThat(original.isFile() && original.nlink === 1 && original.size > 0 && original.size <= 32768)
    const bytes = readFileSync(path)
    requireThat(bytes.length === original.size)
    writeFileSync(workdir + '/' + name, bytes, {flag: 'wx', mode: name === 'sum.mjs' ? 0o600 : 0o400})
  }
  deadline = setTimeout(() => stop(true), 90000)
  process.stdout.on('error', () => stop(true))
  send({type: 'boot'})
  for await (const chunk of process.stdin) {
    for (let offset = 0; offset < chunk.length; offset += maxFrame) {
      for (const frame of hostInput.push(chunk.subarray(offset, offset + maxFrame))) await accept(frame)
    }
    if (phase === 'closed') break
  }
  hostInput.end()
  if (phase !== 'closed') stop(true)
} catch { stop(true) }
