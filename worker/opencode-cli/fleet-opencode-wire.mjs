// Shared by the protected host and the Linux carrier. One bounded UTF-8
// JSON record per line, on the already attached binary pipe.
import {Buffer} from 'node:buffer'
import {TextDecoder} from 'node:util'

export const maxFrame = 60 * 1024
export const maxRequest = 32 * 1024
export const maxReply = 128 * 1024
export const replyChunk = 24 * 1024
export const maxRequests = 8
export const workdir = '/work/sample'
export const model = 'approved-assignment'
export const testCommand = '/usr/local/bin/node --test sum.test.mjs'
const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true})

export function requireThat(value) {
  if (value !== true) throw Error('OpenCode carrier held')
}

export function object(value) {
  return value !== null && typeof value === 'object' &&
    Object.getPrototypeOf(value) === Object.prototype
}

export function shape(value, keys) {
  return object(value) && Object.keys(value).length === keys.length &&
    keys.every(key => Object.hasOwn(value, key))
}

export function json(bytes) {
  const value = JSON.parse(utf8.decode(bytes))
  requireThat(object(value))
  return value
}

export function line(value) {
  requireThat(object(value))
  const bytes = Buffer.from(JSON.stringify(value) + '\n', 'utf8')
  requireThat(bytes.length <= maxFrame)
  return bytes
}

// Body limits apply to decoded bytes as well as their wire representation.
export function decode(value, max) {
  requireThat(typeof value === 'string' && value.length <= 4 * Math.ceil(max / 3))
  const bytes = Buffer.from(value, 'base64')
  requireThat(bytes.length > 0 && bytes.length <= max && bytes.toString('base64') === value)
  return bytes
}

export function decoder() {
  let partial = Buffer.alloc(0)
  function* push(chunk) {
    requireThat(Buffer.isBuffer(chunk) && chunk.length > 0 && chunk.length <= maxFrame)
    for (let offset = 0; offset < chunk.length;) {
      const newline = chunk.indexOf(10, offset)
      const end = newline === -1 ? chunk.length : newline
      const part = chunk.subarray(offset, end)
      requireThat(partial.length + part.length < maxFrame)
      partial = partial.length === 0 ? Buffer.from(part) : Buffer.concat([partial, part])
      if (newline === -1) return
      const frame = json(partial)
      partial = Buffer.alloc(0)
      offset = end + 1
      yield frame
    }
  }
  return {push, end: () => requireThat(partial.length === 0)}
}

export function inferenceBody(bytes) {
  const body = json(bytes)
  requireThat(body.model === model && body.stream === true &&
    Array.isArray(body.messages) && body.messages.length > 0 &&
    !Object.hasOwn(body, 'authorization') && !Object.hasOwn(body, 'api_key'))
  return body
}
