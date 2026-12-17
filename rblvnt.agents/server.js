import { createServer } from 'node:http'
import metadata from './package.json' with { type: 'json' }

export const identity = Object.freeze({ name: metadata.name, version: metadata.version })
const { name, version } = identity

export function buildServer(log = console.log) {
  const server = createServer({
    requestTimeout: 15000, headersTimeout: 10000, keepAliveTimeout: 5000,
    maxHeaderSize: 16384
  }, (req, res) => {
    const id = crypto.randomUUID()
    const health = req.url.split('?')[0] === '/healthz'
    const allowed = ['GET', 'HEAD'].includes(req.method)
    const status = !health ? 404 : !allowed ? 405 : 200
    const payload = status === 200 ? { service: name, version, status: 'ok' }
      : { error: health ? 'method_not_allowed' : 'not_found' }
    const body = JSON.stringify(payload)
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Request-Id': id,
      ...(status === 405 ? { Allow: 'GET, HEAD' } : {}),
      ...(status >= 400 ? { Connection: 'close' } : {})
    })
    res.end(req.method === 'HEAD' ? undefined : body)
    log(JSON.stringify({ time: new Date().toISOString(), id, status,
      route: health ? 'health' : 'unmatched' }))
  })
  return server
}

if (import.meta.main) {
  const port = Number(process.env.PORT ?? 8787)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid PORT')
  const host = process.env.HOST || '127.0.0.1'
  const server = buildServer()
  server.listen(port, host, () => console.log(JSON.stringify({ name, version, host, port })))
  function shutdown() {
    server.close()
    setTimeout(() => server.closeAllConnections(), 10000).unref()
  }
  process.once('SIGTERM', shutdown)
  process.once('SIGINT', shutdown)
}
