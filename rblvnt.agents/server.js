import { createServer } from 'node:http'
import { serve, identity } from './worker.js'

const { name, version } = identity

export function buildServer(log = console.log) {
  const server = createServer({
    requestTimeout: 15000, headersTimeout: 10000, keepAliveTimeout: 5000,
    maxHeaderSize: 16384
  }, async (req, res) => {
    const response = await serve(new Request('http://localhost'+req.url,{method:req.method,headers:req.headers,...(['GET','HEAD'].includes(req.method)?{}:{body:req,duplex:'half'})}),log)
    if (response.status >= 400) res.setHeader('Connection', 'close')
    res.writeHead(response.status, Object.fromEntries(response.headers))
    res.end(await response.text())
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

