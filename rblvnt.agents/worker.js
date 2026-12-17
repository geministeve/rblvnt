export const identity = Object.freeze({ name: 'rblvnt.agents', version: '0.1.0' })

export function handle(path, method, log = console.log) {
  const { name, version } = identity
  const id = crypto.randomUUID()
  const health = path === '/healthz'
  const allowed = ['GET', 'HEAD'].includes(method)
  const status = !health ? 404 : !allowed ? 405 : 200
  const payload = status === 200 ? { service: name, version, status: 'ok' }
    : { error: health ? 'method_not_allowed' : 'not_found' }
  const body = JSON.stringify(payload)
  log(JSON.stringify({ time: new Date().toISOString(), id, status,
    route: health ? 'health' : 'unmatched' }))
  return new Response(method === 'HEAD' ? null : body, {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Request-Id': id,
      ...(status === 405 ? { Allow: 'GET, HEAD' } : {})
    }
  })
}

export default {
  fetch(request) {
    return handle(new URL(request.url).pathname, request.method)
  }
}
