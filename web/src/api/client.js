const BASE = '/admin/v1'

class ApiError extends Error {
  constructor(status, body) {
    super(body?.error || `Request failed (${status})`)
    this.status = status
    this.body = body
  }
}

async function request(method, path, { body, params } = {}) {
  const url = new URL(BASE + path, window.location.origin)
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, v)
    }
  }

  const headers = { 'Content-Type': 'application/json' }
  const token = localStorage.getItem('wba_admin_token')
  if (token) headers['Authorization'] = `Bearer ${token}`

  const res = await fetch(url, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  })

  if (res.status === 401) {
    localStorage.removeItem('wba_admin_token')
    window.location.href = '/login'
    throw new ApiError(401, { error: 'Unauthorized' })
  }

  const data = res.headers.get('content-type')?.includes('json')
    ? await res.json()
    : null

  if (!res.ok) throw new ApiError(res.status, data)
  return data
}

export const api = {
  get: (path, params) => request('GET', path, { params }),
  post: (path, body) => request('POST', path, { body }),
  patch: (path, body) => request('PATCH', path, { body }),
  delete: (path) => request('DELETE', path),
}

export { ApiError }
