import { api } from './client.js'

export const tenantsApi = {
  list(params) {
    return api.get('/tenants', params)
  },
  get(id) {
    return api.get(`/tenants/${id}`)
  },
  create(body) {
    return api.post('/tenants', body)
  },
  update(id, body) {
    return api.patch(`/tenants/${id}`, body)
  },
}
