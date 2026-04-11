import { api } from './client.js'

export const agentsApi = {
  list(tenantId, params) {
    return api.get(`/tenants/${tenantId}/agents`, params)
  },
  get(tenantId, agentId) {
    return api.get(`/tenants/${tenantId}/agents/${agentId}`)
  },
  create(tenantId, body) {
    return api.post(`/tenants/${tenantId}/agents`, body)
  },
  updateStatus(tenantId, agentId, status) {
    return api.patch(`/tenants/${tenantId}/agents/${agentId}`, { status })
  },
  uploadKey(tenantId, agentId, publicKeyJwk) {
    return api.post(`/tenants/${tenantId}/agents/${agentId}/keys`, { public_key_jwk: publicKeyJwk })
  },
  revokeKey(tenantId, agentId, kid) {
    return api.delete(`/tenants/${tenantId}/agents/${agentId}/keys/${kid}`)
  },
}
