import { api } from './client.js'

export const apiKeysApi = {
  list(tenantId) {
    return api.get(`/tenants/${tenantId}/api-keys`)
  },
  create(tenantId, body) {
    return api.post(`/tenants/${tenantId}/api-keys`, body)
  },
  revoke(tenantId, keyId) {
    return api.patch(`/tenants/${tenantId}/api-keys/${keyId}/revoke`)
  },
  delete(tenantId, keyId) {
    return api.delete(`/tenants/${tenantId}/api-keys/${keyId}`)
  },
}
