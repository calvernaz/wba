import { api } from './client.js'

export const statsApi = {
  overview() {
    return api.get('/stats')
  },
}
