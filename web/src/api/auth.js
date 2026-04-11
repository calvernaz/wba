import { api } from './client.js'

export const authApi = {
  login(username, password) {
    return api.post('/auth/login', { username, password })
  },
  me() {
    return api.get('/auth/me')
  },
}
