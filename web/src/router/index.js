import { createRouter, createWebHistory } from 'vue-router'

const routes = [
  {
    path: '/login',
    name: 'login',
    component: () => import('../views/LoginView.vue'),
    meta: { public: true },
  },
  {
    path: '/',
    component: () => import('../layouts/AdminLayout.vue'),
    children: [
      { path: '', name: 'dashboard', component: () => import('../views/DashboardView.vue') },
      { path: 'tenants', name: 'tenants', component: () => import('../views/TenantListView.vue') },
      { path: 'tenants/:id', name: 'tenant-detail', component: () => import('../views/TenantDetailView.vue'), props: true },
      { path: 'tenants/:tenantId/agents/:agentId', name: 'agent-detail', component: () => import('../views/AgentDetailView.vue'), props: true },
      { path: 'tenants/:id/api-keys', name: 'api-keys', component: () => import('../views/ApiKeysView.vue'), props: true },
    ],
  },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach((to) => {
  const token = localStorage.getItem('wba_admin_token')
  if (!to.meta.public && !token) {
    return { name: 'login' }
  }
})

export default router
