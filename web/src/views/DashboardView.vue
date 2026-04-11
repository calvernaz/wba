<script setup>
import { useQuery } from '@tanstack/vue-query'
import { statsApi } from '../api/stats.js'
import StatCard from '../components/StatCard.vue'
import DataState from '../components/DataState.vue'

const { data: stats, isLoading, error } = useQuery({
  queryKey: ['stats'],
  queryFn: () => statsApi.overview(),
})
</script>

<template>
  <div>
    <h1 class="text-2xl font-bold text-gray-900">Dashboard</h1>
    <p class="mt-1 text-sm text-gray-500">Platform overview and key metrics</p>

    <DataState :loading="isLoading" :error="error?.message" :empty="false">
      <div class="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total Tenants"
          :value="stats?.tenants?.total ?? '—'"
          :subtitle="`${stats?.tenants?.active ?? 0} active`"
          color="indigo"
        >
          <template #icon>
            <svg class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" d="M3.75 21h16.5M4.5 18V6.75A2.25 2.25 0 016.75 4.5h10.5A2.25 2.25 0 0119.5 6.75V18M9 21v-4.5a.75.75 0 01.75-.75h4.5a.75.75 0 01.75.75V21M8.25 8.25h.008v.008H8.25V8.25zm0 3h.008v.008H8.25v-.008zm0 3h.008v.008H8.25v-.008zm3.75-6h.008v.008H12v-.008zm0 3h.008v.008H12v-.008zm0 3h.008v.008H12v-.008zm3.75-6h.008v.008h-.008V8.25zm0 3h.008v.008h-.008v-.008zm0 3h.008v.008h-.008v-.008z" />
            </svg>
          </template>
        </StatCard>
        <StatCard
          title="Total Agents"
          :value="stats?.agents?.total ?? '—'"
          :subtitle="`${stats?.agents?.active ?? 0} active`"
          color="green"
        >
          <template #icon>
            <svg class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 17.25h3.375A1.875 1.875 0 0021 15.375V8.625A1.875 1.875 0 0019.125 6.75H15.75m-7.5 10.5H4.875A1.875 1.875 0 013 15.375V8.625A1.875 1.875 0 014.875 6.75H8.25" />
              <path stroke-linecap="round" stroke-linejoin="round" d="M9 15.75h6a1.5 1.5 0 001.5-1.5V9.75a1.5 1.5 0 00-1.5-1.5H9a1.5 1.5 0 00-1.5 1.5v4.5A1.5 1.5 0 009 15.75z" />
              <path stroke-linecap="round" stroke-linejoin="round" d="M10.5 18.75h3M12 15.75v3" />
            </svg>
          </template>
        </StatCard>
        <StatCard
          title="Active Keys"
          :value="stats?.keys?.active ?? '—'"
          :subtitle="`${stats?.keys?.expiring_soon ?? 0} expiring soon`"
          color="yellow"
        >
          <template #icon>
            <svg class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 8.25a3.75 3.75 0 11-7.5 0 3.75 3.75 0 017.5 0z" />
              <path stroke-linecap="round" stroke-linejoin="round" d="M12 12v8.25m0 0l-2.25-2.25M12 20.25l2.25-2.25M15 14.25h2.25l1.5-1.5-1.5-1.5H15" />
            </svg>
          </template>
        </StatCard>
        <StatCard
          title="API Keys"
          :value="stats?.api_keys?.total ?? '—'"
          :subtitle="`${stats?.api_keys?.active ?? 0} active`"
          color="gray"
        >
          <template #icon>
            <svg class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 5.25a3 3 0 11-4.243 4.243L10.5 10.5H7.875a1.125 1.125 0 00-1.125 1.125v1.125H5.625A1.125 1.125 0 004.5 13.875V15h1.125a1.125 1.125 0 011.125 1.125v1.125h1.125A1.125 1.125 0 009 18.375V17.25h1.125a1.125 1.125 0 001.125-1.125V15l4.257-4.257a3 3 0 000-4.243z" />
              <path stroke-linecap="round" stroke-linejoin="round" d="M14.25 6.75l3 3" />
            </svg>
          </template>
        </StatCard>
      </div>

      <!-- Recent agents -->
      <div class="mt-8">
        <h2 class="text-lg font-semibold text-gray-900">Recent Agents</h2>
        <div class="mt-4 overflow-hidden rounded-xl border border-gray-200 bg-white">
          <table v-if="stats?.recent_agents?.length" class="min-w-full divide-y divide-gray-200">
            <thead class="bg-gray-50">
              <tr>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Domain</th>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Tenant</th>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Status</th>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Created</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-200">
              <tr v-for="agent in stats?.recent_agents" :key="agent.id" class="hover:bg-gray-50">
                <td class="whitespace-nowrap px-6 py-4 text-sm font-medium text-gray-900">{{ agent.domain }}</td>
                <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ agent.tenant_id }}</td>
                <td class="whitespace-nowrap px-6 py-4">
                  <span :class="[
                    'inline-flex items-center rounded-md px-2 py-1 text-xs font-medium ring-1 ring-inset',
                    agent.status === 'active' ? 'bg-green-50 text-green-700 ring-green-600/20' : 'bg-yellow-50 text-yellow-700 ring-yellow-600/20',
                  ]">{{ agent.status }}</span>
                </td>
                <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ new Date(agent.created_at).toLocaleDateString() }}</td>
              </tr>
            </tbody>
          </table>
          <div v-else class="py-8 text-center text-sm text-gray-500">No agents registered yet.</div>
        </div>
      </div>
    </DataState>
  </div>
</template>
