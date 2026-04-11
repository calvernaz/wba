<script setup>
import { ref } from 'vue'
import { useQuery, useMutation, useQueryClient } from '@tanstack/vue-query'
import { tenantsApi } from '../api/tenants.js'
import StatusBadge from '../components/StatusBadge.vue'
import PaginationBar from '../components/PaginationBar.vue'
import DataState from '../components/DataState.vue'

const queryClient = useQueryClient()
const page = ref(1)
const showCreate = ref(false)
const newTenant = ref({ name: '' })

const { data, isLoading, error } = useQuery({
  queryKey: ['tenants', page],
  queryFn: () => tenantsApi.list({ page: page.value, limit: 20 }),
})

const createMutation = useMutation({
  mutationFn: (body) => tenantsApi.create(body),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['tenants'] })
    showCreate.value = false
    newTenant.value = { name: '' }
  },
})

function submitCreate() {
  if (!newTenant.value.name.trim()) return
  createMutation.mutate({ name: newTenant.value.name.trim() })
}
</script>

<template>
  <div>
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-bold text-gray-900">Tenants</h1>
        <p class="mt-1 text-sm text-gray-500">Manage platform tenants and their access</p>
      </div>
      <button
        @click="showCreate = true"
        class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 transition-colors"
      >
        Create Tenant
      </button>
    </div>

    <!-- Create dialog -->
    <Teleport to="body">
      <div v-if="showCreate" class="fixed inset-0 z-[60] flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/50" @click="showCreate = false" />
        <div class="relative w-full max-w-md rounded-xl bg-white p-6 shadow-xl">
          <h3 class="text-lg font-semibold text-gray-900">Create Tenant</h3>
          <form @submit.prevent="submitCreate" class="mt-4 space-y-4">
            <div>
              <label class="block text-sm font-medium text-gray-700 mb-1">Name</label>
              <input
                v-model="newTenant.name"
                type="text"
                required
                class="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm shadow-sm focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 outline-none"
                placeholder="Acme Corp"
              />
            </div>
            <div v-if="createMutation.error.value" class="rounded-lg border border-red-200 bg-red-50 p-3">
              <p class="text-sm text-red-700">{{ createMutation.error.value.message }}</p>
            </div>
            <div class="flex justify-end gap-3">
              <button type="button" @click="showCreate = false" class="rounded-lg px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-100 transition-colors">Cancel</button>
              <button type="submit" :disabled="createMutation.isPending.value" class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50 transition-colors">
                {{ createMutation.isPending.value ? 'Creating...' : 'Create' }}
              </button>
            </div>
          </form>
        </div>
      </div>
    </Teleport>

    <DataState :loading="isLoading" :error="error?.message" :empty="!data?.tenants?.length" empty-message="No tenants yet. Create one to get started.">
      <div class="mt-6 overflow-hidden rounded-xl border border-gray-200 bg-white">
        <table class="min-w-full divide-y divide-gray-200">
          <thead class="bg-gray-50">
            <tr>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Name</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">ID</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Status</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Agents</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Created</th>
              <th class="px-6 py-3" />
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-200">
            <tr v-for="t in data?.tenants" :key="t.id" class="hover:bg-gray-50">
              <td class="whitespace-nowrap px-6 py-4 text-sm font-medium text-gray-900">{{ t.name || t.id }}</td>
              <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500 font-mono">{{ t.id }}</td>
              <td class="whitespace-nowrap px-6 py-4"><StatusBadge :status="t.status" /></td>
              <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ t.agent_count ?? 0 }}</td>
              <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ new Date(t.created_at).toLocaleDateString() }}</td>
              <td class="whitespace-nowrap px-6 py-4 text-right">
                <router-link
                  :to="{ name: 'tenant-detail', params: { id: t.id } }"
                  class="text-sm font-medium text-indigo-600 hover:text-indigo-800"
                >
                  View →
                </router-link>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <PaginationBar
        v-if="data"
        :page="page"
        :total-pages="data.total_pages || 1"
        :total="data.total || 0"
        @update:page="page = $event"
      />
    </DataState>
  </div>
</template>
