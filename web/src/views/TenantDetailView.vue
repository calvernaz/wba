<script setup>
import { ref, computed } from 'vue'
import { useQuery, useMutation, useQueryClient } from '@tanstack/vue-query'
import { useRouter } from 'vue-router'
import { tenantsApi } from '../api/tenants.js'
import { agentsApi } from '../api/agents.js'
import StatusBadge from '../components/StatusBadge.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import DataState from '../components/DataState.vue'

const props = defineProps({ id: String })
const router = useRouter()
const queryClient = useQueryClient()
const confirmDialog = ref(null)
const pendingAction = ref(null)

// Register agent dialog state
const showRegister = ref(false)
const agentForm = ref({ domain: '', name: '', description: '', publicKeyJwk: '' })

const { data: tenant, isLoading: tenantLoading, error: tenantError } = useQuery({
  queryKey: ['tenant', props.id],
  queryFn: () => tenantsApi.get(props.id),
})

const { data: agentsData, isLoading: agentsLoading } = useQuery({
  queryKey: ['tenant-agents', props.id],
  queryFn: () => agentsApi.list(props.id),
})

const statusMutation = useMutation({
  mutationFn: ({ status }) => tenantsApi.update(props.id, { status }),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['tenant', props.id] })
    queryClient.invalidateQueries({ queryKey: ['tenants'] })
  },
})

const createAgentMutation = useMutation({
  mutationFn: (body) => agentsApi.create(props.id, body),
  onSuccess: () => {
    closeRegister()
    queryClient.invalidateQueries({ queryKey: ['tenant-agents', props.id] })
  },
})

function toggleStatus() {
  const newStatus = tenant.value?.status === 'active' ? 'suspended' : 'active'
  pendingAction.value = () => statusMutation.mutate({ status: newStatus })
  confirmDialog.value?.show()
}

function onConfirm() {
  pendingAction.value?.()
  pendingAction.value = null
}

function submitRegister() {
  if (!agentForm.value.name.trim()) return
  const body = {
    name: agentForm.value.name.trim(),
    description: agentForm.value.description.trim(),
  }
  if (agentForm.value.domain.trim()) {
    body.domain = agentForm.value.domain.trim()
  }
  if (agentForm.value.publicKeyJwk.trim()) {
    try {
      body.public_key_jwk = JSON.parse(agentForm.value.publicKeyJwk.trim())
    } catch {
      return // will be caught by the textarea validation below
    }
  }
  createAgentMutation.mutate(body)
}

function closeRegister() {
  showRegister.value = false
  agentForm.value = { domain: '', name: '', description: '', publicKeyJwk: '' }
  createAgentMutation.reset()
}
</script>

<template>
  <div>
    <!-- Back link -->
    <router-link to="/tenants" class="inline-flex items-center gap-1 text-sm text-gray-500 hover:text-gray-700 mb-4">
      <svg class="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 19.5L8.25 12l7.5-7.5" />
      </svg>
      Back to tenants
    </router-link>

    <DataState :loading="tenantLoading" :error="tenantError?.message">
      <div class="flex items-start justify-between">
        <div>
          <h1 class="text-2xl font-bold text-gray-900">{{ tenant?.name || tenant?.id }}</h1>
          <p class="mt-1 text-sm text-gray-500 font-mono">{{ tenant?.id }}</p>
        </div>
        <div class="flex gap-2">
          <button
            @click="showRegister = true"
            class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 transition-colors"
          >
            Register Agent
          </button>
          <router-link
            :to="{ name: 'api-keys', params: { id: props.id } }"
            class="rounded-lg border border-gray-300 px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 transition-colors"
          >
            API Keys
          </router-link>
          <button
            @click="toggleStatus"
            :class="[
              'rounded-lg px-4 py-2 text-sm font-medium text-white transition-colors',
              tenant?.status === 'active'
                ? 'bg-yellow-600 hover:bg-yellow-700'
                : 'bg-green-600 hover:bg-green-700',
            ]"
          >
            {{ tenant?.status === 'active' ? 'Suspend' : 'Activate' }}
          </button>
        </div>
      </div>

      <!-- Tenant info card -->
      <div class="mt-6 rounded-xl border border-gray-200 bg-white p-6">
        <dl class="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div>
            <dt class="text-sm font-medium text-gray-500">Status</dt>
            <dd class="mt-1"><StatusBadge :status="tenant?.status || 'active'" /></dd>
          </div>
          <div>
            <dt class="text-sm font-medium text-gray-500">Created</dt>
            <dd class="mt-1 text-sm text-gray-900">{{ tenant?.created_at ? new Date(tenant.created_at).toLocaleString() : '—' }}</dd>
          </div>
          <div>
            <dt class="text-sm font-medium text-gray-500">Updated</dt>
            <dd class="mt-1 text-sm text-gray-900">{{ tenant?.updated_at ? new Date(tenant.updated_at).toLocaleString() : '—' }}</dd>
          </div>
        </dl>
      </div>

      <!-- Agents table -->
      <div class="mt-8">
        <h2 class="text-lg font-semibold text-gray-900">Agents</h2>
        <div class="mt-4 overflow-hidden rounded-xl border border-gray-200 bg-white">
          <DataState :loading="agentsLoading" :empty="!agentsData?.agents?.length" empty-message="No agents registered for this tenant.">
            <table class="min-w-full divide-y divide-gray-200">
              <thead class="bg-gray-50">
                <tr>
                  <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Domain</th>
                  <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Name</th>
                  <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Status</th>
                  <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Keys</th>
                  <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Created</th>
                  <th class="px-6 py-3" />
                </tr>
              </thead>
              <tbody class="divide-y divide-gray-200">
                <tr v-for="a in agentsData?.agents" :key="a.id" class="hover:bg-gray-50">
                  <td class="whitespace-nowrap px-6 py-4 text-sm font-medium text-gray-900">{{ a.domain }}</td>
                  <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ a.name || '—' }}</td>
                  <td class="whitespace-nowrap px-6 py-4">
                    <StatusBadge :status="a.status" />
                    <span v-if="(a.key_count ?? 0) === 0" class="ml-2 inline-flex items-center rounded-md bg-orange-50 px-2 py-1 text-xs font-medium text-orange-700 ring-1 ring-inset ring-orange-600/20">no keys</span>
                  </td>
                  <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ a.key_count ?? 0 }}</td>
                  <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ new Date(a.created_at).toLocaleDateString() }}</td>
                  <td class="whitespace-nowrap px-6 py-4 text-right">
                    <router-link
                      :to="{ name: 'agent-detail', params: { tenantId: props.id, agentId: a.id } }"
                      class="text-sm font-medium text-indigo-600 hover:text-indigo-800"
                    >
                      View →
                    </router-link>
                  </td>
                </tr>
              </tbody>
            </table>
          </DataState>
        </div>
      </div>
    </DataState>

    <ConfirmDialog
      ref="confirmDialog"
      :title="tenant?.status === 'active' ? 'Suspend Tenant' : 'Activate Tenant'"
      :message="tenant?.status === 'active'
        ? 'Suspending this tenant will prevent all their agents from authenticating. Are you sure?'
        : 'This will re-activate the tenant and restore access.'"
      :confirm-text="tenant?.status === 'active' ? 'Suspend' : 'Activate'"
      :destructive="tenant?.status === 'active'"
      @confirm="onConfirm"
    />

    <!-- Register Agent Dialog -->
    <Teleport to="body">
      <div v-if="showRegister" class="fixed inset-0 z-[60] flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/50" @click="closeRegister" />
        <div class="relative w-full max-w-lg rounded-xl bg-white p-6 shadow-xl">
          <h3 class="text-lg font-semibold text-gray-900">Register Agent</h3>
          <p class="mt-1 text-sm text-gray-500">Register a new agent for this tenant.</p>
          <form @submit.prevent="submitRegister" class="mt-4 space-y-4">
            <div>
              <label class="block text-sm font-medium text-gray-700 mb-1">Domain <span class="text-gray-400 font-normal">(optional)</span></label>
              <input
                v-model="agentForm.domain"
                type="text"
                class="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm shadow-sm focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 outline-none"
                placeholder="agent.example.com"
              />
              <p class="mt-1 text-xs text-gray-500">Override the agent's domain. If omitted, the managed server domain is used.</p>
            </div>
            <div>
              <label class="block text-sm font-medium text-gray-700 mb-1">Name <span class="text-red-500">*</span></label>
              <input
                v-model="agentForm.name"
                type="text"
                required
                class="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm shadow-sm focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 outline-none"
                placeholder="My Bot Agent"
              />
            </div>
            <div>
              <label class="block text-sm font-medium text-gray-700 mb-1">Description</label>
              <textarea
                v-model="agentForm.description"
                rows="2"
                class="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm shadow-sm focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 outline-none"
                placeholder="Optional description of this agent's purpose"
              />
            </div>
            <div>
              <label class="block text-sm font-medium text-gray-700 mb-1">Public Key JWK <span class="text-gray-400 font-normal">(optional)</span></label>
              <textarea
                v-model="agentForm.publicKeyJwk"
                rows="4"
                class="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm font-mono shadow-sm focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 outline-none"
                placeholder='{"kty":"OKP","crv":"Ed25519","x":"..."}'
              />
              <p class="mt-1 text-xs text-gray-500">Paste the agent's Ed25519 public key in JWK format. If omitted, the agent can be registered now and keys added later.</p>
            </div>
            <div v-if="createAgentMutation.error.value" class="rounded-lg border border-red-200 bg-red-50 p-3">
              <p class="text-sm text-red-700">{{ createAgentMutation.error.value.message }}</p>
            </div>
            <div class="flex justify-end gap-3">
              <button type="button" @click="closeRegister" class="rounded-lg px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-100 transition-colors">Cancel</button>
              <button type="submit" :disabled="createAgentMutation.isPending.value" class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50 transition-colors">
                {{ createAgentMutation.isPending.value ? 'Registering...' : 'Register' }}
              </button>
            </div>
          </form>
        </div>
      </div>
    </Teleport>
  </div>
</template>
