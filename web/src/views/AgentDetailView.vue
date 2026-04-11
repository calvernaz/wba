<script setup>
import { ref, computed } from 'vue'
import { useQuery, useMutation, useQueryClient } from '@tanstack/vue-query'
import { agentsApi } from '../api/agents.js'
import StatusBadge from '../components/StatusBadge.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import DataState from '../components/DataState.vue'

const props = defineProps({ tenantId: String, agentId: String })
const queryClient = useQueryClient()
const confirmDialog = ref(null)
const pendingAction = ref(null)
const pendingDialogConfig = ref({})

// Upload key dialog
const showUploadKey = ref(false)
const jwkInput = ref('')

const hasNoKeys = computed(() => !agent.value?.keys?.length)

const { data: agent, isLoading, error } = useQuery({
  queryKey: ['agent', props.tenantId, props.agentId],
  queryFn: () => agentsApi.get(props.tenantId, props.agentId),
})

const statusMutation = useMutation({
  mutationFn: ({ status }) => agentsApi.updateStatus(props.tenantId, props.agentId, status),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['agent', props.tenantId, props.agentId] })
  },
})

const revokeKeyMutation = useMutation({
  mutationFn: ({ kid }) => agentsApi.revokeKey(props.tenantId, props.agentId, kid),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['agent', props.tenantId, props.agentId] })
  },
})

const uploadKeyMutation = useMutation({
  mutationFn: (jwk) => agentsApi.uploadKey(props.tenantId, props.agentId, jwk),
  onSuccess: () => {
    closeUploadKey()
    queryClient.invalidateQueries({ queryKey: ['agent', props.tenantId, props.agentId] })
  },
})

function toggleStatus() {
  const newStatus = agent.value?.status === 'active' ? 'suspended' : 'active'
  pendingDialogConfig.value = {
    title: newStatus === 'suspended' ? 'Suspend Agent' : 'Activate Agent',
    message: newStatus === 'suspended'
      ? 'This agent will no longer be able to authenticate via signature verification.'
      : 'This will re-activate the agent.',
    confirmText: newStatus === 'suspended' ? 'Suspend' : 'Activate',
    destructive: newStatus === 'suspended',
  }
  pendingAction.value = () => statusMutation.mutate({ status: newStatus })
  confirmDialog.value?.show()
}

function revokeKey(kid) {
  pendingDialogConfig.value = {
    title: 'Revoke Key',
    message: `Revoke key ${kid.slice(0, 12)}…? This cannot be undone.`,
    confirmText: 'Revoke',
    destructive: true,
  }
  pendingAction.value = () => revokeKeyMutation.mutate({ kid })
  confirmDialog.value?.show()
}

function onConfirm() {
  pendingAction.value?.()
  pendingAction.value = null
}

function submitUploadKey() {
  if (!jwkInput.value.trim()) return
  try {
    const jwk = JSON.parse(jwkInput.value.trim())
    uploadKeyMutation.mutate(jwk)
  } catch {
    // invalid JSON — mutation error will show
  }
}

function closeUploadKey() {
  showUploadKey.value = false
  jwkInput.value = ''
  uploadKeyMutation.reset()
}

function isExpired(key) {
  return key.expires_at && new Date(key.expires_at) < new Date()
}

function formatDate(d) {
  return d ? new Date(d).toLocaleString() : '—'
}
</script>

<template>
  <div>
    <router-link
      :to="{ name: 'tenant-detail', params: { id: props.tenantId } }"
      class="inline-flex items-center gap-1 text-sm text-gray-500 hover:text-gray-700 mb-4"
    >
      <svg class="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 19.5L8.25 12l7.5-7.5" />
      </svg>
      Back to tenant
    </router-link>

    <DataState :loading="isLoading" :error="error?.message">
      <div class="flex items-start justify-between">
        <div>
          <h1 class="text-2xl font-bold text-gray-900">{{ agent?.domain }}</h1>
          <p class="mt-1 text-sm text-gray-500">{{ agent?.name || 'Unnamed agent' }} · <span class="font-mono">{{ agent?.id }}</span></p>
        </div>
        <button
          @click="toggleStatus"
          :class="[
            'rounded-lg px-4 py-2 text-sm font-medium text-white transition-colors',
            agent?.status === 'active'
              ? 'bg-yellow-600 hover:bg-yellow-700'
              : 'bg-green-600 hover:bg-green-700',
          ]"
        >
          {{ agent?.status === 'active' ? 'Suspend' : 'Activate' }}
        </button>
      </div>

      <!-- Agent info -->
      <div class="mt-6 rounded-xl border border-gray-200 bg-white p-6">
        <dl class="grid grid-cols-1 gap-4 sm:grid-cols-4">
          <div>
            <dt class="text-sm font-medium text-gray-500">Status</dt>
            <dd class="mt-1"><StatusBadge :status="agent?.status || 'active'" /></dd>
          </div>
          <div>
            <dt class="text-sm font-medium text-gray-500">Domain</dt>
            <dd class="mt-1 text-sm text-gray-900 font-mono">{{ agent?.domain }}</dd>
          </div>
          <div>
            <dt class="text-sm font-medium text-gray-500">Created</dt>
            <dd class="mt-1 text-sm text-gray-900">{{ formatDate(agent?.created_at) }}</dd>
          </div>
          <div>
            <dt class="text-sm font-medium text-gray-500">Updated</dt>
            <dd class="mt-1 text-sm text-gray-900">{{ formatDate(agent?.updated_at) }}</dd>
          </div>
        </dl>
      </div>

      <!-- No keys warning -->
      <div v-if="hasNoKeys" class="mt-6 rounded-xl border border-amber-200 bg-amber-50 p-4">
        <div class="flex items-start gap-3">
          <svg class="h-5 w-5 text-amber-600 mt-0.5 shrink-0" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126ZM12 15.75h.007v.008H12v-.008Z" />
          </svg>
          <div>
            <h3 class="text-sm font-medium text-amber-800">No public keys registered</h3>
            <p class="mt-1 text-sm text-amber-700">This agent has no keys and cannot participate in WBA signing. Upload a public key or register one via the API.</p>
          </div>
        </div>
      </div>

      <!-- Keys table -->
      <div class="mt-8">
        <div class="flex items-center justify-between">
          <h2 class="text-lg font-semibold text-gray-900">Public Keys</h2>
          <button
            @click="showUploadKey = true"
            class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 transition-colors"
          >
            Upload Key
          </button>
        </div>
        <div class="mt-4 overflow-hidden rounded-xl border border-gray-200 bg-white">
          <table v-if="agent?.keys?.length" class="min-w-full divide-y divide-gray-200">
            <thead class="bg-gray-50">
              <tr>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">KID</th>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Status</th>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Not Before</th>
                <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Expires</th>
                <th class="px-6 py-3" />
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-200">
              <tr v-for="key in agent.keys" :key="key.kid" class="hover:bg-gray-50">
                <td class="whitespace-nowrap px-6 py-4 text-sm font-mono text-gray-900">{{ key.kid.slice(0, 16) }}…</td>
                <td class="whitespace-nowrap px-6 py-4">
                  <StatusBadge :status="isExpired(key) ? 'expired' : (key.active ? 'active' : 'revoked')" />
                </td>
                <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ formatDate(key.not_before) }}</td>
                <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ formatDate(key.expires_at) }}</td>
                <td class="whitespace-nowrap px-6 py-4 text-right">
                  <button
                    v-if="key.active && !isExpired(key)"
                    @click="revokeKey(key.kid)"
                    class="text-sm font-medium text-red-600 hover:text-red-800"
                  >
                    Revoke
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
          <div v-else class="py-8 text-center text-sm text-gray-500">No keys found for this agent.</div>
        </div>
      </div>

      <!-- Directory URL -->
      <div class="mt-8 rounded-xl border border-gray-200 bg-white p-6">
        <h2 class="text-lg font-semibold text-gray-900">Directory URL</h2>
        <div class="mt-3 flex items-center gap-2">
          <code class="flex-1 rounded-lg bg-gray-100 px-4 py-2 text-sm text-gray-800 font-mono">
            /directories/{{ props.tenantId }}/{{ agent?.id }}/.well-known/http-message-signatures-directory
          </code>
        </div>
        <p class="mt-2 text-xs text-gray-500">This is the tenant-scoped path for this agent's JWKS directory.</p>
      </div>
    </DataState>

    <ConfirmDialog
      ref="confirmDialog"
      v-bind="pendingDialogConfig"
      @confirm="onConfirm"
    />

    <!-- Upload Key Dialog -->
    <Teleport to="body">
      <div v-if="showUploadKey" class="fixed inset-0 z-[60] flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/50" @click="closeUploadKey" />
        <div class="relative w-full max-w-lg rounded-xl bg-white p-6 shadow-xl">
          <h3 class="text-lg font-semibold text-gray-900">Upload Public Key</h3>
          <p class="mt-1 text-sm text-gray-500">Paste the agent's Ed25519 public key in JWK format. The KID will be computed as the JWK SHA-256 Thumbprint.</p>
          <form @submit.prevent="submitUploadKey" class="mt-4 space-y-4">
            <div>
              <label class="block text-sm font-medium text-gray-700 mb-1">Public Key JWK <span class="text-red-500">*</span></label>
              <textarea
                v-model="jwkInput"
                rows="6"
                required
                class="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm font-mono shadow-sm focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 outline-none"
                placeholder='{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}'
              />
            </div>
            <div v-if="uploadKeyMutation.error.value" class="rounded-lg border border-red-200 bg-red-50 p-3">
              <p class="text-sm text-red-700">{{ uploadKeyMutation.error.value.message }}</p>
            </div>
            <div class="flex justify-end gap-3">
              <button type="button" @click="closeUploadKey" class="rounded-lg px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-100 transition-colors">Cancel</button>
              <button type="submit" :disabled="uploadKeyMutation.isPending.value" class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50 transition-colors">
                {{ uploadKeyMutation.isPending.value ? 'Uploading...' : 'Upload Key' }}
              </button>
            </div>
          </form>
        </div>
      </div>
    </Teleport>
  </div>
</template>
