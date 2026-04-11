<script setup>
import { ref } from 'vue'
import { useQuery, useMutation, useQueryClient } from '@tanstack/vue-query'
import { useRouter } from 'vue-router'
import { apiKeysApi } from '../api/apikeys.js'
import StatusBadge from '../components/StatusBadge.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import DataState from '../components/DataState.vue'

const props = defineProps({ id: String })
const queryClient = useQueryClient()
const confirmDialog = ref(null)
const pendingKeyId = ref(null)

const showCreate = ref(false)
const newKeyName = ref('')
const createdKey = ref(null)
const copied = ref(false)

const { data, isLoading, error } = useQuery({
  queryKey: ['api-keys', props.id],
  queryFn: () => apiKeysApi.list(props.id),
})

const createMutation = useMutation({
  mutationFn: (body) => apiKeysApi.create(props.id, body),
  onSuccess: (result) => {
    createdKey.value = result
  },
})

const revokeMutation = useMutation({
  mutationFn: ({ keyId }) => apiKeysApi.revoke(props.id, keyId),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['api-keys', props.id] })
  },
})

const deleteMutation = useMutation({
  mutationFn: ({ keyId }) => apiKeysApi.delete(props.id, keyId),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['api-keys', props.id] })
  },
})

function submitCreate() {
  if (!newKeyName.value.trim()) return
  createMutation.mutate({ name: newKeyName.value.trim() })
}

function closeCreate() {
  showCreate.value = false
  newKeyName.value = ''
  createdKey.value = null
  copied.value = false
  createMutation.reset()
  queryClient.invalidateQueries({ queryKey: ['api-keys', props.id] })
}

async function copyKey() {
  if (!createdKey.value?.plaintext) return
  await navigator.clipboard.writeText(createdKey.value.plaintext)
  copied.value = true
  setTimeout(() => { copied.value = false }, 2000)
}

const pendingAction = ref(null) // 'revoke' or 'delete'

function revokeKey(keyId) {
  pendingKeyId.value = keyId
  pendingAction.value = 'revoke'
  confirmDialog.value?.show()
}

function deleteKey(keyId) {
  pendingKeyId.value = keyId
  pendingAction.value = 'delete'
  confirmDialog.value?.show()
}

function onConfirm() {
  if (!pendingKeyId.value) return
  if (pendingAction.value === 'delete') {
    deleteMutation.mutate({ keyId: pendingKeyId.value })
  } else {
    revokeMutation.mutate({ keyId: pendingKeyId.value })
  }
  pendingKeyId.value = null
  pendingAction.value = null
}

function formatDate(d) {
  return d ? new Date(d).toLocaleString() : '—'
}
</script>

<template>
  <div>
    <router-link
      :to="{ name: 'tenant-detail', params: { id: props.id } }"
      class="inline-flex items-center gap-1 text-sm text-gray-500 hover:text-gray-700 mb-4"
    >
      <svg class="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 19.5L8.25 12l7.5-7.5" />
      </svg>
      Back to tenant
    </router-link>

    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-bold text-gray-900">API Keys</h1>
        <p class="mt-1 text-sm text-gray-500">Manage API keys for tenant <span class="font-mono">{{ props.id }}</span></p>
      </div>
      <button
        @click="showCreate = true"
        class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 transition-colors"
      >
        Generate API Key
      </button>
    </div>

    <!-- Create / Show key dialog -->
    <Teleport to="body">
      <div v-if="showCreate" class="fixed inset-0 z-[60] flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/50" @click="closeCreate" />
        <div class="relative w-full max-w-lg rounded-xl bg-white p-6 shadow-xl">
          <!-- Show created key -->
          <template v-if="createdKey">
            <h3 class="text-lg font-semibold text-gray-900">API Key Created</h3>
            <div class="mt-4 rounded-lg border border-yellow-200 bg-yellow-50 p-4">
              <p class="text-sm font-medium text-yellow-800">Copy this key now — it will not be shown again.</p>
              <div class="mt-2 flex items-center gap-2">
                <code class="flex-1 break-all rounded-lg bg-white px-3 py-2 text-sm font-mono text-gray-900 border border-yellow-200">
                  {{ createdKey.plaintext }}
                </code>
                <button
                  @click="copyKey"
                  :class="[
                    'shrink-0 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                    copied ? 'bg-green-600 text-white' : 'bg-gray-800 text-white hover:bg-gray-700',
                  ]"
                >
                  {{ copied ? '✓ Copied' : 'Copy' }}
                </button>
              </div>
            </div>
            <div class="mt-4 grid grid-cols-2 gap-4 text-sm">
              <div><span class="text-gray-500">Key ID:</span> <span class="font-mono">{{ createdKey.id }}</span></div>
              <div><span class="text-gray-500">Name:</span> {{ createdKey.name }}</div>
            </div>
            <div class="mt-6 flex justify-end">
              <button @click="closeCreate" class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 transition-colors">Done</button>
            </div>
          </template>

          <!-- Create form -->
          <template v-else>
            <h3 class="text-lg font-semibold text-gray-900">Generate API Key</h3>
            <form @submit.prevent="submitCreate" class="mt-4 space-y-4">
              <div>
                <label class="block text-sm font-medium text-gray-700 mb-1">Key Name</label>
                <input
                  v-model="newKeyName"
                  type="text"
                  required
                  class="block w-full rounded-lg border border-gray-300 px-3 py-2 text-sm shadow-sm focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 outline-none"
                  placeholder="production-key"
                />
              </div>
              <div v-if="createMutation.error.value" class="rounded-lg border border-red-200 bg-red-50 p-3">
                <p class="text-sm text-red-700">{{ createMutation.error.value.message }}</p>
              </div>
              <div class="flex justify-end gap-3">
                <button type="button" @click="closeCreate" class="rounded-lg px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-100 transition-colors">Cancel</button>
                <button type="submit" :disabled="createMutation.isPending.value" class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50 transition-colors">
                  {{ createMutation.isPending.value ? 'Generating...' : 'Generate' }}
                </button>
              </div>
            </form>
          </template>
        </div>
      </div>
    </Teleport>

    <DataState :loading="isLoading" :error="error?.message" :empty="!data?.api_keys?.length" empty-message="No API keys generated yet.">
      <div class="mt-6 overflow-hidden rounded-xl border border-gray-200 bg-white">
        <table class="min-w-full divide-y divide-gray-200">
          <thead class="bg-gray-50">
            <tr>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Name</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">ID</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Status</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Created</th>
              <th class="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Expires</th>
              <th class="px-6 py-3" />
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-200">
            <tr v-for="key in data?.api_keys" :key="key.id" class="hover:bg-gray-50">
              <td class="whitespace-nowrap px-6 py-4 text-sm font-medium text-gray-900">{{ key.name || '—' }}</td>
              <td class="whitespace-nowrap px-6 py-4 text-sm font-mono text-gray-500">{{ key.id }}</td>
              <td class="whitespace-nowrap px-6 py-4"><StatusBadge :status="key.status" /></td>
              <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ formatDate(key.created_at) }}</td>
              <td class="whitespace-nowrap px-6 py-4 text-sm text-gray-500">{{ formatDate(key.expires_at) }}</td>
              <td class="whitespace-nowrap px-6 py-4 text-right space-x-3">
                <button
                  v-if="key.status === 'active'"
                  @click="revokeKey(key.id)"
                  class="text-sm font-medium text-yellow-600 hover:text-yellow-800"
                >
                  Revoke
                </button>
                <button
                  @click="deleteKey(key.id)"
                  class="text-sm font-medium text-red-600 hover:text-red-800"
                >
                  Delete
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </DataState>

    <ConfirmDialog
      ref="confirmDialog"
      :title="pendingAction === 'delete' ? 'Delete API Key' : 'Revoke API Key'"
      :message="pendingAction === 'delete'
        ? 'This will permanently delete this API key. This action cannot be undone.'
        : 'This will permanently revoke this API key. Any systems using it will lose access.'"
      :confirm-text="pendingAction === 'delete' ? 'Delete' : 'Revoke'"
      :destructive="true"
      @confirm="onConfirm"
    />
  </div>
</template>
