<script setup>
import { ref } from 'vue'

const props = defineProps({
  title: { type: String, default: 'Are you sure?' },
  message: { type: String, default: '' },
  confirmText: { type: String, default: 'Confirm' },
  cancelText: { type: String, default: 'Cancel' },
  destructive: { type: Boolean, default: false },
})

const emit = defineEmits(['confirm', 'cancel'])
const open = ref(false)

function show() { open.value = true }
function hide() { open.value = false; emit('cancel') }
function confirm() { open.value = false; emit('confirm') }

defineExpose({ show, hide })
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="fixed inset-0 z-[60] flex items-center justify-center p-4">
      <div class="fixed inset-0 bg-black/50" @click="hide" />
      <div class="relative w-full max-w-md rounded-xl bg-white p-6 shadow-xl">
        <h3 class="text-lg font-semibold text-gray-900">{{ title }}</h3>
        <p class="mt-2 text-sm text-gray-500">{{ message }}</p>
        <div class="mt-6 flex justify-end gap-3">
          <button
            @click="hide"
            class="rounded-lg px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-100 transition-colors"
          >
            {{ cancelText }}
          </button>
          <button
            @click="confirm"
            :class="[
              'rounded-lg px-4 py-2 text-sm font-medium text-white transition-colors',
              destructive ? 'bg-red-600 hover:bg-red-700' : 'bg-indigo-600 hover:bg-indigo-700',
            ]"
          >
            {{ confirmText }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
