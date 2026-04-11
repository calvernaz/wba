<script setup>
defineProps({
  page: { type: Number, default: 1 },
  totalPages: { type: Number, default: 1 },
  total: { type: Number, default: 0 },
})

const emit = defineEmits(['update:page'])
</script>

<template>
  <div v-if="totalPages > 1" class="flex items-center justify-between border-t border-gray-200 pt-4">
    <p class="text-sm text-gray-500">{{ total }} total results</p>
    <div class="flex items-center gap-2">
      <button
        :disabled="page <= 1"
        @click="emit('update:page', page - 1)"
        class="rounded-lg border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
      >
        Previous
      </button>
      <span class="text-sm text-gray-500">Page {{ page }} of {{ totalPages }}</span>
      <button
        :disabled="page >= totalPages"
        @click="emit('update:page', page + 1)"
        class="rounded-lg border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
      >
        Next
      </button>
    </div>
  </div>
</template>
