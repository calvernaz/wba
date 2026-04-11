<script setup>
defineProps({
  loading: { type: Boolean, default: false },
  error: { type: String, default: '' },
  empty: { type: Boolean, default: false },
  emptyMessage: { type: String, default: 'No data found.' },
})
</script>

<template>
  <div>
    <!-- Loading -->
    <div v-if="loading" class="flex justify-center py-12">
      <div class="h-8 w-8 animate-spin rounded-full border-4 border-gray-200 border-t-indigo-600" />
    </div>

    <!-- Error -->
    <div v-else-if="error" class="rounded-lg border border-red-200 bg-red-50 p-4">
      <p class="text-sm text-red-700">{{ error }}</p>
    </div>

    <!-- Empty -->
    <div v-else-if="empty" class="py-12 text-center">
      <p class="text-sm text-gray-500">{{ emptyMessage }}</p>
    </div>

    <!-- Content -->
    <slot v-else />
  </div>
</template>
