<script setup>
defineProps({
  title: String,
  value: [String, Number],
  subtitle: String,
  trend: String,
  color: { type: String, default: 'indigo' },
})

const colorMap = {
  indigo: 'bg-indigo-50 text-indigo-600',
  green: 'bg-green-50 text-green-600',
  yellow: 'bg-yellow-50 text-yellow-600',
  red: 'bg-red-50 text-red-600',
  gray: 'bg-gray-50 text-gray-600',
}
</script>

<template>
  <div class="rounded-xl border border-gray-200 bg-white p-6">
    <div class="flex items-center gap-3">
      <div :class="['flex h-10 w-10 items-center justify-center rounded-lg', colorMap[color]]">
        <slot name="icon">
          <svg class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor">
            <path stroke-linecap="round" stroke-linejoin="round" d="M3.75 3v18m0 0h16.5M7.5 16.5l3.75-3.75 3 3 4.5-6" />
            <path stroke-linecap="round" stroke-linejoin="round" d="M17.25 9.75h1.5v1.5" />
          </svg>
        </slot>
      </div>
      <p class="text-sm font-medium text-gray-500">{{ title }}</p>
    </div>
    <p class="mt-4 text-3xl font-semibold text-gray-900">{{ value }}</p>
    <p v-if="subtitle" class="mt-1 text-sm text-gray-500">{{ subtitle }}</p>
  </div>
</template>
