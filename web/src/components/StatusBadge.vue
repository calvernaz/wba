<script setup>
const props = defineProps({
  status: { type: String, required: true },
})

const styles = {
  active: 'bg-green-50 text-green-700 ring-green-600/20',
  suspended: 'bg-yellow-50 text-yellow-700 ring-yellow-600/20',
  revoked: 'bg-red-50 text-red-700 ring-red-600/20',
  expired: 'bg-gray-50 text-gray-600 ring-gray-500/20',
}
</script>

<template>
  <span
    :class="[
      'inline-flex items-center rounded-md px-2 py-1 text-xs font-medium ring-1 ring-inset',
      styles[status] || styles.active,
    ]"
  >
    {{ status }}
  </span>
</template>
