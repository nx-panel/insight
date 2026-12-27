<script setup lang="ts">
import { computed } from 'vue'
import { remarkOf } from '../inbounds'

// An inbound by its tag, with the panel's remark after it when it has one.
const props = defineProps<{ node: number; tag: string; network?: string }>()
const remark = computed(() => remarkOf(props.node, props.tag))
</script>

<template>
  <span class="mono ltr">{{ tag }}{{ network ? '/' + network : '' }}</span>
  <bdi v-if="remark" class="remark muted"> {{ remark }}</bdi>
</template>

<style scoped>
.mono {
  white-space: nowrap;
}
.remark {
  margin-inline-start: 0.35rem;
}
</style>
