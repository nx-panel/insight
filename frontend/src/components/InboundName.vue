<script setup lang="ts">
import { computed } from 'vue'
import { inboundNames } from '../inbounds'

// An inbound by the name picked: its tag, remark or protocol, or all of them.
const props = defineProps<{ node: number; tag: string; network?: string }>()
const names = computed(() => inboundNames(props.node, props.tag))
const every = computed(() => inboundNames(props.node, props.tag, 'all').join('\n'))
</script>

<template>
  <bdi class="mono" :title="every">{{ names[0] }}{{ network ? '/' + network : '' }}</bdi>
  <bdi v-for="n in names.slice(1)" :key="n" class="more muted"> {{ n }}</bdi>
</template>

<style scoped>
.mono {
  white-space: nowrap;
}
.more {
  margin-inline-start: 0.35rem;
}
</style>
