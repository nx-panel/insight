<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useToast } from 'primevue/usetoast'
import Button from 'primevue/button'
import Checkbox from 'primevue/checkbox'
import MultiSelect from 'primevue/multiselect'
import { api, type NodeInfo, type OrderingState } from '../api'
import { tagLabel } from '../inbounds'

// The subscription ordering: whether Insight orders the panel's
// subscriptions by what works, and the nodes and inbounds it leaves out.
const { t } = useI18n()
const toast = useToast()
const st = ref<OrderingState>()
const on = ref(true)
const nodes = ref<number[]>([])
const inbounds = ref<string[]>([])
const names = ref<NodeInfo[]>([])
const busy = ref(false)

function take(o: OrderingState) {
  st.value = o
  on.value = !o.off
  nodes.value = [...o.leaveNodes]
  inbounds.value = [...o.leaveInbounds]
}
async function load() {
  try {
    names.value = await api.nodes().catch(() => [])
    take(await api.ordering())
  } catch (e) {
    toast.add({
      severity: 'error',
      summary: t('common.error'),
      detail: (e as Error).message,
      life: 5000,
    })
  }
}
onMounted(load)

async function save() {
  busy.value = true
  try {
    const saved = await api.saveOrdering({
      off: !on.value,
      leaveNodes: nodes.value,
      leaveInbounds: inbounds.value,
    })
    take(saved)
    if (saved.pushError) {
      toast.add({
        severity: 'warn',
        summary: t('ordering.notSent'),
        detail: saved.pushError,
        life: 10000,
      })
    } else {
      toast.add({ severity: 'success', summary: t('ordering.saved'), life: 3000 })
    }
  } catch (e) {
    toast.add({
      severity: 'error',
      summary: t('common.error'),
      detail: (e as Error).message,
      life: 5000,
    })
  } finally {
    busy.value = false
  }
}
const nodeName = (id: number) =>
  names.value.find((n) => n.nodeId === id)?.name || t('matrix.node', { id })
// A left-out node or tag no longer seen is still offered, so it can be
// taken off the list.
const nodeOptions = () =>
  [...new Set([...(st.value?.seenNodes || []), ...nodes.value])]
    .toSorted((a, b) => a - b)
    .map((id) => ({ value: id, label: nodeName(id) }))
const inboundOptions = () =>
  [...new Set([...(st.value?.seenInbounds || []), ...inbounds.value])]
    .toSorted()
    .map((tag) => ({ value: tag, label: tagLabel(tag) }))
</script>

<template>
  <form v-if="st" class="card stack" @submit.prevent="save">
    <p class="muted">{{ t('ordering.intro') }}</p>
    <label class="check">
      <Checkbox v-model="on" binary input-id="ord-on" />
      {{ t('ordering.on') }}
    </label>
    <h3>{{ t('ordering.leaveTitle') }}</h3>
    <p class="muted">{{ t('ordering.leaveIntro') }}</p>
    <div class="field">
      <label for="ord-nodes">{{ t('ordering.nodes') }}</label>
      <MultiSelect
        v-model="nodes"
        input-id="ord-nodes"
        :options="nodeOptions()"
        option-label="label"
        option-value="value"
        :placeholder="t('ordering.none')"
        :disabled="!on"
        filter
        display="chip"
      />
    </div>
    <div class="field">
      <label for="ord-inbounds">{{ t('ordering.inbounds') }}</label>
      <MultiSelect
        v-model="inbounds"
        input-id="ord-inbounds"
        :options="inboundOptions()"
        option-label="label"
        option-value="value"
        :placeholder="t('ordering.none')"
        :disabled="!on"
        filter
        display="chip"
      />
    </div>
    <div>
      <Button type="submit" :label="t('ordering.save')" :loading="busy" />
    </div>
  </form>
</template>

<style scoped>
.stack {
  display: grid;
  gap: 12px;
}
.field {
  display: grid;
  gap: 4px;
}
.check {
  display: flex;
  align-items: center;
  gap: 8px;
}
h3 {
  margin: 8px 0 0;
}
</style>
