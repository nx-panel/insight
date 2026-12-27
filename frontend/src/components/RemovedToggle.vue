<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import Button from 'primevue/button'
import { setShowRemoved, showRemoved } from '../inbounds'
import { num } from '../format'

// Shows or hides the inbounds removed from the panel; nothing when there are
// none.
defineProps<{ count: number }>()
const { t } = useI18n()
</script>

<template>
  <Button
    v-if="count"
    :icon="showRemoved ? 'pi pi-eye-slash' : 'pi pi-eye'"
    :label="t(showRemoved ? 'removed.hide' : 'removed.show', { n: num(count) })"
    :title="t('removed.hint')"
    severity="secondary"
    text
    size="small"
    @click="setShowRemoved(!showRemoved)"
  />
</template>
