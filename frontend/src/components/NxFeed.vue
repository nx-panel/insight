<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Message from 'primevue/message'
import Tag from 'primevue/tag'
import { api, type CloudFeed } from '../api'
import { countryName, num, when } from '../format'
import NetName from './NetName.vue'
import InboundName from './InboundName.vue'

// NX's feeds (internal/cloud feed.go) for this panel's own client
// networks: how each network fared the last hour, and per strategy the
// day before, which of this panel's inbounds have that shape, and the
// working shapes none of them has. Counts voted by many operators, no
// model's words.

const { t } = useI18n()
const feed = ref<CloudFeed | null>(null)
const error = ref('')

onMounted(async () => {
  try {
    feed.value = await api.cloudFeed()
  } catch (e) {
    error.value = (e as Error).message
  }
})

const severity = (s: string) =>
  s === 'ok' || s === 'works' ? 'success' : s === 'outage' || s === 'blocked' ? 'danger' : 'warn'
// A range of operators ("5-9", "10+") in the page's digits.
const range = (s: string) => s.replace(/\d+/g, (d) => num(Number(d)))
const shape = (s: string) =>
  s
    .split('/')
    .filter((x) => x && x !== '-' && x !== 'none')
    .join(' · ')
</script>

<template>
  <section class="card stack">
    <h2>{{ t('nxfeed.title') }}</h2>
    <p class="muted">{{ t('nxfeed.intro') }}</p>
    <Message v-if="error" severity="error" :closable="false">{{ error }}</Message>
    <template v-if="feed">
      <Message v-if="feed.error" severity="warn" :closable="false">
        <span class="ltr mono">{{ feed.error }}</span>
      </Message>
      <p class="muted small">
        <template v-if="feed.hour">{{ t('nxfeed.hour', { at: when(feed.hour) }) }}</template>
        <template v-if="feed.day"> · {{ t('nxfeed.day', { at: when(feed.day) }) }}</template>
        <template v-if="feed.checkedAt">
          · {{ t('nxfeed.checked', { at: when(feed.checkedAt) }) }}</template
        >
      </p>
      <Message v-if="feed.licensedOnly" severity="info" :closable="false">{{
        t('nxfeed.licensedOnly')
      }}</Message>
      <p v-if="!feed.networks.length" class="muted">{{ t('nxfeed.none') }}</p>
      <div v-for="n in feed.networks" :key="n.asn" class="net stack">
        <h3><NetName :asn="n.asn" :org="n.org" /></h3>
        <p v-if="n.disruption.length" class="row">
          <span class="muted">{{ t('nxfeed.lastHour') }}</span>
          <span v-for="d in n.disruption" :key="d.region" class="item">
            <Tag :severity="severity(d.status)" :value="t('nxfeed.net.' + d.status)" />
            <span class="muted small"
              >{{ d.region || t('nxfeed.anyRegion') }} · {{ range(d.contributors) }}</span
            >
          </span>
        </p>
        <table v-if="n.strategies.length" class="grid">
          <thead>
            <tr>
              <th>{{ t('nxfeed.strategy') }}</th>
              <th>{{ t('nxfeed.region') }}</th>
              <th>{{ t('nxfeed.status') }}</th>
              <th>{{ t('nxfeed.success') }}</th>
              <th>{{ t('nxfeed.operators') }}</th>
              <th>{{ t('nxfeed.yours') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in n.strategies" :key="s.strategy + s.region">
              <td class="ltr">{{ shape(s.strategy) }}</td>
              <td>{{ s.region || t('nxfeed.anyRegion') }}</td>
              <td><Tag :severity="severity(s.status)" :value="t('nxfeed.strat.' + s.status)" /></td>
              <td>{{ num(s.success) }}%</td>
              <td>{{ range(s.contributors) }}</td>
              <td>
                <span v-if="!s.inbounds.length" class="muted">{{ t('nxfeed.noInbound') }}</span>
                <span v-for="i in s.inbounds" :key="i.node + i.tag" class="small inb"
                  >{{ i.name || '#' + i.node }} / <InboundName :node="i.node" :tag="i.tag"
                /></span>
              </td>
            </tr>
          </tbody>
        </table>
        <p v-if="n.lacking.length" class="lacking">
          {{ t('nxfeed.lacking') }}
          <span v-for="l in n.lacking" :key="l" class="ltr mono">{{ shape(l) }}</span>
        </p>
      </div>
      <p class="muted small">
        {{ t('nxfeed.markets', { list: feed.markets.map(countryName).join(', ') }) }}
      </p>
    </template>
  </section>
</template>

<style scoped>
.row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: center;
}
.item {
  display: inline-flex;
  gap: 0.35rem;
  align-items: center;
}
.inb {
  display: block;
}
.lacking span {
  margin-inline-start: 0.5rem;
}
.net + .net {
  border-top: 1px solid var(--p-content-border-color);
  padding-top: 0.75rem;
}
</style>
