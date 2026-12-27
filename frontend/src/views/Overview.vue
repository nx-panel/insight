<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Message from 'primevue/message'
import SelectButton from 'primevue/selectbutton'
import Select from 'primevue/select'
import Button from 'primevue/button'
import Tag from 'primevue/tag'
import { api, LOCAL_COUNTRY, type Cell, type Matrix, type Status, type Suggestion } from '../api'
import { countryName, health, num, pct, when } from '../format'
import NetName from '../components/NetName.vue'
import InboundName from '../components/InboundName.vue'
import RemovedToggle from '../components/RemovedToggle.vue'
import { remarkOf, showRemoved, takeNodes } from '../inbounds'

const { t, locale } = useI18n()
const status = ref<Status>()
const matrix = ref<Matrix>()
const suggestions = ref<Suggestion[]>([])
const hours = ref(24)
const by = ref<'asn' | 'region'>('asn')
const network = ref<'all' | 'tcp' | 'udp'>('all')
const error = ref('')
const loading = ref(false)

const hourChoices = computed(() => [
  { label: t('matrix.hour1'), value: 1 },
  { label: t('matrix.hour6'), value: 6 },
  { label: t('matrix.day'), value: 24 },
  { label: t('matrix.week'), value: 168 },
])
const byChoices = computed(() => [
  { label: t('matrix.byAsn'), value: 'asn' },
  { label: t('matrix.byRegion'), value: 'region' },
])
const networkChoices = computed(() => [
  { label: t('matrix.allNetworks'), value: 'all' },
  { label: 'TCP', value: 'tcp' },
  { label: 'UDP', value: 'udp' },
])

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [s, m, g] = await Promise.all([
      api.status(),
      api.matrix(hours.value, by.value),
      api.suggestions(),
    ])
    status.value = s
    takeNodes(s.feed.nodes)
    matrix.value = m
    suggestions.value = g
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}
watch([hours, by], load)
let timer = 0
onMounted(() => {
  void load()
  timer = window.setInterval(load, 60_000)
})
onUnmounted(() => window.clearInterval(timer))

const nodeName = (id: number) =>
  matrix.value?.nodes.find((n) => n.nodeId === id)?.name || t('matrix.node', { id })

// Columns are node × inbound; rows are client networks (or regions). The
// operator's own countries (the ones Insight keeps regions for) each get a
// table, and every other country goes in one more, abroad: a province
// table has nothing to say about a client in Germany, and a foreign
// network beside the home ones is noise in the ranking. Between them, the
// clients on the nodes' own networks (LOCAL_COUNTRY), a row per kind of
// range: no network and no country, and no censor between them and the
// node, so they are shown and nothing more.
interface Column {
  key: string
  nodeId: number
  inbound: string
  gone: boolean
}
interface Row {
  key: string
  // By network: the network, shown by its short name; by region: the
  // region's (or, abroad, the country's) name.
  asn: number
  org: string
  label: string
  sub: string
  total: number
  cells: Map<string, Cell>
}
interface Group {
  key: string
  title: string
  abroad: boolean
  local: boolean
  columns: Column[]
  rows: Row[]
}

const counted = computed(() =>
  (matrix.value?.cells ?? []).filter((c) => network.value === 'all' || c.network === network.value),
)
// The inbounds removed on the panel are left out until asked for.
const removed = computed(
  () => new Set(counted.value.filter((c) => c.gone).map((c) => `${c.nodeId}/${c.inbound}`)).size,
)
const cells = computed(() =>
  showRemoved.value ? counted.value : counted.value.filter((c) => !c.gone),
)

const home = computed(() => (status.value?.homeCountries ?? []).map((c) => c.toUpperCase()))
const homeNames = computed(() =>
  new Intl.ListFormat(locale.value, { type: 'conjunction' }).format(home.value.map(countryName)),
)

function columnsOf(list: Cell[]): Column[] {
  const seen = new Map<string, Column>()
  for (const c of list) {
    const key = `${c.nodeId}/${c.inbound}`
    if (!seen.has(key)) seen.set(key, { key, nodeId: c.nodeId, inbound: c.inbound, gone: !!c.gone })
  }
  return [...seen.values()].toSorted(
    (a, b) => a.nodeId - b.nodeId || a.inbound.localeCompare(b.inbound),
  )
}

const localKinds = new Set(['private', 'cgnat', 'loopback', 'link-local'])
const localLabel = (kind: string) =>
  localKinds.has(kind) ? t(`matrix.localKind.${kind}`) : t('matrix.localKind.other')

function rowsOf(list: Cell[], abroad: boolean, local: boolean): Row[] {
  const out = new Map<string, Row>()
  for (const c of list) {
    const cc = (c.country || '').toUpperCase()
    let key: string
    let row: Row
    if (local) {
      // By network as by region: the kind of range is the row's only name.
      key = c.region ?? ''
      row = {
        key,
        asn: 0,
        org: '',
        label: localLabel(key),
        sub: '',
        total: 0,
        cells: new Map(),
      }
    } else if (by.value === 'region') {
      key = abroad ? cc : `${cc}/${c.region ?? ''}`
      row = {
        key,
        asn: 0,
        org: '',
        label: abroad
          ? cc
            ? countryName(cc)
            : t('matrix.noCountry')
          : c.region || t('matrix.noRegion'),
        sub: '',
        total: 0,
        cells: new Map(),
      }
    } else {
      // Abroad, a network's rows are one per country: folded ASN 0 spans
      // several, and each is its own row.
      key = abroad ? `${c.asn}/${cc}` : `${c.asn}`
      row = {
        key,
        asn: c.asn,
        org: c.org,
        label: '',
        sub: abroad && cc ? countryName(cc) : '',
        total: 0,
        cells: new Map(),
      }
    }
    row = out.get(key) ?? (out.set(key, row), row)
    // A cell's weight is its connections: accepted, or authed for a cell
    // with none accepted (an endpoint cell, WireGuard, has only handshakes).
    // A row's total adds its cells' weights; adding accepted and authed
    // would count an inbound's authenticated connections twice.
    row.total += c.accepted > 0 ? c.accepted : c.authed
    const col = `${c.nodeId}/${c.inbound}`
    const have = row.cells.get(col)
    if (have) {
      have.accepted += c.accepted
      have.authed += c.authed
      have.failed += c.failed
      have.earlyClose += c.earlyClose
      have.refused = (have.refused ?? 0) + (c.refused ?? 0)
      // Weighted by its samples: a UDP side with none must not halve the
      // TCP side's round trip.
      const n = have.rttN + c.rttN
      have.rttMs = n > 0 ? (have.rttMs * have.rttN + c.rttMs * c.rttN) / n : 0
      have.rttN = n
      have.degraded = have.degraded || c.degraded
    } else {
      row.cells.set(col, { ...c })
    }
  }
  return [...out.values()].toSorted((a, b) => b.total - a.total)
}

const groups = computed<Group[]>(() => {
  const parts = new Map<string, Cell[]>()
  for (const c of cells.value) {
    const cc = (c.country || '').toUpperCase()
    const k = home.value.includes(cc) ? cc : cc === LOCAL_COUNTRY ? 'local' : '*'
    const list = parts.get(k) ?? (parts.set(k, []), parts.get(k)!)
    list.push(c)
  }
  const order = [
    ...home.value.filter((c) => parts.has(c)),
    ...['local', '*'].filter((k) => parts.has(k)),
  ]
  const only = order.length === 1 && order[0] === '*' && !home.value.length
  return order.map((k) => {
    const list = parts.get(k)!
    const abroad = k === '*'
    const local = k === 'local'
    return {
      key: k,
      title: only
        ? t('matrix.allClients')
        : local
          ? t('matrix.local')
          : abroad
            ? t('matrix.abroad')
            : t('matrix.clientsIn', { c: countryName(k) }),
      abroad,
      local,
      columns: columnsOf(list),
      rows: rowsOf(list, abroad, local),
    }
  })
})

const expanded = ref(new Set<string>())
const shownRows = (g: Group) => (expanded.value.has(g.key) ? g.rows : g.rows.slice(0, 40))
function expand(g: Group) {
  expanded.value = new Set([...expanded.value, g.key])
}

function cellTitle(c: Cell) {
  if (c.kind === 'endpoint')
    return [t('matrix.handshakes', { n: num(c.authed) }), t('matrix.endpointNote')].join('\n')
  return [
    t('matrix.accepted', { n: num(c.accepted) }),
    t('matrix.authed', { n: num(c.authed) }),
    t('matrix.failed', { n: num(c.failed) }),
    t('matrix.early', { p: pct(c.earlyClose, c.authed) }),
    c.refused ? t('matrix.refused', { n: num(c.refused) }) : '',
    c.rttMs ? t('matrix.rtt', { ms: num(c.rttMs) }) : '',
  ]
    .filter(Boolean)
    .join('\n')
}

const feedSeverity = computed(() => {
  switch (status.value?.feed.state) {
    case 'ok':
      return 'success'
    case 'waiting':
      return 'info'
    default:
      return 'warn'
  }
})
</script>

<template>
  <div class="stack">
    <h1>{{ t('overview.title') }}</h1>
    <Message v-if="error" severity="error" :closable="false">{{ error }}</Message>

    <template v-if="status">
      <Message v-if="!status.registered" severity="info" :closable="false">
        {{ t('overview.waiting') }}
        <span v-if="status.claimCode">
          {{ t('overview.claimCode') }} <b class="mono ltr">{{ status.claimCode }}</b>
        </span>
      </Message>
      <Message v-else :severity="feedSeverity" :closable="false">
        {{ t('feed.' + status.feed.state) }}
        <span v-if="status.feed.lastPoll" class="muted">
          · {{ t('overview.lastPoll', { at: when(status.feed.lastPoll) }) }}</span
        >
        <span v-if="status.feed.gaps" class="muted">
          · {{ t('overview.gaps', { n: status.feed.gaps, at: when(status.feed.lastGap) }) }}</span
        >
      </Message>
      <Message v-if="!status.asnLoaded" severity="warn" :closable="false">
        {{ t('overview.noNetinfo') }}
      </Message>
      <Message v-for="asn in status.outages" :key="asn" severity="error" :closable="false">
        {{ t('overview.outage', { asn: 'AS' + asn }) }}
      </Message>
      <Message v-for="name in status.tunnelsDown" :key="name" severity="error" :closable="false">
        {{ t('overview.tunnelDown', { name }) }}
        <RouterLink :to="{ name: 'nodes' }">{{ t('overview.seeNodes') }}</RouterLink>
      </Message>
      <Message v-if="status.tunnels?.state === 'no-scope'" severity="warn" :closable="false">
        {{ t('overview.tunnelsNoScope') }}
      </Message>
      <Message v-if="status.probed" severity="warn" :closable="false">
        {{ t('overview.probed', { n: num(status.probed) }) }}
        <RouterLink :to="{ name: 'probing' }">{{ t('overview.seeProbing') }}</RouterLink>
      </Message>
    </template>

    <section v-if="suggestions.length" class="card stack">
      <h2>{{ t('overview.suggestions') }}</h2>
      <p class="muted">{{ t('overview.suggestionsHint') }}</p>
      <ul class="suggestions">
        <li v-for="s in suggestions" :key="`${s.asn}/${s.nodeId}/${s.inbound}/${s.network}`">
          <Tag severity="danger" :value="t('overview.blocked')" />
          <b><NetName :asn="s.asn" :org="s.org" /></b> <span class="dir-arrow">→</span>
          {{ nodeName(s.nodeId) }}
          <InboundName :node="s.nodeId" :tag="s.inbound" :network="s.network" />
          <span v-if="s.alternatives.length">
            · {{ t('overview.worksInstead') }}
            <span v-for="(a, i) in s.alternatives.slice(0, 3)" :key="i" class="alt">
              {{ nodeName(a.nodeId) }}
              <InboundName :node="a.nodeId" :tag="a.inbound" :network="a.network" />
              ({{ pct(a.success, 1) }})
            </span>
          </span>
          <span v-else class="muted"> · {{ t('overview.noAlternative') }}</span>
        </li>
      </ul>
    </section>

    <section class="card stack">
      <div class="toolbar">
        <h2>{{ t('matrix.title') }}</h2>
        <SelectButton
          v-model="hours"
          :options="hourChoices"
          option-label="label"
          option-value="value"
          :allow-empty="false"
        />
        <SelectButton
          v-model="by"
          :options="byChoices"
          option-label="label"
          option-value="value"
          :allow-empty="false"
        />
        <Select
          v-model="network"
          :options="networkChoices"
          option-label="label"
          option-value="value"
          :aria-label="t('matrix.network')"
        />
        <RemovedToggle :count="removed" />
        <Button
          icon="pi pi-refresh"
          text
          :loading="loading"
          :aria-label="t('common.refresh')"
          @click="load"
        />
      </div>
      <p class="muted">{{ t('matrix.hint') }}</p>
      <p v-if="!groups.length && !removed" class="muted">{{ t('matrix.empty') }}</p>
    </section>

    <section v-for="g in groups" :key="g.key" class="card stack">
      <h2>
        {{ g.title }}
        <span class="muted small">· {{ t('matrix.rows', { n: num(g.rows.length) }) }}</span>
      </h2>
      <p v-if="g.abroad && home.length" class="muted small">
        {{ t('matrix.abroadHint', { c: homeNames }) }}
      </p>
      <p v-if="g.local" class="muted small">{{ t('matrix.localHint') }}</p>
      <div class="scroll">
        <table class="matrix">
          <thead>
            <tr>
              <th class="sticky">
                {{
                  g.local
                    ? t('matrix.localRange')
                    : by === 'region'
                      ? g.abroad
                        ? t('matrix.country')
                        : t('matrix.region')
                      : t('matrix.clientNetwork')
                }}
              </th>
              <th v-for="c in g.columns" :key="c.key" :class="{ gone: c.gone }">
                <div>{{ nodeName(c.nodeId) }}</div>
                <div class="mono ltr muted small">{{ c.inbound }}</div>
                <div
                  v-if="remarkOf(c.nodeId, c.inbound)"
                  class="remark small"
                  dir="auto"
                  :title="remarkOf(c.nodeId, c.inbound)"
                >
                  {{ remarkOf(c.nodeId, c.inbound) }}
                </div>
                <Tag
                  v-if="c.gone"
                  severity="secondary"
                  :value="t('removed.tag')"
                  :title="t('removed.hint')"
                />
              </th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in shownRows(g)" :key="r.key">
              <th class="sticky rowhead">
                <div v-if="by === 'asn' && !g.local"><NetName :asn="r.asn" :org="r.org" /></div>
                <div v-else>{{ r.label }}</div>
                <div class="muted small">
                  <template v-if="r.sub">{{ r.sub }} · </template>{{ num(r.total) }}
                </div>
              </th>
              <td
                v-for="c in g.columns"
                :key="c.key"
                :class="
                  g.local && r.cells.get(c.key)
                    ? 'none'
                    : r.cells.get(c.key)
                      ? r.cells.get(c.key)!.kind === 'endpoint'
                        ? r.cells.get(c.key)!.degraded
                          ? 'bad'
                          : 'good'
                        : health(
                            r.cells.get(c.key)!.authed,
                            r.cells.get(c.key)!.accepted,
                            r.cells.get(c.key)!.degraded,
                          )
                      : 'empty'
                "
                :title="r.cells.get(c.key) ? cellTitle(r.cells.get(c.key)!) : ''"
              >
                <template v-if="r.cells.get(c.key)">
                  <i v-if="r.cells.get(c.key)!.degraded" class="pi pi-exclamation-triangle" />
                  <template v-if="r.cells.get(c.key)!.kind === 'endpoint'">
                    {{ t('matrix.handshakesShort', { n: num(r.cells.get(c.key)!.authed) }) }}
                  </template>
                  <template v-else>
                    {{ pct(r.cells.get(c.key)!.authed, r.cells.get(c.key)!.accepted) }}
                  </template>
                  <div v-if="r.cells.get(c.key)!.rttMs" class="small muted" dir="ltr">
                    {{ num(r.cells.get(c.key)!.rttMs) }} ms
                  </div>
                </template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <Button
        v-if="g.rows.length > 40 && !expanded.has(g.key)"
        :label="t('matrix.showAll', { n: g.rows.length })"
        text
        @click="expand(g)"
      />
    </section>
  </div>
</template>

<style scoped>
h1,
h2 {
  margin: 0;
}
h2 {
  font-size: 1.1rem;
}
.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: center;
}
.toolbar h2 {
  margin-inline-end: auto;
}
.scroll {
  overflow-x: auto;
}
.matrix {
  border-collapse: collapse;
  font-size: 0.875rem;
}
.matrix th,
.matrix td {
  border: 1px solid var(--insight-border);
  padding: 0.35rem 0.5rem;
  text-align: center;
  white-space: nowrap;
}
.matrix .rowhead {
  text-align: start;
}
.matrix th.gone {
  opacity: 0.7;
}
.remark {
  max-width: 14rem;
  margin-inline: auto;
  overflow: hidden;
  text-overflow: ellipsis;
  font-weight: normal;
}
.sticky {
  position: sticky;
  inset-inline-start: 0;
  background: var(--insight-surface);
  z-index: 1;
}
.small {
  font-size: 0.75rem;
}
td.good {
  background: color-mix(in srgb, #16a34a 22%, transparent);
}
td.fair {
  background: color-mix(in srgb, #f59e0b 28%, transparent);
}
td.bad {
  background: color-mix(in srgb, #dc2626 30%, transparent);
}
td.none {
  color: var(--insight-muted);
}
.suggestions {
  margin: 0;
  padding-inline-start: 1rem;
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}
.alt + .alt::before {
  content: ', ';
}
</style>
