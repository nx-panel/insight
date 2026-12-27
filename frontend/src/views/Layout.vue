<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import Button from 'primevue/button'
import Message from 'primevue/message'
import Select from 'primevue/select'
import { api } from '../api'
import { locales, setLocale, type Locale } from '../i18n'
import { loadNodes } from '../inbounds'
import { getTheme, setTheme, themes, type Theme } from '../theme'

const { t, locale } = useI18n()
// DB-IP's data is CC BY 4.0 and must be credited where its results show.
const credit =
  'IP address to ASN data from iptoasn.com. IP geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0.'

const router = useRouter()
const route = useRoute()
const open = ref(false)

const nav = computed(() => [
  { to: { name: 'overview' }, icon: 'pi pi-th-large', label: t('nav.overview') },
  { to: { name: 'nodes' }, icon: 'pi pi-server', label: t('nav.nodes') },
  { to: { name: 'probing' }, icon: 'pi pi-eye', label: t('nav.probing') },
  { to: { name: 'analysis' }, icon: 'pi pi-sparkles', label: t('nav.analysis') },
  { to: { name: 'alerts' }, icon: 'pi pi-bell', label: t('nav.alerts') },
  { to: { name: 'cloud' }, icon: 'pi pi-globe', label: t('nav.cloud') },
  { to: { name: 'settings' }, icon: 'pi pi-cog', label: t('nav.settings') },
])

async function signOut() {
  try {
    await api.logout()
  } finally {
    await router.push({ name: 'login' })
  }
}

function pick(l: Locale) {
  setLocale(l)
}

const theme = ref(getTheme())
const themeChoices = computed(() => themes.map((v) => ({ value: v, label: t('theme.' + v) })))
function pickTheme(v: Theme) {
  theme.value = v
  setTheme(v)
}

// The inbounds' remarks, read again with each page; the overview reads them
// itself.
watch(
  () => route.name,
  (name) => {
    if (name !== 'overview') void loadNodes()
  },
  { immediate: true },
)
</script>

<template>
  <div class="shell">
    <aside :class="{ open }">
      <div class="brand">
        <i class="pi pi-chart-bar" aria-hidden="true" />
        <b>{{ t('app.name') }}</b>
      </div>
      <nav>
        <RouterLink v-for="n in nav" :key="n.label" :to="n.to" @click="open = false">
          <i :class="n.icon" aria-hidden="true" />
          <span>{{ n.label }}</span>
        </RouterLink>
      </nav>
      <div class="foot">
        <Select
          :model-value="locale"
          :options="[...locales]"
          option-label="name"
          option-value="code"
          :aria-label="t('nav.language')"
          fluid
          @update:model-value="pick"
        />
        <Select
          :model-value="theme"
          :options="themeChoices"
          option-label="label"
          option-value="value"
          :aria-label="t('theme.label')"
          fluid
          @update:model-value="pickTheme"
        />
        <Button
          :label="t('nav.signOut')"
          icon="pi pi-sign-out"
          severity="secondary"
          text
          @click="signOut"
        />
      </div>
    </aside>
    <div class="main">
      <header class="bar">
        <Button
          icon="pi pi-bars"
          text
          severity="secondary"
          :aria-label="t('nav.menu')"
          @click="open = !open"
        />
        <b>{{ t('app.name') }}</b>
      </header>
      <main class="content">
        <Message
          v-if="route.name !== 'settings'"
          class="caution"
          severity="warn"
          :closable="false"
          >{{ t('app.caution') }}</Message
        >
        <RouterView />
        <footer class="credit muted">{{ credit }}</footer>
      </main>
    </div>
  </div>
</template>

<style scoped>
.caution {
  margin-bottom: 1rem;
}
.shell {
  display: flex;
  min-height: 100vh;
}
aside {
  width: 15rem;
  flex: none;
  display: flex;
  flex-direction: column;
  gap: 1rem;
  padding: 1rem;
  background: var(--insight-surface);
  border-inline-end: 1px solid var(--insight-border);
  box-sizing: border-box;
}
.brand {
  display: flex;
  gap: 0.6rem;
  align-items: center;
  padding: 0.25rem 0.5rem 0.75rem;
}
.brand .pi {
  color: var(--p-primary-500);
  font-size: 1.25rem;
}
nav {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  flex: 1;
}
nav a {
  display: flex;
  gap: 0.6rem;
  align-items: center;
  padding: 0.55rem 0.75rem;
  border-radius: 8px;
  color: inherit;
  text-decoration: none;
}
nav a:hover {
  background: var(--insight-bg);
}
nav a.router-link-exact-active {
  background: var(--p-primary-100);
  color: var(--p-primary-900);
}
:root.dark nav a.router-link-exact-active {
  background: var(--p-primary-900);
  color: var(--p-primary-100);
}
.foot {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}
.main {
  flex: 1;
  min-width: 0;
}
.bar {
  display: none;
}
.credit {
  margin-top: 2rem;
  font-size: 0.75rem;
  direction: ltr;
  text-align: start;
}
.content {
  padding: 1.5rem;
  max-width: 90rem;
}
@media (max-width: 800px) {
  aside {
    display: none;
  }
  aside.open {
    display: flex;
    position: fixed;
    inset-block: 0;
    inset-inline-start: 0;
    z-index: 10;
    box-shadow: 0 0 24px rgb(0 0 0 / 0.18);
  }
  .bar {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.5rem 1rem;
    border-bottom: 1px solid var(--insight-border);
    background: var(--insight-surface);
  }
  .content {
    padding: 1rem;
  }
}
</style>
