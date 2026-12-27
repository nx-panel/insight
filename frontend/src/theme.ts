// How the admin web looks: as the system does, or always light or dark, kept
// in this browser. PrimeVue's dark tokens and styles.css both key off the
// `dark` class on <html>.

export const themes = ['auto', 'light', 'dark'] as const
export type Theme = (typeof themes)[number]

const KEY = 'insight.theme'

// themeOf reads a kept choice: anything else, or none, is the system's.
export const themeOf = (kept: string | null): Theme =>
  kept === 'light' || kept === 'dark' ? kept : 'auto'

export const isDark = (theme: Theme, systemDark: boolean) =>
  theme === 'dark' || (theme === 'auto' && systemDark)

let current: Theme = 'auto'
export const getTheme = () => current

function apply() {
  const system = window.matchMedia('(prefers-color-scheme: dark)').matches
  document.documentElement.classList.toggle('dark', isDark(current, system))
}

export function setTheme(theme: Theme) {
  current = theme
  try {
    localStorage.setItem(KEY, theme)
  } catch {
    // storage blocked: the choice lasts until the tab closes
  }
  apply()
}

// initTheme applies the kept choice before the app is made, and follows the
// system while that is the choice.
export function initTheme() {
  try {
    current = themeOf(localStorage.getItem(KEY))
  } catch {
    // storage blocked
  }
  apply()
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', apply)
}
