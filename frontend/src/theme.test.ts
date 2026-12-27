// Run by `npm run test` (node --test, no dependency).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isDark, themeOf } from './theme.ts'

test('no choice kept, or one not known, follows the system', () => {
  for (const kept of [null, '', 'auto', 'sepia']) {
    assert.equal(themeOf(kept), 'auto')
    assert.equal(isDark(themeOf(kept), true), true)
    assert.equal(isDark(themeOf(kept), false), false)
  }
})

test('a kept choice wins over the system', () => {
  assert.equal(isDark(themeOf('dark'), false), true)
  assert.equal(isDark(themeOf('light'), true), false)
})
