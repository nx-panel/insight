// Run by `npm run test` (node --test, no dependency).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { remarksOf } from './remark.ts'

test('a remark is found by its node and tag, and by a tag with one meaning', () => {
  const r = remarksOf([
    {
      id: 1,
      inbounds: [
        { tag: 'vless', remark: ' Finland ' },
        { tag: 'wg', remark: 'WG' },
      ],
    },
    {
      id: 2,
      inbounds: [
        { tag: 'vless', remark: 'Germany' },
        { tag: 'wg', remark: 'WG' },
      ],
    },
  ])
  assert.equal(r.at.get('1/vless'), 'Finland')
  assert.equal(r.at.get('2/vless'), 'Germany')
  assert.ok(!r.byTag.get('vless'))
  assert.equal(r.byTag.get('wg'), 'WG')
})

test('no remark, one that repeats the tag, and an older panel give none', () => {
  const r = remarksOf([
    { id: 1, inbounds: [{ tag: 'a' }, { tag: 'b', remark: 'b' }, { tag: 'c', remark: '' }] },
    { id: 2 },
    { id: 3, inbounds: null },
  ])
  assert.equal(r.at.size, 0)
  assert.equal(remarksOf(null).at.size, 0)
})
