// Run by `npm run test` (node --test, no dependency).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { namesOf, namingOf, plainRemark, protocolsOf, remarksOf } from './remark.ts'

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

test('the link-name variables are left out with the separator they strand', () => {
  for (const [typed, shown] of [
    ['{NODE}-{NODE_REMARK}-Direct', 'Direct'],
    ['Direct-{NODE}', 'Direct'],
    ['Direct | {USER} | Fast', 'Direct | Fast'],
    ['My - own {name}', 'My - own {name}'],
    ['{NODE}', ''],
    ['[{NODE}] Direct', 'Direct'],
    ['Direct ({NODE})', 'Direct'],
    ['{NODE} ({PROTOCOL}) Direct', 'Direct'],
    ['{NODE}: Direct', 'Direct'],
    ['My own ()', 'My own ()'],
  ])
    assert.equal(plainRemark(typed), shown)
})

test('remarks that differ only by variables have one meaning', () => {
  const r = remarksOf([
    { id: 1, inbounds: [{ tag: 'a', remark: '{NODE}-Direct' }] },
    { id: 2, inbounds: [{ tag: 'a', remark: 'Direct' }] },
    { id: 3, inbounds: [{ tag: 'b', remark: '{NODE}-b' }] },
  ])
  assert.equal(r.byTag.get('a'), 'Direct')
  assert.equal(r.at.has('3/b'), false)
})

test('a protocol is its type, security and transport, and one tag may be two', () => {
  const p = protocolsOf([
    { id: 1, inbounds: [{ tag: 'a', type: 'vless', security: 'reality', transport: 'none' }] },
    { id: 2, inbounds: [{ tag: 'a', type: 'vless', security: 'tls', transport: 'ws' }] },
  ])
  assert.equal(p.at.get('1/a'), 'vless + reality')
  assert.equal(p.at.get('2/a'), 'vless + tls + ws')
  assert.ok(!p.byTag.get('a'))
})

test('an inbound is named as picked, by its tag when it has no such name', () => {
  assert.deepEqual(namesOf('tagRemark', 'a', 'R', 'P'), ['a', 'R'])
  assert.deepEqual(namesOf('tagRemark', 'a', '', 'P'), ['a'])
  assert.deepEqual(namesOf('all', 'a', 'R', 'P'), ['a', 'R', 'P'])
  assert.deepEqual(namesOf('all', 'a', '', 'P'), ['a', 'P'])
  assert.deepEqual(namesOf('tag', 'a', 'R', 'P'), ['a'])
  assert.deepEqual(namesOf('remark', 'a', 'R', 'P'), ['R'])
  assert.deepEqual(namesOf('remark', 'a', '', 'P'), ['a'])
  assert.deepEqual(namesOf('protocol', 'a', 'R', 'P'), ['P'])
  assert.equal(namingOf('sepia'), 'tagRemark')
  assert.equal(namingOf('remark'), 'remark')
})
