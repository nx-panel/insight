// Run by `npm run test` (node --test, no dependency).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { Cell } from './api.ts'
import { addTo, columnsOf, degradedNodes, type Sum } from './matrix.ts'

const cell = (over: Partial<Cell>): Cell => ({
  asn: 1,
  org: '',
  country: 'IR',
  nodeId: 1,
  inbound: 'vless',
  network: 'tcp',
  accepted: 0,
  authed: 0,
  failed: 0,
  earlyClose: 0,
  rttMs: 0,
  rttN: 0,
  retransPpm: 0,
  up: 0,
  down: 0,
  degraded: false,
  ...over,
})

test('an inbound on several nodes is one column, with one sum', () => {
  const list = [
    cell({ nodeId: 1, accepted: 90, authed: 90, rttMs: 100, rttN: 3 }),
    cell({ nodeId: 2, accepted: 10, authed: 0, degraded: true }),
    cell({ nodeId: 1, network: 'udp', accepted: 10, authed: 10, rttMs: 200, rttN: 1 }),
  ]
  assert.equal(columnsOf(list).length, 1)
  const cells = new Map<string, Sum>()
  for (const c of list) addTo(cells, c)
  const [sum] = [...cells.values()]
  assert.equal(cells.size, 1)
  assert.equal(sum!.all.accepted, 110)
  assert.equal(sum!.all.authed, 100)
  assert.equal(sum!.all.rttMs, 125)
  assert.equal(sum!.nodes.get(1)!.accepted, 100)
  // One node's blocked path marks the sum, whatever the total says.
  assert.equal(sum!.all.degraded, true)
  assert.equal(degradedNodes(sum!), 1)
  // The answer's own cells are left as they came.
  assert.equal(list[0]!.accepted, 90)
})

test('cells that count only handshakes are not added to a ratio', () => {
  const list = [cell({ inbound: 'x' }), cell({ inbound: 'x', nodeId: 2, kind: 'endpoint' })]
  assert.equal(columnsOf(list).length, 2)
})

test('a column is removed only when it is on every node', () => {
  const on = cell({ nodeId: 1 })
  const off = cell({ nodeId: 2, gone: true })
  assert.equal(columnsOf([off, on])[0]!.gone, false)
  assert.equal(columnsOf([off])[0]!.gone, true)
})
