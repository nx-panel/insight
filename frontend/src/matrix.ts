// How the overview's cells add up into one table, kept free of imports of
// values so `npm run test` runs it under Node.

import type { Cell } from './api'

// A column is an inbound or endpoint by its tag, whichever nodes serve it. A
// cell that counts only handshakes (kind 'endpoint') has no ratio to add to
// one that has, so a tag that is both takes two columns.
export const columnKey = (c: Pick<Cell, 'inbound' | 'kind'>) => `${c.kind ?? ''}/${c.inbound}`

export interface Column {
  key: string
  inbound: string
  // Removed on every node that has cells for it.
  gone: boolean
}

export function columnsOf(list: Cell[]): Column[] {
  const seen = new Map<string, Column>()
  for (const c of list) {
    const key = columnKey(c)
    const have = seen.get(key)
    if (have) have.gone = have.gone && !!c.gone
    else seen.set(key, { key, inbound: c.inbound, gone: !!c.gone })
  }
  return [...seen.values()].toSorted(
    (a, b) => a.inbound.localeCompare(b.inbound) || a.key.localeCompare(b.key),
  )
}

// add counts c into have, which must be a copy of the table's own.
export function add(have: Cell, c: Cell) {
  have.accepted += c.accepted
  have.authed += c.authed
  have.failed += c.failed
  have.earlyClose += c.earlyClose
  have.refused = (have.refused ?? 0) + (c.refused ?? 0)
  // Weighted by its samples: a UDP side with none must not halve the TCP
  // side's round trip.
  const n = have.rttN + c.rttN
  have.rttMs = n > 0 ? (have.rttMs * have.rttN + c.rttMs * c.rttN) / n : 0
  have.rttN = n
  have.degraded = have.degraded || c.degraded
}

// A table's cell: the sum, and each node's own share of it, so a path blocked
// on one node is not lost in the others' numbers.
export interface Sum {
  all: Cell
  nodes: Map<number, Cell>
}

export function addTo(cells: Map<string, Sum>, c: Cell) {
  const key = columnKey(c)
  const have = cells.get(key)
  if (!have) {
    cells.set(key, { all: { ...c }, nodes: new Map([[c.nodeId, { ...c }]]) })
    return
  }
  add(have.all, c)
  const node = have.nodes.get(c.nodeId)
  if (node) add(node, c)
  else have.nodes.set(c.nodeId, { ...c })
}

export const degradedNodes = (s: Sum) => [...s.nodes.values()].filter((c) => c.degraded).length
