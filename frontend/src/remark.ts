// The operator's names for the inbounds, from the panel's list, kept free of
// imports so `npm run test` runs it under Node.

interface Named {
  id: number
  inbounds?: { tag: string; remark?: string }[] | null
}

// remarksOf is each inbound's remark by node and tag, and by tag alone where
// every node that has one says the same. One that only repeats its tag, or an
// older panel's list without any, gives none.
export function remarksOf(nodes: Named[] | null | undefined) {
  const at = new Map<string, string>()
  const byTag = new Map<string, string>()
  for (const n of nodes ?? [])
    for (const i of n.inbounds ?? []) {
      const remark = i.remark?.trim()
      if (!remark || remark === i.tag) continue
      at.set(`${n.id}/${i.tag}`, remark)
      const other = byTag.get(i.tag)
      byTag.set(i.tag, other === undefined || other === remark ? remark : '')
    }
  return { at, byTag }
}
