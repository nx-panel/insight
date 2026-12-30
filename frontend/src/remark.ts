// The operator's names for the inbounds, from the panel's list, kept free of
// imports so `npm run test` runs it under Node.

interface Inbound {
  tag: string
  remark?: string
  type?: string
  security?: string
  transport?: string
}
interface Named {
  id: number
  inbounds?: Inbound[] | null
}

// The panel's link-name variables a remark may use (its LinkNameVariables).
// {INBOUND} is not one: in a remark the panel leaves it as typed.
const variables =
  /\{(?:USER|USER_REMARK|PROTOCOL|NETWORK|NODE|NODE_REMARK|ROUTE|SERVER|PORT|USED|REMAINING|TOTAL|DAYS_LEFT|EXPIRE|EXPIRE_JALALI)\}[-_ ·|/:]*/g
// Brackets that held nothing else.
const emptied = /(?:\(\s*\)|\[\s*\])[-_ ·|/:]*/g

// plainRemark is a remark without its variables: the node's name is shown
// beside it already, and there is no account here to fill in the others. The
// separators after a variable go with it, as in the panel, and so do brackets
// left empty; an unknown {word} stays.
export function plainRemark(remark = '') {
  const out = remark.replace(variables, '')
  if (out === remark) return remark.trim()
  return out.replace(emptied, '').replace(/^[-_ ·|/:]+|[-_ ·|/:]+$/g, '')
}

// textsOf is a text for each inbound by node and tag, and by tag alone where
// every node that has one says the same.
function textsOf(nodes: Named[] | null | undefined, text: (i: Inbound) => string) {
  const at = new Map<string, string>()
  const byTag = new Map<string, string>()
  for (const n of nodes ?? [])
    for (const i of n.inbounds ?? []) {
      const own = text(i)
      if (!own) continue
      at.set(`${n.id}/${i.tag}`, own)
      const other = byTag.get(i.tag)
      byTag.set(i.tag, other === undefined || other === own ? own : '')
    }
  return { at, byTag }
}

// remarksOf is each inbound's remark. One that only repeats its tag, or an
// older panel's list without any, gives none.
export const remarksOf = (nodes: Named[] | null | undefined) =>
  textsOf(nodes, (i) => {
    const remark = plainRemark(i.remark)
    return remark === i.tag ? '' : remark
  })

// protocolsOf is what each inbound is: its protocol, security and transport.
export const protocolsOf = (nodes: Named[] | null | undefined) =>
  textsOf(nodes, (i) =>
    [i.type, i.security, i.transport].filter((x) => x && x !== 'none').join(' + '),
  )

// How an inbound is named: by its tag and remark unless picked otherwise, by
// all it has, or by one of its tag, its remark and its protocol. The tag stands in for one it does not have.
export const namings = ['tagRemark', 'all', 'tag', 'remark', 'protocol'] as const
export type Naming = (typeof namings)[number]
export const namingOf = (kept: string | null): Naming =>
  namings.find((n) => n === kept) ?? 'tagRemark'

export function namesOf(naming: Naming, tag: string, remark: string, protocol: string) {
  if (naming === 'tagRemark') return [tag, remark].filter(Boolean)
  if (naming === 'all') return [tag, remark, protocol].filter(Boolean)
  return [(naming === 'remark' && remark) || (naming === 'protocol' && protocol) || tag]
}
