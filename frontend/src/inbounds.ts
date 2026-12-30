// What every page shows of an inbound: its tag, the remark the panel gives it
// and its protocol, as the admin picked, and whether the inbounds removed from the panel are shown.

import { computed, ref, shallowRef } from 'vue'
import { api, type NodeState } from './api'
import { namesOf, namingOf, protocolsOf, remarksOf, type Naming } from './remark'

const nodes = shallowRef<NodeState[] | null>(null)
const remarks = computed(() => remarksOf(nodes.value))
const protocols = computed(() => protocolsOf(nodes.value))

// takeNodes keeps the panel's list as a status answer has it.
export function takeNodes(list: NodeState[] | null) {
  nodes.value = list
}
export async function loadNodes() {
  try {
    takeNodes((await api.status()).feed.nodes)
  } catch {
    // the tags are shown alone
  }
}

const NAMING = 'insight.naming'
function keptNaming() {
  try {
    return namingOf(localStorage.getItem(NAMING))
  } catch {
    return namingOf(null)
  }
}
export const naming = ref(keptNaming())
export function setNaming(n: Naming) {
  naming.value = n
  try {
    localStorage.setItem(NAMING, n)
  } catch {
    // storage blocked
  }
}

// inboundNames is an inbound's name as picked, on one node or, with node 0,
// on every node that has the tag: what they do not agree on is left out.
export function inboundNames(node: number, tag: string, as: Naming = naming.value) {
  const of = ({ at, byTag }: { at: Map<string, string>; byTag: Map<string, string> }) =>
    (node ? at.get(`${node}/${tag}`) : byTag.get(tag)) ?? ''
  return namesOf(as, tag, of(remarks.value), of(protocols.value))
}

const endpoints = computed(
  () =>
    new Set(
      (nodes.value ?? []).flatMap((n) =>
        (n.inbounds ?? []).filter((i) => i.kind === 'endpoint').map((i) => `${n.id}/${i.tag}`),
      ),
    ),
)
export const isEndpoint = (node: number, tag: string) => endpoints.value.has(`${node}/${tag}`)

// inboundLabel is an inbound's name in one line of text.
export const inboundLabel = (node: number, tag: string) => {
  const [name, ...rest] = inboundNames(node, tag)
  return rest.length ? `${name} (${rest.join(', ')})` : name!
}
// tagLabel names a tag where tags are what is picked: always the tag itself,
// with the remark every node gives it.
export const tagLabel = (tag: string) => {
  const remark = remarks.value.byTag.get(tag)
  return remark ? `${tag} (${remark})` : tag
}

const KEY = 'insight.showRemoved'
function kept() {
  try {
    return localStorage.getItem(KEY) === '1'
  } catch {
    return false
  }
}
export const showRemoved = ref(kept())
export function setShowRemoved(on: boolean) {
  showRemoved.value = on
  try {
    localStorage.setItem(KEY, on ? '1' : '0')
  } catch {
    // storage blocked
  }
}
