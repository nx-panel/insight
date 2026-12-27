// What every page shows of an inbound beside its tag: the remark the panel
// gives it, and whether the inbounds removed from the panel are shown.

import { computed, ref, shallowRef } from 'vue'
import { api, type NodeState } from './api'
import { remarksOf } from './remark'

const nodes = shallowRef<NodeState[] | null>(null)
const remarks = computed(() => remarksOf(nodes.value))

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

export const remarkOf = (node: number, tag: string) => remarks.value.at.get(`${node}/${tag}`) ?? ''

// inboundLabel is a tag with its remark in one line of text.
export const inboundLabel = (node: number, tag: string) => {
  const remark = remarkOf(node, tag)
  return remark ? `${tag} (${remark})` : tag
}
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
