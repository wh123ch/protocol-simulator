import { ref, computed } from 'vue'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import en from 'element-plus/es/locale/lang/en'
import zhMessages from './zh-CN'
import enMessages from './en-US'

const STORAGE_KEY = 'protosim_locale'
const SUPPORTED = ['zh-CN', 'en-US']

const bundles = {
  'zh-CN': zhMessages,
  'en-US': enMessages,
}

function loadInitialLocale() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY)
    if (saved && SUPPORTED.includes(saved)) return saved
  } catch {}
  return 'zh-CN'
}

export const locale = ref(loadInitialLocale())

export const elementLocale = computed(() => (locale.value === 'en-US' ? en : zhCn))

export const localeOptions = [
  { value: 'zh-CN', label: '简体中文' },
  { value: 'en-US', label: 'English' },
]

export function setLocale(next) {
  const target = SUPPORTED.includes(next) ? next : 'zh-CN'
  locale.value = target
  try {
    localStorage.setItem(STORAGE_KEY, target)
  } catch {}
}

function lookup(bundle, key) {
  if (!bundle || !key) return undefined
  if (Object.prototype.hasOwnProperty.call(bundle, key)) return bundle[key]
  return undefined
}

export function t(key, vars = null) {
  let msg = lookup(bundles[locale.value], key)
  if (msg === undefined) msg = lookup(bundles['zh-CN'], key)
  if (msg === undefined) return key
  if (vars && typeof vars === 'object') {
    return msg.replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined ? String(vars[k]) : `{${k}}`))
  }
  return msg
}

export function protoDisplayName(p) {
  if (!p) return ''
  if (locale.value === 'en-US') {
    const hit = lookup(bundles['en-US'].protoNames, p.id)
    if (hit) return hit
  }
  return p.name || p.id
}

export function protoDisplayDesc(p) {
  if (!p) return ''
  if (locale.value === 'en-US') {
    const hit = lookup(bundles['en-US'].protoDescs, p.id)
    if (hit) return hit
  }
  return p.description || ''
}

export function tr(zh, enText) {
  return locale.value === 'en-US' ? enText : zh
}

const STATUS_EN_MAP = {
  '在线': 'Online',
  '离线': 'Offline',
  '空闲': 'Idle',
  '充电中': 'Charging',
  '故障': 'Fault',
  '正常': 'Normal',
  '异常': 'Error',
  '完成': 'Done',
  '已完成': 'Done',
  '进行中': 'In Progress',
  '失败': 'Failed',
  '成功': 'Success',
  '已连接': 'Connected',
  '未连接': 'Disconnected',
  '已断开': 'Disconnected',
  '重连中': 'Reconnecting',
  '已停止': 'Stopped',
  '运行中': 'Running',
  '监听中': 'Listening',
  '已启用': 'Enabled',
  '已禁用': 'Disabled',
  '是': 'Yes',
  '否': 'No',
  '未知': 'Unknown',
  '无': 'None',
}

export function mapStatus(val) {
  if (val === undefined || val === null) return ''
  const s = String(val)
  if (locale.value !== 'en-US') return s
  return STATUS_EN_MAP[s] || s
}

export function protoOptionLabel(p) {
  const name = protoDisplayName(p)
  if (!p?.available) return `${name} — ${t('app.todo')}`
  return `${name} (${p.version})`
}
