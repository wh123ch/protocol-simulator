<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, View, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('keys')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const dbCounts = ref({})
const keys = ref([])
const pubsubStats = ref([])
const pubsubHistory = ref([])

const selectedDB = ref(0)
const keyPattern = ref('*')
const activeKey = ref(null)
const editTTL = ref(-1)
const publishForm = reactive({ channel: 'alerts', message: 'hello from server' })

const createDialog = ref(false)
const keyForm = reactive({
  db: 0,
  key: '',
  type: 'string',
  ttlSec: -1,
  stringVal: '',
  hashText: 'field1=value1\nfield2=value2',
  listText: 'item1\nitem2',
  setText: 'member1\nmember2',
  zsetText: 'alice=95.5\nbob=82',
})

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  activeConns: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  rejectedConns: 0,
  faultHits: 0,
  lastSummary: '',
  totalCommands: 0,
  totalKeys: 0,
  expiredKeys: 0,
  pubsubClients: 0,
  pubsubMsgs: 0,
  authOk: 0,
  authFail: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 32,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 6379,
  transport: 'tcp',
  username: 'default',
  requirePass: '',
  databases: 16,
  maxBulkLen: 16777216,
  idleTimeoutSec: 600,
  activeExpireIntervalMs: 500,
  serverVersion: '7.2.5',
  seedDemoData: true,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  'HELLO', 'AUTH', 'PING', 'ECHO', 'SELECT', 'DBSIZE', 'FLUSHDB', 'FLUSHALL',
  'GET', 'SET', 'MGET', 'MSET', 'INCR', 'DECR', 'DEL', 'EXPIRE', 'TTL', 'KEYS', 'SCAN',
  'HGET', 'HSET', 'HGETALL', 'LPUSH', 'RPUSH', 'LPOP', 'RPOP', 'LRANGE',
  'SADD', 'SMEMBERS', 'ZADD', 'ZRANGE', 'SUBSCRIBE', 'PUBLISH',
].map((v) => ({ value: v, label: v })))

const errorCodeOptions = computed(() => [
  { value: '-ERR simulated failure', label: tr('-ERR (通用错误)', '-ERR (Generic error)') },
  { value: '-WRONGTYPE Operation against a key holding the wrong kind of value', label: tr('-WRONGTYPE (类型不匹配)', '-WRONGTYPE (Wrong type)') },
  { value: '-NOAUTH Authentication required.', label: tr('-NOAUTH (需要认证)', '-NOAUTH (Auth required)') },
  { value: '-WRONGPASS invalid username-password pair or user is disabled.', label: tr('-WRONGPASS (密码错误)', '-WRONGPASS (Wrong password)') },
  { value: '-BUSY Redis is busy running a script.', label: tr('-BUSY (服务繁忙)', '-BUSY (Server busy)') },
])

const typeOptions = computed(() => [
  { value: 'string', label: 'String' },
  { value: 'hash', label: 'Hash' },
  { value: 'list', label: 'List' },
  { value: 'set', label: 'Set' },
  { value: 'zset', label: 'ZSet' },
])

const dbOptions = computed(() => {
  const n = Math.max(1, Math.min(16, Number(config.databases) || 16))
  const list = []
  for (let i = 0; i < n; i++) {
    const cnt = dbCounts.value?.[i] ?? dbCounts.value?.[String(i)] ?? 0
    list.push({ value: i, label: `DB${i} (${cnt})` })
  }
  return list
})

const extraStats = computed(() => [
  { label: tr('总命令数', 'Commands'), value: stats.totalCommands ?? 0, tone: 'ok' },
  { label: tr('当前总键数', 'Total Keys'), value: stats.totalKeys ?? 0 },
  { label: tr('过期清除', 'Expired Keys'), value: stats.expiredKeys ?? 0 },
  { label: tr('Pub/Sub 订阅端', 'Pub/Sub Subs'), value: stats.pubsubClients ?? 0 },
  { label: tr('Pub/Sub 消息数', 'Pub/Sub Msgs'), value: stats.pubsubMsgs ?? 0 },
  { label: tr('认证成功 / 失败', 'Auth OK / Fail'), value: `${stats.authOk ?? 0} / ${stats.authFail ?? 0}` },
])

function typeTagKind(tp) {
  switch (tp) {
    case 'string': return ''
    case 'hash': return 'success'
    case 'list': return 'warning'
    case 'set': return 'info'
    case 'zset': return 'danger'
    default: return 'info'
  }
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const wl = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: wl,
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovernancePayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 32,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl.length ? wl : ['127.0.0.1', '::1'],
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 6379,
    transport: 'tcp',
    username: config.username || 'default',
    requirePass: config.requirePass || '',
    databases: Number(config.databases) || 16,
    maxBulkLen: Number(config.maxBulkLen) || 16777216,
    idleTimeoutSec: Number(config.idleTimeoutSec) || 600,
    activeExpireIntervalMs: Number(config.activeExpireIntervalMs) || 500,
    serverVersion: config.serverVersion || '7.2.5',
    seedDemoData: Boolean(config.seedDemoData),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) {
    Object.assign(stats, p.stats)
    if (p.stats.dbCounts) dbCounts.value = p.stats.dbCounts
  }
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.pubsubStats)) pubsubStats.value = p.pubsubStats
  if (Array.isArray(p.pubsubHistory)) pubsubHistory.value = p.pubsubHistory
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadKeys() {
  try {
    const r = await invoke('list_keys', {
      db: Number(selectedDB.value) || 0,
      pattern: keyPattern.value.trim() || '*',
      limit: 300,
    })
    keys.value = Array.isArray(r?.keys) ? r.keys : []
    if (r?.dbCounts) dbCounts.value = r.dbCounts
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
    if (tab.value === 'keys') await loadKeys()
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function inspectKey(row) {
  try {
    const r = await invoke('get_key', { db: row.db, key: row.key })
    if (!r?.found) {
      activeKey.value = null
      ElMessage.warning(tr('键已不存在或已过期', 'Key not found or expired'))
      await loadKeys()
      return
    }
    activeKey.value = r.detail
    editTTL.value = r.detail.ttlSec ?? -1
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function openCreateDialog() {
  keyForm.db = Number(selectedDB.value) || 0
  keyForm.key = ''
  keyForm.type = 'string'
  keyForm.ttlSec = -1
  keyForm.stringVal = ''
  keyForm.hashText = 'field1=value1\nfield2=value2'
  keyForm.listText = 'item1\nitem2'
  keyForm.setText = 'member1\nmember2'
  keyForm.zsetText = 'alice=95.5\nbob=82'
  createDialog.value = true
}

function openEditKey() {
  if (!activeKey.value) return
  const d = activeKey.value
  keyForm.db = d.db
  keyForm.key = d.key
  keyForm.type = d.type
  keyForm.ttlSec = d.ttlSec ?? -1
  keyForm.stringVal = d.string || ''
  keyForm.hashText = d.hash ? Object.entries(d.hash).map(([k, v]) => `${k}=${v}`).join('\n') : ''
  keyForm.listText = Array.isArray(d.list) ? d.list.join('\n') : ''
  keyForm.setText = Array.isArray(d.set) ? d.set.join('\n') : ''
  keyForm.zsetText = Array.isArray(d.zset) ? d.zset.map((z) => `${z.member}=${z.score}`).join('\n') : ''
  createDialog.value = true
}

async function saveKeyForm() {
  const key = keyForm.key.trim()
  if (!key) return ElMessage.warning(tr('请输入键名', 'Key name is required'))
  const payload = { db: Number(keyForm.db) || 0, key, type: keyForm.type, ttlSec: Number(keyForm.ttlSec) ?? -1 }
  if (keyForm.type === 'string') {
    payload.string = keyForm.stringVal
  } else if (keyForm.type === 'hash') {
    const h = {}
    String(keyForm.hashText || '').split(/\r?\n/).forEach((line) => {
      const idx = line.indexOf('=')
      if (idx > 0) h[line.slice(0, idx).trim()] = line.slice(idx + 1)
    })
    payload.hash = h
  } else if (keyForm.type === 'list') {
    payload.list = String(keyForm.listText || '').split(/\r?\n/).filter((l) => l !== '')
  } else if (keyForm.type === 'set') {
    payload.set = String(keyForm.setText || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
  } else if (keyForm.type === 'zset') {
    const arr = []
    String(keyForm.zsetText || '').split(/\r?\n/).forEach((line) => {
      const idx = line.lastIndexOf('=')
      if (idx > 0) {
        const sc = Number(line.slice(idx + 1).trim())
        if (!Number.isNaN(sc)) arr.push({ member: line.slice(0, idx).trim(), score: sc })
      }
    })
    payload.zset = arr
  }
  try {
    const r = await invoke('set_key', payload)
    keys.value = Array.isArray(r?.keys) ? r.keys : []
    if (r?.dbCounts) dbCounts.value = r.dbCounts
    createDialog.value = false
    await inspectKey({ db: payload.db, key })
    ElMessage.success(tr(`已保存键 ${key}`, `Saved key ${key}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyKeyTTL() {
  if (!activeKey.value) return
  try {
    const r = await invoke('set_ttl', { db: activeKey.value.db, key: activeKey.value.key, ttlSec: Number(editTTL.value) })
    if (r?.found) activeKey.value = r.detail
    await loadKeys()
    ElMessage.success(tr('TTL 已更新', 'TTL updated'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteKey(row) {
  try {
    const r = await invoke('delete_key', { db: row.db, key: row.key })
    keys.value = Array.isArray(r?.keys) ? r.keys : []
    if (r?.dbCounts) dbCounts.value = r.dbCounts
    if (activeKey.value?.key === row.key && activeKey.value?.db === row.db) activeKey.value = null
    ElMessage.success(tr(`已删除键 ${row.key}`, `Deleted key ${row.key}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function flushDB(all = false) {
  try {
    const r = await invoke('flush_db', { db: Number(selectedDB.value) || 0, all })
    keys.value = Array.isArray(r?.keys) ? r.keys : []
    if (r?.dbCounts) dbCounts.value = r.dbCounts
    activeKey.value = null
    ElMessage.success(all ? tr('已清空全部数据库', 'Flushed all databases') : tr(`已清空 DB${selectedDB.value}`, `Flushed DB${selectedDB.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function seedDemo() {
  try {
    const r = await invoke('seed_demo')
    keys.value = Array.isArray(r?.keys) ? r.keys : []
    if (r?.dbCounts) dbCounts.value = r.dbCounts
    ElMessage.success(tr('已重新填充演示键', 'Seeded demo keys'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function publishMsg() {
  if (!publishForm.channel.trim()) return ElMessage.warning(tr('请输入频道名', 'Channel is required'))
  try {
    const r = await invoke('publish', { channel: publishForm.channel.trim(), message: publishForm.message })
    applyData(r, false)
    ElMessage.success(tr(`已发布，投递 ${r?.recipients ?? 0} 个订阅者`, `Published to ${r?.recipients ?? 0} subscriber(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('Redis 配置已保存并生效', 'Redis config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入已保存并生效', 'Connection controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 Redis 配置文件', 'Select Redis Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('redis-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
watch(tab, (next) => { if (next === 'keys') loadKeys() })

let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  await loadKeys()
  unsubs.push(onEvent('redis:data', (p) => {
    applyData(p, false)
    if (tab.value === 'keys') loadKeys()
  }))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('键浏览器与编辑', 'Key Browser & Editor')" name="keys">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr('内存键值存储（RESP2 / RESP3）', 'In-Memory Keystore (RESP2 / RESP3)') }}</span>
              <el-tag size="small" type="info">{{ tr('纯明文 TCP', 'Plain TCP') }}</el-tag>
              <el-tag v-if="config.requirePass" size="small" type="warning">{{ tr('需密码认证', 'Auth Required') }}</el-tag>
            </div>
            <div class="toolbar-group">
              <el-select v-model="selectedDB" size="small" style="width: 112px" @change="activeKey = null; loadKeys()">
                <el-option v-for="o in dbOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-input v-model="keyPattern" size="small" class="mono" :placeholder="tr('匹配模式 *', 'Pattern *')" style="width: 150px" @keyup.enter="loadKeys" />
              <el-button size="small" :icon="Refresh" @click="loadKeys">{{ tr('刷新', 'Refresh') }}</el-button>
              <el-button size="small" type="primary" :icon="Plus" @click="openCreateDialog">{{ tr('新增键', 'New Key') }}</el-button>
              <el-button size="small" @click="seedDemo">{{ tr('填充示例', 'Seed Demo') }}</el-button>
              <el-button size="small" type="warning" @click="flushDB(false)">FLUSHDB</el-button>
              <el-button size="small" type="danger" @click="flushDB(true)">FLUSHALL</el-button>
            </div>
          </div>

          <el-table :data="keys" border stripe size="small" max-height="250" :empty-text="tr('当前数据库暂无键', 'No keys in selected DB')">
            <el-table-column prop="key" :label="tr('键名', 'Key')" min-width="180" class-name="mono" />
            <el-table-column :label="tr('类型', 'Type')" width="84" align="center">
              <template #default="{ row }">
                <el-tag :type="typeTagKind(row.type)" size="small" class="mono">{{ row.type }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('TTL (秒)', 'TTL (s)')" width="90" align="right" class-name="mono">
              <template #default="{ row }">{{ row.ttlSec < 0 ? tr('永久', '∞') : row.ttlSec }}</template>
            </el-table-column>
            <el-table-column prop="size" :label="tr('大小/项数', 'Size')" width="88" align="right" class-name="mono" />
            <el-table-column prop="preview" :label="tr('值预览', 'Preview')" min-width="240" class-name="mono" show-overflow-tooltip />
            <el-table-column :label="tr('操作', 'Actions')" width="132" align="center">
              <template #default="{ row }">
                <el-button link type="primary" size="small" :icon="View" @click="inspectKey(row)">{{ tr('详情', 'View') }}</el-button>
                <el-button link type="danger" size="small" :icon="Delete" @click="deleteKey(row)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div v-if="activeKey" class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span class="mono" style="font-size: 13px">DB{{ activeKey.db }} :: {{ activeKey.key }}</span>
              <el-tag :type="typeTagKind(activeKey.type)" size="small" class="mono">{{ activeKey.type }}</el-tag>
            </div>
            <div class="toolbar-group">
              <span class="muted" style="font-size: 11px">{{ tr('TTL(s, -1=永久)', 'TTL(s, -1=persist)') }}</span>
              <el-input-number v-model="editTTL" :min="-1" size="small" controls-position="right" style="width: 96px" />
              <el-button size="small" @click="applyKeyTTL">{{ tr('更新 TTL', 'Set TTL') }}</el-button>
              <el-button size="small" type="primary" @click="openEditKey">{{ tr('编辑值', 'Edit') }}</el-button>
              <el-button size="small" @click="activeKey = null">{{ tr('收起', 'Close') }}</el-button>
            </div>
          </div>

          <pre v-if="activeKey.type === 'string'" class="mono" style="margin: 0; white-space: pre-wrap; word-break: break-all; font-size: 12px; background: var(--bg-subtle); padding: 8px; border-radius: 4px">{{ activeKey.string }}</pre>
          <el-table v-else-if="activeKey.type === 'hash'" :data="Object.entries(activeKey.hash || {}).map(([field, value]) => ({ field, value }))" border size="small" max-height="190">
            <el-table-column prop="field" :label="tr('字段', 'Field')" width="200" class-name="mono" />
            <el-table-column prop="value" :label="tr('值', 'Value')" class-name="mono" />
          </el-table>
          <el-table v-else-if="activeKey.type === 'list'" :data="(activeKey.list || []).map((value, idx) => ({ idx, value }))" border size="small" max-height="190">
            <el-table-column prop="idx" label="#" width="60" align="right" class-name="mono" />
            <el-table-column prop="value" :label="tr('元素', 'Element')" class-name="mono" />
          </el-table>
          <el-table v-else-if="activeKey.type === 'set'" :data="(activeKey.set || []).map((member) => ({ member }))" border size="small" max-height="190">
            <el-table-column prop="member" :label="tr('成员', 'Member')" class-name="mono" />
          </el-table>
          <el-table v-else-if="activeKey.type === 'zset'" :data="activeKey.zset || []" border size="small" max-height="190">
            <el-table-column prop="member" :label="tr('成员', 'Member')" min-width="180" class-name="mono" />
            <el-table-column prop="score" :label="tr('分数', 'Score')" width="140" align="right" class-name="mono" />
          </el-table>
        </div>
      </div>

      <el-dialog v-model="createDialog" :title="tr('新增 / 编辑 Redis 键', 'Create / Edit Redis Key')" width="520px">
        <el-form label-width="105px" size="small">
          <el-form-item :label="tr('数据库', 'DB')"><el-input-number v-model="keyForm.db" :min="0" :max="15" /></el-form-item>
          <el-form-item :label="tr('键名', 'Key')"><el-input v-model="keyForm.key" class="mono" /></el-form-item>
          <el-form-item :label="tr('数据类型', 'Type')">
            <el-select v-model="keyForm.type" style="width: 150px">
              <el-option v-for="o in typeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('TTL (秒)', 'TTL (s)')">
            <el-input-number v-model="keyForm.ttlSec" :min="-1" />
            <span class="muted" style="margin-left: 8px; font-size: 11px">{{ tr('-1 表示永久', '-1 = persistent') }}</span>
          </el-form-item>
          <el-form-item v-if="keyForm.type === 'string'" :label="tr('字符串值', 'Value')">
            <el-input v-model="keyForm.stringVal" type="textarea" :rows="4" class="mono" />
          </el-form-item>
          <el-form-item v-else-if="keyForm.type === 'hash'" :label="tr('字段 (k=v)', 'Fields (k=v)')">
            <el-input v-model="keyForm.hashText" type="textarea" :rows="5" class="mono" />
          </el-form-item>
          <el-form-item v-else-if="keyForm.type === 'list'" :label="tr('每行一元素', 'One per line')">
            <el-input v-model="keyForm.listText" type="textarea" :rows="5" class="mono" />
          </el-form-item>
          <el-form-item v-else-if="keyForm.type === 'set'" :label="tr('每行一成员', 'One per line')">
            <el-input v-model="keyForm.setText" type="textarea" :rows="5" class="mono" />
          </el-form-item>
          <el-form-item v-else-if="keyForm.type === 'zset'" :label="tr('成员=分数', 'member=score')">
            <el-input v-model="keyForm.zsetText" type="textarea" :rows="5" class="mono" />
          </el-form-item>
        </el-form>
        <template #footer>
          <el-button @click="createDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
          <el-button type="primary" @click="saveKeyForm">{{ tr('保存', 'Save') }}</el-button>
        </template>
      </el-dialog>
    </el-tab-pane>

    <el-tab-pane :label="tr('Pub/Sub 发布与订阅', 'Pub/Sub')" name="pubsub">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('从服务端主动发布消息', 'Publish Message from Server') }}</span></div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
            <el-input v-model="publishForm.channel" class="mono" :placeholder="tr('频道名', 'Channel')" style="width: 220px" />
            <el-input v-model="publishForm.message" class="mono" :placeholder="tr('消息内容', 'Message payload')" style="flex: 1; min-width: 240px" @keyup.enter="publishMsg" />
            <el-button type="primary" :icon="Promotion" @click="publishMsg">{{ tr('发布 (PUBLISH)', 'Publish') }}</el-button>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr(`活跃频道与模式 (${pubsubStats.length})`, `Active Channels & Patterns (${pubsubStats.length})`) }}</span></div>
          <el-table :data="pubsubStats" border stripe size="small" max-height="170" :empty-text="tr('暂无活跃订阅', 'No active subscriptions')">
            <el-table-column prop="name" :label="tr('名称', 'Channel / Pattern')" min-width="200" class-name="mono" />
            <el-table-column :label="tr('类型', 'Kind')" width="110" align="center">
              <template #default="{ row }">
                <el-tag :type="row.isPattern ? 'warning' : 'success'" size="small">{{ row.isPattern ? tr('模式 (Glob)', 'Pattern') : tr('频道', 'Channel') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="subscribers" :label="tr('订阅连接数', 'Subscribers')" width="110" align="right" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr(`近期广播记录 (${pubsubHistory.length})`, `Recent Broadcasts (${pubsubHistory.length})`) }}</span></div>
          <el-table :data="pubsubHistory" border stripe size="small" max-height="200" :empty-text="tr('暂无发布记录', 'No broadcast history')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
            <el-table-column prop="channel" :label="tr('频道', 'Channel')" width="180" class-name="mono" />
            <el-table-column prop="message" :label="tr('消息', 'Message')" min-width="220" class-name="mono" />
            <el-table-column prop="recipients" :label="tr('投递数', 'Recipients')" width="90" align="right" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('DB / RESP / 认证 / 订阅', 'DB / RESP / Auth / Sub')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('键名/IP或空=全部', 'Key/IP or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 redis-server.json', 'Saved independently as redis-server.json') }}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('监听与 Redis 参数（RESP2 / RESP3）', 'Listen & Redis Parameters (RESP2 / RESP3)') }}</span>
        </div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('默认用户名', 'Username')"><el-input v-model="config.username" class="mono" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('认证密码 (空=免密)', 'RequirePass')"><el-input v-model="config.requirePass" show-password class="mono" style="width: 160px" /></el-form-item>
          <el-form-item :label="tr('逻辑库数 (1..16)', 'Databases')"><el-input-number v-model="config.databases" :min="1" :max="16" style="width: 95px" /></el-form-item>
          <el-form-item :label="tr('最大 Bulk 字节', 'Max Bulk (B)')"><el-input-number v-model="config.maxBulkLen" :min="1024" :step="1048576" style="width: 145px" /></el-form-item>
          <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="7200" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('主动过期周期 (ms)', 'Expire Sweep (ms)')"><el-input-number v-model="config.activeExpireIntervalMs" :min="50" :max="60000" :step="50" style="width: 120px" /></el-form-item>
          <el-form-item :label="tr('报告版本号', 'Server Version')"><el-input v-model="config.serverVersion" class="mono" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('启动填充演示键', 'Seed Demo Keys')"><el-switch v-model="config.seedDemoData" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
