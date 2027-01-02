<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Delete, Promotion, View } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('cmd')

const config = reactive({
  host: '127.0.0.1',
  port: 6379,
  transport: 'tcp',
  respVersion: 3,
  username: 'default',
  password: '',
  clientName: 'protosim-client',
  autoHello: true,
  db: 0,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  localAddr: '',
  respVersion: 2,
  db: 0,
  clientId: 0,
  clientName: '',
  serverVersion: '',
  authenticated: false,
  subscriptions: [],
  patterns: [],
  pubsubCount: 0,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const cmdInput = ref('GET app:name')
const lastReply = ref(null)
const lastRawHex = ref('')
const lastTime = ref('')

const scanPattern = ref('*')
const scannedKeys = ref([])
const keyPreview = ref(null)

const subChannel = ref('alerts')
const subPattern = ref('sensor.*')
const pubChannel = ref('alerts')
const pubMessage = ref('hello redis')
const pubsubEvents = ref([])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

const respOptions = computed(() => [
  { value: 3, label: 'RESP3 (HELLO 3)' },
  { value: 2, label: 'RESP2 (HELLO 2)' },
])

const presets = computed(() => [
  'PING',
  'HELLO 3',
  'HELLO 2',
  'INFO server',
  'DBSIZE',
  'KEYS *',
  'GET app:name',
  'HGETALL user:1001',
  'LRANGE queue:jobs 0 -1',
  'SMEMBERS tags:protocols',
  'ZRANGE leaderboard:scores 0 -1 WITHSCORES',
  'CONFIG GET *',
])

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 6379,
    respVersion: Number(config.respVersion) === 2 ? 2 : 3,
    db: Number(config.db) || 0,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.pubsubEvents)) pubsubEvents.value = s.pubsubEvents
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 Redis 服务端', 'Please connect to the Redis server first'))
    return false
  }
  return true
}

function parseLineToArgs(line) {
  const args = []
  let i = 0
  const s = String(line || '').trim()
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++
    if (i >= s.length) break
    let tok = ''
    if (s[i] === '"' || s[i] === "'") {
      const q = s[i++]
      while (i < s.length && s[i] !== q) {
        if (s[i] === '\\' && i + 1 < s.length) { i++; tok += s[i++] } else { tok += s[i++] }
      }
      if (s[i] === q) i++
    } else {
      while (i < s.length && !/\s/.test(s[i])) tok += s[i++]
    }
    args.push(tok)
  }
  return args
}

function formatReply(v) {
  if (!v) return ''
  try { return JSON.stringify(v, null, 2) } catch { return String(v.display || '') }
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function runCmd(line = cmdInput.value, inline = false) {
  if (!ensureConnected()) return
  const text = String(line || '').trim()
  if (!text) return
  cmdInput.value = text
  try {
    const r = inline
      ? await invoke('exec_raw', { line: text })
      : await invoke('exec_command', { args: parseLineToArgs(text) })
    if (r?.status) Object.assign(status, r.status)
    lastReply.value = r?.reply || null
    lastRawHex.value = r?.rawHex || ''
    lastTime.value = new Date().toLocaleTimeString()
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function scanKeys() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('scan_keys', { pattern: scanPattern.value.trim() || '*', count: 200 })
    if (r?.status) Object.assign(status, r.status)
    scannedKeys.value = Array.isArray(r?.keys) ? r.keys : []
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function previewKey(row) {
  if (!ensureConnected()) return
  try {
    const r = await invoke('get_key', { key: row.key })
    if (r?.status) Object.assign(status, r.status)
    keyPreview.value = r
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doSub(method, field, val) {
  if (!ensureConnected()) return
  const items = String(val || '').split(',').map((s) => s.trim()).filter(Boolean)
  if (!items.length) return
  try {
    const r = await invoke(method, { [field]: items })
    applySnap(r, false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doPublish() {
  if (!ensureConnected()) return
  if (!pubChannel.value.trim()) return
  try {
    const r = await invoke('publish', { channel: pubChannel.value.trim(), message: pubMessage.value })
    if (r?.status) Object.assign(status, r.status)
    ElMessage.success(tr(`已发布，投递计数: ${r?.reply?.int ?? 0}`, `Published, recipients: ${r?.reply?.int ?? 0}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearPubSub() {
  try { applySnap(await invoke('clear_pubsub'), false) } catch {}
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('redis:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <el-tag size="small" class="mono">RESP{{ status.respVersion }}</el-tag>
          <el-tag size="small" type="info" class="mono">DB{{ status.db }}</el-tag>
          <el-tag v-if="status.authenticated" size="small" type="success">{{ tr('已认证', 'AUTH OK') }}</el-tag>
          <el-tag v-if="status.clientId" size="small" type="info" class="mono">ID={{ status.clientId }}</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="92px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 126px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" /></el-form-item>
        <el-form-item :label="tr('协议版本', 'RESP Ver')">
          <el-select v-model="config.respVersion" :disabled="running" style="width: 142px">
            <el-option v-for="o in respOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('初始 DB', 'DB')"><el-input-number v-model="config.db" :min="0" :max="15" :disabled="running" controls-position="right" style="width: 72px" /></el-form-item>
        <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 112px" /></el-form-item>
        <el-form-item :label="tr('客户端名', 'Client Name')"><el-input v-model="config.clientName" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('自动 HELLO', 'Auto HELLO')"><el-checkbox v-model="config.autoHello" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('命令执行与调试', 'Command Runner')" name="cmd">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('快捷预设命令', 'Quick Presets') }}</span></div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap">
              <el-button v-for="p in presets" :key="p" size="small" class="mono" :disabled="!running" @click="runCmd(p, false)">{{ p }}</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('执行命令（RESP Array / 内联 Inline）', 'Execute Command (RESP Array / Inline)') }}</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap">
              <el-input v-model="cmdInput" class="mono" style="flex: 1; min-width: 280px" :placeholder="tr('如 SET foo bar EX 60 / HGETALL user:1001 / PING hello', 'e.g. SET foo bar EX 60 / HGETALL user:1001 / PING hello')" @keyup.enter="runCmd(cmdInput, false)" />
              <el-button type="primary" :disabled="!running" @click="runCmd(cmdInput, false)">{{ tr('发送 RESP', 'Send RESP') }}</el-button>
              <el-button :disabled="!running" @click="runCmd(cmdInput, true)">{{ tr('内联发送', 'Send Inline') }}</el-button>
            </div>
          </div>

          <div v-if="lastReply" class="section-card" style="margin-bottom: 0; flex: 1; min-height: 180px">
            <div class="section-title">
              <div style="display: flex; align-items: center; gap: 8px">
                <el-tag :type="lastReply.prefix === '-' || lastReply.prefix === '!' ? 'danger' : 'success'" size="small" class="mono">{{ lastReply.type }} ({{ lastReply.prefix }})</el-tag>
                <span class="mono" style="font-size: 12px">{{ lastReply.display }}</span>
              </div>
              <span class="muted mono" style="font-size: 11px">{{ lastTime }}</span>
            </div>
            <pre class="mono" style="margin: 0 0 8px 0; max-height: 220px; overflow: auto; white-space: pre-wrap; word-break: break-all; font-size: 12px; background: var(--bg-subtle); padding: 8px; border-radius: 4px">{{ formatReply(lastReply) }}</pre>
            <div class="muted mono" style="font-size: 11px; word-break: break-all">HEX: {{ lastRawHex }}</div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('键浏览器 (SCAN)', 'Key Browser (SCAN)')" name="keys">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr(`DB${status.db} 键扫描列表`, `DB${status.db} Key Scan`) }}</span>
              <div class="toolbar-group">
                <el-input v-model="scanPattern" size="small" class="mono" style="width: 170px" placeholder="*" @keyup.enter="scanKeys" />
                <el-button size="small" type="primary" :icon="Search" :disabled="!running" @click="scanKeys">SCAN</el-button>
              </div>
            </div>
            <el-table :data="scannedKeys" border stripe size="small" max-height="230" :empty-text="tr('点击 SCAN 扫描远端键', 'Click SCAN to list remote keys')">
              <el-table-column prop="key" :label="tr('键名', 'Key')" min-width="200" class-name="mono" />
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="100" class-name="mono" />
              <el-table-column :label="tr('TTL (s)', 'TTL (s)')" width="90" align="right" class-name="mono">
                <template #default="{ row }">{{ row.ttlSec < 0 ? tr('永久', '∞') : row.ttlSec }}</template>
              </el-table-column>
              <el-table-column :label="tr('操作', 'Action')" width="96" align="center">
                <template #default="{ row }">
                  <el-button link type="primary" size="small" :icon="View" @click="previewKey(row)">{{ tr('读取', 'Read') }}</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>

          <div v-if="keyPreview" class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span class="mono">{{ keyPreview.key }} ({{ keyPreview.type }}, TTL={{ keyPreview.ttlSec }})</span>
              <el-button size="small" @click="keyPreview = null">{{ tr('收起', 'Close') }}</el-button>
            </div>
            <pre class="mono" style="margin: 0 0 6px 0; max-height: 200px; overflow: auto; white-space: pre-wrap; word-break: break-all; font-size: 12px; background: var(--bg-subtle); padding: 8px; border-radius: 4px">{{ formatReply(keyPreview.reply) }}</pre>
            <div class="muted mono" style="font-size: 11px; word-break: break-all">HEX: {{ keyPreview.rawHex }}</div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('Pub/Sub 实时推送', 'Pub/Sub Push')" name="pubsub">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('订阅与发布（逗号分隔多个频道/模式）', 'Subscribe & Publish (comma-separated)') }}</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
              <el-input v-model="subChannel" size="small" class="mono" style="width: 210px" :placeholder="tr('频道名', 'Channel')" />
              <el-button size="small" type="primary" :disabled="!running" @click="doSub('subscribe', 'channels', subChannel)">SUBSCRIBE</el-button>
              <el-button size="small" :disabled="!running" @click="doSub('unsubscribe', 'channels', subChannel)">UNSUBSCRIBE</el-button>
              <el-input v-model="subPattern" size="small" class="mono" style="width: 190px" :placeholder="tr('模式 sensor.*', 'Pattern sensor.*')" />
              <el-button size="small" type="warning" :disabled="!running" @click="doSub('psubscribe', 'patterns', subPattern)">PSUBSCRIBE</el-button>
              <el-button size="small" :disabled="!running" @click="doSub('punsubscribe', 'patterns', subPattern)">PUNSUBSCRIBE</el-button>
            </div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
              <el-input v-model="pubChannel" size="small" class="mono" style="width: 180px" :placeholder="tr('发布频道', 'Publish channel')" />
              <el-input v-model="pubMessage" size="small" class="mono" style="flex: 1; min-width: 220px" :placeholder="tr('消息载荷', 'Message payload')" @keyup.enter="doPublish" />
              <el-button size="small" type="success" :icon="Promotion" :disabled="!running" @click="doPublish">PUBLISH</el-button>
            </div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center">
              <span class="muted" style="font-size: 11px">{{ tr('已订阅:', 'Subscribed:') }}</span>
              <el-tag v-for="ch in status.subscriptions" :key="'c-' + ch" size="small" type="success" class="mono">{{ ch }}</el-tag>
              <el-tag v-for="pt in status.patterns" :key="'p-' + pt" size="small" type="warning" class="mono">{{ pt }}</el-tag>
              <span v-if="!status.subscriptions.length && !status.patterns.length" class="muted" style="font-size: 11px">{{ tr('无', 'None') }}</span>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 180px">
            <div class="section-title">
              <span>{{ tr(`推送消息记录 (${pubsubEvents.length})`, `Push Events (${pubsubEvents.length})`) }}</span>
              <el-button size="small" :icon="Delete" @click="clearPubSub">{{ tr('清空', 'Clear') }}</el-button>
            </div>
            <el-table :data="pubsubEvents" border stripe size="small" max-height="250" :empty-text="tr('订阅频道后实时展示推送帧（RESP2 数组 / RESP3 > Push）', 'Live push frames appear here after subscribing')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="92" class-name="mono" />
              <el-table-column prop="kind" :label="tr('事件', 'Event')" width="112" class-name="mono" />
              <el-table-column prop="pattern" :label="tr('模式', 'Pattern')" width="130" class-name="mono" />
              <el-table-column prop="channel" :label="tr('频道', 'Channel')" width="150" class-name="mono" />
              <el-table-column prop="payload" :label="tr('内容 / 计数', 'Payload / Count')" min-width="220" class-name="mono" />
              <el-table-column label="RESP" width="66" align="center" class-name="mono">
                <template #default="{ row }">v{{ row.respVer }}</template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
