<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('destinations')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const destinations = ref([])
const messages = ref([])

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
  authOk: 0,
  authFail: 0,
  messagesIn: 0,
  messagesOut: 0,
  ackedCount: 0,
  nackedCount: 0,
  dlqCount: 0,
  txCommitted: 0,
  txAborted: 0,
  heartbeatsTx: 0,
  heartbeatsRx: 0,
  errorFramesTx: 0,
  activeSubs: 0,
  activeTxns: 0,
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
  port: 61613,
  transport: 'tcp',
  allowedVersions: ['1.0', '1.1', '1.2'],
  virtualHost: 'localhost',
  allowAnonymous: true,
  users: [{ login: 'guest', passcode: 'guest', role: 'demo' }],
  heartbeatSendMs: 10000,
  heartbeatRecvMs: 10000,
  nackPolicy: 'requeue',
  maxRedeliveries: 3,
  dlqDestination: '/queue/dlq',
  maxHeaders: 128,
  maxHeaderLineLen: 8192,
  maxBodyBytes: 1048576,
  idleTimeoutSec: 300,
  destinations: [],
  governance: defaultGovernance(),
})

const pubDest = ref('/queue/orders')
const pubContentType = ref('application/json')
const pubBody = ref('{"orderId":1001,"status":"created"}')
const newDestName = ref('')
const newDestNote = ref('')

const opOptions = computed(() => [
  { value: 'CONNECT', label: 'CONNECT' },
  { value: 'STOMP', label: 'STOMP' },
  { value: 'SEND', label: 'SEND' },
  { value: 'SUBSCRIBE', label: 'SUBSCRIBE' },
  { value: 'UNSUBSCRIBE', label: 'UNSUBSCRIBE' },
  { value: 'ACK', label: 'ACK' },
  { value: 'NACK', label: 'NACK' },
  { value: 'BEGIN', label: 'BEGIN' },
  { value: 'COMMIT', label: 'COMMIT' },
  { value: 'ABORT', label: 'ABORT' },
  { value: 'DISCONNECT', label: 'DISCONNECT' },
])

const errorCodeOptions = computed(() => [
  { value: 'AUTH_FAILED', label: tr('AUTH_FAILED (鉴权失败)', 'AUTH_FAILED (Authentication failed)') },
  { value: 'DEST_NOT_FOUND', label: tr('DEST_NOT_FOUND (目标不存在)', 'DEST_NOT_FOUND (Destination missing)') },
  { value: 'QUOTA_EXCEEDED', label: tr('QUOTA_EXCEEDED (超出配额)', 'QUOTA_EXCEEDED (Quota exceeded)') },
  { value: 'BAD_FRAME', label: tr('BAD_FRAME (协议帧错误)', 'BAD_FRAME (Malformed frame)') },
  { value: 'FAULT_INJECTED', label: tr('FAULT_INJECTED (模拟器注入)', 'FAULT_INJECTED (Simulated error)') },
])

const nackPolicyOptions = computed(() => [
  { value: 'requeue', label: tr('重新入队（超限转 DLQ）', 'Requeue (DLQ after limit)') },
  { value: 'dlq', label: tr('直接转入死信队列 (DLQ)', 'Route directly to DLQ') },
])

const msgStatusMap = computed(() => ({
  queued: tr('排队中', 'Queued'),
  delivered: tr('已投递', 'Delivered'),
  acked: tr('已确认', 'Acked'),
  nacked: tr('已拒绝', 'Nacked'),
  dlq: tr('死信 (DLQ)', 'DLQ'),
}))

const extraStats = computed(() => [
  { label: tr('认证成功 / 失败', 'Auth OK / Fail'), value: `${stats.authOk ?? 0} / ${stats.authFail ?? 0}`, tone: (stats.authFail ?? 0) > 0 ? 'warn' : 'ok' },
  { label: tr('入站 / 投递消息', 'Msg In / Out'), value: `${stats.messagesIn ?? 0} / ${stats.messagesOut ?? 0}` },
  { label: tr('ACK / NACK / DLQ', 'ACK / NACK / DLQ'), value: `${stats.ackedCount ?? 0} / ${stats.nackedCount ?? 0} / ${stats.dlqCount ?? 0}`, tone: (stats.dlqCount ?? 0) > 0 ? 'warn' : '' },
  { label: tr('事务 提交 / 回滚', 'Txn Commit / Abort'), value: `${stats.txCommitted ?? 0} / ${stats.txAborted ?? 0}` },
  { label: tr('活跃订阅 / 事务', 'Active Subs / Txns'), value: `${stats.activeSubs ?? 0} / ${stats.activeTxns ?? 0}` },
  { label: tr('心跳 TX / RX', 'HB TX / RX'), value: `${stats.heartbeatsTx ?? 0} / ${stats.heartbeatsRx ?? 0}` },
  { label: tr('ERROR 帧发送', 'ERROR Frames TX'), value: stats.errorFramesTx ?? 0, tone: (stats.errorFramesTx ?? 0) > 0 ? 'err' : '' },
])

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
    port: Number(config.port) || 61613,
    transport: 'tcp',
    allowedVersions: Array.isArray(config.allowedVersions) && config.allowedVersions.length ? [...config.allowedVersions] : ['1.0', '1.1', '1.2'],
    virtualHost: config.virtualHost,
    allowAnonymous: Boolean(config.allowAnonymous),
    users: Array.isArray(config.users) ? config.users.map((u) => ({ ...u })) : [],
    heartbeatSendMs: Math.max(0, Number(config.heartbeatSendMs) || 0),
    heartbeatRecvMs: Math.max(0, Number(config.heartbeatRecvMs) || 0),
    nackPolicy: config.nackPolicy,
    maxRedeliveries: Math.max(0, Number(config.maxRedeliveries) || 0),
    dlqDestination: config.dlqDestination,
    maxHeaders: Number(config.maxHeaders) || 128,
    maxHeaderLineLen: Number(config.maxHeaderLineLen) || 8192,
    maxBodyBytes: Number(config.maxBodyBytes) || 1048576,
    idleTimeoutSec: Math.max(0, Number(config.idleTimeoutSec) || 0),
    destinations: Array.isArray(config.destinations) ? config.destinations.map((d) => ({ ...d })) : [],
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.destinations)) destinations.value = p.destinations
  if (Array.isArray(p.messages)) messages.value = p.messages
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, allowedVersions, destinations: destCfg, ...rest } = p.config
    Object.assign(config, rest)
    config.allowedVersions = Array.isArray(allowedVersions) ? [...allowedVersions] : ['1.0', '1.1', '1.2']
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    config.destinations = Array.isArray(destCfg) ? destCfg.map((d) => ({ ...d })) : []
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function onBrokerPublish() {
  if (!pubDest.value.trim()) return ElMessage.warning(tr('请填写目标地址', 'Destination is required'))
  try {
    applyData(await invoke('broker_publish', {
      destination: pubDest.value.trim(),
      contentType: pubContentType.value.trim() || 'text/plain',
      body: pubBody.value,
      headers: [],
    }), false)
    ElMessage.success(tr(`已向 ${pubDest.value} 投递消息`, `Published to ${pubDest.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onAddDest() {
  const name = newDestName.value.trim()
  if (!name) return ElMessage.warning(tr('请输入目标名称（如 /queue/jobs 或 /topic/events）', 'Enter destination name (e.g. /queue/jobs or /topic/events)'))
  try {
    applyData(await invoke('add_destination', { name, note: newDestNote.value.trim() }), false)
    newDestName.value = ''
    newDestNote.value = ''
    ElMessage.success(tr(`已添加目标 ${name}`, `Added destination ${name}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPurgeDest(name) {
  try {
    applyData(await invoke('purge_destination', { name }), false)
    ElMessage.success(tr(`已清空队列 ${name}`, `Purged ${name}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeleteDest(name) {
  try {
    applyData(await invoke('delete_destination', { name }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearMessages() {
  try {
    applyData(await invoke('clear_messages'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addUser() {
  config.users.push({ login: '', passcode: '', role: 'client' })
}
function removeUser(idx) {
  config.users.splice(idx, 1)
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('STOMP 配置已保存并生效', 'STOMP config saved and applied'))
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
async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Statistics reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 STOMP 配置文件', 'Select STOMP Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('stomp-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认', 'Restored default'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })

let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('stomp:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('队列 / 主题与消息', 'Destinations & Messages')" name="destinations">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('在线连接', 'Connections') }}</div><div class="stat-val ok">{{ stats.activeConns ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('活跃订阅 / 事务', 'Subs / Txns') }}</div><div class="stat-val">{{ stats.activeSubs ?? 0 }} / {{ stats.activeTxns ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('入站 / 投递', 'Msg In / Out') }}</div><div class="stat-val">{{ stats.messagesIn ?? 0 }} / {{ stats.messagesOut ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('ACK / NACK / DLQ', 'ACK / NACK / DLQ') }}</div><div class="stat-val" :class="(stats.dlqCount ?? 0) > 0 ? 'warn' : ''">{{ stats.ackedCount ?? 0 }} / {{ stats.nackedCount ?? 0 }} / {{ stats.dlqCount ?? 0 }}</div></div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('Broker 投递与目标管理（/queue/* 轮询 · /topic/* 扇出）', 'Broker Publish & Destinations (/queue/* round-robin · /topic/* fanout)') }}</span>
            <div class="toolbar-group">
              <span class="muted mono" style="font-size: 11px">{{ listenAddr || `${config.host}:${config.port}` }}</span>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
            <el-input v-model="pubDest" size="small" class="mono" style="width: 175px" :placeholder="tr('目标 (/queue/* 或 /topic/*)', 'Destination')" />
            <el-input v-model="pubContentType" size="small" class="mono" style="width: 145px" placeholder="content-type" />
            <el-input v-model="pubBody" size="small" class="mono" style="flex: 1; min-width: 200px" :placeholder="tr('消息体', 'Body')" />
            <el-button size="small" type="primary" @click="onBrokerPublish">{{ tr('Broker 投递', 'Publish') }}</el-button>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
            <el-input v-model="newDestName" size="small" class="mono" style="width: 190px" :placeholder="tr('新增目标，如 /queue/jobs', 'New dest, e.g. /queue/jobs')" />
            <el-input v-model="newDestNote" size="small" style="width: 220px" :placeholder="tr('备注说明（可选）', 'Note (optional)')" />
            <el-button size="small" :icon="Plus" @click="onAddDest">{{ tr('注册目标', 'Add Dest') }}</el-button>
          </div>
          <el-table :data="destinations" border stripe size="small" max-height="200" :empty-text="tr('暂无队列或主题', 'No destinations')">
            <el-table-column prop="name" :label="tr('目标名称', 'Destination')" min-width="175" class-name="mono" />
            <el-table-column :label="tr('类型', 'Kind')" width="84" align="center">
              <template #default="{ row }">
                <el-tag :type="row.kind === 'topic' ? 'success' : 'primary'" size="small">{{ row.kind === 'topic' ? 'Topic' : 'Queue' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="subscribers" :label="tr('订阅数', 'Subs')" width="70" align="right" class-name="mono" />
            <el-table-column prop="pendingCount" :label="tr('待投递', 'Pending')" width="76" align="right" class-name="mono" />
            <el-table-column :label="tr('入 / 出', 'In / Out')" width="96" align="right" class-name="mono">
              <template #default="{ row }">{{ row.totalIn }} / {{ row.totalOut }}</template>
            </el-table-column>
            <el-table-column prop="lastPreview" :label="tr('最近消息摘要', 'Last Preview')" min-width="170" class-name="mono" show-overflow-tooltip />
            <el-table-column :label="tr('操作', 'Action')" width="124" align="center" fixed="right">
              <template #default="{ row }">
                <el-button link type="warning" size="small" @click="onPurgeDest(row.name)">{{ tr('清空', 'Purge') }}</el-button>
                <el-button link type="danger" size="small" @click="onDeleteDest(row.name)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 180px; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr('最近流转消息', 'Recent Messages') }} ({{ messages.length }})</span>
            <el-button size="small" @click="onClearMessages">{{ tr('清空记录', 'Clear') }}</el-button>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="messages" border stripe size="small" height="100%" :empty-text="tr('暂无消息流转记录', 'No messages yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="102" class-name="mono" />
              <el-table-column prop="id" label="ID" width="84" class-name="mono" />
              <el-table-column prop="destination" :label="tr('目标', 'Destination')" width="155" class-name="mono" />
              <el-table-column prop="sender" :label="tr('发送方', 'Sender')" width="96" class-name="mono" />
              <el-table-column :label="tr('状态', 'Status')" width="90" align="center">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.status === 'dlq' || row.status === 'nacked' ? 'danger' : row.status === 'acked' ? 'success' : 'info'">
                    {{ msgStatusMap[row.status] || mapStatus(row.status) }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="redeliveries" :label="tr('重投', 'Retry')" width="62" align="right" class-name="mono" />
              <el-table-column :label="tr('消息体', 'Body')" min-width="240">
                <template #default="{ row }">
                  <div class="mono" style="white-space: normal; word-break: break-all; line-height: 1.35">
                    <span>{{ row.body }}</span>
                    <div v-if="row.isBinary && row.bodyHex" class="muted" style="font-size: 11px">HEX: {{ row.bodyHex }}</div>
                  </div>
                </template>
              </el-table-column>
            </el-table>
          </div>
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
        :identity-label="tr('登录用户 / 版本 / 订阅 / 事务', 'Login / Version / Subs / Txns')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('IP/目标/用户或空=全部', 'IP/dest/login or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('独立保存为 stomp-server.json', 'Saved independently as stomp-server.json') }}</span>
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

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('监听与协议参数（STOMP 1.0 / 1.1 / 1.2）', 'Listen & Protocol Settings (STOMP 1.0 / 1.1 / 1.2)') }}</span>
            <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
          </div>
          <el-form inline label-width="155px">
            <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 96px">
                <el-option value="tcp" label="TCP" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('允许版本', 'Allowed Versions')">
              <el-checkbox-group v-model="config.allowedVersions">
                <el-checkbox value="1.0">1.0</el-checkbox>
                <el-checkbox value="1.1">1.1</el-checkbox>
                <el-checkbox value="1.2">1.2</el-checkbox>
              </el-checkbox-group>
            </el-form-item>
            <el-form-item :label="tr('虚拟主机 (host)', 'Virtual Host')"><el-input v-model="config.virtualHost" class="mono" style="width: 150px" /></el-form-item>
            <el-form-item :label="tr('允许匿名连接', 'Allow Anonymous')"><el-switch v-model="config.allowAnonymous" /></el-form-item>
            <el-form-item :label="tr('心跳发送 sx (ms)', 'Heartbeat Send sx')"><el-input-number v-model="config.heartbeatSendMs" :min="0" :max="300000" :step="1000" style="width: 120px" /></el-form-item>
            <el-form-item :label="tr('心跳接收 sy (ms)', 'Heartbeat Recv sy')"><el-input-number v-model="config.heartbeatRecvMs" :min="0" :max="300000" :step="1000" style="width: 120px" /></el-form-item>
            <el-form-item :label="tr('NACK 策略', 'NACK Policy')">
              <el-select v-model="config.nackPolicy" style="width: 195px">
                <el-option v-for="o in nackPolicyOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('最大重投次数', 'Max Redeliveries')"><el-input-number v-model="config.maxRedeliveries" :min="0" :max="100" style="width: 100px" /></el-form-item>
            <el-form-item :label="tr('死信队列 (DLQ)', 'DLQ Destination')"><el-input v-model="config.dlqDestination" class="mono" style="width: 165px" /></el-form-item>
            <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="7200" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('最大头部数', 'Max Headers')"><el-input-number v-model="config.maxHeaders" :min="8" :max="4096" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('单行上限 (B)', 'Max Line (B)')"><el-input-number v-model="config.maxHeaderLineLen" :min="256" :max="65536" :step="256" style="width: 115px" /></el-form-item>
            <el-form-item :label="tr('最大消息体 (B)', 'Max Body (B)')"><el-input-number v-model="config.maxBodyBytes" :min="1024" :max="16777216" :step="4096" style="width: 130px" /></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('认证账号（默认 guest / guest）', 'Auth Accounts (default guest / guest)') }}</span>
            <el-button size="small" :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button>
          </div>
          <el-table :data="config.users" border stripe size="small" max-height="200" :empty-text="tr('暂无账号', 'No accounts')">
            <el-table-column :label="tr('用户名 (login)', 'Login')" width="180"><template #default="{ row }"><el-input v-model="row.login" size="small" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('口令 (passcode)', 'Passcode')" width="180"><template #default="{ row }"><el-input v-model="row.passcode" size="small" show-password class="mono" /></template></el-table-column>
            <el-table-column :label="tr('角色', 'Role')" width="140"><template #default="{ row }"><el-input v-model="row.role" size="small" /></template></el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="78" align="center"><template #default="{ $index }"><el-button link type="danger" size="small" :icon="Delete" @click="removeUser($index)" /></template></el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
