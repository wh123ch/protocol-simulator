<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('monitor')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const serverId = ref('')
const conns = ref([])
const subs = ref([])
const subjects = ref([])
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
  pubCount: 0,
  hpubCount: 0,
  msgOutCount: 0,
  hmsgOutCount: 0,
  subCount: 0,
  queueGroups: 0,
  pingRx: 0,
  pongTx: 0,
  pingTx: 0,
  pongRx: 0,
  okTx: 0,
  errTx: 0,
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
  port: 4222,
  transport: 'tcp',
  serverName: 'ProtoSim-NATS',
  maxPayload: 1048576,
  maxControlLine: 4096,
  authMode: 'none',
  username: 'nats',
  password: 'nats',
  authToken: '',
  allowNoConnect: true,
  defaultVerbose: false,
  pingIntervalSec: 120,
  maxPingsOut: 2,
  idleTimeoutSec: 0,
  seededSubjects: [],
  governance: defaultGovernance(),
})

const pubSubject = ref('sensors.temperature')
const pubReplyTo = ref('')
const pubPayload = ref('{"sensor":"T-01","value":23.5}')
const pubHeaders = ref([])
const newSubject = ref('')
const newSubjectNote = ref('')

const authModeOptions = computed(() => [
  { value: 'none', label: tr('无鉴权 (none)', 'None') },
  { value: 'userpass', label: tr('用户名 / 密码 (user/pass)', 'Username / Password') },
  { value: 'token', label: tr('令牌 (auth_token)', 'Auth Token') },
])

const opOptions = computed(() => [
  { value: 'CONNECT', label: 'CONNECT' },
  { value: 'PUB', label: 'PUB' },
  { value: 'HPUB', label: 'HPUB' },
  { value: 'SUB', label: 'SUB' },
  { value: 'UNSUB', label: 'UNSUB' },
  { value: 'PING', label: 'PING' },
  { value: 'PONG', label: 'PONG' },
])

const errorCodeOptions = computed(() => [
  { value: 'Authorization Violation', label: tr('Authorization Violation (鉴权失败)', 'Authorization Violation') },
  { value: 'Invalid Subject', label: tr('Invalid Subject (非法主题)', 'Invalid Subject') },
  { value: 'Maximum Payload Violation', label: tr('Maximum Payload Violation (超最大载荷)', 'Maximum Payload Violation') },
  { value: 'Parser Error', label: tr('Parser Error (解析错误)', 'Parser Error') },
  { value: 'SIM_FAULT', label: tr('SIM_FAULT (模拟器注入)', 'SIM_FAULT (Injected)') },
])

const extraStats = computed(() => [
  { label: tr('认证 成功 / 失败', 'Auth OK / Fail'), value: `${stats.authOk ?? 0} / ${stats.authFail ?? 0}`, tone: (stats.authFail ?? 0) > 0 ? 'warn' : 'ok' },
  { label: tr('PUB / HPUB', 'PUB / HPUB'), value: `${stats.pubCount ?? 0} / ${stats.hpubCount ?? 0}` },
  { label: tr('MSG / HMSG 投递', 'MSG / HMSG Out'), value: `${stats.msgOutCount ?? 0} / ${stats.hmsgOutCount ?? 0}` },
  { label: tr('活跃订阅 / 队列组', 'Subs / Queue Groups'), value: `${stats.subCount ?? 0} / ${stats.queueGroups ?? 0}` },
  { label: tr('PING / PONG', 'PING/PONG (RX/TX)'), value: `${stats.pingRx ?? 0}/${stats.pongTx ?? 0} · ${stats.pingTx ?? 0}/${stats.pongRx ?? 0}` },
  { label: tr('+OK / -ERR 发送', '+OK / -ERR TX'), value: `${stats.okTx ?? 0} / ${stats.errTx ?? 0}`, tone: (stats.errTx ?? 0) > 0 ? 'err' : '' },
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
    port: Number(config.port) || 4222,
    transport: 'tcp',
    serverName: config.serverName,
    maxPayload: Number(config.maxPayload) || 1048576,
    maxControlLine: Number(config.maxControlLine) || 4096,
    authMode: config.authMode,
    username: config.username,
    password: config.password,
    authToken: config.authToken,
    allowNoConnect: Boolean(config.allowNoConnect),
    defaultVerbose: Boolean(config.defaultVerbose),
    pingIntervalSec: Math.max(0, Number(config.pingIntervalSec) || 0),
    maxPingsOut: Math.max(1, Number(config.maxPingsOut) || 2),
    idleTimeoutSec: Math.max(0, Number(config.idleTimeoutSec) || 0),
    seededSubjects: Array.isArray(config.seededSubjects) ? config.seededSubjects.map((s) => ({ ...s })) : [],
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.subs)) subs.value = p.subs
  if (Array.isArray(p.subjects)) subjects.value = p.subjects
  if (Array.isArray(p.messages)) messages.value = p.messages
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.serverId !== undefined) serverId.value = p.serverId
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, seededSubjects, ...rest } = p.config
    Object.assign(config, rest)
    config.seededSubjects = Array.isArray(seededSubjects) ? seededSubjects.map((s) => ({ ...s })) : []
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

function addPubHeader() {
  pubHeaders.value.push({ key: '', value: '' })
}
function removePubHeader(idx) {
  pubHeaders.value.splice(idx, 1)
}

async function onMonitorPublish() {
  if (!pubSubject.value.trim()) return ElMessage.warning(tr('请填写发布主题', 'Subject is required'))
  try {
    applyData(await invoke('monitor_publish', {
      subject: pubSubject.value.trim(),
      replyTo: pubReplyTo.value.trim(),
      payload: pubPayload.value,
      headers: pubHeaders.value.filter((h) => h.key.trim() !== ''),
    }), false)
    ElMessage.success(tr(`已向 ${pubSubject.value} 发布消息`, `Published to ${pubSubject.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onAddSubject() {
  const s = newSubject.value.trim()
  if (!s) return ElMessage.warning(tr('请输入主题名称（如 events.user）', 'Enter subject name (e.g. events.user)'))
  try {
    applyData(await invoke('add_subject', { subject: s, note: newSubjectNote.value.trim() }), false)
    newSubject.value = ''
    newSubjectNote.value = ''
    ElMessage.success(tr(`已登记主题 ${s}`, `Added subject ${s}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeleteSubject(s) {
  try { applyData(await invoke('delete_subject', { subject: s }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearMessages() {
  try { applyData(await invoke('clear_messages'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('NATS 配置已保存并生效', 'NATS config saved and applied'))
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
    const c = await pickOpenFile(tr('选择 NATS 配置文件', 'Select NATS Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('nats-server.json', '*.json')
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
  unsubs.push(onEvent('nats:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('订阅 / 主题与监测发布', 'Subs, Subjects & Publish')" name="monitor">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('在线连接', 'Connections') }}</div><div class="stat-val ok">{{ stats.activeConns ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('活跃订阅 / 队列组', 'Subs / Queues') }}</div><div class="stat-val">{{ stats.subCount ?? 0 }} / {{ stats.queueGroups ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('PUB / HPUB 入站', 'PUB / HPUB In') }}</div><div class="stat-val">{{ stats.pubCount ?? 0 }} / {{ stats.hpubCount ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('MSG / HMSG 投递', 'MSG / HMSG Out') }}</div><div class="stat-val">{{ stats.msgOutCount ?? 0 }} / {{ stats.hmsgOutCount ?? 0 }}</div></div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('监测端直接发布（PUB / HPUB）', 'Monitor Publish (PUB / HPUB)') }}</span>
            <div class="toolbar-group">
              <span v-if="serverId" class="muted mono" style="font-size: 11px">{{ serverId }}</span>
              <span class="muted mono" style="font-size: 11px">{{ listenAddr || `${config.host}:${config.port}` }}</span>
              <el-button size="small" :icon="Plus" @click="addPubHeader">{{ tr('添加头', 'Header') }}</el-button>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
            <el-input v-model="pubSubject" size="small" class="mono" style="width: 190px" :placeholder="tr('主题 (subject)', 'Subject')" />
            <el-input v-model="pubReplyTo" size="small" class="mono" style="width: 165px" :placeholder="tr('回复主题 (可选)', 'Reply-to (opt)')" />
            <el-input v-model="pubPayload" size="small" class="mono" style="flex: 1; min-width: 220px" :placeholder="tr('载荷 (payload)', 'Payload')" />
            <el-button size="small" type="primary" @click="onMonitorPublish">{{ tr('发布', 'Publish') }}</el-button>
          </div>
          <div v-for="(h, idx) in pubHeaders" :key="idx" style="display: flex; gap: 6px; margin-bottom: 4px">
            <el-input v-model="h.key" size="small" class="mono" style="width: 150px" :placeholder="tr('头名称', 'Header key')" />
            <el-input v-model="h.value" size="small" class="mono" style="flex: 1" :placeholder="tr('头值', 'Header value')" />
            <el-button link type="danger" :icon="Delete" @click="removePubHeader(idx)" />
          </div>
        </div>

        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('主题监测表', 'Tracked Subjects') }} ({{ subjects.length }})</span>
            </div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 6px">
              <el-input v-model="newSubject" size="small" class="mono" style="width: 170px" :placeholder="tr('新增主题或通配符', 'New subject')" />
              <el-input v-model="newSubjectNote" size="small" style="flex: 1; min-width: 120px" :placeholder="tr('备注', 'Note')" />
              <el-button size="small" :icon="Plus" @click="onAddSubject">{{ tr('登记', 'Add') }}</el-button>
            </div>
            <el-table :data="subjects" border stripe size="small" max-height="185" :empty-text="tr('暂无主题记录', 'No subjects')">
              <el-table-column prop="subject" :label="tr('主题', 'Subject')" min-width="145" class-name="mono" />
              <el-table-column prop="subscribers" :label="tr('订阅', 'Subs')" width="58" align="right" class-name="mono" />
              <el-table-column :label="tr('入 / 出', 'In / Out')" width="84" align="right" class-name="mono">
                <template #default="{ row }">{{ row.totalIn }} / {{ row.totalOut }}</template>
              </el-table-column>
              <el-table-column prop="lastPreview" :label="tr('最近载荷', 'Last Payload')" min-width="120" class-name="mono" show-overflow-tooltip />
              <el-table-column :label="tr('操作', 'Action')" width="62" align="center">
                <template #default="{ row }">
                  <el-button link type="danger" size="small" @click="onDeleteSubject(row.subject)">{{ tr('删', 'Del') }}</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('活跃订阅 (SUB)', 'Active Subscriptions (SUB)') }} ({{ subs.length }})</span>
            </div>
            <el-table :data="subs" border stripe size="small" max-height="220" :empty-text="tr('暂无活跃订阅', 'No active subscriptions')">
              <el-table-column prop="subject" :label="tr('主题 / 通配符', 'Subject')" min-width="145" class-name="mono" />
              <el-table-column prop="queue" :label="tr('队列组', 'Queue')" width="90" class-name="mono" />
              <el-table-column prop="sid" label="SID" width="66" class-name="mono" />
              <el-table-column prop="clientName" :label="tr('客户端', 'Client')" width="110" show-overflow-tooltip />
              <el-table-column :label="tr('投递 / 上限', 'Out / Max')" width="94" align="right" class-name="mono">
                <template #default="{ row }">{{ row.delivered }} / {{ row.maxMsgs || '∞' }}</template>
              </el-table-column>
            </el-table>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 170px; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr('最近发布消息', 'Recent Published Messages') }} ({{ messages.length }})</span>
            <el-button size="small" @click="onClearMessages">{{ tr('清空记录', 'Clear') }}</el-button>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="messages" border stripe size="small" height="100%" :empty-text="tr('暂无消息流转记录', 'No messages yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="102" class-name="mono" />
              <el-table-column prop="subject" :label="tr('主题', 'Subject')" width="155" class-name="mono" />
              <el-table-column prop="replyTo" :label="tr('回复主题', 'Reply-To')" width="145" class-name="mono" show-overflow-tooltip />
              <el-table-column prop="sender" :label="tr('发送方', 'Sender')" width="115" class-name="mono" show-overflow-tooltip />
              <el-table-column prop="deliveredTo" :label="tr('扇出数', 'Fanout')" width="70" align="right" class-name="mono" />
              <el-table-column :label="tr('头部', 'Hdr')" width="60" align="center">
                <template #default="{ row }">
                  <el-tag v-if="row.hasHeaders" size="small" type="success">{{ mapStatus('是') }}</el-tag>
                  <span v-else class="muted">—</span>
                </template>
              </el-table-column>
              <el-table-column :label="tr('载荷', 'Payload')" min-width="220">
                <template #default="{ row }">
                  <div class="mono" style="white-space: normal; word-break: break-all; line-height: 1.35">
                    <span>{{ row.payload }}</span>
                    <div v-if="row.isBinary && row.payloadHex" class="muted" style="font-size: 11px">HEX: {{ row.payloadHex }}</div>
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
        :identity-label="tr('客户端名 / 认证 / 订阅数', 'Client / Auth / Subs')"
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
        :target-placeholder="tr('主题或 IP（空=全部）', 'Subject or IP (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('独立保存为 nats-server.json', 'Saved independently as nats-server.json') }}</span>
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
            <span>{{ tr('监听与 Broker 参数（NATS Core）', 'Listen & Broker Settings (NATS Core)') }}</span>
            <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
          </div>
          <el-form inline label-width="165px">
            <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 96px">
                <el-option value="tcp" label="TCP" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('服务端名称', 'Server Name')"><el-input v-model="config.serverName" class="mono" style="width: 170px" /></el-form-item>
            <el-form-item :label="tr('最大载荷 (B)', 'Max Payload (B)')"><el-input-number v-model="config.maxPayload" :min="64" :max="67108864" :step="1024" style="width: 135px" /></el-form-item>
            <el-form-item :label="tr('控制行上限 (B)', 'Max Control Line')"><el-input-number v-model="config.maxControlLine" :min="128" :max="65536" :step="256" style="width: 120px" /></el-form-item>
            <el-form-item :label="tr('鉴权模式', 'Auth Mode')">
              <el-select v-model="config.authMode" style="width: 205px">
                <el-option v-for="o in authModeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <template v-if="config.authMode === 'userpass'">
              <el-form-item :label="tr('用户名 (user)', 'Username')"><el-input v-model="config.username" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('密码 (pass)', 'Password')"><el-input v-model="config.password" show-password class="mono" style="width: 150px" /></el-form-item>
            </template>
            <template v-if="config.authMode === 'token'">
              <el-form-item :label="tr('令牌 (auth_token)', 'Auth Token')"><el-input v-model="config.authToken" show-password class="mono" style="width: 210px" /></el-form-item>
            </template>
            <el-form-item :label="tr('允许免 CONNECT', 'Allow Pre-CONNECT')"><el-switch v-model="config.allowNoConnect" /></el-form-item>
            <el-form-item :label="tr('默认 verbose (+OK)', 'Default Verbose')"><el-switch v-model="config.defaultVerbose" /></el-form-item>
            <el-form-item :label="tr('心跳间隔 (s, 0=关)', 'Ping Interval (s)')"><el-input-number v-model="config.pingIntervalSec" :min="0" :max="3600" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('最大未应答 PING', 'Max Pings Out')"><el-input-number v-model="config.maxPingsOut" :min="1" :max="20" style="width: 100px" /></el-form-item>
            <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="7200" style="width: 110px" /></el-form-item>
          </el-form>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
