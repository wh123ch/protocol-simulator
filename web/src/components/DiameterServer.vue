<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('sessions')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const peers = ref([])
const subscribers = ref([])
const sessions = ref([])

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
  cerCount: 0,
  dwrCount: 0,
  dprCount: 0,
  aarCount: 0,
  authOk: 0,
  authFail: 0,
  ccrCount: 0,
  quotaExhausted: 0,
  strCount: 0,
  asrCount: 0,
  errorAnswersTx: 0,
  activeSessions: 0,
  openPeers: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16,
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
  port: 3868,
  transport: 'tcp',
  originHost: 'ocs.example.com',
  originRealm: 'example.com',
  hostIp: '127.0.0.1',
  vendorId: 10415,
  productName: 'ProtoSim-Diameter-OCS',
  firmwareRevision: 100,
  authAppIds: [1, 4],
  acctAppIds: [3],
  allowUnknownPeers: true,
  requireCer: false,
  defaultGrantBytes: 10485760,
  defaultGrantSec: 600,
  validityTimeSec: 300,
  maxMessageBytes: 1048576,
  idleTimeoutSec: 300,
  users: [],
  governance: defaultGovernance(),
})

const userDialog = ref(false)
const userForm = reactive({
  username: '',
  password: '',
  enabled: true,
  subscriptionId: '',
  imsi: '',
  initialQuotaBytes: 52428800,
  initialQuotaSec: 3600,
  grantChunkBytes: 10485760,
  grantChunkSec: 600,
  note: '',
})

const opOptions = computed(() => [
  { value: 'CER', label: 'CER / 257' },
  { value: 'DWR', label: 'DWR / 280' },
  { value: 'DPR', label: 'DPR / 282' },
  { value: 'AAR', label: 'AAR / 265' },
  { value: 'CCR', label: 'CCR / 272' },
  { value: 'STR', label: 'STR / 275' },
])

const errorCodeOptions = computed(() => [
  { value: '3001', label: tr('3001 COMMAND_UNSUPPORTED', '3001 COMMAND_UNSUPPORTED') },
  { value: '3004', label: tr('3004 TOO_BUSY (E=1)', '3004 TOO_BUSY (E=1)') },
  { value: '4001', label: tr('4001 AUTHENTICATION_REJECTED', '4001 AUTHENTICATION_REJECTED') },
  { value: '4010', label: tr('4010 END_USER_SERVICE_DENIED', '4010 END_USER_SERVICE_DENIED') },
  { value: '4012', label: tr('4012 CREDIT_LIMIT_REACHED', '4012 CREDIT_LIMIT_REACHED') },
  { value: '5002', label: tr('5002 UNKNOWN_SESSION_ID', '5002 UNKNOWN_SESSION_ID') },
  { value: '5005', label: tr('5005 MISSING_AVP', '5005 MISSING_AVP') },
  { value: '5010', label: tr('5010 NO_COMMON_APPLICATION', '5010 NO_COMMON_APPLICATION') },
  { value: '5012', label: tr('5012 UNABLE_TO_COMPLY', '5012 UNABLE_TO_COMPLY') },
  { value: '5030', label: tr('5030 USER_UNKNOWN', '5030 USER_UNKNOWN') },
])

const extraStats = computed(() => [
  { label: tr('已建链对端 (OPEN)', 'OPEN Peers'), value: stats.openPeers ?? 0, tone: 'ok' },
  { label: tr('活跃会话', 'Active Sessions'), value: stats.activeSessions ?? 0, tone: 'ok' },
  { label: 'CER / DWR / DPR', value: `${stats.cerCount ?? 0} / ${stats.dwrCount ?? 0} / ${stats.dprCount ?? 0}` },
  { label: tr('AAR (通过 / 失败)', 'AAR (OK / Fail)'), value: `${stats.authOk ?? 0} / ${stats.authFail ?? 0}`, tone: (stats.authFail ?? 0) > 0 ? 'warn' : '' },
  { label: tr('CCR / 配额耗尽', 'CCR / Exhausted'), value: `${stats.ccrCount ?? 0} / ${stats.quotaExhausted ?? 0}`, tone: (stats.quotaExhausted ?? 0) > 0 ? 'warn' : '' },
  { label: 'STR / ASR', value: `${stats.strCount ?? 0} / ${stats.asrCount ?? 0}` },
  { label: tr('异常应答 TX', 'Error Answers TX'), value: stats.errorAnswersTx ?? 0, tone: (stats.errorAnswersTx ?? 0) > 0 ? 'err' : '' },
])

const sessionStateMap = computed(() => ({
  ACTIVE: tr('活跃', 'Active'),
  TERMINATED: tr('已结束', 'Terminated'),
  ABORTED: tr('已中止', 'Aborted'),
  EXHAUSTED: tr('配额耗尽', 'Exhausted'),
}))

function fmtQuota(bytes) {
  const b = Number(bytes || 0)
  if (b < 1024) return `${b} B`
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`
  return `${(b / 1024 / 1024).toFixed(2)} MB`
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
    maxConnections: Number(config.governance.maxConnections) || 16,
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
    port: Number(config.port) || 3868,
    transport: 'tcp',
    originHost: config.originHost,
    originRealm: config.originRealm,
    hostIp: config.hostIp,
    vendorId: Number(config.vendorId) || 10415,
    productName: config.productName,
    firmwareRevision: Number(config.firmwareRevision) || 100,
    authAppIds: Array.isArray(config.authAppIds) && config.authAppIds.length ? [...config.authAppIds] : [1, 4],
    acctAppIds: Array.isArray(config.acctAppIds) ? [...config.acctAppIds] : [3],
    allowUnknownPeers: Boolean(config.allowUnknownPeers),
    requireCer: Boolean(config.requireCer),
    defaultGrantBytes: Number(config.defaultGrantBytes) || 10485760,
    defaultGrantSec: Number(config.defaultGrantSec) || 600,
    validityTimeSec: Number(config.validityTimeSec) || 300,
    maxMessageBytes: Number(config.maxMessageBytes) || 1048576,
    idleTimeoutSec: Math.max(0, Number(config.idleTimeoutSec) || 0),
    users: Array.isArray(config.users) ? config.users.map((u) => ({ ...u })) : [],
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.peers)) peers.value = p.peers
  if (Array.isArray(p.subscribers)) subscribers.value = p.subscribers
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, authAppIds, acctAppIds, ...rest } = p.config
    Object.assign(config, rest)
    config.authAppIds = Array.isArray(authAppIds) ? [...authAppIds] : [1, 4]
    config.acctAppIds = Array.isArray(acctAppIds) ? [...acctAppIds] : [3]
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}

function openUserModal(row) {
  if (row) {
    const rawUser = config.users.find((u) => u.username === row.username) || row
    Object.assign(userForm, {
      username: rawUser.username || '',
      password: rawUser.password || '',
      enabled: rawUser.enabled !== false,
      subscriptionId: rawUser.subscriptionId || '',
      imsi: rawUser.imsi || '',
      initialQuotaBytes: Number(rawUser.initialQuotaBytes) || 0,
      initialQuotaSec: Number(rawUser.initialQuotaSec) || 0,
      grantChunkBytes: Number(rawUser.grantChunkBytes) || 0,
      grantChunkSec: Number(rawUser.grantChunkSec) || 0,
      note: rawUser.note || '',
    })
  } else {
    Object.assign(userForm, {
      username: '', password: '', enabled: true, subscriptionId: '', imsi: '',
      initialQuotaBytes: 52428800, initialQuotaSec: 3600, grantChunkBytes: 10485760, grantChunkSec: 600, note: '',
    })
  }
  userDialog.value = true
}

async function submitUser() {
  try {
    applyData(await invoke('upsert_user', {
      ...userForm,
      initialQuotaBytes: Number(userForm.initialQuotaBytes) || 0,
      initialQuotaSec: Number(userForm.initialQuotaSec) || 0,
      grantChunkBytes: Number(userForm.grantChunkBytes) || 0,
      grantChunkSec: Number(userForm.grantChunkSec) || 0,
    }), true)
    userDialog.value = false
    ElMessage.success(tr('订户已保存', 'Subscriber saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteUser(username) {
  try {
    applyData(await invoke('delete_user', { username }), true)
    ElMessage.success(tr(`已删除订户 ${username}`, `Deleted subscriber ${username}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetQuota(username) {
  try {
    applyData(await invoke('topup_quota', { username, addBytes: 0, addSec: 0, reset: true }), false)
    ElMessage.success(tr(`已重置 ${username} 配额`, `Reset quota for ${username}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function topUpQuota(username) {
  try {
    applyData(await invoke('topup_quota', { username, addBytes: 10485760, addSec: 600, reset: false }), false)
    ElMessage.success(tr(`已为 ${username} 充值 10MB / 600s`, `Topped up ${username} (+10MB / +600s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendDWR(connId) {
  try {
    applyData(await invoke('send_dwr', { connId }), false)
    ElMessage.success(tr('已发送 DWR 心跳探测', 'Sent DWR watchdog'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendASR(sessionId) {
  try {
    applyData(await invoke('send_asr', { sessionId }), false)
    ElMessage.success(tr(`已发送 ASR 中止会话 ${sessionId}`, `Sent ASR for session ${sessionId}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearSessions() {
  try { applyData(await invoke('clear_sessions'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success(tr('Diameter 配置已保存并生效', 'Diameter config saved and applied'))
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
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 Diameter 配置文件', 'Select Diameter Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('diameter-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), true); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })

let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('diameter:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('会话与订户配额', 'Sessions & Subscribers')" name="sessions">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`订户与配额池 (${subscribers.length})`, `Subscribers & Quotas (${subscribers.length})`) }}</span>
            <div class="toolbar-group">
              <el-button size="small" type="primary" :icon="Plus" @click="openUserModal(null)">{{ tr('新增订户', 'Add Subscriber') }}</el-button>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <el-table :data="subscribers" border stripe size="small" max-height="190" :empty-text="tr('暂无订户', 'No subscribers')">
            <el-table-column prop="username" :label="tr('用户名', 'User')" width="105" class-name="mono" />
            <el-table-column prop="subscriptionId" label="MSISDN" width="128" class-name="mono" />
            <el-table-column :label="tr('启用', 'On')" width="62" align="center">
              <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('是', 'Yes') : tr('否', 'No') }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('剩余 / 已用流量', 'Remain / Used Bytes')" min-width="170" class-name="mono">
              <template #default="{ row }">{{ fmtQuota(row.remainingBytes) }} / {{ fmtQuota(row.usedBytes) }}</template>
            </el-table-column>
            <el-table-column :label="tr('剩余 / 已用时长', 'Remain / Used Sec')" width="145" class-name="mono">
              <template #default="{ row }">{{ row.remainingSec }}s / {{ row.usedSec }}s</template>
            </el-table-column>
            <el-table-column :label="tr('单次授予上限', 'Grant Chunk')" width="140" class-name="mono">
              <template #default="{ row }">{{ fmtQuota(row.grantChunkBytes) }} / {{ row.grantChunkSec }}s</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Actions')" width="218" align="center" fixed="right">
              <template #default="{ row }">
                <el-button link type="success" size="small" @click="topUpQuota(row.username)">+10MB</el-button>
                <el-button link type="warning" size="small" @click="resetQuota(row.username)">{{ tr('重置', 'Reset') }}</el-button>
                <el-button link type="primary" size="small" :icon="Edit" @click="openUserModal(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" size="small" :icon="Delete" @click="deleteUser(row.username)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`在线对端 Peers (${peers.length})`, `Connected Peers (${peers.length})`) }}</span>
          </div>
          <el-table :data="peers" border stripe size="small" max-height="135" :empty-text="tr('暂无在线 Diameter 对端', 'No connected Diameter peers')">
            <el-table-column prop="connId" label="ID" width="84" class-name="mono" />
            <el-table-column prop="remoteAddr" :label="tr('远端地址', 'Remote')" width="150" class-name="mono" />
            <el-table-column prop="originHost" label="Origin-Host" min-width="150" class-name="mono" />
            <el-table-column prop="originRealm" label="Origin-Realm" min-width="125" class-name="mono" />
            <el-table-column prop="peerState" :label="tr('状态', 'State')" width="92" align="center">
              <template #default="{ row }"><el-tag :type="row.peerState === 'OPEN' ? 'success' : 'info'" size="small">{{ row.peerState }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="lastWatchdog" :label="tr('最近心跳', 'Watchdog')" width="96" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="128" align="center" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="onSendDWR(row.connId)">{{ tr('发 DWR', 'Send DWR') }}</el-button>
                <el-button link type="danger" size="small" @click="disconnectConn(row.connId)">{{ tr('断开', 'Drop') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 170px; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr(`Diameter 会话 (${sessions.length})`, `Diameter Sessions (${sessions.length})`) }}</span>
            <el-button size="small" @click="onClearSessions">{{ tr('清空记录', 'Clear') }}</el-button>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="sessions" border stripe size="small" height="100%" :empty-text="tr('暂无 AAR / CCR 会话记录', 'No AAR / CCR sessions yet')">
              <el-table-column prop="sessionId" label="Session-Id" min-width="190" class-name="mono" show-overflow-tooltip />
              <el-table-column prop="sessionType" :label="tr('类型', 'Type')" width="66" align="center" class-name="mono" />
              <el-table-column prop="username" :label="tr('用户', 'User')" width="88" class-name="mono" />
              <el-table-column :label="tr('状态', 'State')" width="90" align="center">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.state === 'ACTIVE' ? 'success' : row.state === 'EXHAUSTED' ? 'danger' : 'info'">
                    {{ sessionStateMap[row.state] || row.state }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="lastCcReqNum" label="CC#" width="56" align="right" class-name="mono" />
              <el-table-column :label="tr('授予 / 已用流量', 'Granted / Used')" width="155" class-name="mono">
                <template #default="{ row }">{{ fmtQuota(row.grantedOctets) }} / {{ fmtQuota(row.usedOctets) }}</template>
              </el-table-column>
              <el-table-column prop="updatedAt" :label="tr('更新', 'Updated')" width="86" class-name="mono" />
              <el-table-column :label="tr('操作', 'Action')" width="88" align="center" fixed="right">
                <template #default="{ row }">
                  <el-button v-if="row.state === 'ACTIVE'" link type="danger" size="small" @click="onSendASR(row.sessionId)">ASR</el-button>
                  <span v-else class="muted">—</span>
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
        :identity-label="tr('Origin-Host / Realm (状态)', 'Origin-Host / Realm (State)')"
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
        :target-placeholder="tr('IP/Host/用户/SessionID 或空=全部', 'IP/Host/user/SessionID or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('独立保存为 diameter-server.json', 'Saved independently as diameter-server.json') }}</span>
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
            <span>{{ tr('监听与节点标识参数（明文 TCP 3868，RFC 6733 / 8506）', 'Listen & Peer Identity (Plaintext TCP 3868, RFC 6733 / 8506)') }}</span>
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
            <el-form-item label="Origin-Host"><el-input v-model="config.originHost" class="mono" style="width: 185px" /></el-form-item>
            <el-form-item label="Origin-Realm"><el-input v-model="config.originRealm" class="mono" style="width: 155px" /></el-form-item>
            <el-form-item label="Host-IP-Address"><el-input v-model="config.hostIp" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item label="Vendor-Id"><el-input-number v-model="config.vendorId" :min="1" style="width: 120px" /></el-form-item>
            <el-form-item label="Product-Name"><el-input v-model="config.productName" class="mono" style="width: 205px" /></el-form-item>
            <el-form-item :label="tr('要求先发 CER', 'Require CER')"><el-switch v-model="config.requireCer" /></el-form-item>
            <el-form-item :label="tr('默认授予流量(B)', 'Default Grant (B)')"><el-input-number v-model="config.defaultGrantBytes" :min="1" :step="1048576" style="width: 145px" /></el-form-item>
            <el-form-item :label="tr('默认授予时长(s)', 'Default Grant (s)')"><el-input-number v-model="config.defaultGrantSec" :min="1" :step="60" style="width: 120px" /></el-form-item>
            <el-form-item :label="tr('Validity-Time (s)', 'Validity-Time (s)')"><el-input-number v-model="config.validityTimeSec" :min="1" :step="60" style="width: 120px" /></el-form-item>
            <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="7200" style="width: 115px" /></el-form-item>
            <el-form-item :label="tr('最大帧长 (B)', 'Max Msg Bytes')"><el-input-number v-model="config.maxMessageBytes" :min="1024" :max="16777216" :step="4096" style="width: 135px" /></el-form-item>
          </el-form>
          <div class="muted" style="font-size: 12px; margin-top: 6px">
            {{ tr('当前范围：明文 TCP 3868，支持 CER/CEA、DWR/DWA、DPR/DPA、AAR/AAA（演示用户 alice/alice123、bob/bob123）、CCR/CCA 在线配额计费、STR/STA 与服务端主动 ASR/DWR。日志自动脱敏 User-Password (2)。不含 TLS(5658)、SCTP/DTLS 及多跳代理路由。', 'Scope: plaintext TCP 3868 supporting CER/CEA, DWR/DWA, DPR/DPA, AAR/AAA (demo users alice/alice123, bob/bob123), CCR/CCA quota control, STR/STA, and server-initiated ASR/DWR. User-Password (2) is redacted in logs. TLS (5658), SCTP/DTLS, and multi-hop proxy routing are outside scope.') }}
          </div>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="userDialog" :title="tr('编辑 Diameter 订户 / AAA 用户', 'Edit Diameter Subscriber / AAA User')" width="540px">
    <el-form label-width="155px" size="small">
      <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="userForm.username" class="mono" /></el-form-item>
      <el-form-item :label="tr('口令', 'Password')"><el-input v-model="userForm.password" type="password" show-password class="mono" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="userForm.enabled" /></el-form-item>
      <el-form-item label="MSISDN (E.164)"><el-input v-model="userForm.subscriptionId" class="mono" placeholder="13800138001" /></el-form-item>
      <el-form-item label="IMSI"><el-input v-model="userForm.imsi" class="mono" placeholder="460001234567801" /></el-form-item>
      <el-form-item :label="tr('初始流量配额 (B)', 'Initial Bytes')"><el-input-number v-model="userForm.initialQuotaBytes" :min="0" :step="1048576" style="width: 170px" /></el-form-item>
      <el-form-item :label="tr('初始时长配额 (s)', 'Initial Sec')"><el-input-number v-model="userForm.initialQuotaSec" :min="0" :step="60" style="width: 140px" /></el-form-item>
      <el-form-item :label="tr('单次授予流量 (B)', 'Grant Chunk (B)')"><el-input-number v-model="userForm.grantChunkBytes" :min="0" :step="1048576" style="width: 170px" /></el-form-item>
      <el-form-item :label="tr('单次授予时长 (s)', 'Grant Chunk (s)')"><el-input-number v-model="userForm.grantChunkSec" :min="0" :step="60" style="width: 140px" /></el-form-item>
      <el-form-item :label="tr('备注', 'Note')"><el-input v-model="userForm.note" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="userDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="submitUser">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
