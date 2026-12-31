<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Position } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('sessions')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const tlsAddr = ref('')
const certPath = ref('')
const conns = ref([])
const sessions = ref([])
const streams = ref([])
const redirectTarget = ref('rtsp://127.0.0.1:8554/live')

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
  sessions: 0,
  streams: 0,
  txRtp: 0,
  rxRtp: 0,
  rtcpPackets: 0,
  authChals: 0,
  relayedRtp: 0,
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
  port: 8554,
  transport: 'tcp',
  tlsEnabled: false,
  tlsPort: 8322,
  certFile: '',
  keyFile: '',
  authMode: 'none',
  realm: 'ProtoSim-RTSP',
  nonceTtlSec: 120,
  users: [{ userName: 'admin', password: 'rtsp123' }],
  allowTcpInterleaved: true,
  allowUdp: true,
  allowRecord: true,
  udpPortStart: 5004,
  udpPortEnd: 5099,
  sessionTimeoutSec: 60,
  rtcpIntervalMs: 2000,
  synthWidth: 128,
  synthHeight: 96,
  synthFps: 15,
  synthGop: 15,
  mtu: 1200,
  packetizationMode: 1,
  audioCodec: 'PCMU',
  audioToneHz: 440,
  mediaFault: {
    dropPct: 0,
    reorderPct: 0,
    jitterMs: 0,
    dupPct: 0,
    dropFuaMid: false,
    corruptSsrc: false,
    corruptPt: false,
    disableRtcp: false,
  },
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'tls', label: 'TLS' },
])

const authOptions = computed(() => [
  { value: 'none', label: tr('无认证', 'None') },
  { value: 'basic', label: 'Basic' },
  { value: 'digest', label: tr('Digest (兼容 2069/2617)', 'Digest (RFC 2069/2617)') },
])

const audioOptions = computed(() => [
  { value: 'PCMU', label: 'PCMU (G.711 μ-law, PT=0)' },
  { value: 'PCMA', label: 'PCMA (G.711 A-law, PT=8)' },
  { value: 'none', label: tr('关闭音频', 'Disabled') },
])

const resolutionOptions = computed(() => [
  { value: '64x64', label: '64×64' },
  { value: '128x96', label: '128×96' },
  { value: '160x128', label: '160×128' },
  { value: '320x240', label: '320×240' },
])

const pktModeOptions = computed(() => [
  { value: 1, label: tr('Mode 1 (Single + STAP-A + FU-A)', 'Mode 1 (Single + STAP-A + FU-A)') },
  { value: 0, label: tr('Mode 0 (仅 Single NAL)', 'Mode 0 (Single NAL only)') },
])

const opOptions = computed(() => [
  { value: 'OPTIONS', label: 'OPTIONS' },
  { value: 'DESCRIBE', label: 'DESCRIBE' },
  { value: 'ANNOUNCE', label: 'ANNOUNCE' },
  { value: 'SETUP', label: 'SETUP' },
  { value: 'PLAY', label: 'PLAY' },
  { value: 'PAUSE', label: 'PAUSE' },
  { value: 'TEARDOWN', label: 'TEARDOWN' },
  { value: 'GET_PARAMETER', label: 'GET_PARAMETER' },
  { value: 'SET_PARAMETER', label: 'SET_PARAMETER' },
  { value: 'RECORD', label: 'RECORD' },
])

const errorCodeOptions = computed(() => [
  { value: '401', label: '401 Unauthorized' },
  { value: '404', label: '404 Not Found' },
  { value: '453', label: '453 Not Enough Bandwidth' },
  { value: '454', label: '454 Session Not Found' },
  { value: '455', label: '455 Method Not Valid in This State' },
  { value: '461', label: '461 Unsupported Transport' },
  { value: '500', label: '500 Internal Server Error' },
  { value: '505', label: '505 RTSP Version Not Supported' },
])

const extraStats = computed(() => [
  { label: tr('RTSP 会话', 'Sessions'), value: stats.sessions ?? 0, tone: 'ok' },
  { label: tr('活跃流', 'Streams'), value: stats.streams ?? 0 },
  { label: tr('RTP 发 / 收', 'RTP TX / RX'), value: `${stats.txRtp ?? 0} / ${stats.rxRtp ?? 0}` },
  { label: tr('中继转发', 'Relayed RTP'), value: stats.relayedRtp ?? 0, tone: 'ok' },
  { label: tr('RTCP 复合包', 'RTCP Pkts'), value: stats.rtcpPackets ?? 0 },
  { label: tr('认证质询', 'Auth 401'), value: stats.authChals ?? 0 },
])

const selectedRes = computed({
  get: () => `${config.synthWidth}x${config.synthHeight}`,
  set: (v) => {
    const parts = String(v).split('x')
    if (parts.length === 2) {
      config.synthWidth = Number(parts[0]) || 128
      config.synthHeight = Number(parts[1]) || 96
    }
  },
})

function onTransportChange(val) {
  if (val === 'tls' && config.port === 8554) {
    config.port = 8322
  } else if (val === 'tcp' && config.port === 8322) {
    config.port = 8554
  }
}

function addUser() {
  config.users.push({ userName: '', password: '' })
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovernancePayload() {
  const lines = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 32,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: lines,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: String(config.host || '0.0.0.0').trim(),
    port: Number(config.port) || (config.transport === 'tls' ? 8322 : 8554),
    transport: config.transport === 'tls' ? 'tls' : 'tcp',
    tlsEnabled: Boolean(config.tlsEnabled),
    tlsPort: Number(config.tlsPort) || 8322,
    certFile: String(config.certFile || '').trim(),
    keyFile: String(config.keyFile || '').trim(),
    authMode: config.authMode || 'none',
    realm: String(config.realm || 'ProtoSim-RTSP').trim(),
    nonceTtlSec: Number(config.nonceTtlSec) || 120,
    users: config.users.filter((u) => u.userName.trim()).map((u) => ({ userName: u.userName.trim(), password: u.password })),
    allowTcpInterleaved: Boolean(config.allowTcpInterleaved),
    allowUdp: Boolean(config.allowUdp),
    allowRecord: Boolean(config.allowRecord),
    udpPortStart: Number(config.udpPortStart) || 5004,
    udpPortEnd: Number(config.udpPortEnd) || 5099,
    sessionTimeoutSec: Number(config.sessionTimeoutSec) || 60,
    rtcpIntervalMs: Number(config.rtcpIntervalMs) || 2000,
    synthWidth: Number(config.synthWidth) || 128,
    synthHeight: Number(config.synthHeight) || 96,
    synthFps: Number(config.synthFps) || 15,
    synthGop: Number(config.synthGop) || 15,
    mtu: Number(config.mtu) || 1200,
    packetizationMode: Number(config.packetizationMode) === 0 ? 0 : 1,
    audioCodec: config.audioCodec || 'PCMU',
    audioToneHz: Number(config.audioToneHz) || 440,
    mediaFault: { ...config.mediaFault },
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (Array.isArray(p.streams)) streams.value = p.streams
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.tlsAddr !== undefined) tlsAddr.value = p.tlsAddr
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, mediaFault, users, ...rest } = p.config
    Object.assign(config, rest)
    if (mediaFault) Object.assign(config.mediaFault, mediaFault)
    if (Array.isArray(users)) config.users = users.map((u) => ({ ...u }))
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

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与异常注入配置已保存', 'Governance & fault rules saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Statistics reset'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
    ElMessage.success(tr('已断开连接', 'Connection disconnected'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function redirectSession(row) {
  try {
    applyData(await invoke('redirect_session', { sessionId: row.id, location: redirectTarget.value.trim() }), false)
    ElMessage.success(tr('已发送 REDIRECT', 'Sent REDIRECT'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
    ElMessage.success(tr('已重新加载配置', 'Config reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 RTSP 配置文件', 'Select RTSP Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('rtsp-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认', 'Restored default'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('rtsp:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => { if (props.running) loadSnapshot(false) }, 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('流与会话', 'Streams & Sessions')" name="sessions">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card">
          <div class="stat-label">{{ tr('活跃会话', 'Sessions') }}</div>
          <div class="stat-val ok">{{ stats.sessions ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('RTP 发 / 收', 'RTP TX / RX') }}</div>
          <div class="stat-val">{{ stats.txRtp ?? 0 }} / {{ stats.rxRtp ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('中继转发', 'Relayed RTP') }}</div>
          <div class="stat-val ok">{{ stats.relayedRtp ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('RTCP 包', 'RTCP Pkts') }}</div>
          <div class="stat-val">{{ stats.rtcpPackets ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('监听地址', 'Listen') }}</div>
          <div class="stat-val mono" style="font-size: 12px">{{ listenAddr || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('RTSPS (TLS)', 'RTSPS (TLS)') }}</div>
          <div class="stat-val mono" style="font-size: 12px">{{ tlsAddr || '—' }}</div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title">
          <span>{{ tr(`流路径目录（${streams.length}）`, `Stream Paths (${streams.length})`) }}</span>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
        <el-table :data="streams" border stripe size="small" max-height="170" :empty-text="tr('暂无活跃流', 'No active streams')">
          <el-table-column prop="path" :label="tr('路径', 'Path')" min-width="130" class-name="mono" />
          <el-table-column :label="tr('来源', 'Source')" width="110" align="center">
            <template #default="{ row }">
              <el-tag :type="row.source === 'publisher' ? 'success' : 'primary'" size="small">
                {{ row.source === 'publisher' ? tr('实时推流', 'Live Push') : tr('合成测试流', 'Synth') }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="publisher" :label="tr('推流端', 'Publisher')" min-width="120" class-name="mono" />
          <el-table-column prop="subscribers" :label="tr('订阅者', 'Subs')" width="70" align="right" class-name="mono" />
          <el-table-column prop="tracks" :label="tr('轨道', 'Tracks')" min-width="180" class-name="mono" />
          <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="90" class-name="mono" />
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 160px; display: flex; flex-direction: column">
        <div class="section-title">
          <span>{{ tr(`活跃 RTSP 会话（${sessions.length}）`, `Active RTSP Sessions (${sessions.length})`) }}</span>
          <div class="toolbar-group">
            <el-input v-model="redirectTarget" size="small" class="mono" style="width: 220px" :placeholder="tr('REDIRECT 目标 URL', 'REDIRECT target URL')" />
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="sessions" height="100%" border stripe size="small" :empty-text="tr('暂无 RTSP 会话', 'No active RTSP sessions')">
            <el-table-column prop="id" label="Session" width="136" class-name="mono" />
            <el-table-column prop="remoteAddr" :label="tr('客户端地址', 'Client Addr')" width="135" class-name="mono" />
            <el-table-column prop="state" :label="tr('状态', 'State')" width="84" align="center">
              <template #default="{ row }"><el-tag size="small" :type="row.state === 'Playing' || row.state === 'Recording' ? 'success' : 'info'">{{ row.state }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="transport" :label="tr('传输', 'Transport')" width="118" class-name="mono" />
            <el-table-column prop="path" :label="tr('路径', 'Path')" min-width="96" class-name="mono" />
            <el-table-column prop="tracks" :label="tr('轨道/通道/端口', 'Tracks / Ch / Port')" min-width="150" class-name="mono" />
            <el-table-column :label="tr('码率/FPS', 'kbps / FPS')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ Number(row.bitrateKbps || 0).toFixed(0) }} / {{ Number(row.fps || 0).toFixed(1) }}</template>
            </el-table-column>
            <el-table-column :label="tr('丢包/抖动/RTT', 'Loss/Jit/RTT')" width="130" align="right" class-name="mono">
              <template #default="{ row }">{{ Number(row.lossPct || 0).toFixed(1) }}% / {{ Number(row.jitterMs || 0).toFixed(1) }} / {{ Number(row.rttMs || 0).toFixed(1) }}</template>
            </el-table-column>
            <el-table-column label="TLS" width="52" align="center">
              <template #default="{ row }"><el-tag :type="row.tls ? 'success' : 'info'" size="small">{{ mapStatus(row.tls ? '是' : '否') }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('超时(s)', 'TTL(s)')" width="70" align="right" class-name="mono">
              <template #default="{ row }">{{ row.remainingSec }}/{{ row.timeoutSec }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="96" align="center">
              <template #default="{ row }">
                <el-button link type="warning" :icon="Position" @click="redirectSession(row)">REDIRECT</el-button>
              </template>
            </el-table-column>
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
        :identity-label="tr('协议', 'Protocol')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('故障注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('流路径/URI (空=全部)', 'Path / URI (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('RTP / RTCP 媒体损伤仿真', 'RTP / RTCP Media Impairment') }}</span>
              <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
            </div>
            <el-form inline label-width="140px">
              <el-form-item :label="tr('随机丢包率 (%)', 'Drop Rate (%)')"><el-input-number v-model="config.mediaFault.dropPct" :min="0" :max="100" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('乱序比例 (%)', 'Reorder (%)')"><el-input-number v-model="config.mediaFault.reorderPct" :min="0" :max="100" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('抖动延时 (ms)', 'Jitter Delay (ms)')"><el-input-number v-model="config.mediaFault.jitterMs" :min="0" :max="500" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('重复包比例 (%)', 'Duplicate (%)')"><el-input-number v-model="config.mediaFault.dupPct" :min="0" :max="100" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('丢弃 FU-A 中间片', 'Drop FU-A Mid')"><el-switch v-model="config.mediaFault.dropFuaMid" /></el-form-item>
              <el-form-item :label="tr('篡改 SSRC', 'Corrupt SSRC')"><el-switch v-model="config.mediaFault.corruptSsrc" /></el-form-item>
              <el-form-item :label="tr('保留 PT=72 测试', 'Reserved PT=72')"><el-switch v-model="config.mediaFault.corruptPt" /></el-form-item>
              <el-form-item :label="tr('暂停发送 RTCP', 'Suppress RTCP')"><el-switch v-model="config.mediaFault.disableRtcp" /></el-form-item>
            </el-form>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/rtsp-server.json', 'Defaults to protocolSim/rtsp-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听、传输层、RTSPS (TLS) 与认证', 'Listen, Transport, RTSPS (TLS) & Auth') }}</div>
        <el-form inline label-width="140px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 88px" @change="onTransportChange">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item v-if="config.transport === 'tcp'" :label="tr('同时开启 RTSPS', 'Dual RTSPS')"><el-switch v-model="config.tlsEnabled" :disabled="running" /></el-form-item>
          <el-form-item v-if="config.transport === 'tcp' && config.tlsEnabled" :label="tr('RTSPS 端口', 'RTSPS Port')"><el-input-number v-model="config.tlsPort" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('认证模式', 'Auth Mode')">
            <el-select v-model="config.authMode" style="width: 195px">
              <el-option v-for="a in authOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="Realm"><el-input v-model="config.realm" class="mono" style="width: 150px" /></el-form-item>
          <el-form-item :label="tr('Nonce 过期(s)', 'Nonce TTL(s)')"><el-input-number v-model="config.nonceTtlSec" :min="10" :max="3600" style="width: 100px" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 6px">{{ tr('当前 TLS 证书：', 'Active TLS cert: ') }}{{ certPath }}</div>
        <div v-if="config.authMode !== 'none'" style="margin-top: 6px">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px">
            <span class="muted" style="font-size: 12px">{{ tr('认证账户列表', 'Auth Users') }}</span>
            <el-button size="small" @click="addUser">{{ tr('添加账户', 'Add User') }}</el-button>
          </div>
          <el-table :data="config.users" border size="small">
            <el-table-column :label="tr('用户名', 'Username')"><template #default="{ row }"><el-input v-model="row.userName" class="mono" size="small" /></template></el-table-column>
            <el-table-column :label="tr('密码', 'Password')"><template #default="{ row }"><el-input v-model="row.password" show-password size="small" /></template></el-table-column>
            <el-table-column width="70" align="center"><template #default="{ $index }"><el-button link type="danger" @click="config.users.splice($index, 1)">{{ tr('删除', 'Del') }}</el-button></template></el-table-column>
          </el-table>
        </div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('媒体传输、端口池与合成测试流', 'Media Transport, UDP Pool & Synth Stream') }}</div>
        <el-form inline label-width="140px">
          <el-form-item :label="tr('允许 TCP 交错 ($)', 'Allow TCP ($)')" ><el-switch v-model="config.allowTcpInterleaved" /></el-form-item>
          <el-form-item :label="tr('允许 UDP 偶奇端口', 'Allow UDP')"><el-switch v-model="config.allowUdp" /></el-form-item>
          <el-form-item :label="tr('允许推流 RECORD', 'Allow RECORD')"><el-switch v-model="config.allowRecord" /></el-form-item>
          <el-form-item :label="tr('UDP 起始(偶数)', 'UDP Start (even)')"><el-input-number v-model="config.udpPortStart" :min="1024" :max="65000" :step="2" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('UDP 结束端口', 'UDP End')"><el-input-number v-model="config.udpPortEnd" :min="1025" :max="65535" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('Session 超时(s)', 'Session TTL(s)')"><el-input-number v-model="config.sessionTimeoutSec" :min="5" :max="3600" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('RTCP 间隔(ms)', 'RTCP Interval')"><el-input-number v-model="config.rtcpIntervalMs" :min="200" :max="30000" :step="200" style="width: 105px" /></el-form-item>
        </el-form>
        <el-divider style="margin: 8px 0" />
        <el-form inline label-width="140px">
          <el-form-item :label="tr('合成分辨率', 'Resolution')">
            <el-select v-model="selectedRes" style="width: 115px">
              <el-option v-for="r in resolutionOptions" :key="r.value" :value="r.value" :label="r.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('帧率 (FPS)', 'FPS')"><el-input-number v-model="config.synthFps" :min="1" :max="30" style="width: 90px" /></el-form-item>
          <el-form-item label="GOP"><el-input-number v-model="config.synthGop" :min="1" :max="60" style="width: 90px" /></el-form-item>
          <el-form-item label="MTU (B)"><el-input-number v-model="config.mtu" :min="1200" :max="1400" :step="50" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('打包模式', 'Packet Mode')">
            <el-select v-model="config.packetizationMode" style="width: 245px">
              <el-option v-for="p in pktModeOptions" :key="p.value" :value="p.value" :label="p.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('音频编码', 'Audio Codec')">
            <el-select v-model="config.audioCodec" style="width: 215px">
              <el-option v-for="a in audioOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('测试音频率(Hz)', 'Tone (Hz)')"><el-input-number v-model="config.audioToneHz" :min="100" :max="4000" :step="100" style="width: 105px" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 10px">
          {{ tr('说明：无活跃推流时自动回退纯 Go H.264 Constrained Baseline (I_PCM + P_Skip, 严格 RBSP→EBSP 转义) 与 440Hz/1kHz G.711 合成测试流；收到 RTSP/2.0 返回 505。TCP 交错 magic 为 0x24 ($)。', 'Note: Falls back to pure-Go H.264 Constrained Baseline (I_PCM + P_Skip with strict RBSP->EBSP escaping) + G.711 tone when no live publisher exists. RTSP/2.0 receives 505. TCP interleaved magic is 0x24 ($).') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
