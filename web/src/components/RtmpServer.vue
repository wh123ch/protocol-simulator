<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, VideoPause, Bell } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('streams')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const certPath = ref('')
const conns = ref([])
const sessions = ref([])
const streams = ref([])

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
  activeStreams: 0,
  publishers: 0,
  subscribers: 0,
  synthStreams: 0,
  videoTags: 0,
  audioTags: 0,
  keyframes: 0,
  keyRejects: 0,
  hsRejects: 0,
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
  port: 1935,
  transport: 'tcp',
  tlsEnabled: false,
  tlsPort: 1936,
  certFile: '',
  keyFile: '',
  chunkSize: 4096,
  windowAckSize: 2500000,
  peerBandwidth: 2500000,
  verifyHandshakeEcho: false,
  duplicatePublishPolicy: 'kick_old',
  noStreamPolicy: 'synth',
  maskStreamKey: true,
  streamKeyAllowList: '',
  connectRejectApps: '',
  maxStreams: 16,
  maxSubscribersPerStream: 32,
  idleTimeoutSec: 0,
  pingIntervalSec: 0,
  synthWidth: 160,
  synthHeight: 128,
  synthFps: 10,
  synthGop: 10,
  synthAudioMode: 'none',
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'tls', label: 'TLS' },
])

const dupPolicyOptions = computed(() => [
  { value: 'kick_old', label: tr('踢掉旧推流 (kick_old)', 'Kick Old Publisher') },
  { value: 'reject', label: tr('拒绝新推流 (BadName)', 'Reject (BadName)') },
])

const noStreamOptions = computed(() => [
  { value: 'synth', label: tr('回退内置 H.264 合成流', 'Fallback Synth H.264') },
  { value: 'not_found', label: tr('返回 StreamNotFound', 'Return StreamNotFound') },
  { value: 'wait', label: tr('挂起等待推流上线', 'Wait for Publisher') },
])

const audioModeOptions = computed(() => [
  { value: 'none', label: tr('关闭音轨 (纯 H.264 推荐)', 'None (Pure H.264, recommended)') },
  { value: 'aac_silence', label: tr('AAC-LC 44.1kHz 静音帧', 'AAC-LC 44.1kHz Silence') },
])

const resolutionOptions = computed(() => [
  { value: '128x128', label: '128×128' },
  { value: '160x128', label: '160×128' },
  { value: '320x240', label: '320×240' },
  { value: '320x256', label: '320×256' },
])

const opOptions = computed(() => [
  { value: 'CONNECT', label: tr('CONNECT (建连命令)', 'CONNECT') },
  { value: 'CREATE_STREAM', label: tr('CREATE_STREAM (创建流)', 'CREATE_STREAM') },
  { value: 'PUBLISH', label: tr('PUBLISH (推流命令)', 'PUBLISH') },
  { value: 'PLAY', label: tr('PLAY (拉流命令)', 'PLAY') },
])

const errorCodeOptions = computed(() => [
  { value: 'NetConnection.Connect.Rejected', label: 'NetConnection.Connect.Rejected' },
  { value: 'NetStream.Publish.BadName', label: 'NetStream.Publish.BadName' },
  { value: 'NetStream.Play.StreamNotFound', label: 'NetStream.Play.StreamNotFound' },
  { value: 'NetStream.Play.Failed', label: 'NetStream.Play.Failed' },
])

const extraStats = computed(() => [
  { label: tr('活跃流数', 'Active Streams'), value: stats.activeStreams ?? 0, tone: 'ok' },
  { label: tr('推流 / 拉流', 'Pub / Sub'), value: `${stats.publishers ?? 0} / ${stats.subscribers ?? 0}` },
  { label: tr('合成流', 'Synth Streams'), value: stats.synthStreams ?? 0 },
  { label: tr('视频 / 音频包', 'Video / Audio'), value: `${stats.videoTags ?? 0} / ${stats.audioTags ?? 0}` },
  { label: tr('关键帧 (IDR)', 'Keyframes'), value: stats.keyframes ?? 0, tone: 'ok' },
  { label: tr('密钥/握手拒绝', 'Key / HS Reject'), value: `${stats.keyRejects ?? 0} / ${stats.hsRejects ?? 0}`, tone: ((stats.keyRejects ?? 0) + (stats.hsRejects ?? 0)) > 0 ? 'err' : '' },
])

const selectedRes = computed({
  get: () => `${config.synthWidth}x${config.synthHeight}`,
  set: (v) => {
    const parts = String(v).split('x')
    if (parts.length === 2) {
      config.synthWidth = Number(parts[0]) || 160
      config.synthHeight = Number(parts[1]) || 128
    }
  },
})

function onTransportChange(val) {
  if (val === 'tls' && config.port === 1935) {
    config.port = 1936
  } else if (val === 'tcp' && config.port === 1936) {
    config.port = 1935
  }
}

function sourceLabel(src) {
  switch (src) {
    case 'publisher': return tr('实时推流', 'Live Publisher')
    case 'synth': return tr('合成测试流', 'Synth Stream')
    default: return tr('等待推流', 'Waiting')
  }
}

function roleLabel(role) {
  switch (role) {
    case 'publisher': return tr('推流端', 'Publisher')
    case 'subscriber': return tr('拉流端', 'Subscriber')
    case 'idle': return tr('已握手', 'Idle')
    default: return tr('握手中', 'Handshaking')
  }
}

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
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
    port: Number(config.port) || (config.transport === 'tls' ? 1936 : 1935),
    transport: config.transport === 'tls' ? 'tls' : 'tcp',
    tlsEnabled: Boolean(config.tlsEnabled),
    tlsPort: Number(config.tlsPort) || 1936,
    certFile: String(config.certFile || '').trim(),
    keyFile: String(config.keyFile || '').trim(),
    chunkSize: Number(config.chunkSize) || 4096,
    windowAckSize: Number(config.windowAckSize) || 2500000,
    peerBandwidth: Number(config.peerBandwidth) || 2500000,
    verifyHandshakeEcho: Boolean(config.verifyHandshakeEcho),
    duplicatePublishPolicy: config.duplicatePublishPolicy || 'kick_old',
    noStreamPolicy: config.noStreamPolicy || 'synth',
    maskStreamKey: Boolean(config.maskStreamKey),
    streamKeyAllowList: String(config.streamKeyAllowList || ''),
    connectRejectApps: String(config.connectRejectApps || ''),
    maxStreams: Number(config.maxStreams) || 16,
    maxSubscribersPerStream: Number(config.maxSubscribersPerStream) || 32,
    idleTimeoutSec: Number(config.idleTimeoutSec) || 0,
    pingIntervalSec: Number(config.pingIntervalSec) || 0,
    synthWidth: Number(config.synthWidth) || 160,
    synthHeight: Number(config.synthHeight) || 128,
    synthFps: Number(config.synthFps) || 10,
    synthGop: Number(config.synthGop) || 10,
    synthAudioMode: config.synthAudioMode === 'aac_silence' ? 'aac_silence' : 'none',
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
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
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
    ElMessage.success(tr('已断开会话', 'Session disconnected'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectAll() {
  try {
    applyData(await invoke('disconnect_all'), false)
    ElMessage.success(tr('已断开全部会话', 'Disconnected all sessions'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendPing(id) {
  try {
    applyData(await invoke('send_ping', { id }), false)
    ElMessage.success(tr('已发送 PingRequest', 'Sent PingRequest'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendStreamEOF(row) {
  try {
    const r = await invoke('send_stream_eof', { key: row.id || row.key })
    applyData(r, false)
    ElMessage.success(tr(`已向 ${r.sent ?? 0} 个拉流端发送 StreamEOF`, `Sent StreamEOF to ${r.sent ?? 0} subscriber(s)`))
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
    const c = await pickOpenFile(tr('选择 RTMP 配置文件', 'Select RTMP Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('rtmp-server.json', '*.json')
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
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('rtmp:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('流与会话', 'Streams & Sessions')" name="streams">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card">
          <div class="stat-label">{{ tr('活跃流', 'Active Streams') }}</div>
          <div class="stat-val ok">{{ stats.activeStreams ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('推流 / 拉流', 'Pub / Sub') }}</div>
          <div class="stat-val">{{ stats.publishers ?? 0 }} / {{ stats.subscribers ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('合成流', 'Synth Streams') }}</div>
          <div class="stat-val">{{ stats.synthStreams ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('视频 / 音频包', 'Video / Audio') }}</div>
          <div class="stat-val">{{ stats.videoTags ?? 0 }} / {{ stats.audioTags ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('IDR 关键帧', 'IDR Keyframes') }}</div>
          <div class="stat-val ok">{{ stats.keyframes ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('监听地址', 'Listen') }}</div>
          <div class="stat-val mono" style="font-size: 12px">{{ listenAddr || '—' }}</div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 8px; display: flex; flex-direction: column; min-height: 150px">
        <div class="section-title">
          <span>{{ tr(`活跃流目录（${streams.length}）`, `Active Streams (${streams.length})`) }}</span>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
        <el-table :data="streams" border stripe size="small" max-height="200" :empty-text="tr('暂无活跃流（拉流端接入时按策略自动启动合成测试流）', 'No active streams (synth stream starts on play if enabled)')">
          <el-table-column prop="key" :label="tr('流路径', 'Stream')" min-width="150" class-name="mono" />
          <el-table-column :label="tr('来源', 'Source')" width="106" align="center">
            <template #default="{ row }">
              <el-tag :type="row.source === 'publisher' ? 'success' : row.source === 'synth' ? 'primary' : 'info'" size="small">{{ sourceLabel(row.source) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="publisherAddr" :label="tr('推流端', 'Publisher')" min-width="125" class-name="mono" />
          <el-table-column prop="subscribers" :label="tr('订阅', 'Subs')" width="58" align="right" class-name="mono" />
          <el-table-column prop="resolution" :label="tr('分辨率 / FPS', 'Res / FPS')" width="125" class-name="mono" />
          <el-table-column :label="tr('头/GOP', 'Seq/GOP')" width="110" align="center" class-name="mono">
            <template #default="{ row }">
              <span>{{ row.hasMeta ? 'M' : '-' }}{{ row.hasAvcSeq ? 'V' : '-' }}{{ row.hasAacSeq ? 'A' : '-' }} / {{ row.gopFrames }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('视/音/关键帧', 'V/A/KF')" width="115" align="right" class-name="mono">
            <template #default="{ row }">{{ row.videoPackets }}/{{ row.audioPackets }}/{{ row.keyframes }}</template>
          </el-table-column>
          <el-table-column :label="tr('流量', 'Bytes')" width="84" align="right" class-name="mono">
            <template #default="{ row }">{{ fmtBytes(row.bytesIn) }}</template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Action')" width="96" align="center">
            <template #default="{ row }">
              <el-button link type="warning" :icon="VideoPause" @click="sendStreamEOF(row)">StreamEOF</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 150px; display: flex; flex-direction: column">
        <div class="section-title">
          <span>{{ tr(`活跃 RTMP 会话（${sessions.length}）`, `Active RTMP Sessions (${sessions.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" type="danger" plain :disabled="!sessions.length" @click="disconnectAll">{{ tr('全部踢出', 'Disconnect All') }}</el-button>
          </div>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="sessions" height="100%" border stripe size="small" :empty-text="tr('暂无客户端连接', 'No connected clients')">
            <el-table-column prop="remoteAddr" :label="tr('远端地址', 'Remote Addr')" min-width="140" class-name="mono" />
            <el-table-column label="TLS" width="58" align="center">
              <template #default="{ row }"><el-tag :type="row.tls ? 'success' : 'info'" size="small">{{ mapStatus(row.tls ? '是' : '否') }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('角色', 'Role')" width="88" align="center">
              <template #default="{ row }">{{ roleLabel(row.role) }}</template>
            </el-table-column>
            <el-table-column prop="streamKey" :label="tr('流路径', 'Stream')" min-width="135" class-name="mono" />
            <el-table-column :label="tr('Chunk 入/出', 'Chunk In/Out')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ row.chunkIn }}/{{ row.chunkOut }}</template>
            </el-table-column>
            <el-table-column :label="tr('收/发/丢帧', 'RX/TX/Drop')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ row.rxFrames }}/{{ row.txFrames }}/{{ row.droppedVid }}</template>
            </el-table-column>
            <el-table-column :label="tr('RTT(ms)', 'RTT(ms)')" width="78" align="right" class-name="mono">
              <template #default="{ row }">{{ row.rttMs }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="118" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Bell" @click="sendPing(row.id)">Ping</el-button>
                <el-button link type="danger" @click="disconnectConn(row.id)">{{ tr('断开', 'Kick') }}</el-button>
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
        :identity-label="tr('角色 / 流路径', 'Role / Stream')"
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
        :target-placeholder="tr('app / 流名 (空=全部)', 'app / stream (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('RTMP 业务策略控制', 'RTMP Business Policy') }}</span>
              <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
            </div>
            <el-form inline label-width="150px">
              <el-form-item :label="tr('重复推流策略', 'Duplicate Publish')">
                <el-select v-model="config.duplicatePublishPolicy" style="width: 195px">
                  <el-option v-for="o in dupPolicyOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('无活跃推流策略', 'No-Stream Policy')">
                <el-select v-model="config.noStreamPolicy" style="width: 210px">
                  <el-option v-for="o in noStreamOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('校验 C2 随机回显', 'Verify C2 Echo')">
                <el-switch v-model="config.verifyHandshakeEcho" />
              </el-form-item>
            </el-form>
            <el-form label-width="150px">
              <el-form-item :label="tr('拒绝连接的 app', 'Reject Apps')">
                <el-input v-model="config.connectRejectApps" class="mono" :placeholder="tr('逗号或换行分隔，留空不拒绝', 'Comma/newline separated; blank = allow all')" />
              </el-form-item>
              <el-form-item :label="tr('推流密钥白名单', 'Stream Key AllowList')">
                <el-input v-model="config.streamKeyAllowList" type="textarea" :rows="2" class="mono" :placeholder="tr('逗号或换行分隔，留空允许全部推流', 'Comma/newline separated; blank = allow all')" />
              </el-form-item>
            </el-form>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/rtmp-server.json', 'Defaults to protocolSim/rtmp-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听、传输层与 RTMPS (TLS)', 'Listen, Transport & RTMPS (TLS)') }}</div>
        <el-form inline label-width="140px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 88px" @change="onTransportChange">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item v-if="config.transport === 'tcp'" :label="tr('同时开启 RTMPS', 'Dual RTMPS')"><el-switch v-model="config.tlsEnabled" :disabled="running" /></el-form-item>
          <el-form-item v-if="config.transport === 'tcp' && config.tlsEnabled" :label="tr('RTMPS 端口', 'RTMPS Port')"><el-input-number v-model="config.tlsPort" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('自定义证书文件', 'Cert File')"><el-input v-model="config.certFile" :disabled="running" class="mono" style="width: 210px" :placeholder="tr('留空自动生成 ECDSA P-256', 'Blank = auto ECDSA P-256')" /></el-form-item>
          <el-form-item :label="tr('自定义私钥文件', 'Key File')"><el-input v-model="config.keyFile" :disabled="running" class="mono" style="width: 210px" :placeholder="tr('留空自动生成', 'Blank = auto generate')" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px">{{ tr('当前 TLS 证书：', 'Active TLS cert: ') }}{{ certPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('RTMP 协议参数与合成测试流', 'RTMP Parameters & Synth Stream') }}</div>
        <el-form inline label-width="140px">
          <el-form-item :label="tr('Chunk Size (B)', 'Chunk Size (B)')"><el-input-number v-model="config.chunkSize" :min="128" :max="65536" :step="128" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('Window Ack (B)', 'Window Ack (B)')"><el-input-number v-model="config.windowAckSize" :min="10000" :max="10000000" :step="100000" style="width: 135px" /></el-form-item>
          <el-form-item :label="tr('Peer Bandwidth', 'Peer Bandwidth')"><el-input-number v-model="config.peerBandwidth" :min="10000" :max="10000000" :step="100000" style="width: 135px" /></el-form-item>
          <el-form-item :label="tr('流密钥日志脱敏', 'Mask Stream Key')"><el-switch v-model="config.maskStreamKey" /></el-form-item>
          <el-form-item :label="tr('最大活跃流', 'Max Streams')"><el-input-number v-model="config.maxStreams" :min="1" :max="256" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('每流最大订阅', 'Max Subs/Stream')"><el-input-number v-model="config.maxSubscribersPerStream" :min="1" :max="512" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('空闲超时(s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="3600" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('Ping 间隔(s)', 'Ping Interval (s)')"><el-input-number v-model="config.pingIntervalSec" :min="0" :max="300" style="width: 100px" /></el-form-item>
        </el-form>
        <el-divider style="margin: 8px 0" />
        <el-form inline label-width="140px">
          <el-form-item :label="tr('合成分辨率', 'Synth Resolution')">
            <el-select v-model="selectedRes" style="width: 120px">
              <el-option v-for="r in resolutionOptions" :key="r.value" :value="r.value" :label="r.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('合成帧率 (FPS)', 'Synth FPS')"><el-input-number v-model="config.synthFps" :min="1" :max="30" style="width: 96px" /></el-form-item>
          <el-form-item :label="tr('合成 GOP', 'Synth GOP')"><el-input-number v-model="config.synthGop" :min="1" :max="60" style="width: 96px" /></el-form-item>
          <el-form-item :label="tr('合成音轨', 'Synth Audio')">
            <el-select v-model="config.synthAudioMode" style="width: 225px">
              <el-option v-for="a in audioModeOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 10px">
          {{ tr('说明：纯 Go 合成视频为 H.264 Constrained Baseline I_PCM(mb_type=25)+P_Skip 动态彩条（严格执行 RBSP→EBSP 00 00 03 防竞争转义）；默认关闭音轨（纯视频），避免伪造非法音频字节。已知边界：RTMPE(0x06/0x08/0x09) 明确拒绝，Enhanced RTMP v2 仅做字段边界识别。', 'Note: Built-in video synth emits H.264 Constrained Baseline I_PCM(mb_type=25)+P_Skip scrolling colorbars with strict RBSP->EBSP 00 00 03 escaping. Audio defaults to none (pure video). RTMPE (0x06/0x08/0x09) is explicitly rejected; Enhanced RTMP v2 headers are boundary-flagged only.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
