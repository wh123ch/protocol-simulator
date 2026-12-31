<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Bell, Camera } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('device')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const tlsAddr = ref('')
const discoveryAddr = ref('')
const certPath = ref('')
const conns = ref([])
const presets = ref([])
const events = ref([])
const subscriptions = ref([])
const previewUrl = ref('')

const ptz = reactive({
  pan: 0,
  tilt: 0,
  zoom: 0,
  panVel: 0,
  tiltVel: 0,
  zoomVel: 0,
  moveStatus: 'IDLE',
  utcTime: '',
})

const newEvent = reactive({
  topic: 'tns1:RuleEngine/CellMotionDetector/Motion',
  source: 'VideoSource_1',
  state: true,
  detail: 'Manual motion alarm',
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
  soapReqs: 0,
  soapFaults: 0,
  authFails: 0,
  snapshots: 0,
  eventsGenerated: 0,
  subscriptions: 0,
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
  port: 8080,
  transport: 'http',
  tlsEnabled: false,
  tlsPort: 8443,
  certFile: '',
  keyFile: '',
  enableDiscovery: false,
  discoveryPort: 3702,
  discoveryMulticast: true,
  authEnabled: false,
  allowUnauthDateTime: true,
  nonceReplayCheck: true,
  clockSkewSec: 300,
  users: [{ userName: 'admin', password: 'onvif123' }],
  deviceUuid: 'urn:uuid:50726f74-6f53-496d-8080-000000000001',
  deviceName: 'ProtoSim-IPC-01',
  deviceLocation: 'Lab',
  manufacturer: 'ProtoSim',
  model: 'IPC-ST-2026',
  firmwareVersion: '2.6.12',
  serialNumber: 'PSIM-ONVIF-0001',
  hardwareId: 'HW-REV-A',
  rtspHost: '',
  rtspPort: 8554,
  rtspPath: '/live',
  subRtspPath: '/sub',
  videoWidth: 1280,
  videoHeight: 720,
  videoFps: 25,
  videoBitrateKbps: 2048,
  eventIntervalMs: 10000,
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [
  { value: 'http', label: 'HTTP' },
  { value: 'https', label: 'HTTPS' },
])

const opOptions = computed(() => [
  { value: 'GetSystemDateAndTime', label: 'GetSystemDateAndTime' },
  { value: 'GetDeviceInformation', label: 'GetDeviceInformation' },
  { value: 'GetCapabilities', label: 'GetCapabilities' },
  { value: 'GetServices', label: 'GetServices' },
  { value: 'GetNetworkInterfaces', label: 'GetNetworkInterfaces' },
  { value: 'SystemReboot', label: 'SystemReboot' },
  { value: 'GetProfiles', label: 'GetProfiles' },
  { value: 'GetVideoSources', label: 'GetVideoSources' },
  { value: 'GetVideoEncoderConfigurations', label: 'GetVideoEncoderConfigurations' },
  { value: 'GetStreamUri', label: 'GetStreamUri' },
  { value: 'GetSnapshotUri', label: 'GetSnapshotUri' },
  { value: 'GetStatus', label: 'PTZ:GetStatus' },
  { value: 'ContinuousMove', label: 'PTZ:ContinuousMove' },
  { value: 'RelativeMove', label: 'PTZ:RelativeMove' },
  { value: 'Stop', label: 'PTZ:Stop' },
  { value: 'GetPresets', label: 'PTZ:GetPresets' },
  { value: 'SetPreset', label: 'PTZ:SetPreset' },
  { value: 'GotoPreset', label: 'PTZ:GotoPreset' },
  { value: 'GetEventProperties', label: 'Events:GetEventProperties' },
  { value: 'CreatePullPointSubscription', label: 'Events:CreatePullPointSubscription' },
  { value: 'PullMessages', label: 'Events:PullMessages' },
])

const errorCodeOptions = computed(() => [
  { value: 'ter:NotAuthorized', label: 'ter:NotAuthorized' },
  { value: 'ter:ActionNotSupported', label: 'ter:ActionNotSupported' },
  { value: 'ter:InvalidArgVal', label: 'ter:InvalidArgVal' },
  { value: 'ter:OperationProhibited', label: 'ter:OperationProhibited' },
])

const extraStats = computed(() => [
  { label: tr('SOAP 请求', 'SOAP Reqs'), value: stats.soapReqs ?? 0, tone: 'ok' },
  { label: tr('SOAP Fault', 'SOAP Faults'), value: stats.soapFaults ?? 0, tone: (stats.soapFaults ?? 0) > 0 ? 'warn' : '' },
  { label: tr('鉴权失败', 'Auth Fails'), value: stats.authFails ?? 0, tone: (stats.authFails ?? 0) > 0 ? 'err' : '' },
  { label: tr('抓拍次数', 'Snapshots'), value: stats.snapshots ?? 0 },
  { label: tr('订阅 / 事件', 'Subs / Events'), value: `${stats.subscriptions ?? 0} / ${stats.eventsGenerated ?? 0}` },
])

function onTransportChange(val) {
  if (val === 'https' && config.port === 8080) {
    config.port = 8443
  } else if (val === 'http' && config.port === 8443) {
    config.port = 8080
  }
}

function syncGov(g) {
  if (!g) return
  config.governance.maxConnections = g.maxConnections ?? 32
  config.governance.ipWhitelistEnabled = !!g.ipWhitelistEnabled
  config.governance.ipWhitelist = Array.isArray(g.ipWhitelist) ? [...g.ipWhitelist] : ['127.0.0.1', '::1']
  config.governance.ipWhitelistText = config.governance.ipWhitelist.join('\n')
  config.governance.responseDelayMs = g.responseDelayMs ?? 0
  config.governance.disabledOps = Array.isArray(g.disabledOps) ? [...g.disabledOps] : []
  config.governance.faultRules = Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : []
  config.governance.simRules = Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : []
}

function buildGovernancePayload() {
  const ips = String(config.governance.ipWhitelistText || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 32,
    ipWhitelistEnabled: !!config.governance.ipWhitelistEnabled,
    ipWhitelist: ips,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: [...(config.governance.disabledOps || [])],
    faultRules: (config.governance.faultRules || []).map((r) => ({ ...r })),
    simRules: (config.governance.simRules || []).map((r) => ({ ...r })),
  }
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || (config.transport === 'https' ? 8443 : 8080),
    tlsPort: Number(config.tlsPort) || 8443,
    discoveryPort: Number(config.discoveryPort) || 3702,
    clockSkewSec: Number(config.clockSkewSec) || 300,
    rtspPort: Number(config.rtspPort) || 8554,
    videoWidth: Number(config.videoWidth) || 1280,
    videoHeight: Number(config.videoHeight) || 720,
    videoFps: Number(config.videoFps) || 25,
    videoBitrateKbps: Number(config.videoBitrateKbps) || 2048,
    eventIntervalMs: Number(config.eventIntervalMs) || 0,
    users: (config.users || []).filter((u) => u.userName?.trim()).map((u) => ({ userName: u.userName.trim(), password: u.password || '' })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.presets)) presets.value = p.presets
  if (Array.isArray(p.events)) events.value = p.events
  if (Array.isArray(p.subscriptions)) subscriptions.value = p.subscriptions
  if (p.ptz) Object.assign(ptz, p.ptz)
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.tlsAddr !== undefined) tlsAddr.value = p.tlsAddr
  if (p.discoveryAddr !== undefined) discoveryAddr.value = p.discoveryAddr
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, ...rest } = p.config
    Object.assign(config, rest)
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

async function refreshPreview() {
  try {
    const r = await invoke('get_snapshot_preview', { profile: 'Profile_1' })
    if (r?.dataUrl) previewUrl.value = r.dataUrl
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function triggerEvent() {
  try {
    applyData(await invoke('trigger_event', { ...newEvent }), false)
    ElMessage.success(tr('已注入运动侦测事件', 'Event enqueued'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyPTZ() {
  try {
    applyData(await invoke('set_ptz', { pan: Number(ptz.pan), tilt: Number(ptz.tilt), zoom: Number(ptz.zoom) }), false)
    await refreshPreview()
    ElMessage.success(tr('已更新云台位置', 'PTZ position updated'))
  } catch (e) {
    ElMessage.error(formatError(e))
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
    const c = await pickOpenFile(tr('选择 ONVIF 配置文件', 'Select ONVIF Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('onvif-server.json', '*.json')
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

function addUser() {
  config.users.push({ userName: 'operator', password: '' })
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('onvif:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => { if (props.running) loadSnapshot(false) }, 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('设备与状态', 'Device & Status')" name="device">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card">
          <div class="stat-label">{{ tr('监听地址', 'Listen') }}</div>
          <div class="stat-val mono" style="font-size: 12px">{{ listenAddr || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('HTTPS (TLS)', 'HTTPS (TLS)') }}</div>
          <div class="stat-val mono" style="font-size: 12px">{{ tlsAddr || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">WS-Discovery</div>
          <div class="stat-val mono" style="font-size: 12px">{{ discoveryAddr || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('SOAP 请求 / Fault', 'SOAP / Fault') }}</div>
          <div class="stat-val ok">{{ stats.soapReqs ?? 0 }} / {{ stats.soapFaults ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('云台状态', 'PTZ Status') }}</div>
          <div class="stat-val mono" style="font-size: 12px">{{ ptz.moveStatus }} ({{ Number(ptz.pan).toFixed(2) }}, {{ Number(ptz.tilt).toFixed(2) }}, {{ Number(ptz.zoom).toFixed(2) }})</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('订阅 / 事件', 'Subs / Events') }}</div>
          <div class="stat-val">{{ stats.subscriptions ?? 0 }} / {{ stats.eventsGenerated ?? 0 }}</div>
        </div>
      </div>

      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('模拟云台与抓拍预览', 'PTZ & Snapshot Preview') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Camera" @click="refreshPreview">{{ tr('刷新抓拍', 'Preview') }}</el-button>
              <el-button size="small" type="primary" @click="applyPTZ">{{ tr('应用位置', 'Apply PTZ') }}</el-button>
            </div>
          </div>
          <div style="display: flex; gap: 12px; align-items: center; flex-wrap: wrap">
            <el-form label-width="64px" size="small" style="flex: 1; min-width: 190px">
              <el-form-item label="Pan"><el-slider v-model="ptz.pan" :min="-1" :max="1" :step="0.05" show-input /></el-form-item>
              <el-form-item label="Tilt"><el-slider v-model="ptz.tilt" :min="-1" :max="1" :step="0.05" show-input /></el-form-item>
              <el-form-item label="Zoom"><el-slider v-model="ptz.zoom" :min="0" :max="1" :step="0.05" show-input /></el-form-item>
            </el-form>
            <img v-if="previewUrl" :src="previewUrl" alt="ONVIF Snapshot" style="width: 200px; height: 150px; border-radius: 6px; border: 1px solid var(--el-border-color); object-fit: contain; background: #111" />
            <div v-else class="muted" style="width: 200px; height: 150px; border-radius: 6px; border: 1px dashed var(--el-border-color); display: flex; align-items: center; justify-content: center; font-size: 12px">
              {{ tr('点击刷新抓拍预览', 'Click Preview') }}
            </div>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('预置点列表', 'PTZ Presets') }} ({{ presets.length }})</span>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
          <el-table :data="presets" border stripe size="small" max-height="155" :empty-text="tr('暂无预置点', 'No presets')">
            <el-table-column prop="token" label="Token" width="95" class-name="mono" />
            <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="95" />
            <el-table-column label="P / T / Z" width="145" class-name="mono">
              <template #default="{ row }">{{ Number(row.pan).toFixed(2) }} / {{ Number(row.tilt).toFixed(2) }} / {{ Number(row.zoom).toFixed(2) }}</template>
            </el-table-column>
          </el-table>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title">
          <span>{{ tr('PullPoint 事件注入', 'PullPoint Event Injector') }}</span>
          <el-button size="small" type="warning" :icon="Bell" @click="triggerEvent">{{ tr('触发事件', 'Trigger Event') }}</el-button>
        </div>
        <el-form inline size="small">
          <el-form-item :label="tr('主题', 'Topic')"><el-input v-model="newEvent.topic" class="mono" style="width: 280px" /></el-form-item>
          <el-form-item :label="tr('源', 'Source')"><el-input v-model="newEvent.source" class="mono" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('状态', 'State')"><el-switch v-model="newEvent.state" :active-text="tr('触发', 'True')" :inactive-text="tr('恢复', 'False')" /></el-form-item>
        </el-form>
      </div>

      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr(`活跃订阅 (${subscriptions.length})`, `Subscriptions (${subscriptions.length})`) }}</div>
          <el-table :data="subscriptions" border stripe size="small" max-height="150" :empty-text="tr('暂无 PullPoint 订阅', 'No subscriptions')">
            <el-table-column prop="id" label="ID" width="76" class-name="mono" />
            <el-table-column prop="address" :label="tr('地址', 'Path')" min-width="150" class-name="mono" />
            <el-table-column prop="pending" :label="tr('待拉取', 'Pending')" width="68" align="right" class-name="mono" />
            <el-table-column prop="pulled" :label="tr('已拉取', 'Pulled')" width="68" align="right" class-name="mono" />
          </el-table>
        </div>
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr(`最近事件 (${events.length})`, `Recent Events (${events.length})`) }}</div>
          <el-table :data="events" border stripe size="small" max-height="150" :empty-text="tr('暂无事件', 'No events')">
            <el-table-column prop="utcTime" :label="tr('时间', 'UTC')" width="150" class-name="mono" />
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" min-width="160" class-name="mono" />
            <el-table-column :label="tr('状态', 'State')" width="68" align="center">
              <template #default="{ row }"><el-tag size="small" :type="row.state ? 'warning' : 'success'">{{ mapStatus(row.state ? '是' : '否') }}</el-tag></template>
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
        :target-placeholder="tr('对端 IP (空=全部)', 'Peer IP (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/onvif-server.json', 'Defaults to protocolSim/onvif-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听、传输层、HTTPS 与 WS-Discovery', 'Listen, Transport, HTTPS & WS-Discovery') }}</div>
        <el-form inline label-width="140px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px" @change="onTransportChange">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item v-if="config.transport === 'http'" :label="tr('副 HTTPS 监听', 'Dual HTTPS')"><el-switch v-model="config.tlsEnabled" :disabled="running" /></el-form-item>
          <el-form-item v-if="config.transport === 'http' && config.tlsEnabled" :label="tr('HTTPS 端口', 'HTTPS Port')"><el-input-number v-model="config.tlsPort" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('开启 WS-Discovery', 'WS-Discovery')"><el-switch v-model="config.enableDiscovery" :disabled="running" /></el-form-item>
          <el-form-item v-if="config.enableDiscovery" :label="tr('发现 UDP 端口', 'WSD Port')"><el-input-number v-model="config.discoveryPort" :min="0" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item v-if="config.enableDiscovery" :label="tr('加入组播 239.255.255.250', 'Join Multicast')"><el-switch v-model="config.discoveryMulticast" :disabled="running" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 6px">{{ tr('当前 TLS 证书：', 'Active TLS cert: ') }}{{ certPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('WS-Security 鉴权', 'WS-Security Authentication') }}</div>
        <el-form inline label-width="160px">
          <el-form-item :label="tr('启用 UsernameToken 校验', 'Enable WSSE Auth')"><el-switch v-model="config.authEnabled" /></el-form-item>
          <el-form-item :label="tr('GetSystemDateAndTime 免鉴权', 'Unauth DateTime')"><el-switch v-model="config.allowUnauthDateTime" /></el-form-item>
          <el-form-item :label="tr('Nonce 防重放', 'Nonce Replay Check')"><el-switch v-model="config.nonceReplayCheck" /></el-form-item>
          <el-form-item :label="tr('时间偏差容忍(s)', 'Clock Skew(s)')"><el-input-number v-model="config.clockSkewSec" :min="0" :max="86400" style="width: 100px" /></el-form-item>
        </el-form>
        <div v-if="config.authEnabled" style="margin-top: 6px">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px">
            <span class="muted" style="font-size: 12px">{{ tr('WS-Security 账户', 'WSSE Users') }}</span>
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
        <div class="section-title">{{ tr('设备信息与 RTSP 联动', 'Device Metadata & RTSP Linkage') }}</div>
        <el-form inline label-width="132px">
          <el-form-item :label="tr('设备名称', 'Name')"><el-input v-model="config.deviceName" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item :label="tr('厂商', 'Manufacturer')"><el-input v-model="config.manufacturer" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('型号', 'Model')"><el-input v-model="config.model" class="mono" style="width: 145px" /></el-form-item>
          <el-form-item :label="tr('固件版本', 'Firmware')"><el-input v-model="config.firmwareVersion" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('序列号', 'Serial')"><el-input v-model="config.serialNumber" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item :label="tr('RTSP 主机(空=自动)', 'RTSP Host')"><el-input v-model="config.rtspHost" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('RTSP 端口', 'RTSP Port')"><el-input-number v-model="config.rtspPort" :min="1" :max="65535" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('主码流路径', 'Main Path')"><el-input v-model="config.rtspPath" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('子码流路径', 'Sub Path')"><el-input v-model="config.subRtspPath" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('事件周期(ms)', 'Event Tick(ms)')"><el-input-number v-model="config.eventIntervalMs" :min="0" :max="300000" :step="1000" style="width: 120px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
