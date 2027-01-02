<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Delete, VideoPlay, VideoPause, Search, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

defineProps({ running: Boolean })

const tab = ref('devices')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const devices = ref([])
const alarms = ref([])
const sessions = ref([])

const selectedDeviceId = ref('')
const selectedChannelId = ref('')
const inviteMediaMode = ref('auto')

const ptz = reactive({
  action: 'up',
  hSpeed: 64,
  vSpeed: 64,
  zoomSpeed: 5,
  presetId: 1,
  customHex: '',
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
  devicesOnline: 0,
  totalChannels: 0,
  activeStreams: 0,
  alarmsCount: 0,
  authChallenges: 0,
  authFailed: 0,
  keepalives: 0,
  ptzCommands: 0,
  rtpPackets: 0,
  psPacks: 0,
  pesPackets: 0,
  h264Frames: 0,
  recordedPsBytes: 0,
  recordedH264Bytes: 0,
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
  port: 5060,
  transport: 'both',
  serverId: '34020000002000000001',
  realm: '3402000000',
  requireAuth: true,
  authPassword: '',
  authQop: false,
  mediaIp: '127.0.0.1',
  mediaPortStart: 0,
  mediaMode: 'auto',
  logMediaEveryN: 15,
  enableRecording: true,
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [
  { value: 'both', label: 'TCP + UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
])

const mediaModeOptions = computed(() => [
  { value: 'auto', label: tr('自动匹配', 'Auto') },
  { value: 'udp', label: 'UDP (RTP/AVP)' },
  { value: 'tcp-passive', label: tr('TCP 被动 (RFC 4571)', 'TCP Passive (RFC 4571)') },
  { value: 'tcp-active', label: tr('TCP 主动 (RFC 4571)', 'TCP Active (RFC 4571)') },
])

const ptzActionOptions = computed(() => [
  { value: 'up', label: tr('上 (Up)', 'Up') },
  { value: 'down', label: tr('下 (Down)', 'Down') },
  { value: 'left', label: tr('左 (Left)', 'Left') },
  { value: 'right', label: tr('右 (Right)', 'Right') },
  { value: 'upleft', label: tr('左上 (Up-Left)', 'Up-Left') },
  { value: 'upright', label: tr('右上 (Up-Right)', 'Up-Right') },
  { value: 'downleft', label: tr('左下 (Down-Left)', 'Down-Left') },
  { value: 'downright', label: tr('右下 (Down-Right)', 'Down-Right') },
  { value: 'zoomin', label: tr('放大 (Zoom In)', 'Zoom In') },
  { value: 'zoomout', label: tr('缩小 (Zoom Out)', 'Zoom Out') },
  { value: 'stop', label: tr('停止 (Stop)', 'Stop') },
  { value: 'preset_set', label: tr('设置预置位', 'Set Preset') },
  { value: 'preset_call', label: tr('调用预置位', 'Call Preset') },
  { value: 'preset_del', label: tr('删除预置位', 'Delete Preset') },
])

const opOptions = computed(() => [
  { value: 'REGISTER', label: 'REGISTER' },
  { value: 'MESSAGE', label: 'MESSAGE' },
  { value: 'Keepalive', label: tr('心跳 (Keepalive)', 'Keepalive') },
  { value: 'Catalog', label: tr('目录 (Catalog)', 'Catalog') },
  { value: 'DeviceInfo', label: tr('设备信息 (DeviceInfo)', 'DeviceInfo') },
  { value: 'DeviceStatus', label: tr('设备状态 (DeviceStatus)', 'DeviceStatus') },
  { value: 'DeviceControl', label: tr('云台控制 (DeviceControl)', 'DeviceControl') },
  { value: 'Alarm', label: tr('报警 (Alarm)', 'Alarm') },
  { value: 'INVITE', label: 'INVITE' },
  { value: 'BYE', label: 'BYE' },
])

const errorCodeOptions = computed(() => [
  { value: '400', label: '400 Bad Request' },
  { value: '401', label: '401 Unauthorized' },
  { value: '403', label: '403 Forbidden' },
  { value: '404', label: '404 Not Found' },
  { value: '486', label: '486 Busy Here' },
  { value: '500', label: '500 Server Internal Error' },
  { value: '503', label: '503 Service Unavailable' },
])

const extraStats = computed(() => [
  { label: tr('在线设备', 'Devices'), value: stats.devicesOnline ?? 0, tone: 'ok' },
  { label: tr('目录通道', 'Channels'), value: stats.totalChannels ?? 0 },
  { label: tr('401 质询 / 失败', 'Auth Chal / Fail'), value: `${stats.authChallenges ?? 0} / ${stats.authFailed ?? 0}` },
  { label: tr('心跳 / PTZ', 'Keepalive / PTZ'), value: `${stats.keepalives ?? 0} / ${stats.ptzCommands ?? 0}` },
  { label: tr('RTP / PS / PES', 'RTP / PS / PES'), value: `${stats.rtpPackets ?? 0} / ${stats.psPacks ?? 0} / ${stats.pesPackets ?? 0}`, tone: 'ok' },
  { label: tr('H.264 帧 / 告警', 'H.264 / Alarms'), value: `${stats.h264Frames ?? 0} / ${stats.alarmsCount ?? 0}` },
])

const allChannels = computed(() => {
  const rows = []
  for (const d of devices.value) {
    if (Array.isArray(d.channels)) {
      for (const ch of d.channels) {
        rows.push({ ...ch, parentDeviceId: d.deviceId, transport: d.transport })
      }
    }
  }
  return rows
})

const effectiveGovMode = computed(() => (config.transport === 'udp' ? 'udp' : 'dual'))
const effectiveGovTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function normalizeGovFromServer(g) {
  const base = defaultGovernance()
  if (g) {
    Object.assign(base, g)
    const list = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
    base.ipWhitelistText = list.join('\n')
    base.disabledOps = Array.isArray(g.disabledOps) ? [...g.disabledOps] : []
    base.faultRules = Array.isArray(g.faultRules) ? g.faultRules.map((x) => ({ ...x })) : []
    base.simRules = Array.isArray(g.simRules) ? g.simRules.map((x) => ({ ...x })) : []
  }
  return base
}

function buildGovPayload() {
  const g = config.governance || defaultGovernance()
  const ips = String(g.ipWhitelistText || '')
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: ips.length ? ips : ['127.0.0.1', '::1'],
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? g.disabledOps : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules : [],
    simRules: Array.isArray(g.simRules) ? g.simRules : [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 5060,
    transport: config.transport || 'both',
    serverId: config.serverId || '34020000002000000001',
    realm: config.realm || '3402000000',
    requireAuth: Boolean(config.requireAuth),
    authPassword: config.authPassword,
    authQop: Boolean(config.authQop),
    mediaIp: config.mediaIp || '127.0.0.1',
    mediaPortStart: Number(config.mediaPortStart) || 0,
    mediaMode: config.mediaMode || 'auto',
    logMediaEveryN: Number(config.logMediaEveryN) || 15,
    enableRecording: Boolean(config.enableRecording),
    governance: buildGovPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applySnap(snap, includeConfig = false) {
  if (!snap) return
  if (snap.configPath !== undefined) configPath.value = snap.configPath || ''
  if (snap.defaultConfigPath !== undefined) defaultConfigPath.value = snap.defaultConfigPath || ''
  if (snap.listenAddr !== undefined) listenAddr.value = snap.listenAddr || ''
  if (Array.isArray(snap.conns)) conns.value = snap.conns
  if (Array.isArray(snap.devices)) {
    devices.value = snap.devices
    if (!selectedDeviceId.value && snap.devices.length > 0) {
      selectedDeviceId.value = snap.devices[0].deviceId
    }
    if (!selectedChannelId.value && allChannels.value.length > 0) {
      selectedChannelId.value = allChannels.value[0].deviceId
    }
  }
  if (Array.isArray(snap.alarms)) alarms.value = snap.alarms
  if (Array.isArray(snap.sessions)) sessions.value = snap.sessions
  if (snap.stats) Object.assign(stats, snap.stats)
  if (includeConfig && snap.config) {
    Object.assign(config, {
      ...snap.config,
      governance: normalizeGovFromServer(snap.config.governance || snap.governance),
    })
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applySnap(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applySnap(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存', 'Config saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function reloadCfg() {
  try {
    applySnap(await invoke('load_config_file', { path: configPath.value.trim() }), true)
    ElMessage.success(tr('已重新加载配置', 'Config reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const chosen = await pickOpenFile(tr('选择 GB/T 28181 配置文件', 'Select GB/T 28181 Config File'), '*.json')
    if (!chosen) return
    applySnap(await invoke('load_config_file', { path: chosen }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const chosen = await pickSaveFile('gbt28181-server.json', '*.json')
    if (!chosen) return
    applySnap(await invoke('save_config_file', { path: chosen, config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已另存', 'Config saved as'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applySnap(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认配置', 'Restored default config'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGov() {
  try {
    applySnap(await invoke('save_governance', buildGovPayload()), false)
    ElMessage.success(tr('治理与故障注入策略已生效', 'Governance & fault rules applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applySnap(await invoke('reset_stats'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applySnap(await invoke('disconnect_conn', { id }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function queryCatalog(deviceId = '') {
  try {
    applySnap(await invoke('query_catalog', { deviceId: deviceId || selectedDeviceId.value }), false)
    ElMessage.success(tr('已下发 Catalog 目录查询', 'Catalog query sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function queryDeviceInfo(deviceId = '') {
  try {
    applySnap(await invoke('query_device_info', { deviceId: deviceId || selectedDeviceId.value }), false)
    ElMessage.success(tr('已下发 DeviceInfo 查询', 'DeviceInfo query sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function queryDeviceStatus(deviceId = '') {
  try {
    applySnap(await invoke('query_device_status', { deviceId: deviceId || selectedDeviceId.value }), false)
    ElMessage.success(tr('已下发 DeviceStatus 查询', 'DeviceStatus query sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendPTZ() {
  try {
    const res = await invoke('ptz_control', {
      deviceId: selectedDeviceId.value,
      channelId: selectedChannelId.value,
      action: ptz.action,
      hSpeed: Number(ptz.hSpeed) || 64,
      vSpeed: Number(ptz.vSpeed) || 64,
      zoomSpeed: Number(ptz.zoomSpeed) || 5,
      presetId: Number(ptz.presetId) || 1,
      customHex: ptz.customHex.trim(),
    })
    applySnap(res, false)
    ElMessage.success(tr(`PTZ 已下发: ${res?.ptzHex || ''}`, `PTZ sent: ${res?.ptzHex || ''}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function invitePlay(deviceId = '', channelId = '') {
  try {
    applySnap(await invoke('invite_play', {
      deviceId: deviceId || selectedDeviceId.value,
      channelId: channelId || selectedChannelId.value,
      mediaMode: inviteMediaMode.value,
    }), false)
    ElMessage.success(tr('已发起 INVITE 实时点播', 'INVITE Play started'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function byeStream(callId) {
  try {
    applySnap(await invoke('bye_stream', { callId }), false)
    ElMessage.success(tr('已发送 BYE 停止推流', 'BYE sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearAlarms() {
  try {
    applySnap(await invoke('clear_alarms'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function exportFile(kind) {
  try {
    const name = kind === 'ps' ? 'gbt28181-capture.ps' : 'gbt28181-capture.h264'
    const filter = kind === 'ps' ? '*.ps' : '*.h264'
    const chosen = await pickSaveFile(name, filter)
    if (!chosen) return
    const cmd = kind === 'ps' ? 'export_ps' : 'export_h264'
    const res = await invoke(cmd, { path: chosen })
    ElMessage.success(tr(`已导出 ${res?.bytes ?? 0} B`, `Exported ${res?.bytes ?? 0} B`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('gbt28181:server', (p) => applySnap(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" style="height: 100%; display: flex; flex-direction: column">
    <el-tab-pane name="devices" :label="tr('设备通道与点播', 'Devices & Play')" style="height: 100%">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('已注册设备列表', 'Registered Devices') }} ({{ devices.length }})</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Search" :disabled="!selectedDeviceId" @click="queryCatalog()">{{ tr('查询目录', 'Query Catalog') }}</el-button>
              <el-button size="small" :disabled="!selectedDeviceId" @click="queryDeviceInfo()">{{ tr('设备信息', 'DeviceInfo') }}</el-button>
              <el-button size="small" :disabled="!selectedDeviceId" @click="queryDeviceStatus()">{{ tr('设备状态', 'DeviceStatus') }}</el-button>
            </div>
          </div>
          <el-table :data="devices" border stripe size="small" :empty-text="tr('暂无设备注册', 'No registered devices')" @row-click="(r) => { selectedDeviceId = r.deviceId }">
            <el-table-column prop="deviceId" :label="tr('设备国标 ID', 'Device ID')" min-width="180" class-name="mono" />
            <el-table-column :label="tr('状态', 'Status')" width="84" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.online ? 'success' : 'info'">{{ row.online ? mapStatus('在线') : mapStatus('离线') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="transport" :label="tr('传输', 'Trans')" width="70" align="center" class-name="mono" />
            <el-table-column prop="remoteAddr" :label="tr('地址', 'Address')" min-width="135" class-name="mono" />
            <el-table-column prop="channelCount" :label="tr('通道数', 'Ch')" width="66" align="right" class-name="mono" />
            <el-table-column prop="manufacturer" :label="tr('厂商', 'Vendor')" width="96" />
            <el-table-column prop="model" :label="tr('型号', 'Model')" width="118" />
            <el-table-column prop="lastKeepalive" :label="tr('最近心跳', 'Keepalive')" width="90" class-name="mono" />
            <el-table-column prop="lastPtz" :label="tr('最近 PTZ', 'Last PTZ')" min-width="160" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('目录通道与 PTZ / 点播控制', 'Catalog Channels, PTZ & Live Play') }}</span>
            <div class="toolbar-group">
              <el-select v-model="inviteMediaMode" size="small" style="width: 175px">
                <el-option v-for="o in mediaModeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-button size="small" type="primary" :icon="VideoPlay" :disabled="!selectedDeviceId" @click="invitePlay()">{{ tr('发起点播 INVITE', 'INVITE Play') }}</el-button>
            </div>
          </div>
          <el-table :data="allChannels" border stripe size="small" :empty-text="tr('暂无通道（请先查询目录）', 'No channels (query Catalog first)')" @row-click="(r) => { selectedDeviceId = r.parentDeviceId; selectedChannelId = r.deviceId }">
            <el-table-column prop="deviceId" :label="tr('通道国标 ID', 'Channel ID')" min-width="180" class-name="mono" />
            <el-table-column prop="name" :label="tr('名称', 'Name')" width="120" />
            <el-table-column prop="status" :label="tr('状态', 'Status')" width="72" align="center" class-name="mono" />
            <el-table-column prop="address" :label="tr('位置', 'Location')" width="100" />
            <el-table-column :label="tr('操作', 'Action')" width="120" align="center">
              <template #default="{ row }">
                <el-button link type="primary" @click.stop="invitePlay(row.parentDeviceId, row.deviceId)">{{ tr('点播', 'Play') }}</el-button>
              </template>
            </el-table-column>
          </el-table>

          <el-form inline label-width="96px" style="margin-top: 10px">
            <el-form-item :label="tr('PTZ 动作', 'PTZ Action')">
              <el-select v-model="ptz.action" size="small" style="width: 148px">
                <el-option v-for="o in ptzActionOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('水平/垂直', 'H / V Spd')">
              <el-input-number v-model="ptz.hSpeed" :min="1" :max="255" size="small" :controls="false" style="width: 56px" />
              <span style="margin: 0 4px">/</span>
              <el-input-number v-model="ptz.vSpeed" :min="1" :max="255" size="small" :controls="false" style="width: 56px" />
            </el-form-item>
            <el-form-item :label="tr('变倍/预置位', 'Zoom / Preset')">
              <el-input-number v-model="ptz.zoomSpeed" :min="1" :max="15" size="small" :controls="false" style="width: 50px" />
              <span style="margin: 0 4px">/</span>
              <el-input-number v-model="ptz.presetId" :min="1" :max="255" size="small" :controls="false" style="width: 50px" />
            </el-form-item>
            <el-form-item :label="tr('自定义 8B HEX', 'Custom 8B')">
              <el-input v-model="ptz.customHex" size="small" class="mono" placeholder="A50F01..." style="width: 150px" />
            </el-form-item>
            <el-form-item>
              <el-button size="small" type="warning" :icon="Promotion" :disabled="!selectedDeviceId" @click="sendPTZ">{{ tr('发送 PTZ', 'Send PTZ') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('活跃/历史媒体会话 (MPEG-PS / RTP PT=96)', 'Media Sessions (MPEG-PS / RTP PT=96)') }}</span>
            <div class="toolbar-group">
              <span class="muted mono" style="font-size: 12px">PS: {{ fmtBytes(stats.recordedPsBytes) }} · H.264: {{ fmtBytes(stats.recordedH264Bytes) }}</span>
              <el-button size="small" :icon="Download" :disabled="!stats.recordedPsBytes" @click="exportFile('ps')">{{ tr('导出 .ps', 'Export .ps') }}</el-button>
              <el-button size="small" :icon="Download" :disabled="!stats.recordedH264Bytes" @click="exportFile('h264')">{{ tr('导出 .h264', 'Export .h264') }}</el-button>
            </div>
          </div>
          <el-table :data="sessions" border stripe size="small" :empty-text="tr('暂无点播会话', 'No media sessions')">
            <el-table-column prop="channelId" :label="tr('通道 ID', 'Channel')" min-width="165" class-name="mono" />
            <el-table-column prop="ssrc" label="SSRC" width="108" class-name="mono" />
            <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="96" class-name="mono" />
            <el-table-column prop="state" :label="tr('状态', 'State')" width="88" align="center" />
            <el-table-column prop="rtpPackets" label="RTP" width="66" align="right" class-name="mono" />
            <el-table-column prop="psPacks" label="PS" width="58" align="right" class-name="mono" />
            <el-table-column prop="pesPackets" label="PES" width="58" align="right" class-name="mono" />
            <el-table-column :label="tr('IDR / P', 'IDR / P')" width="78" align="right" class-name="mono">
              <template #default="{ row }">{{ row.idrFrames }} / {{ row.pFrames }}</template>
            </el-table-column>
            <el-table-column :label="tr('抖动(ms)', 'Jitter')" width="76" align="right" class-name="mono">
              <template #default="{ row }">{{ Number(row.jitterMs || 0).toFixed(2) }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="76" align="center">
              <template #default="{ row }">
                <el-button v-if="row.state === 'Streaming' || row.state === 'Inviting'" link type="danger" :icon="VideoPause" @click="byeStream(row.callId)">BYE</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane name="alarms" :label="`${tr('报警通知', 'Alarms')} (${alarms.length})`" style="height: 100%">
      <div class="section-card" style="height: 100%; display: flex; flex-direction: column; margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('设备报警记录 (MANSCDP Alarm)', 'Device Alarm Records') }}</span>
          <el-button size="small" :icon="Delete" @click="clearAlarms">{{ tr('清空报警', 'Clear Alarms') }}</el-button>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="alarms" height="100%" border stripe size="small" :empty-text="tr('暂无报警消息', 'No alarms received')">
            <el-table-column prop="time" :label="tr('接收时间', 'Time')" width="88" class-name="mono" />
            <el-table-column prop="deviceId" :label="tr('设备/通道 ID', 'Device/Channel ID')" min-width="180" class-name="mono" />
            <el-table-column prop="alarmPriority" :label="tr('级别', 'Pri')" width="60" align="center" class-name="mono" />
            <el-table-column prop="alarmMethod" :label="tr('方式', 'Method')" width="72" align="center" class-name="mono" />
            <el-table-column prop="alarmTime" :label="tr('报警时间', 'Alarm Time')" width="155" class-name="mono" />
            <el-table-column prop="alarmDescription" :label="tr('描述', 'Description')" min-width="160" />
            <el-table-column prop="peer" :label="tr('来源', 'Peer')" width="135" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane name="conns" :label="tr('连接与统计', 'Connections & Stats')" style="height: 100%">
      <ServerConnStatsPane
        :mode="effectiveGovMode"
        :transport="effectiveGovTransport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :extra-stats="extraStats"
        :identity-label="tr('国标设备 ID', 'Device ID')"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGov"
      />
    </el-tab-pane>

    <el-tab-pane name="config" :label="tr('服务配置', 'Server Config')" style="height: 100%">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Configuration File') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
              <el-button size="small" :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
              <el-button size="small" :icon="FolderOpened" @click="browseCfg">{{ tr('打开其他...', 'Open...') }}</el-button>
              <el-button size="small" :icon="Download" @click="saveAsCfg">{{ tr('另存为...', 'Save As...') }}</el-button>
              <el-button size="small" @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
            </div>
          </div>
          <el-input v-model="configPath" class="mono" size="small" :placeholder="defaultConfigPath" />
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('SIP 平台与媒体接收参数', 'SIP Platform & Media Parameters') }}</span></div>
          <el-form label-width="148px" inline>
            <el-form-item :label="tr('监听地址', 'Listen Host')">
              <el-input v-model="config.host" :disabled="running" class="mono" style="width: 140px" />
            </el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 120px">
                <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('SIP 端口', 'SIP Port')">
              <el-input-number v-model="config.port" :min="0" :max="65535" :disabled="running" style="width: 112px" />
            </el-form-item>
            <el-form-item :label="tr('平台国标 ID', 'Server ID')">
              <el-input v-model="config.serverId" class="mono" style="width: 210px" />
            </el-form-item>
            <el-form-item :label="tr('国标域 (Realm)', 'Realm')">
              <el-input v-model="config.realm" class="mono" style="width: 150px" />
            </el-form-item>
            <el-form-item :label="tr('启用 401 鉴权', 'Require 401 Auth')">
              <el-switch v-model="config.requireAuth" />
            </el-form-item>
            <el-form-item :label="tr('鉴权密码', 'Auth Password')">
              <el-input v-model="config.authPassword" show-password style="width: 150px" />
            </el-form-item>
            <el-form-item label="Digest qop=auth">
              <el-switch v-model="config.authQop" />
            </el-form-item>
            <el-form-item :label="tr('SDP 媒体 IP', 'Media IP')">
              <el-input v-model="config.mediaIp" class="mono" style="width: 140px" />
            </el-form-item>
            <el-form-item :label="tr('媒体端口 (0=随机)', 'Media Port')">
              <el-input-number v-model="config.mediaPortStart" :min="0" :max="65535" style="width: 112px" />
            </el-form-item>
            <el-form-item :label="tr('默认推流模式', 'Default Media Mode')">
              <el-select v-model="config.mediaMode" style="width: 185px">
                <el-option v-for="o in mediaModeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('RTP 日志抽样(N)', 'RTP Log Every N')">
              <el-input-number v-model="config.logMediaEveryN" :min="1" :max="1000" style="width: 100px" />
            </el-form-item>
            <el-form-item :label="tr('缓存导出录制', 'Enable Recording')">
              <el-switch v-model="config.enableRecording" />
            </el-form-item>
          </el-form>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane name="fault" :label="tr('异常注入', 'Fault Injection')" style="height: 100%">
      <ServerFaultSimPane
        :mode="effectiveGovMode"
        :transport="effectiveGovTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('设备 ID 或空=全部', 'Device ID or empty')"
        :show-sim="false"
        @save-governance="saveGov"
      />
    </el-tab-pane>
  </el-tabs>
</template>
