<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, VideoPlay, VideoPause, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 8554,
  transport: 'tcp',
  insecureSkipVerify: true,
  path: '/live',
  mode: 'play',
  mediaTransport: 'tcp',
  userName: '',
  password: '',
  rangeStart: 'npt=0-',
  keepaliveSec: 20,
  rtcpIntervalMs: 2000,
  synthWidth: 128,
  synthHeight: 96,
  synthFps: 15,
  synthGop: 15,
  mtu: 1200,
  packetizationMode: 1,
  audioCodec: 'PCMU',
  audioToneHz: 440,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  rtspState: 'Init',
  sessionId: '',
  peer: '',
  lastError: '',
  lastRtcp: '',
  lastCName: '',
  serverSdp: '',
  videoRxPkts: 0,
  audioRxPkts: 0,
  videoTxPkts: 0,
  audioTxPkts: 0,
  fps: 0,
  bitrateKbps: 0,
  lossPct: 0,
  cumLost: 0,
  jitterMs: 0,
  rttMs: 0,
  spsCount: 0,
  ppsCount: 0,
  idrFrames: 0,
  pFrames: 0,
  fuasCompleted: 0,
  fuasDropped: 0,
  invalidSE: 0,
  recordedH264B: 0,
  recordedWavSmp: 0,
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  reconnectCount: 0,
})

const history = ref([])

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'tls', label: 'TLS' },
])

const modeOptions = computed(() => [
  { value: 'play', label: tr('拉流播放 (PLAY)', 'Play (Pull)') },
  { value: 'publish', label: tr('推流上报 (ANNOUNCE+RECORD)', 'Publish (Push)') },
])

const mediaOptions = computed(() => [
  { value: 'tcp', label: tr('TCP 交错 ($ 0x24)', 'TCP Interleaved ($ 0x24)') },
  { value: 'udp', label: tr('UDP 偶奇端口对', 'UDP Even/Odd Ports') },
])

const audioOptions = computed(() => [
  { value: 'PCMU', label: 'PCMU (PT=0)' },
  { value: 'PCMA', label: 'PCMA (PT=8)' },
  { value: 'none', label: tr('无音频', 'None') },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function onTransportChange(val) {
  if (val === 'tls' && config.port === 8554) {
    config.port = 8322
  } else if (val === 'tcp' && config.port === 8322) {
    config.port = 8554
  }
}

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function buildConfigPayload() {
  return {
    ...config,
    transport: config.transport === 'tls' ? 'tls' : 'tcp',
    port: Number(config.port) || (config.transport === 'tls' ? 8322 : 8554),
    keepaliveSec: Number(config.keepaliveSec) || 0,
    rtcpIntervalMs: Number(config.rtcpIntervalMs) || 2000,
    synthWidth: Number(config.synthWidth) || 128,
    synthHeight: Number(config.synthHeight) || 96,
    synthFps: Number(config.synthFps) || 15,
    synthGop: Number(config.synthGop) || 15,
    mtu: Number(config.mtu) || 1200,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function loadSnapshot(includeConfig = false) {
  try {
    applySnap(await invoke('get_snapshot'), includeConfig)
  } catch {}
}

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发立即重连', 'Immediate reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPause() {
  try {
    applySnap(await invoke('pause'), false)
    ElMessage.success(tr('已发送 PAUSE', 'Sent PAUSE'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPlay() {
  try {
    applySnap(await invoke('play', { range: config.rangeStart }), false)
    ElMessage.success(tr('已发送 PLAY', 'Sent PLAY'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onKeepalive() {
  try {
    const r = await invoke('get_parameter', { body: 'packets_received\r\nfps\r\nbitrate\r\njitter\r\n' })
    ElMessage.success(`GET_PARAMETER ${r.statusCode} ${r.reason}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onExportH264() {
  try {
    const path = await pickSaveFile('capture.h264', '*.h264')
    if (!path) return
    const r = await invoke('export_h264', { path })
    ElMessage.success(tr(`已导出 ${r.bytes} B 至 ${r.path}`, `Exported ${r.bytes} B to ${r.path}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onExportWAV() {
  try {
    const path = await pickSaveFile('capture.wav', '*.wav')
    if (!path) return
    const r = await invoke('export_wav', { path })
    ElMessage.success(tr(`已导出 ${r.bytes} B 至 ${r.path}`, `Exported ${r.bytes} B to ${r.path}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('rtsp:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(() => { if (props.running) loadSnapshot(false) }, 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: auto">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span
            class="status-pill"
            :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"
          >
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span class="muted mono" style="font-size: 11px">
            RTSP={{ status.rtspState }} · Session={{ status.sessionId || '—' }} · TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }} RECONN={{ status.reconnectCount }}
          </span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="VideoPlay" :disabled="!status.connected || config.mode !== 'play'" @click="onPlay">PLAY</el-button>
          <el-button size="small" :icon="VideoPause" :disabled="!status.connected || config.mode !== 'play'" @click="onPause">PAUSE</el-button>
          <el-button size="small" :disabled="!status.connected" @click="onKeepalive">GET_PARAMETER</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="96px">
        <el-form-item :label="tr('服务端地址', 'Server Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px" @change="onTransportChange">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item v-if="config.transport === 'tls'" :label="tr('跳过证书校验', 'Skip TLS Verify')"><el-checkbox v-model="config.insecureSkipVerify" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('流路径', 'Path')"><el-input v-model="config.path" :disabled="running" class="mono" style="width: 120px" /></el-form-item>
        <el-form-item :label="tr('模式', 'Mode')">
          <el-select v-model="config.mode" :disabled="running" style="width: 215px">
            <el-option v-for="o in modeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('媒体承载', 'Media')">
          <el-select v-model="config.mediaTransport" :disabled="running" style="width: 195px">
            <el-option v-for="o in mediaOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('用户名', 'User')"><el-input v-model="config.userName" :disabled="running" class="mono" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Pass')"><el-input v-model="config.password" :disabled="running" show-password style="width: 115px" /></el-form-item>
        <el-form-item label="Range"><el-input v-model="config.rangeStart" class="mono" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('保活(s)', 'Keepalive(s)')"><el-input-number v-model="config.keepaliveSec" :min="0" :max="300" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 105px" /></el-form-item>
      </el-form>

      <el-form v-if="config.mode === 'publish'" inline label-width="96px" style="margin-top: 4px">
        <el-form-item :label="tr('宽×高', 'Size')">
          <el-input-number v-model="config.synthWidth" :min="64" :max="640" :step="16" :disabled="running" style="width: 82px" />
          <span class="muted" style="margin: 0 4px">×</span>
          <el-input-number v-model="config.synthHeight" :min="64" :max="480" :step="16" :disabled="running" style="width: 82px" />
        </el-form-item>
        <el-form-item label="FPS"><el-input-number v-model="config.synthFps" :min="1" :max="30" :disabled="running" style="width: 82px" /></el-form-item>
        <el-form-item label="GOP"><el-input-number v-model="config.synthGop" :min="1" :max="60" :disabled="running" style="width: 82px" /></el-form-item>
        <el-form-item label="MTU"><el-input-number v-model="config.mtu" :min="1200" :max="1400" :step="50" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('音频', 'Audio')">
          <el-select v-model="config.audioCodec" :disabled="running" style="width: 135px">
            <el-option v-for="a in audioOptions" :key="a.value" :value="a.value" :label="a.label" />
          </el-select>
        </el-form-item>
      </el-form>
    </div>

    <div class="stat-grid">
      <div class="stat-card">
        <div class="stat-label">{{ tr('视频包 (收/发)', 'Video (RX/TX)') }}</div>
        <div class="stat-val ok">{{ status.videoRxPkts }} / {{ status.videoTxPkts }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('音频包 (收/发)', 'Audio (RX/TX)') }}</div>
        <div class="stat-val">{{ status.audioRxPkts }} / {{ status.audioTxPkts }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">SPS / PPS / IDR / P</div>
        <div class="stat-val mono" style="font-size: 13px">{{ status.spsCount }}/{{ status.ppsCount }}/{{ status.idrFrames }}/{{ status.pFrames }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('FU-A 成功/丢片/非法', 'FU-A OK/Drop/Err') }}</div>
        <div class="stat-val mono" style="font-size: 13px" :class="status.fuasDropped + status.invalidSE > 0 ? 'warn' : 'ok'">{{ status.fuasCompleted }}/{{ status.fuasDropped }}/{{ status.invalidSE }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('帧率 / 码率', 'FPS / kbps') }}</div>
        <div class="stat-val">{{ Number(status.fps || 0).toFixed(1) }} / {{ Number(status.bitrateKbps || 0).toFixed(0) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('丢包率 / 累计', 'Loss% / Cum') }}</div>
        <div class="stat-val" :class="status.lossPct > 0 ? 'warn' : ''">{{ Number(status.lossPct || 0).toFixed(1) }}% / {{ status.cumLost }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('抖动 / RTT (ms)', 'Jitter / RTT (ms)') }}</div>
        <div class="stat-val">{{ Number(status.jitterMs || 0).toFixed(2) }} / {{ Number(status.rttMs || 0).toFixed(2) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('录制缓存 (.h264/.wav)', 'Captured Buffer') }}</div>
        <div class="stat-val mono" style="font-size: 12px">{{ fmtBytes(status.recordedH264B) }} / {{ (Number(status.recordedWavSmp || 0) / 8000).toFixed(1) }}s</div>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="section-title" style="margin-bottom: 6px">
        <span>{{ tr('RTCP 状态与媒体导出', 'RTCP Status & Media Export') }}</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Download" :disabled="status.recordedH264B === 0" @click="onExportH264">{{ tr('导出 .h264', 'Export .h264') }}</el-button>
          <el-button size="small" :icon="Download" :disabled="status.recordedWavSmp === 0" @click="onExportWAV">{{ tr('导出 .wav', 'Export .wav') }}</el-button>
        </div>
      </div>
      <div class="mono" style="font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px">
        <span>{{ tr('最近 RTCP:', 'Last RTCP:') }} {{ status.lastRtcp || '—' }}</span>
        <span>CNAME: {{ status.lastCName || '—' }}</span>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 150px; display: flex; flex-direction: column">
      <div class="section-title">
        <span>{{ tr(`事件记录（${history.length}）`, `Event History (${history.length})`) }}</span>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('暂无事件记录', 'No events yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="84" class-name="mono" />
          <el-table-column prop="event" :label="tr('事件', 'Event')" width="110" class-name="mono" />
          <el-table-column prop="detail" :label="tr('详情', 'Detail')" min-width="200" class-name="mono" />
        </el-table>
      </div>
    </div>
  </div>
</template>
