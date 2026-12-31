<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Bell } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 1935,
  transport: 'tcp',
  insecureSkipVerify: true,
  mode: 'play',
  app: 'live',
  streamKey: 'test',
  chunkSize: 4096,
  bufferLengthMs: 1000,
  maskStreamKey: true,
  synthWidth: 160,
  synthHeight: 128,
  synthFps: 10,
  synthGop: 10,
  synthAudioMode: 'none',
  connectTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  authPaused: false,
  peer: '',
  streamId: 0,
  chunkIn: 128,
  chunkOut: 128,
  videoPackets: 0,
  audioPackets: 0,
  keyframes: 0,
  lastGop: 0,
  fps: 0,
  bitrateKbps: 0,
  width: 0,
  height: 0,
  videoCodec: '',
  audioCodec: '',
  lastTimestamp: 0,
  avDriftMs: 0,
  rttMs: 0,
  lastStatusCode: '',
  lastStatusDesc: '',
  metaSummary: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  bytesMedia: 0,
  reconnectCount: 0,
})

const history = ref([])
const wantAudio = ref(true)
const wantVideo = ref(true)

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'tls', label: 'TLS' },
])

const modeOptions = computed(() => [
  { value: 'play', label: tr('拉流 (play)', 'Play (Subscriber)') },
  { value: 'publish', label: tr('推流 (publish 合成流)', 'Publish (Synth Stream)') },
])

const audioModeOptions = computed(() => [
  { value: 'none', label: tr('关闭音轨 (纯 H.264)', 'None (Pure H.264)') },
  { value: 'aac_silence', label: tr('AAC-LC 44.1kHz 静音帧', 'AAC-LC 44.1kHz Silence') },
])

const resolutionOptions = computed(() => [
  { value: '128x128', label: '128×128' },
  { value: '160x128', label: '160×128' },
  { value: '320x240', label: '320×240' },
  { value: '320x256', label: '320×256' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return status.authPaused ? tr('业务拒绝(已暂停重连)', 'Rejected (Paused)') : tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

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
    port: Number(config.port) || (config.transport === 'tls' ? 1936 : 1935),
    chunkSize: Number(config.chunkSize) || 4096,
    bufferLengthMs: Number(config.bufferLengthMs) || 1000,
    synthWidth: Number(config.synthWidth) || 160,
    synthHeight: Number(config.synthHeight) || 128,
    synthFps: Number(config.synthFps) || 10,
    synthGop: Number(config.synthGop) || 10,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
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

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发立即重连', 'Immediate reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetStats() {
  try {
    applySnap(await invoke('reset_stats'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendPing() {
  try {
    applySnap(await invoke('send_ping'), false)
    ElMessage.success(tr('已发送 PingRequest', 'Sent PingRequest'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendBuffer() {
  try {
    applySnap(await invoke('send_buffer_length', { bufferMs: Number(config.bufferLengthMs) || 1000 }), false)
    ElMessage.success(tr('已发送 SetBufferLength', 'Sent SetBufferLength'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onToggleAV() {
  try {
    applySnap(await invoke('set_receive_av', { audio: wantAudio.value, video: wantVideo.value }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('rtmp:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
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
          <span v-if="status.connected" class="muted mono" style="font-size: 11px">
            {{ config.mode.toUpperCase() }} · streamID={{ status.streamId }} · Chunk={{ status.chunkIn }}/{{ status.chunkOut }} · RTT={{ status.rttMs }}ms
          </span>
          <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }} RECONN={{ status.reconnectCount }}</span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="Bell" :disabled="!status.connected" @click="onSendPing">Ping</el-button>
          <el-button size="small" :disabled="!running" @click="onResetStats">{{ tr('统计清零', 'Reset Stats') }}</el-button>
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
        <el-form-item :label="tr('模式', 'Mode')">
          <el-select v-model="config.mode" :disabled="running" style="width: 175px">
            <el-option v-for="o in modeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item label="App"><el-input v-model="config.app" :disabled="running" class="mono" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('流名/密钥', 'Stream Key')"><el-input v-model="config.streamKey" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item label="Chunk (B)"><el-input-number v-model="config.chunkSize" :min="128" :max="65536" :step="128" :disabled="running" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('缓冲(ms)', 'Buffer(ms)')"><el-input-number v-model="config.bufferLengthMs" :min="100" :max="10000" :step="200" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('脱敏日志', 'Mask Key')"><el-checkbox v-model="config.maskStreamKey" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 102px" /></el-form-item>
      </el-form>

      <el-form v-if="config.mode === 'publish'" inline label-width="96px" style="margin-top: 4px">
        <el-form-item :label="tr('合成分辨率', 'Synth Res')">
          <el-select v-model="selectedRes" :disabled="running" style="width: 112px">
            <el-option v-for="r in resolutionOptions" :key="r.value" :value="r.value" :label="r.label" />
          </el-select>
        </el-form-item>
        <el-form-item label="FPS"><el-input-number v-model="config.synthFps" :min="1" :max="30" :disabled="running" style="width: 88px" /></el-form-item>
        <el-form-item label="GOP"><el-input-number v-model="config.synthGop" :min="1" :max="60" :disabled="running" style="width: 88px" /></el-form-item>
        <el-form-item :label="tr('音轨', 'Audio')">
          <el-select v-model="config.synthAudioMode" :disabled="running" style="width: 205px">
            <el-option v-for="a in audioModeOptions" :key="a.value" :value="a.value" :label="a.label" />
          </el-select>
        </el-form-item>
      </el-form>
    </div>

    <div class="stat-grid">
      <div class="stat-card">
        <div class="stat-label">{{ tr('视频包', 'Video Pkts') }}</div>
        <div class="stat-val ok">{{ status.videoPackets }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('音频包', 'Audio Pkts') }}</div>
        <div class="stat-val">{{ status.audioPackets }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('关键帧 (IDR)', 'Keyframes') }}</div>
        <div class="stat-val ok">{{ status.keyframes }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('最近 GOP', 'Last GOP') }}</div>
        <div class="stat-val">{{ status.lastGop }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('实时帧率', 'FPS') }}</div>
        <div class="stat-val">{{ Number(status.fps || 0).toFixed(1) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('码率 (kbps)', 'Bitrate') }}</div>
        <div class="stat-val">{{ Number(status.bitrateKbps || 0).toFixed(1) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('媒体总流量', 'Media Bytes') }}</div>
        <div class="stat-val mono" style="font-size: 13px">{{ fmtBytes(status.bytesMedia) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('时间戳 / 偏移', 'TS / Drift') }}</div>
        <div class="stat-val mono" style="font-size: 13px">{{ status.lastTimestamp }}ms / {{ status.avDriftMs }}ms</div>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="section-title" style="margin-bottom: 6px">
        <span>{{ tr('媒体信息与在线控制', 'Media Info & Live Controls') }}</span>
        <div class="toolbar-group" v-if="config.mode === 'play'">
          <el-checkbox v-model="wantVideo" :disabled="!status.connected" @change="onToggleAV">{{ tr('接收视频', 'Video') }}</el-checkbox>
          <el-checkbox v-model="wantAudio" :disabled="!status.connected" @change="onToggleAV">{{ tr('接收音频', 'Audio') }}</el-checkbox>
          <el-button size="small" :disabled="!status.connected" @click="onSendBuffer">{{ tr('更新缓冲', 'Set Buffer') }}</el-button>
        </div>
      </div>
      <div class="mono" style="font-size: 12px; display: flex; flex-wrap: wrap; gap: 16px">
        <span>{{ tr('分辨率:', 'Res:') }} {{ status.width && status.height ? `${status.width}×${status.height}` : '—' }}</span>
        <span>{{ tr('视频编码:', 'Video:') }} {{ status.videoCodec || '—' }}</span>
        <span>{{ tr('音频编码:', 'Audio:') }} {{ status.audioCodec || '—' }}</span>
        <span>{{ tr('最近状态:', 'Status:') }} {{ status.lastStatusCode || '—' }}</span>
        <span v-if="status.metaSummary" class="muted">{{ status.metaSummary }}</span>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 160px; display: flex; flex-direction: column">
      <div class="section-title">
        <span>{{ tr(`事件与状态记录（${history.length}）`, `Event & onStatus History (${history.length})`) }}</span>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('暂无状态事件', 'No events yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="84" class-name="mono" />
          <el-table-column prop="event" :label="tr('事件', 'Event')" width="120" class-name="mono" />
          <el-table-column prop="detail" :label="tr('详情', 'Detail')" min-width="200" class-name="mono" />
        </el-table>
      </div>
    </div>
  </div>
</template>
