<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, VideoPlay, VideoPause, Promotion, FolderOpened } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 10780,
  transport: 'tcp',
  sim: '013900123456',
  channel: 1,
  videoPt: 98,
  audioPt: 6,
  audioToneHz: 440,
  h264FilePath: '',
  synthWidth: 128,
  synthHeight: 96,
  synthFps: 10,
  synthGop: 10,
  maxBodyLen: 950,
  autoPush: false,
  pushVideo: true,
  pushAudio: true,
  pushTransparent: false,
  transparentHex: '01 02 03 04',
  logMediaEveryN: 1,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  requestTimeoutMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  pushing: false,
  peer: '',
  transport: 'tcp',
  lastError: '',
  h264Source: 'synth',
  seq: 0,
  txPackets: 0,
  rxPackets: 0,
  txBytes: 0,
  rxBytes: 0,
  videoFrames: 0,
  iFrames: 0,
  pFrames: 0,
  audioFrames: 0,
  transparentFrames: 0,
  subpkgSent: 0,
  reconnectCount: 0,
  totalErrors: 0,
  lastRxSummary: '',
})

const transparentInput = ref('01 02 03 04')
const rawHexInput = ref('30 31 63 64 81 80 00 01 01 39 00 12 34 56 01 40 00 04 11 22 33 44')

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
])

const videoPtOptions = computed(() => [
  { value: 98, label: 'H.264 (PT=98)' },
  { value: 99, label: 'H.265 (PT=99)' },
])

const audioPtOptions = computed(() => [
  { value: 6, label: 'G.711A / PCMA (PT=6)' },
  { value: 7, label: 'G.711U / PCMU (PT=7)' },
  { value: 19, label: 'AAC (PT=19)' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 10780,
    channel: Number(config.channel) || 1,
    videoPt: Number(config.videoPt) || 98,
    audioPt: Number(config.audioPt) || 6,
    audioToneHz: Number(config.audioToneHz) || 440,
    synthWidth: Number(config.synthWidth) || 128,
    synthHeight: Number(config.synthHeight) || 96,
    synthFps: Number(config.synthFps) || 10,
    synthGop: Number(config.synthGop) || 10,
    maxBodyLen: Number(config.maxBodyLen) || 950,
    logMediaEveryN: Number(config.logMediaEveryN) || 1,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(snap, includeConfig = false) {
  if (!snap) return
  if (snap.status) Object.assign(status, snap.status)
  if (includeConfig && snap.config) {
    Object.assign(config, snap.config)
    transparentInput.value = snap.config.transparentHex || '01 02 03 04'
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applySnap(await invoke('get_snapshot'), includeConfig)
  } catch {}
}

async function pickH264() {
  try {
    const chosen = await pickOpenFile(tr('选择 H.264 Annex-B 码流文件', 'Select H.264 Annex-B File'), '*.h264')
    if (chosen) config.h264FilePath = chosen
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发立即重连', 'Immediate reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onStartPush() {
  try {
    applySnap(await invoke('start_push'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onStopPush() {
  try {
    applySnap(await invoke('stop_push'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPushVideo() {
  try {
    const res = await invoke('push_video')
    applySnap(res, false)
    ElMessage.success(tr(`已推视频帧 (${res?.sentPackets ?? 0} 包)`, `Video frame sent (${res?.sentPackets ?? 0} pkt)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPushAudio() {
  try {
    const res = await invoke('push_audio')
    applySnap(res, false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPushTransparent() {
  try {
    const res = await invoke('push_transparent', { data: transparentInput.value })
    applySnap(res, false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRawHex() {
  try {
    const res = await invoke('send_raw_hex', { hex: rawHexInput.value })
    applySnap(res, false)
    ElMessage.success(tr(`已发送 ${res?.sentBytes ?? 0} B`, `Sent ${res?.sentBytes ?? 0} B`))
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

const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('jtt1078:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr('车载终端连接与通道参数', 'Terminal Connection & Channel Parameters') }}</span>
        <div style="display: flex; align-items: center; gap: 8px">
          <span class="status-pill" :class="status.state === 'connected' ? 'ok' : status.state === 'reconnecting' ? 'warn' : ''">
            {{ statusLabel }}
          </span>
          <el-button v-if="config.transport === 'tcp'" size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">
            {{ tr('重连', 'Reconnect') }}
          </el-button>
        </div>
      </div>

      <el-form inline label-width="116px">
        <el-form-item :label="tr('服务端地址', 'Server Host')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 140px" />
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 104px" />
        </el-form-item>
        <el-form-item :label="tr('传输协议', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 88px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('SIM 卡号', 'SIM')">
          <el-input v-model="config.sim" :disabled="running" class="mono" style="width: 132px" maxlength="12" />
        </el-form-item>
        <el-form-item :label="tr('逻辑通道号', 'Channel')">
          <el-input-number v-model="config.channel" :min="1" :max="37" :disabled="running" style="width: 88px" />
        </el-form-item>
        <el-form-item :label="tr('视频 PT', 'Video PT')">
          <el-select v-model="config.videoPt" :disabled="running" style="width: 140px">
            <el-option v-for="o in videoPtOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('音频 PT', 'Audio PT')">
          <el-select v-model="config.audioPt" :disabled="running" style="width: 184px">
            <el-option v-for="o in audioPtOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('单包上限(B)', 'Max Body (B)')">
          <el-input-number v-model="config.maxBodyLen" :min="64" :max="950" :disabled="running" style="width: 100px" />
        </el-form-item>
        <el-form-item v-if="config.transport === 'tcp'">
          <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        </el-form-item>
        <el-form-item v-if="config.transport === 'tcp'" :label="tr('重连间隔(ms)', 'Interval (ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 112px" />
        </el-form-item>
        <el-form-item :label="tr('日志采样(每N包)', 'Log Every N')">
          <el-input-number v-model="config.logMediaEveryN" :min="1" :max="1000" :disabled="running" style="width: 96px" />
        </el-form-item>
      </el-form>

      <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
        <span class="muted" style="font-size: 12px">{{ tr('可选 H.264 文件 (留空用合成流)：', 'Optional .h264 (blank = synth):') }}</span>
        <el-input v-model="config.h264FilePath" :disabled="running" class="mono" style="flex: 1; min-width: 220px" size="small" />
        <el-button size="small" :icon="FolderOpened" :disabled="running" @click="pickH264">{{ tr('浏览', 'Browse') }}</el-button>
      </div>
      <div v-if="status.lastError" class="err" style="font-size: 12px; margin-top: 6px">{{ status.lastError }}</div>
    </div>

    <div class="stat-grid">
      <div class="stat-card"><div class="stat-label">{{ tr('发送包 / 字节', 'TX Pkts / Bytes') }}</div><div class="stat-val ok">{{ status.txPackets }} <span class="muted" style="font-size: 11px">/ {{ fmtBytes(status.txBytes) }}</span></div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('接收包 / 字节', 'RX Pkts / Bytes') }}</div><div class="stat-val">{{ status.rxPackets }} <span class="muted" style="font-size: 11px">/ {{ fmtBytes(status.rxBytes) }}</span></div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('视频帧 (I / P)', 'Video (I / P)') }}</div><div class="stat-val">{{ status.videoFrames }} <span class="muted" style="font-size: 11px">({{ status.iFrames }}/{{ status.pFrames }})</span></div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('音频 / 透传帧', 'Audio / Transp') }}</div><div class="stat-val">{{ status.audioFrames }} / {{ status.transparentFrames }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('分包发送数', 'Subpkg Sent') }}</div><div class="stat-val">{{ status.subpkgSent }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('当前序号 / 视频源', 'Seq / Source') }}</div><div class="stat-val mono" style="font-size: 13px">{{ status.seq }} / {{ status.h264Source }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('重连次数', 'Reconnects') }}</div><div class="stat-val">{{ status.reconnectCount }}</div></div>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr('音视频与透传推流控制', 'Media & Transparent Push Controls') }}</span>
        <div style="display: flex; gap: 8px">
          <el-button size="small" :icon="Refresh" @click="onResetStats">{{ tr('清零统计', 'Reset Stats') }}</el-button>
          <el-button v-if="!status.pushing" size="small" type="primary" :icon="VideoPlay" :disabled="!running || !status.connected" @click="onStartPush">{{ tr('开始周期推流', 'Start Push') }}</el-button>
          <el-button v-else size="small" type="warning" :icon="VideoPause" @click="onStopPush">{{ tr('停止周期推流', 'Stop Push') }}</el-button>
        </div>
      </div>

      <div style="display: flex; gap: 12px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
        <el-checkbox v-model="config.pushVideo" :disabled="running">{{ tr('周期视频 (H.264)', 'Periodic Video') }}</el-checkbox>
        <el-checkbox v-model="config.pushAudio" :disabled="running">{{ tr('周期音频 (G.711)', 'Periodic Audio') }}</el-checkbox>
        <el-checkbox v-model="config.pushTransparent" :disabled="running">{{ tr('周期透传', 'Periodic Transp') }}</el-checkbox>
        <el-checkbox v-model="config.autoPush" :disabled="running">{{ tr('连接后自动推流', 'Auto Push on Connect') }}</el-checkbox>
        <el-button size="small" :disabled="!running || !status.connected" @click="onPushVideo">{{ tr('单帧推送视频', 'Push 1 Video Frame') }}</el-button>
        <el-button size="small" :disabled="!running || !status.connected" @click="onPushAudio">{{ tr('单帧推送音频', 'Push 1 Audio Frame') }}</el-button>
      </div>

      <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 8px">
        <span class="muted" style="font-size: 12px; min-width: 78px">{{ tr('透传数据：', 'Transparent:') }}</span>
        <el-input v-model="transparentInput" class="mono" style="flex: 1" :placeholder="tr('HEX 字节（如 01 02 03）或文本', 'HEX bytes (e.g. 01 02 03) or text')" />
        <el-button :icon="Promotion" :disabled="!running || !status.connected" @click="onPushTransparent">{{ tr('发送透传包', 'Send Transparent') }}</el-button>
      </div>

      <div style="display: flex; gap: 8px; align-items: center">
        <span class="muted" style="font-size: 12px; min-width: 78px">{{ tr('原始 HEX：', 'Raw HEX:') }}</span>
        <el-input v-model="rawHexInput" class="mono" style="flex: 1" :placeholder="tr('任意原始十六进制报文', 'Arbitrary raw hex packet')" />
        <el-button :icon="Promotion" :disabled="!running || !status.connected" @click="onSendRawHex">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
      </div>

      <div v-if="status.lastRxSummary" class="muted mono" style="font-size: 11px; margin-top: 8px">
        {{ tr('最近回传：', 'Last RX: ') }}{{ status.lastRxSummary }}
      </div>
    </div>
  </div>
</template>
