<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Delete, VideoPlay } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('streams')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const streams = ref([])

const pushSim = ref('013900123456')
const pushChannel = ref(1)
const pushTransparentHex = ref('01 02 03 04')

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
  streams: 0,
  iFrames: 0,
  pFrames: 0,
  bFrames: 0,
  audioFrames: 0,
  transparentFrames: 0,
  subpkgReassembled: 0,
  incompleteDropped: 0,
  seqGaps: 0,
  noisePkts: 0,
  relayedPkts: 0,
  recordedH264B: 0,
  recordedWavSmp: 0,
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
  port: 10780,
  transport: 'both',
  maxBodyLen: 950,
  streamTimeoutSec: 30,
  enableRelay: true,
  relayEcho: false,
  logMediaEveryN: 1,
  synthWidth: 128,
  synthHeight: 96,
  synthFps: 10,
  synthGop: 10,
  audioPt: 6,
  audioToneHz: 440,
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [
  { value: 'both', label: 'TCP + UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
])

const audioPtOptions = computed(() => [
  { value: 6, label: 'G.711A / PCMA (PT=6)' },
  { value: 7, label: 'G.711U / PCMU (PT=7)' },
])

const opOptions = computed(() => [
  { value: 'VIDEO_I', label: tr('视频I帧 (VIDEO_I)', 'Video I-Frame (VIDEO_I)') },
  { value: 'VIDEO_P', label: tr('视频P帧 (VIDEO_P)', 'Video P-Frame (VIDEO_P)') },
  { value: 'VIDEO_B', label: tr('视频B帧 (VIDEO_B)', 'Video B-Frame (VIDEO_B)') },
  { value: 'AUDIO', label: tr('音频帧 (AUDIO)', 'Audio Frame (AUDIO)') },
  { value: 'TRANSPARENT', label: tr('透传数据 (TRANSPARENT)', 'Transparent (TRANSPARENT)') },
  { value: '98', label: 'H.264 (PT=98)' },
  { value: '99', label: 'H.265 (PT=99)' },
  { value: '6', label: 'G.711A (PT=6)' },
  { value: '7', label: 'G.711U (PT=7)' },
])

const errorCodeOptions = computed(() => [
  { value: 'ERR_BAD_HDR', label: tr('ERR_BAD_HDR 非法包头', 'ERR_BAD_HDR Invalid Header') },
  { value: 'ERR_TOO_LARGE', label: tr('ERR_TOO_LARGE 超出 950B', 'ERR_TOO_LARGE Exceeds 950B') },
  { value: 'ERR_NO_KEY', label: tr('ERR_NO_KEY 缺少关键帧', 'ERR_NO_KEY Missing Keyframe') },
])

const extraStats = computed(() => [
  { label: tr('活跃流', 'Streams'), value: stats.streams ?? 0, tone: 'ok' },
  { label: tr('I / P / B 帧', 'I / P / B'), value: `${stats.iFrames ?? 0} / ${stats.pFrames ?? 0} / ${stats.bFrames ?? 0}` },
  { label: tr('音频 / 透传', 'Audio / Transp'), value: `${stats.audioFrames ?? 0} / ${stats.transparentFrames ?? 0}` },
  { label: tr('分包重组', 'Reassembled'), value: stats.subpkgReassembled ?? 0, tone: 'ok' },
  { label: tr('序号跳变', 'Seq Gaps'), value: stats.seqGaps ?? 0, tone: stats.seqGaps > 0 ? 'warn' : '' },
  { label: tr('噪声 / 转发', 'Noise / Relay'), value: `${stats.noisePkts ?? 0} / ${stats.relayedPkts ?? 0}` },
])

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
    port: Number(config.port) || 10780,
    transport: config.transport || 'both',
    maxBodyLen: Number(config.maxBodyLen) || 950,
    streamTimeoutSec: Number(config.streamTimeoutSec) || 30,
    enableRelay: Boolean(config.enableRelay),
    relayEcho: Boolean(config.relayEcho),
    logMediaEveryN: Number(config.logMediaEveryN) || 1,
    synthWidth: Number(config.synthWidth) || 128,
    synthHeight: Number(config.synthHeight) || 96,
    synthFps: Number(config.synthFps) || 10,
    synthGop: Number(config.synthGop) || 10,
    audioPt: Number(config.audioPt) || 6,
    audioToneHz: Number(config.audioToneHz) || 440,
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
  if (Array.isArray(snap.streams)) streams.value = snap.streams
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
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    applySnap(res, false)
    ElMessage.success(tr('配置已保存', 'Config saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGov() {
  try {
    const res = await invoke('save_governance', buildGovPayload())
    applySnap(res, false)
    ElMessage.success(tr('治理与故障注入策略已生效', 'Governance & fault rules applied'))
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
    const chosen = await pickOpenFile(tr('选择 JT/T 1078 配置文件', 'Select JT/T 1078 Config File'), '*.json')
    if (!chosen) return
    applySnap(await invoke('load_config_file', { path: chosen }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const chosen = await pickSaveFile('jtt1078-server.json', '*.json')
    if (!chosen) return
    const res = await invoke('save_config_file', { path: chosen, config: buildConfigPayload() })
    applySnap(res, false)
    ElMessage.success(tr('配置已另存', 'Config saved as'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applySnap(await invoke('reset_config_path'), true)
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

async function clearStreams() {
  try {
    applySnap(await invoke('clear_streams'), false)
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

async function pushSynth(kind) {
  try {
    const res = await invoke('push_synth', {
      kind,
      sim: pushSim.value,
      channel: Number(pushChannel.value) || 1,
      transparentHex: pushTransparentHex.value,
    })
    applySnap(res, false)
    ElMessage.success(tr(`已推送 ${res?.sentPackets ?? 0} 包`, `Pushed ${res?.sentPackets ?? 0} packet(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function exportH264() {
  try {
    const path = await pickSaveFile('jtt1078-capture.h264', '*.h264')
    if (!path) return
    const res = await invoke('export_h264', { path })
    ElMessage.success(tr(`已导出 H.264 (${res?.bytes ?? 0} B)`, `Exported H.264 (${res?.bytes ?? 0} B)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function exportWav() {
  try {
    const path = await pickSaveFile('jtt1078-audio.wav', '*.wav')
    if (!path) return
    const res = await invoke('export_wav', { path })
    ElMessage.success(tr(`已导出 WAV (${res?.bytes ?? 0} B)`, `Exported WAV (${res?.bytes ?? 0} B)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('jtt1078:data', (p) => applySnap(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('活跃音视频流', 'Active Streams')" name="streams">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃流', 'Streams') }}</div><div class="stat-val ok">{{ stats.streams }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('视频 I / P / B', 'Video I / P / B') }}</div><div class="stat-val">{{ stats.iFrames }} / {{ stats.pFrames }} / {{ stats.bFrames }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('音频 / 透传', 'Audio / Transp') }}</div><div class="stat-val">{{ stats.audioFrames }} / {{ stats.transparentFrames }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('分包重组 / 丢残帧', 'Reasm / Dropped') }}</div><div class="stat-val ok">{{ stats.subpkgReassembled }} <span class="muted" style="font-size: 11px">/ {{ stats.incompleteDropped }}</span></div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('序号跳变 / 噪声', 'Gaps / Noise') }}</div><div class="stat-val" :class="stats.seqGaps || stats.noisePkts ? 'warn' : ''">{{ stats.seqGaps }} / {{ stats.noisePkts }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('录制缓存 (H264 / WAV)', 'Record Buffer') }}</div><div class="stat-val mono" style="font-size: 12px">{{ fmtBytes(stats.recordedH264B) }} / {{ (Number(stats.recordedWavSmp || 0) / 8000).toFixed(1) }}s</div></div>
      </div>

      <div class="section-card" style="margin-bottom: 8px; padding: 8px 12px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
        <span class="muted" style="font-size: 12px">{{ tr('服务端合成下发：', 'Server Push:') }}</span>
        <el-input v-model="pushSim" class="mono" style="width: 132px" size="small" placeholder="SIM" />
        <el-input-number v-model="pushChannel" :min="1" :max="37" size="small" style="width: 82px" />
        <el-button size="small" type="primary" :icon="VideoPlay" :disabled="!running" @click="pushSynth('video')">{{ tr('推 H.264', 'Push Video') }}</el-button>
        <el-button size="small" :disabled="!running" @click="pushSynth('audio')">{{ tr('推 G.711', 'Push Audio') }}</el-button>
        <el-input v-model="pushTransparentHex" class="mono" size="small" style="width: 140px" :placeholder="tr('透传 HEX', 'Transp HEX')" />
        <el-button size="small" :disabled="!running" @click="pushSynth('transparent')">{{ tr('推透传', 'Push Transp') }}</el-button>
        <div style="flex: 1" />
        <el-button size="small" :icon="Download" :disabled="!stats.recordedH264B" @click="exportH264">{{ tr('导出 .h264', 'Export .h264') }}</el-button>
        <el-button size="small" :icon="Download" :disabled="!stats.recordedWavSmp" @click="exportWav">{{ tr('导出 .wav', 'Export .wav') }}</el-button>
        <el-button size="small" :icon="Delete" @click="clearStreams">{{ tr('清空流表', 'Clear') }}</el-button>
      </div>

      <div class="table-scroll" style="flex: 1">
        <el-table :data="streams" height="100%" border stripe size="small" :empty-text="tr('等待终端推流 (0x30316364)...', 'Waiting for terminal stream (0x30316364)...')">
          <el-table-column prop="sim" :label="tr('SIM 卡号', 'SIM')" width="124" class-name="mono" />
          <el-table-column prop="channel" :label="tr('通道', 'CH')" width="54" align="center" class-name="mono" />
          <el-table-column prop="transport" :label="tr('传输', 'Proto')" width="62" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('远端地址', 'Remote')" min-width="140" class-name="mono" />
          <el-table-column prop="videoPtName" :label="tr('视频编码', 'Video PT')" width="88" class-name="mono" />
          <el-table-column prop="audioPtName" :label="tr('音频编码', 'Audio PT')" width="104" class-name="mono" />
          <el-table-column :label="tr('I/P/B/A/T 帧数', 'I/P/B/A/T')" width="136" class-name="mono">
            <template #default="{ row }">{{ row.iFrames }}/{{ row.pFrames }}/{{ row.bFrames }}/{{ row.audioFrames }}/{{ row.transparentFrames }}</template>
          </el-table-column>
          <el-table-column prop="subpkgReassembled" :label="tr('重组', 'Reasm')" width="64" align="right" class-name="mono" />
          <el-table-column :label="tr('帧率(fps)', 'FPS')" width="80" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.fps || 0).toFixed(1) }}</template>
          </el-table-column>
          <el-table-column :label="tr('码率(kbps)', 'Bitrate')" width="92" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.bitrateKbps || 0).toFixed(1) }}</template>
          </el-table-column>
          <el-table-column :label="tr('丢包%', 'Loss%')" width="70" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.lossPct || 0).toFixed(1) }}</template>
          </el-table-column>
          <el-table-column prop="lastSeq" :label="tr('末序号', 'Seq')" width="72" align="right" class-name="mono" />
          <el-table-column prop="lastSeen" :label="tr('最后活跃', 'Last Seen')" width="86" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conn">
      <ServerConnStatsPane
        :mode="effectiveGovMode"
        :transport="effectiveGovTransport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('SIM / 逻辑通道', 'SIM / Channel')"
        :extra-stats="extraStats"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGov"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (jtt1078-server.json)', 'Default: protocolSim/jtt1078-server.json beside app binary') }}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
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
        <div class="section-title">{{ tr('监听与转发参数', 'Listen & Relay Parameters') }}</div>
        <el-form inline label-width="140px">
          <el-form-item :label="tr('监听地址', 'Listen Host')">
            <el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" />
          </el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 120px">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')">
            <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" />
          </el-form-item>
          <el-form-item :label="tr('单包载荷上限(B)', 'Max Body (B)')">
            <el-input-number v-model="config.maxBodyLen" :min="64" :max="950" style="width: 115px" />
          </el-form-item>
          <el-form-item :label="tr('媒体日志采样(每N包)', 'Log Every N Pkts')">
            <el-input-number v-model="config.logMediaEveryN" :min="1" :max="1000" style="width: 115px" />
          </el-form-item>
          <el-form-item :label="tr('启用订阅转发', 'Enable Relay')">
            <el-switch v-model="config.enableRelay" />
          </el-form-item>
          <el-form-item :label="tr('回显给推流端', 'Echo to Sender')">
            <el-switch v-model="config.relayEcho" />
          </el-form-item>
        </el-form>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('服务端合成测试流参数', 'Server Synthetic Stream Params') }}</div>
        <el-form inline label-width="136px">
          <el-form-item :label="tr('宽度 (px)', 'Width (px)')">
            <el-input-number v-model="config.synthWidth" :min="64" :max="320" :step="16" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('高度 (px)', 'Height (px)')">
            <el-input-number v-model="config.synthHeight" :min="64" :max="240" :step="16" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('帧率 (fps)', 'FPS')">
            <el-input-number v-model="config.synthFps" :min="1" :max="30" style="width: 96px" />
          </el-form-item>
          <el-form-item :label="tr('GOP 间隔', 'GOP')">
            <el-input-number v-model="config.synthGop" :min="1" :max="60" style="width: 96px" />
          </el-form-item>
          <el-form-item :label="tr('音频编码 (PT)', 'Audio Codec')">
            <el-select v-model="config.audioPt" style="width: 190px">
              <el-option v-for="o in audioPtOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('正弦音频率(Hz)', 'Tone Freq (Hz)')">
            <el-input-number v-model="config.audioToneHz" :min="100" :max="3400" :step="20" style="width: 110px" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        :mode="effectiveGovMode"
        :transport="effectiveGovTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('SIM_CH 或空=全部', 'SIM_CH or *=all')"
        :show-sim="false"
        @save-governance="saveGov"
      />
    </el-tab-pane>
  </el-tabs>
</template>
