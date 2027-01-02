<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('live')

const config = reactive({
  transport: 'l2',
  host: '127.0.0.1',
  udpPort: 10289,
  l2Adapter: '',
  l2Mac: '',
  filterAppId: 0x4000,
  filterDstMac: '',
  expectedConfRev: 0,
  samplesPerCycle: 80,
  frequencyHz: 50,
  logSampleEveryN: 10,
})

const status = reactive({ state: 'stopped', transport: 'l2', remoteAddr: '', lastError: '' })
const stats = reactive({
  rxFrames: 0, rxAsdus: 0, rxBytes: 0, decodeErrors: 0, skippedMismatch: 0, selfEchoSkipped: 0,
  smpCntGaps: 0, smpCntMissing: 0, smpCntDuplicates: 0, smpCntOutOfOrder: 0,
  confRevMismatch: 0, smpSynchLoss: 0, qualityAbnormal: 0, simulatedFrames: 0,
  lastSvId: '', lastDatSet: '', lastAppId: '', lastSmpCnt: 0, lastConfRev: 0,
  lastSmpSynch: 0, lastSmpSynchText: '', lastSimulated: false, lastPeer: '',
  lastAnomaly: '', lastUpdateTime: '',
})
const channels = ref([])
const waveforms = ref([[], [], [], [], [], [], [], []])

const filterAppIdHex = computed({
  get: () => (Number(config.filterAppId) < 0 ? '' : `0x${Number(config.filterAppId).toString(16).toUpperCase().padStart(4, '0')}`),
  set: (v) => {
    const s = String(v || '').trim().replace(/^0x/i, '')
    if (!s) {
      config.filterAppId = -1
      return
    }
    const n = parseInt(s, 16)
    if (!Number.isNaN(n) && n >= 0 && n <= 0xFFFF) config.filterAppId = n
  },
})

const statusLabel = computed(() => {
  if (status.state === 'connected') return `${tr('订阅中', 'Subscribed')} (${config.transport === 'l2' ? 'L2 0x88BA' : tr('UDP 仿真', 'UDP-Sim')})`
  if (status.state === 'disconnected') return tr('已断开', 'Disconnected')
  return tr('已停止', 'Stopped')
})

const curColors = ['#e05252', '#2ca02c', '#2f7ed8', '#8c8c8c']
const volColors = ['#f59e0b', '#10b981', '#6366f1', '#94a3b8']

function groupMaxAbs(indices) {
  let maxAbs = 1e-3
  for (const idx of indices) {
    const series = waveforms.value?.[idx] || []
    for (const v of series) {
      const a = Math.abs(Number(v) || 0)
      if (a > maxAbs) maxAbs = a
    }
  }
  return maxAbs
}

function svgPath(series, width, height, sharedMaxAbs) {
  if (!Array.isArray(series) || series.length < 2) return ''
  const maxAbs = sharedMaxAbs > 1e-3 ? sharedMaxAbs : 1e-3
  const pad = 8
  const mid = height / 2
  const scaleY = (height / 2 - pad) / maxAbs
  const stepX = width / (series.length - 1)
  return series.map((v, i) => `${i === 0 ? 'M' : 'L'}${(i * stepX).toFixed(1)},${(mid - (Number(v) || 0) * scaleY).toFixed(1)}`).join(' ')
}

function seriesPeak(idx) {
  const s = waveforms.value?.[idx] || []
  let m = 0
  for (const v of s) {
    const a = Math.abs(Number(v) || 0)
    if (a > m) m = a
  }
  return m.toFixed(1)
}

function buildConfigPayload() {
  return {
    ...config,
    udpPort: Number(config.udpPort),
    filterAppId: Number(config.filterAppId),
    expectedConfRev: Number(config.expectedConfRev || 0),
    samplesPerCycle: Number(config.samplesPerCycle),
    frequencyHz: Number(config.frequencyHz),
    logSampleEveryN: Number(config.logSampleEveryN),
  }
}
defineExpose({ buildConfigPayload })

function applyView(v) {
  if (!v) return
  if (v.status) Object.assign(status, v.status)
  if (v.stats) Object.assign(stats, v.stats)
  if (Array.isArray(v.channels)) channels.value = v.channels
  if (Array.isArray(v.waveforms)) waveforms.value = v.waveforms
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot')
  if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.view) applyView(s.view)
}

async function resetStats() {
  try {
    applyView(await invoke('reset_stats'))
    ElMessage.success(tr('统计与波形缓存已清零', 'Stats & waveform buffer cleared'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('sv:client_state', (v) => applyView(v)))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px; flex-wrap: wrap; gap: 6px">
      <div class="toolbar-group">
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 195px">
          <el-option value="l2" :label="tr('L2 (Npcap 0x88BA)', 'L2 (Npcap 0x88BA)')" />
          <el-option value="udp-sim" :label="tr('UDP 回环仿真 (非标准)', 'UDP Loopback Sim')" />
        </el-select>
        <template v-if="config.transport === 'udp-sim'">
          <el-input v-model="config.host" :disabled="running" size="small" style="width: 120px" :placeholder="tr('发布端 IP', 'Publisher IP')" />
          <el-input-number v-model="config.udpPort" :disabled="running" :min="1" :max="65535" size="small" style="width: 92px" controls-position="right" />
        </template>
        <L2AdapterBar v-if="config.transport === 'l2'" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" />
        <el-input v-model="filterAppIdHex" :disabled="running" size="small" class="mono" style="width: 112px" :placeholder="tr('APPID 过滤(空=全部)', 'APPID (blank=all)')" />
        <el-input-number v-model="config.logSampleEveryN" :disabled="running" :min="1" :max="1000" size="small" style="width: 84px" controls-position="right" :title="tr('日志每 N 帧记录 1 帧', 'Log 1 of every N frames')" />
        <el-button size="small" :icon="Refresh" @click="resetStats">{{ tr('清零统计', 'Reset') }}</el-button>
      </div>
      <span class="status-pill" :class="{ running: status.state === 'connected' }"><span class="dot"></span>{{ statusLabel }}</span>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('实时 8 通道测量与波形', 'Live 8-Ch Measurements & Waves')" name="live">
        <div class="stat-grid" style="margin-bottom: 8px">
          <div class="stat-card"><div class="stat-label">{{ tr('接收帧 / ASDU', 'RX Frames / ASDUs') }}</div><div class="stat-val ok">{{ stats.rxFrames }} / {{ stats.rxAsdus }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('svID / APPID / smpCnt', 'svID / APPID / smpCnt') }}</div><div class="stat-val mono" style="font-size: 12px">{{ stats.lastSvId || '-' }} · {{ stats.lastAppId || '-' }} · {{ stats.lastSmpCnt }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('丢点 (Gap/Miss) · 重复 · 乱序', 'Gap/Miss · Dup · OOO') }}</div><div class="stat-val" :class="(stats.smpCntGaps || stats.smpCntDuplicates || stats.smpCntOutOfOrder) ? 'warn' : ''">{{ stats.smpCntGaps }}/{{ stats.smpCntMissing }} · {{ stats.smpCntDuplicates }} · {{ stats.smpCntOutOfOrder }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('失步 · 品质异常 · confRev错', 'SyncLoss · BadQ · ConfRev') }}</div><div class="stat-val" :class="(stats.smpSynchLoss || stats.qualityAbnormal || stats.confRevMismatch) ? 'err' : 'ok'">{{ stats.smpSynchLoss }} · {{ stats.qualityAbnormal }} · {{ stats.confRevMismatch }}</div></div>
        </div>

        <el-table :data="channels" border stripe size="small" :empty-text="tr('等待接收 SV 采样值报文...', 'Waiting for SV sampled value frames...')">
          <el-table-column prop="name" :label="tr('通道', 'Ch')" width="58" class-name="mono" />
          <el-table-column :label="tr('有效值 RMS', 'RMS')" width="110" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.rms || 0).toFixed(3) }} {{ row.unit }}</template>
          </el-table-column>
          <el-table-column :label="tr('相角 (°)', 'Phase (°)')" width="90" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.phaseDeg || 0).toFixed(2) }}°</template>
          </el-table-column>
          <el-table-column :label="tr('瞬时值', 'Instant')" width="110" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.latest || 0).toFixed(3) }} {{ row.unit }}</template>
          </el-table-column>
          <el-table-column prop="raw" :label="tr('原始 int32', 'Raw int32')" width="105" align="right" class-name="mono" />
          <el-table-column :label="tr('品质 Quality', 'Quality')" min-width="210" class-name="mono">
            <template #default="{ row }">
              <el-tag size="small" :type="row.abnormal ? 'danger' : 'success'">{{ row.qualText }}</el-tag>
            </template>
          </el-table-column>
        </el-table>

        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title" style="font-size: 12px">
              <span>{{ tr('电流波形 (Ia/Ib/Ic/In)', 'Current Waveforms (Ia/Ib/Ic/In)') }}</span>
              <span class="muted mono" style="font-size: 11px">pk Ia={{ seriesPeak(0) }}A</span>
            </div>
            <svg viewBox="0 0 360 110" style="width: 100%; height: 110px; background: rgba(0,0,0,0.03); border-radius: 4px">
              <line x1="0" y1="55" x2="360" y2="55" stroke="#cbd5e1" stroke-dasharray="4 3" />
              <path v-for="idx in [0,1,2,3]" :key="idx" :d="svgPath(waveforms[idx], 360, 110, groupMaxAbs([0,1,2,3]))" fill="none" :stroke="curColors[idx]" stroke-width="1.6" />
            </svg>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title" style="font-size: 12px">
              <span>{{ tr('电压波形 (Va/Vb/Vc/Vn)', 'Voltage Waveforms (Va/Vb/Vc/Vn)') }}</span>
              <span class="muted mono" style="font-size: 11px">pk Va={{ seriesPeak(4) }}V</span>
            </div>
            <svg viewBox="0 0 360 110" style="width: 100%; height: 110px; background: rgba(0,0,0,0.03); border-radius: 4px">
              <line x1="0" y1="55" x2="360" y2="55" stroke="#cbd5e1" stroke-dasharray="4 3" />
              <path v-for="idx in [4,5,6,7]" :key="idx" :d="svgPath(waveforms[idx], 360, 110, groupMaxAbs([4,5,6,7]))" fill="none" :stroke="volColors[idx-4]" stroke-width="1.6" />
            </svg>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('异常与诊断', 'Anomalies & Diagnostics')" name="diag">
        <div class="section-card">
          <el-descriptions :column="2" border size="small">
            <el-descriptions-item :label="tr('最近对端', 'Last Peer')">{{ stats.lastPeer || '-' }}</el-descriptions-item>
            <el-descriptions-item :label="tr('更新时间', 'Updated At')">{{ stats.lastUpdateTime || '-' }}</el-descriptions-item>
            <el-descriptions-item :label="tr('同步状态 (smpSynch)', 'Sync State (smpSynch)')">{{ stats.lastSmpSynchText || '-' }}</el-descriptions-item>
            <el-descriptions-item :label="tr('仿真标志帧 (S=1)', 'Simulated Frames (S=1)')">{{ stats.simulatedFrames }}</el-descriptions-item>
            <el-descriptions-item :label="tr('配置版本 (confRev)', 'Config Revision')">{{ stats.lastConfRev }} ({{ tr('失配', 'mismatch') }}: {{ stats.confRevMismatch }})</el-descriptions-item>
            <el-descriptions-item :label="tr('解码错误 / 过滤跳过', 'Decode Errors / Skipped')">{{ stats.decodeErrors }} / {{ stats.skippedMismatch }} ({{ tr('自回环', 'echo') }}: {{ stats.selfEchoSkipped }})</el-descriptions-item>
            <el-descriptions-item :label="tr('最近异常', 'Last Anomaly')" :span="2"><span class="mono" style="color: var(--err)">{{ stats.lastAnomaly || tr('无', 'None') }}</span></el-descriptions-item>
          </el-descriptions>
          <el-form size="small" :inline="true" label-width="135px" style="margin-top: 10px">
            <el-form-item :label="tr('期望 confRev (0=自动)', 'Expected confRev (0=auto)')">
              <el-input-number v-model="config.expectedConfRev" :disabled="running" :min="0" style="width: 110px" />
            </el-form-item>
            <el-form-item :label="tr('过滤目的 MAC', 'Filter Dst MAC')">
              <el-input v-model="config.filterDstMac" :disabled="running" class="mono" style="width: 160px" placeholder="01:0C:CD:04:00:01" />
            </el-form-item>
            <el-form-item :label="tr('工频 (Hz)', 'Grid Freq (Hz)')">
              <el-select v-model="config.frequencyHz" :disabled="running" style="width: 95px">
                <el-option :value="50" label="50 Hz" />
                <el-option :value="60" label="60 Hz" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('点/周波 (RMS窗口)', 'Samples/Cycle (RMS)')">
              <el-select v-model="config.samplesPerCycle" :disabled="running" style="width: 95px">
                <el-option :value="80" label="80" />
                <el-option :value="256" label="256" />
              </el-select>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
