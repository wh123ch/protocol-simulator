<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Delete, VideoPlay, VideoPause } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('live')

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP (4712)' },
  { value: 'udp', label: 'UDP (4713)' },
])

const config = reactive({
  transport: 'tcp',
  host: '127.0.0.1',
  port: 4712,
  idCode: 1,
  timeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  autoRequestCfg2: true,
  autoStartStream: false,
  logDataEveryN: 10,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  transport: 'tcp',
  streaming: false,
  cfgLoaded: false,
  cfgCount: 0,
  txFrames: 0,
  rxFrames: 0,
  dataFrames: 0,
  crcErrors: 0,
  lastFrameType: '',
  lastUpdatedAt: '',
})

const headerText = ref('')
const cfg1View = ref(null)
const cfg2View = ref(null)
const cfg3View = ref(null)
const liveData = ref([])
const lastRawHex = ref('')
const lastCmdResult = ref(null)
const rawInput = ref('AA 41 00 12 00 01 00 00 00 00 00 00 00 00 00 05 00 00')
const extInput = ref('01 02 03 04')

const stateLabel = computed(() => {
  switch (status.state) {
    case 'connected':
      return config.transport === 'udp' ? tr('UDP 就绪', 'UDP Ready') : tr('已连接', 'Connected')
    case 'reconnecting':
      return tr('重连中', 'Reconnecting')
    case 'disconnected':
      return tr('已断开', 'Disconnected')
    default:
      return mapStatus('stopped') === 'stopped' ? tr('未连接', 'Not Connected') : mapStatus('stopped')
  }
})

const activeSchemaView = computed(() => cfg2View.value || cfg3View.value || cfg1View.value)

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || (config.transport === 'udp' ? 4713 : 4712),
    idCode: Number(config.idCode) || 1,
    timeoutMs: Number(config.timeoutMs) || 3000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    logDataEveryN: Number(config.logDataEveryN) || 1,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.headerText !== undefined) headerText.value = s.headerText
  if (s.cfg1View !== undefined) cfg1View.value = s.cfg1View
  if (s.cfg2View !== undefined) cfg2View.value = s.cfg2View
  if (s.cfg3View !== undefined) cfg3View.value = s.cfg3View
  if (Array.isArray(s.liveData)) liveData.value = s.liveData
  if (s.lastRawHex !== undefined) lastRawHex.value = s.lastRawHex
  if (s.lastCmdResult !== undefined) lastCmdResult.value = s.lastCmdResult
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applySnap(await invoke('get_snapshot'), includeConfig) } catch {}
}

async function runCmd(method, params = {}, okMsg) {
  try {
    const res = await invoke(method, params)
    applySnap(res, false)
    if (okMsg) ElMessage.success(okMsg)
    else if (res?.lastCmdResult?.summary) ElMessage.success(res.lastCmdResult.summary)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function onTransportChange(v) {
  if (v === 'udp' && config.port === 4712) config.port = 4713
  if (v === 'tcp' && config.port === 4713) config.port = 4712
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('c37118:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('c37118:client_data', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
        <span class="muted">{{ tr('PMU 地址', 'PMU Host') }}</span>
        <el-input v-model="config.host" :disabled="running" size="small" class="mono" style="width: 126px" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 120px" @change="onTransportChange">
          <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <span class="muted">{{ tr('端口', 'Port') }}</span>
        <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" :controls="false" size="small" style="width: 68px" />
        <span class="muted">IDCODE</span>
        <el-input-number v-model="config.idCode" :min="1" :max="65534" :disabled="running" :controls="false" size="small" style="width: 58px" />
        <el-checkbox v-model="config.autoRequestCfg2" :disabled="running" size="small">{{ tr('连后读 CFG-2', 'Auto CFG-2') }}</el-checkbox>
        <el-checkbox v-model="config.autoStartStream" :disabled="running" size="small">{{ tr('连后开流', 'Auto Stream') }}</el-checkbox>
        <span class="muted">{{ tr('日志采样/N', 'Log/N') }}</span>
        <el-input-number v-model="config.logDataEveryN" :min="1" :max="1000" :disabled="running" :controls="false" size="small" style="width: 48px" />
        <template v-if="config.transport === 'tcp'">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
          <span class="muted">{{ tr('间隔(ms)', 'Retry(ms)') }}</span>
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" :controls="false" size="small" style="width: 64px" />
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </template>
      </div>

      <div style="display: flex; align-items: center; gap: 8px; min-height: 24px; margin-bottom: 6px; overflow: hidden">
        <span class="status-pill" style="flex-shrink: 0" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ stateLabel }}
        </span>
        <el-tag size="small" :type="status.cfgLoaded ? 'success' : 'warning'">
          {{ status.cfgLoaded ? tr('CFG 已加载', 'CFG Ready') : tr('等待 CFG-2', 'No CFG-2') }}
        </el-tag>
        <el-tag size="small" :type="status.streaming ? 'success' : 'info'">
          {{ status.streaming ? tr('流传输中', 'Streaming') : tr('流已暂停', 'Paused') }}
        </el-tag>
        <span class="muted mono" style="font-size: 11px; flex-shrink: 0">
          TX={{ status.txFrames }} RX={{ status.rxFrames }} DATA={{ status.dataFrames }} CRC_ERR={{ status.crcErrors }}
        </span>
        <div
          class="mono"
          :title="[status.lastError, lastCmdResult?.summary].filter(Boolean).join(' | ')"
          style="flex: 1; min-width: 0; font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; text-align: right"
        >
          <span v-if="status.lastError" style="color: var(--el-color-danger); margin-right: 10px">{{ status.lastError }}</span>
          <span v-if="lastCmdResult?.summary" class="muted">{{ lastCmdResult.summary }}</span>
        </div>
      </div>

      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
        <el-button size="small" type="primary" :disabled="!running" @click="runCmd('get_cfg2')">{{ tr('获取 CFG-2 (CMD 5)', 'Get CFG-2 (CMD 5)') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('get_cfg1')">{{ tr('CFG-1 (CMD 4)', 'CFG-1 (CMD 4)') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('get_cfg3')">{{ tr('CFG-3 (CMD 6)', 'CFG-3 (CMD 6)') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('get_hdr')">{{ tr('HDR (CMD 3)', 'HDR (CMD 3)') }}</el-button>
        <el-button size="small" type="success" :icon="VideoPlay" :disabled="!running" @click="runCmd('start_data')">{{ tr('开启数据流 (CMD 2)', 'Turn ON (CMD 2)') }}</el-button>
        <el-button size="small" type="warning" :icon="VideoPause" :disabled="!running" @click="runCmd('stop_data')">{{ tr('关闭数据流 (CMD 1)', 'Turn OFF (CMD 1)') }}</el-button>
        <el-button size="small" :icon="Delete" @click="runCmd('clear_data', {}, tr('已清空显示缓存', 'Cleared display buffer'))">{{ tr('清空数据', 'Clear') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr(`实时相量与频率 (${liveData.length})`, `Live Phasors (${liveData.length})`)" name="live">
        <div style="height: 100%; overflow: auto; padding-right: 4px">
          <div v-if="!liveData.length" class="muted" style="padding: 20px; text-align: center">
            {{ tr('请先获取 CFG-2 并发送「开启数据流 (CMD 2)」，数据将按工程单位实时换算显示。', 'Fetch CFG-2 and send Turn ON (CMD 2) to display scaled live phasors.') }}
          </div>
          <div v-for="(pmu, idx) in liveData" :key="idx" class="section-card" style="margin-bottom: 8px">
            <div class="section-title" style="flex-wrap: wrap; gap: 8px">
              <span>{{ pmu.stationName }} <span class="muted mono">(ID={{ pmu.idCode }}, {{ pmu.fNomHz }}Hz)</span></span>
              <div class="toolbar-group" style="gap: 8px">
                <el-tag size="small" :type="pmu.isError ? 'danger' : 'success'" class="mono">STAT {{ pmu.statHex }}</el-tag>
                <span class="mono" style="font-size: 12px"><strong>{{ pmu.freqHz.toFixed(3) }} Hz</strong></span>
                <span class="muted mono" style="font-size: 12px">ROCOF {{ pmu.dfreqHzS.toFixed(3) }} Hz/s</span>
                <span class="muted mono" style="font-size: 11px">{{ pmu.timestamp }}</span>
              </div>
            </div>
            <div class="muted" style="font-size: 11px; margin-bottom: 6px">{{ pmu.statText }}</div>
            <el-table :data="pmu.phasors" border stripe size="small" style="margin-bottom: 6px">
              <el-table-column prop="name" :label="tr('相量通道', 'Phasor')" width="110" class-name="mono" />
              <el-table-column prop="unit" :label="tr('单位', 'Unit')" width="62" align="center" class-name="mono" />
              <el-table-column :label="tr('幅值 (Mag)', 'Magnitude')" width="120" align="right" class-name="mono">
                <template #default="{ row }">{{ row.absent ? tr('缺失', 'ABSENT') : row.mag.toFixed(3) }}</template>
              </el-table-column>
              <el-table-column :label="tr('相角 (Deg)', 'Angle (°)')" width="112" align="right" class-name="mono">
                <template #default="{ row }">{{ row.absent ? '—' : `${row.angleDeg.toFixed(2)}°` }}</template>
              </el-table-column>
              <el-table-column :label="tr('实部 (Real)', 'Real')" width="116" align="right" class-name="mono">
                <template #default="{ row }">{{ row.absent ? '—' : row.real.toFixed(3) }}</template>
              </el-table-column>
              <el-table-column :label="tr('虚部 (Imag)', 'Imag')" min-width="116" align="right" class-name="mono">
                <template #default="{ row }">{{ row.absent ? '—' : row.imag.toFixed(3) }}</template>
              </el-table-column>
            </el-table>
            <div class="toolbar-group" style="flex-wrap: wrap; gap: 14px; font-size: 12px">
              <span v-for="(an, ai) in pmu.analogs" :key="ai" class="mono">
                <strong class="muted">{{ an.name }}:</strong> {{ an.value.toFixed(3) }}
              </span>
              <span v-for="(dw, di) in pmu.digitals" :key="di" class="mono">
                <strong class="muted">DIG[{{ di }}]:</strong> {{ dw.rawHex }} ({{ dw.binary }})
              </span>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('CFG 配置与 HDR 信息', 'CFG Schema & HDR')" name="cfg">
        <div style="height: 100%; overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('HDR 头信息帧 (CMD 3)', 'Header Frame (CMD 3)') }}</div>
            <div class="mono" style="white-space: pre-wrap; font-size: 12px">{{ headerText || tr('尚未获取 HDR 帧', 'HDR not fetched yet') }}</div>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ activeSchemaView ? `${activeSchemaView.frameType} — ID=${activeSchemaView.idCode} · TIME_BASE=${activeSchemaView.timeBase} · DATA_RATE=${activeSchemaView.dataRate}` : tr('CFG-2 配置结构', 'CFG-2 Schema') }}</span>
            </div>
            <div v-if="!activeSchemaView" class="muted">{{ tr('尚未解析配置帧，请点击上方「获取 CFG-2」。', 'Click Get CFG-2 above to inspect channel schema.') }}</div>
            <div v-for="(p, pi) in activeSchemaView?.pmus || []" :key="pi" style="margin-bottom: 10px">
              <div class="mono" style="font-size: 12px; margin-bottom: 4px">
                <strong>{{ p.stationName }}</strong> (ID={{ p.idCode }}, {{ p.fNomHz }}Hz, CFGCNT={{ p.cfgCount }}, FORMAT={{ p.formatHex }} · {{ p.formatText }})
              </div>
              <el-table :data="p.phasors" border size="small" style="margin-bottom: 4px">
                <el-table-column prop="name" :label="tr('相量名', 'Phasor')" min-width="110" class-name="mono" />
                <el-table-column prop="unit" :label="tr('单位', 'Unit')" width="70" align="center" class-name="mono" />
                <el-table-column prop="scaleFactor" :label="tr('PHUNIT 整数', 'PHUNIT Raw')" width="118" align="right" class-name="mono" />
                <el-table-column :label="tr('换算系数 (每LSB)', 'Scale / LSB')" width="130" align="right" class-name="mono">
                  <template #default="{ row }">{{ row.scaleEng.toFixed(5) }} {{ row.unit }}</template>
                </el-table-column>
              </el-table>
              <div class="muted mono" style="font-size: 11px">
                {{ tr('模拟量通道:', 'Analogs:') }} {{ (p.analogs || []).map((a) => `${a.name} (${a.typeName})`).join(', ') || '—' }}
                · {{ tr('数字字数:', 'Digital Words:') }} {{ p.digitalCount }}
              </div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX 与扩展命令', 'Raw HEX & Extended')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('最近接收帧 HEX', 'Latest Received Frame HEX') }}</div>
            <pre class="hex-box" style="margin: 0; max-height: 220px; overflow: auto; white-space: pre-wrap; word-break: break-all">{{ lastRawHex || tr('暂无接收帧', 'No frames received yet') }}</pre>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('扩展命令 CMD 8 (Extended Frame)', 'Extended Command CMD 8') }}</div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="extInput" size="small" class="mono" :placeholder="tr('扩展载荷 HEX', 'Extended payload HEX')" />
              <el-button size="small" :disabled="!running" @click="runCmd('send_cmd', { cmd: 8, extHex: extInput }, tr('已发送扩展命令 CMD 8', 'Sent CMD 8'))">{{ tr('发送 CMD 8', 'Send CMD 8') }}</el-button>
            </div>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('发送自定义原始帧 HEX', 'Send Raw Frame HEX') }}</div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="rawInput" size="small" class="mono" :placeholder="tr('完整 IEEE C37.118 帧 HEX', 'Full IEEE C37.118 frame HEX')" />
              <el-button size="small" type="warning" :disabled="!running" @click="runCmd('send_raw', { hex: rawInput }, tr('已发送原始帧', 'Sent raw frame'))">{{ tr('发送 Raw', 'Send Raw') }}</el-button>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
