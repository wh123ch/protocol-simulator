<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 789,
  transport: 'tcp',
  connectTimeoutMs: 5000,
  requestTimeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  nseShortConn: false,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  lastManufacturer: '',
  lastModel: '',
  lastProbeAt: '',
  lastRawReplyHex: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  reconnectCount: 0,
  mfrOk: 0,
  modelOk: 0,
})

const history = ref([])
const probeShortConn = ref(false)
const rawHexInput = ref('00 04 01 2B 1B 00')

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('未连接')
  }
})

function kindLabel(kind) {
  if (kind === 'manufacturer') return tr('厂商', 'Manufacturer')
  if (kind === 'model') return tr('型号', 'Model')
  return tr('原始', 'Raw')
}

function modeLabel(mode) {
  if (mode === 'nse_short') return tr('NSE 短连接', 'NSE Short')
  return tr('长连接', 'Persistent')
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 789,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 3000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    nseShortConn: Boolean(probeShortConn.value),
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    probeShortConn.value = Boolean(s.config.nseShortConn)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applySnap(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function runCmd(method, params, okMsg) {
  try {
    const res = await invoke(method, params)
    applySnap(res, false)
    if (okMsg) ElMessage.success(typeof okMsg === 'function' ? okMsg(res) : okMsg)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const onReconnect = () => runCmd('reconnect', null, tr('已触发立即重连', 'Immediate reconnect triggered'))
const onProbeAll = () => runCmd(
  'probe_fingerprint',
  { shortConn: Boolean(probeShortConn.value) },
  (r) => tr(
    `探测完成: Manufacturer=${r?.result?.manufacturer || '—'}, Model=${r?.result?.model || '—'}`,
    `Probe complete: Manufacturer=${r?.result?.manufacturer || '—'}, Model=${r?.result?.model || '—'}`
  )
)
const onProbeMfr = () => runCmd(
  'probe_manufacturer',
  { shortConn: Boolean(probeShortConn.value) },
  (r) => tr(`厂商: ${r?.result?.value || '—'}`, `Manufacturer: ${r?.result?.value || '—'}`)
)
const onProbeModel = () => runCmd(
  'probe_model',
  { shortConn: Boolean(probeShortConn.value) },
  (r) => tr(`型号: ${r?.result?.value || '—'}`, `Model: ${r?.result?.value || '—'}`)
)
const onSendRawHex = () => runCmd(
  'send_raw_hex',
  { hex: rawHexInput.value, shortConn: Boolean(probeShortConn.value) },
  (r) => tr(`收到应答: ${r?.result?.responseHex || 'OK'}`, `Reply: ${r?.result?.responseHex || 'OK'}`)
)
const onClearHistory = () => runCmd('clear_history', null, null)

function fillPresetHex(hex) {
  rawHexInput.value = hex
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('crimson-v3:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <el-alert
      type="info"
      :closable="false"
      show-icon
      :title="tr(
        '协议边界说明：仅实现 cr3-fingerprint.nse 已公开核实的 TCP 789 指纹查询子集（厂商 / 型号探测与原始 HEX 诊断）。未公开的 HMI 工程下载与内部标签读写命令不予伪造。',
        'Scope Notice: Only the publicly verified cr3-fingerprint.nse TCP 789 fingerprint query subset (Manufacturer/Model probes and raw HEX diagnostics) is implemented. Undocumented project download and tag R/W commands are NOT fabricated.'
      )"
    />

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} · RX={{ status.totalRx }} · ERR={{ status.totalErr }} · RECONN={{ status.reconnectCount }}</span>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="102px">
        <el-form-item :label="tr('服务端地址', 'Server Host')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 138px" />
        </el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px">
            <el-option value="tcp" label="TCP" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" />
        </el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout(ms)')">
          <el-input-number v-model="config.requestTimeoutMs" :min="200" :max="30000" :step="500" :disabled="running" style="width: 102px" />
        </el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" />
        </el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Interval(ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 102px" />
        </el-form-item>
      </el-form>
    </div>

    <div class="stat-grid">
      <div class="stat-card">
        <div class="stat-label">{{ tr('厂商 (Manufacturer)', 'Manufacturer') }}</div>
        <div class="stat-val ok mono" style="font-size: 14px">{{ status.lastManufacturer || '—' }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('型号 (Model)', 'Model') }}</div>
        <div class="stat-val ok mono" style="font-size: 14px">{{ status.lastModel || '—' }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('最近探测时间', 'Last Probe Time') }}</div>
        <div class="stat-val mono" style="font-size: 14px">{{ status.lastProbeAt || '—' }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">{{ tr('成功次数 (厂商/型号)', 'OK (MFR / Model)') }}</div>
        <div class="stat-val mono" style="font-size: 14px">{{ status.mfrOk }} / {{ status.modelOk }}</div>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="section-title">
        <span>{{ tr('已核实指纹探测（cr3-fingerprint.nse）', 'Verified Fingerprint Probes (cr3-fingerprint.nse)') }}</span>
        <el-checkbox v-model="probeShortConn">
          {{ tr('NSE 双短连接模式（每次探测新建/关闭 TCP）', 'NSE Short-Conn Mode (new TCP conn per probe)') }}
        </el-checkbox>
      </div>
      <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px">
        <el-button type="primary" :icon="Search" :disabled="!running" @click="onProbeAll">
          {{ tr('一键指纹探测', 'Probe Fingerprint') }}
        </el-button>
        <el-button :disabled="!running" @click="onProbeMfr">
          {{ tr('探测厂商 (00 04 01 2B 1B 00)', 'Probe Manufacturer (00 04 01 2B 1B 00)') }}
        </el-button>
        <el-button :disabled="!running" @click="onProbeModel">
          {{ tr('探测型号 (00 04 01 2A 1A 00)', 'Probe Model (00 04 01 2A 1A 00)') }}
        </el-button>
        <span v-if="status.lastRawReplyHex" class="muted mono" style="font-size: 11px">
          {{ tr('最近应答 HEX:', 'Last Reply HEX:') }} {{ status.lastRawReplyHex }}
        </span>
      </div>

      <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; padding-top: 8px; border-top: 1px dashed var(--border)">
        <span class="muted" style="font-size: 12px">{{ tr('原始 HEX 探测:', 'Raw HEX Probe:') }}</span>
        <el-input
          v-model="rawHexInput"
          class="mono"
          style="flex: 1; min-width: 200px"
          :placeholder="tr('如 00 04 01 2B 1B 00 或 00 04 01 2A 1A 00', 'e.g. 00 04 01 2B 1B 00 or 00 04 01 2A 1A 00')"
          @keyup.enter="onSendRawHex"
        />
        <el-button size="small" @click="fillPresetHex('00 04 01 2B 1B 00')">{{ tr('填入厂商帧', 'MFR Hex') }}</el-button>
        <el-button size="small" @click="fillPresetHex('00 04 01 2A 1A 00')">{{ tr('填入型号帧', 'Model Hex') }}</el-button>
        <el-button :icon="Promotion" :disabled="!running" @click="onSendRawHex">{{ tr('发送 HEX', 'Send HEX') }}</el-button>
      </div>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title">
        <span>{{ tr(`探测历史 (${history.length})`, `Probe History (${history.length})`) }}</span>
        <el-button size="small" :icon="Delete" @click="onClearHistory">{{ tr('清空', 'Clear') }}</el-button>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('暂无探测记录', 'No probe records yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column :label="tr('模式', 'Mode')" width="96" align="center">
            <template #default="{ row }">{{ modeLabel(row.mode) }}</template>
          </el-table-column>
          <el-table-column :label="tr('类型', 'Kind')" width="90" align="center">
            <template #default="{ row }">{{ kindLabel(row.kind) }}</template>
          </el-table-column>
          <el-table-column prop="requestHex" :label="tr('请求 HEX', 'Request HEX')" min-width="145" class-name="mono" />
          <el-table-column prop="responseHex" :label="tr('应答 HEX', 'Response HEX')" min-width="180" class-name="mono" />
          <el-table-column prop="headerHex" :label="tr('头 [2:6]', 'Hdr [2:6]')" width="110" class-name="mono" />
          <el-table-column prop="value" :label="tr('提取值', 'Extracted')" min-width="135" class-name="mono" />
          <el-table-column prop="latencyMs" label="ms" width="58" align="right" class-name="mono" />
          <el-table-column :label="tr('状态', 'Status')" width="74" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.ok ? 'success' : 'danger'">{{ mapStatus(row.ok ? '正常' : '异常') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="error" :label="tr('错误', 'Error')" min-width="140" />
        </el-table>
      </div>
    </div>
  </div>
</template>
