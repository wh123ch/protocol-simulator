<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Connection, Search } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('info')

const config = reactive({
  host: '127.0.0.1',
  port: 1962,
  transport: 'tcp',
  connectTimeoutMs: 5000,
  requestTimeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  queryOnConnect: true,
  keepaliveIntervalMs: 0,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  lastError: '',
  sessionId: 0,
  handshakeDone: false,
  lastQueryAt: '',
  lastInfoRawHex: '',
  txCount: 0,
  rxCount: 0,
  queryCount: 0,
  errorCount: 0,
})

const deviceInfo = ref(null)
const lastHandshake = ref(null)
const probeHex = ref('01 01 00 1A 00 00 00 00 78 80 00 03 00 0C 49 42 45 54 48 30 31 4E 30 5F 4D 00')
const probeExpectResp = ref(true)
const probeResult = ref(null)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('未连接')
  }
})

const sidHex = computed(() => {
  if (!status.sessionId) return '—'
  return `0x${Number(status.sessionId).toString(16).toUpperCase().padStart(2, '0')} (${status.sessionId})`
})

const infoRows = computed(() => {
  const d = deviceInfo.value
  if (!d) return []
  return [
    { field: tr('PLC 类型 (PLC Type)', 'PLC Type'), offset: '30 (Lua 31)', value: d.plcType || '' },
    { field: tr('型号 / 订货号 (Model Number)', 'Model Number'), offset: '152 (Lua 153)', value: d.modelNumber || '' },
    { field: tr('固件版本 (Firmware Version)', 'Firmware Version'), offset: '66 (Lua 67)', value: d.firmwareVersion || '' },
    { field: tr('固件日期 (Firmware Date)', 'Firmware Date'), offset: '79 (Lua 80)', value: d.firmwareDate || '' },
    { field: tr('固件时间 (Firmware Time)', 'Firmware Time'), offset: '91 (Lua 92)', value: d.firmwareTime || '' },
  ]
})

function buildConfigPayload() {
  return {
    host: String(config.host || '127.0.0.1').trim(),
    port: Number(config.port) || 1962,
    transport: 'tcp',
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 3000,
    autoReconnect: Boolean(config.autoReconnect),
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    queryOnConnect: Boolean(config.queryOnConnect),
    keepaliveIntervalMs: Number(config.keepaliveIntervalMs) || 0,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.deviceInfo !== undefined) deviceInfo.value = s.deviceInfo
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function runCmd(method, params, okMsg) {
  try {
    const res = await invoke(method, params)
    applySnap(res, false)
    if (okMsg) ElMessage.success(typeof okMsg === 'function' ? okMsg(res) : okMsg)
    return res
  } catch (e) {
    ElMessage.error(formatError(e))
    return null
  }
}

const onReconnect = () => runCmd('reconnect', null, tr('已触发立即重连', 'Immediate reconnect triggered'))

async function onHandshakeAndQuery() {
  const res = await runCmd('handshake_and_query', null, (r) => {
    const id = r?.result?.identity
    return id
      ? tr(`握手并查询成功：${id.plcType} (${id.modelNumber})`, `Handshake & query OK: ${id.plcType} (${id.modelNumber})`)
      : tr('握手并查询成功', 'Handshake & query succeeded')
  })
  if (res?.result) lastHandshake.value = res.result
}

const onQueryInfo = () => runCmd('query_info', null, (r) => {
  const id = r?.result
  return id
    ? tr(`查询成功：${id.plcType} · FW ${id.firmwareVersion}`, `Query OK: ${id.plcType} · FW ${id.firmwareVersion}`)
    : tr('信息查询成功', 'Info query succeeded')
})

function fillPreset(kind) {
  const sidByte = Number(status.sessionId || 0).toString(16).toUpperCase().padStart(2, '0')
  if (kind === 'init1') {
    probeHex.value = '01 01 00 1A 00 00 00 00 78 80 00 03 00 0C 49 42 45 54 48 30 31 4E 30 5F 4D 00'
  } else if (kind === 'init2') {
    probeHex.value = `01 05 00 16 00 01 00 00 78 80 00 ${sidByte} 00 00 00 06 00 04 02 95 00 00`
  } else if (kind === 'info') {
    probeHex.value = `01 06 00 0E 00 02 00 00 00 00 00 ${sidByte} 04 00`
  }
}

async function onSendProbe() {
  const res = await runCmd(
    'send_raw_probe',
    { hex: probeHex.value, expectResponse: Boolean(probeExpectResp.value) },
    (r) => r?.probeResult?.rxHex
      ? tr(`探测收到应答 (${r.probeResult.rxLength} B)`, `Probe received reply (${r.probeResult.rxLength} B)`)
      : tr('探测报文已发送', 'Probe frame sent'),
  )
  if (res?.probeResult) probeResult.value = res.probeResult
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('pcworx:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span class="muted mono" style="font-size: 11px">SID={{ sidHex }} · TX={{ status.txCount }} / RX={{ status.rxCount }} · Q={{ status.queryCount }}</span>
          <span v-if="status.lastQueryAt" class="muted mono" style="font-size: 11px">{{ tr('最近查询:', 'Last Query:') }} {{ status.lastQueryAt }}</span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="108px">
        <el-form-item :label="tr('服务端地址', 'Server Host')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 136px" />
        </el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px">
            <el-option value="tcp" label="TCP" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 98px" />
        </el-form-item>
        <el-form-item :label="tr('连接自动查询', 'Query on Conn')">
          <el-checkbox v-model="config.queryOnConnect" :disabled="running" />
        </el-form-item>
        <el-form-item :label="tr('保活查询(ms)', 'Keepalive(ms)')">
          <el-input-number v-model="config.keepaliveIntervalMs" :min="0" :max="60000" :step="1000" :disabled="running" style="width: 108px" />
        </el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" />
        </el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Interval(ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 102px" />
        </el-form-item>
      </el-form>
    </div>

    <el-alert
      type="info"
      :closable="false"
      show-icon
      :title="tr(
        '已知边界：仅实现 pcworx-info.nse 已公开核实的 Init1 / Init2 握手与 InfoRequest 设备识别信息查询（保活查询复用 InfoRequest，不伪造心跳码）；工程下载、变量/梯形图调试等未公开专有命令未实现。',
        'Known Boundary: Only the publicly verified Init1 / Init2 handshake and InfoRequest device-info query from pcworx-info.nse are implemented (optional keepalive reuses InfoRequest). Proprietary project download and online debugging commands are not implemented.'
      )"
    />

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('握手与设备识别', 'Handshake & Info')" name="info">
        <div style="display: flex; flex-direction: column; gap: 8px; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('PCWorx 发现流程（兼容 pcworx-info.nse）', 'PCWorx Discovery Flow (pcworx-info.nse compatible)') }}</span>
              <div class="toolbar-group">
                <el-button type="primary" :icon="Connection" :disabled="!running" @click="onHandshakeAndQuery">
                  {{ tr('一键握手 + 信息查询', 'Handshake & Query Info') }}
                </el-button>
                <el-button :icon="Search" :disabled="!running" @click="onQueryInfo">
                  {{ tr('单独发送 InfoRequest (0x01 0x06)', 'Query Info Only (0x01 0x06)') }}
                </el-button>
              </div>
            </div>

            <el-table :data="infoRows" border stripe size="small" :empty-text="tr('连接后点击“一键握手 + 信息查询”读取 PLC 识别信息', 'Connect and click Handshake & Query Info to inspect PLC identity')">
              <el-table-column prop="field" :label="tr('识别字段', 'Field')" min-width="200" />
              <el-table-column prop="offset" :label="tr('响应偏移', 'Response Offset')" width="140" class-name="mono" />
              <el-table-column prop="value" :label="tr('解析值', 'Value')" min-width="220" class-name="mono" />
            </el-table>

            <div v-if="lastHandshake" class="muted mono" style="font-size: 11px; margin-top: 8px">
              {{ tr('最近完整握手耗时：', 'Last full handshake: ') }}{{ lastHandshake.elapsedMs }} ms · SID=0x{{ Number(lastHandshake.sessionId).toString(16).toUpperCase().padStart(2, '0') }}
            </div>
            <div v-if="status.lastInfoRawHex" style="margin-top: 8px">
              <div class="muted" style="font-size: 11px; margin-bottom: 2px">{{ tr('最近 InfoResponse 原始 HEX：', 'Last InfoResponse Raw HEX:') }}</div>
              <el-input :model-value="status.lastInfoRawHex" type="textarea" :rows="3" readonly class="mono" />
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX 探测', 'Raw HEX Probe')" name="probe">
        <div style="display: flex; flex-direction: column; gap: 8px; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('发送原始 PCWorx 报文探测', 'Send Raw PCWorx Probe') }}</span>
              <div class="toolbar-group">
                <el-button size="small" @click="fillPreset('init1')">Init1</el-button>
                <el-button size="small" @click="fillPreset('init2')">Init2</el-button>
                <el-button size="small" @click="fillPreset('info')">InfoRequest</el-button>
              </div>
            </div>

            <el-input v-model="probeHex" type="textarea" :rows="3" class="mono" :placeholder="tr('输入 HEX 字节序列', 'Enter HEX byte sequence')" style="margin-bottom: 8px" />
            <div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap">
              <el-checkbox v-model="probeExpectResp">{{ tr('等待并解析应答帧', 'Wait & decode response') }}</el-checkbox>
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="onSendProbe">{{ tr('发送探测', 'Send Probe') }}</el-button>
            </div>
          </div>

          <div v-if="probeResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr(`探测结果（应答 ${probeResult.rxLength || 0} B）`, `Probe Result (RX ${probeResult.rxLength || 0} B)`) }}</span>
            </div>
            <div v-if="probeResult.rxHex" style="margin-bottom: 8px">
              <el-input :model-value="probeResult.rxHex" type="textarea" :rows="2" readonly class="mono" />
            </div>
            <el-table :data="probeResult.fields || []" border stripe size="small">
              <el-table-column prop="name" :label="tr('字段', 'Field')" width="210" class-name="mono" />
              <el-table-column prop="raw" :label="tr('原始字节', 'Raw')" width="180" class-name="mono" />
              <el-table-column prop="value" :label="tr('解析说明', 'Value')" min-width="220" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
