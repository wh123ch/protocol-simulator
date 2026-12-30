<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('request')

const config = reactive({
  host: '127.0.0.1',
  port: 8080,
  transport: 'tcp',
  useTls: false,
  insecureSkipVerify: true,
  alpn: 'h2',
  authority: '',
  useHuffman: true,
  initialWindowSize: 65535,
  maxFrameSize: 16384,
  headerTableSize: 4096,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  lastError: '',
  connected: false,
  peer: '',
  alpn: '',
  tlsVersion: '',
  nextStreamId: 1,
  connWindow: 65535,
  peerSettings: {},
  localSettings: {},
  txFrames: 0,
  rxFrames: 0,
  errors: 0,
})

const req = reactive({
  method: 'GET',
  path: '/api/status',
  authority: '',
  body: '',
  forceHdrSplit: 0,
  headers: [{ key: 'accept', value: 'application/json' }],
})

const lastResponse = ref(null)
const batchText = ref('GET /api/status\nGET /api/hello\nGET /api/items\nGET /')
const batchResults = ref([])
const pingOpaqueHex = ref('')
const pingResult = ref('')
const settingForm = reactive({ id: 3, value: 100 })
const winForm = reactive({ streamId: 0, increment: 65535 })
const rstForm = reactive({ streamId: 1, errorCode: 8 })
const goawayForm = reactive({ lastStreamId: 0, errorCode: 0, debug: 'client bye' })
const rawHex = ref('0000080600000000000102030405060708')
const busy = ref(false)

const statusLabel = computed(() => ({
  connected: tr('已连接', 'Connected'),
  reconnecting: tr('重连中', 'Reconnecting'),
  disconnected: tr('已断开', 'Disconnected'),
  stopped: tr('已停止', 'Stopped'),
}[status.state] || status.state))

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 8080,
    alpn: 'h2',
    initialWindowSize: Number(config.initialWindowSize) || 65535,
    maxFrameSize: Number(config.maxFrameSize) || 16384,
    headerTableSize: Number(config.headerTableSize) || 4096,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.lastResponse) lastResponse.value = s.lastResponse
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function addHeader() { req.headers.push({ key: '', value: '' }) }
function removeHeader(i) { req.headers.splice(i, 1) }

function preset(method, path, body = '') {
  req.method = method
  req.path = path
  req.body = body
  if (body && !req.headers.some((h) => h.key.toLowerCase() === 'content-type')) {
    req.headers.push({ key: 'content-type', value: 'application/json' })
  }
}

async function doRequest() {
  busy.value = true
  try {
    const res = await invoke('request', {
      method: req.method,
      path: req.path,
      authority: req.authority,
      headers: req.headers.filter((h) => h.key.trim() !== ''),
      body: req.body,
      forceHdrSplit: Number(req.forceHdrSplit) || 0,
    })
    applySnap(res, false)
    if (res?.response) lastResponse.value = res.response
    ElMessage.success(tr(
      `流 #${res?.response?.streamId} 响应 :status=${res?.response?.status} (${res?.response?.durationMs}ms)`,
      `Stream #${res?.response?.streamId} :status=${res?.response?.status} (${res?.response?.durationMs}ms)`,
    ))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doBatch() {
  const specs = String(batchText.value || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((line) => {
      const parts = line.split(/\s+/)
      return {
        method: (parts[0] || 'GET').toUpperCase(),
        path: parts[1] || '/',
        headers: [],
        body: '',
      }
    })
  if (specs.length === 0) return ElMessage.warning(tr('请输入至少一条批量请求', 'Please enter at least one request'))
  busy.value = true
  try {
    const res = await invoke('batch_requests', { requests: specs })
    applySnap(res, false)
    batchResults.value = Array.isArray(res?.responses) ? res.responses : []
    ElMessage.success(tr(`已完成 ${batchResults.value.length} 路并发多路复用请求`, `Completed ${batchResults.value.length} multiplexed request(s)`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doPing() {
  try {
    const res = await invoke('ping', { opaqueHex: pingOpaqueHex.value })
    applySnap(res, false)
    pingResult.value = `PING ACK data=${res.opaqueHex} RTT=${res.rttMs}ms`
    ElMessage.success(pingResult.value)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doSendSettings() {
  try {
    const res = await invoke('send_settings', {
      settings: [{ id: Number(settingForm.id), value: Number(settingForm.value) }],
    })
    applySnap(res, false)
    ElMessage.success(tr('SETTINGS 帧已发送', 'SETTINGS frame sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doWindowUpdate() {
  try {
    const res = await invoke('window_update', {
      streamId: Number(winForm.streamId) || 0,
      increment: Number(winForm.increment) || 1,
    })
    applySnap(res, false)
    ElMessage.success(tr('WINDOW_UPDATE 已发送', 'WINDOW_UPDATE sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doRstStream() {
  try {
    const res = await invoke('rst_stream', {
      streamId: Number(rstForm.streamId) || 1,
      errorCode: Number(rstForm.errorCode) || 0,
    })
    applySnap(res, false)
    ElMessage.success(tr('RST_STREAM 已发送', 'RST_STREAM sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doGoAway() {
  try {
    const res = await invoke('goaway', {
      lastStreamId: Number(goawayForm.lastStreamId) || 0,
      errorCode: Number(goawayForm.errorCode) || 0,
      debug: goawayForm.debug,
    })
    applySnap(res, false)
    ElMessage.success(tr('GOAWAY 已发送', 'GOAWAY sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value }), false)
    ElMessage.success(tr('原始帧已发送', 'Raw frame sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发立即重连', 'Triggered immediate reconnect'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('http2:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; min-height: 0">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span v-if="status.alpn" class="mono muted" style="font-size: 12px">ALPN={{ status.alpn }}<template v-if="status.tlsVersion"> ({{ status.tlsVersion }})</template></span>
        <span class="mono muted" style="font-size: 12px">Win={{ status.connWindow }} NextSID={{ status.nextStreamId }} TX={{ status.txFrames }} RX={{ status.rxFrames }} ERR={{ status.errors }}</span>
        <el-button v-if="running" size="small" :icon="Refresh" @click="doReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        <span v-if="status.lastError && status.state !== 'connected'" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="102px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item label="TLS h2"><el-switch v-model="config.useTls" :disabled="running" active-text="h2" inactive-text="h2c" /></el-form-item>
        <el-form-item v-if="config.useTls" :label="tr('跳过校验', 'Skip Verify')"><el-checkbox v-model="config.insecureSkipVerify" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" /></el-form-item>
        <el-form-item :label="tr('间隔(ms)', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :controls="false" style="width: 72px" /></el-form-item>
        <el-form-item label="Huffman"><el-checkbox v-model="config.useHuffman" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('请求与响应', 'Request & Response')" name="request">
        <div class="section-card">
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
            <el-select v-model="req.method" style="width: 98px">
              <el-option v-for="m in ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'PATCH', 'OPTIONS']" :key="m" :value="m" :label="m" />
            </el-select>
            <el-input v-model="req.path" class="mono" placeholder="/api/status" style="flex: 1; min-width: 180px" />
            <el-input v-model="req.authority" class="mono" :placeholder="tr(':authority (可选)', ':authority (optional)')" style="width: 155px" />
            <el-input-number v-model="req.forceHdrSplit" :min="0" :max="16384" :controls="false" :placeholder="tr('分片', 'Split')" :title="tr('>0 时强制拆分为 HEADERS+CONTINUATION', 'If >0, splits into HEADERS+CONTINUATION')" style="width: 78px" />
            <el-button type="primary" :icon="Promotion" :loading="busy" :disabled="status.state !== 'connected'" @click="doRequest">{{ tr('发送请求', 'Send') }}</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-button size="small" @click="preset('GET', '/')">GET /</el-button>
            <el-button size="small" @click="preset('GET', '/api/status')">/api/status</el-button>
            <el-button size="small" @click="preset('GET', '/api/hello')">/api/hello</el-button>
            <el-button size="small" @click="preset('POST', '/api/echo', '{&quot;msg&quot;:&quot;hello h2&quot;}')">POST /api/echo</el-button>
            <el-button size="small" @click="preset('GET', '/api/items')">GET /api/items</el-button>
            <el-button size="small" :icon="Plus" @click="addHeader">{{ tr('添加首部', 'Add Header') }}</el-button>
          </div>
          <div v-for="(h, i) in req.headers" :key="i" style="display: flex; gap: 6px; margin-bottom: 4px">
            <el-input v-model="h.key" size="small" class="mono" placeholder="header name (lowercase)" style="width: 200px" />
            <el-input v-model="h.value" size="small" class="mono" placeholder="value" style="flex: 1" />
            <el-button link type="danger" :icon="Delete" @click="removeHeader(i)" />
          </div>
          <el-input v-model="req.body" type="textarea" :rows="3" class="mono" :placeholder="tr('请求体 (POST/PUT 等，>16KB 自动分片与流控)', 'Request body (>16KB auto-fragmented with flow control)')" style="margin-top: 6px" />
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('最近响应', 'Latest Response') }}</span>
            <span v-if="lastResponse" class="mono muted" style="font-size: 12px">
              sid=#{{ lastResponse.streamId }} · :status={{ lastResponse.status }} · {{ lastResponse.bodyLen }}B · {{ tr('HDR帧=', 'HDR=') }}{{ lastResponse.hdrFrames }} · {{ tr('DATA帧=', 'DATA=') }}{{ lastResponse.dataFrames }} · {{ lastResponse.durationMs }}ms
            </span>
          </div>
          <template v-if="lastResponse">
            <div v-if="lastResponse.error" style="color: var(--el-color-danger); margin-bottom: 6px">{{ lastResponse.error }}</div>
            <el-table :data="lastResponse.headers || []" border size="small" max-height="120" style="margin-bottom: 8px">
              <el-table-column prop="key" :label="tr('首部名', 'Header')" width="190" class-name="mono" />
              <el-table-column prop="value" :label="tr('值', 'Value')" min-width="200" class-name="mono" />
            </el-table>
            <el-input :model-value="lastResponse.body" type="textarea" :rows="6" readonly class="mono" />
          </template>
          <div v-else class="muted" style="font-size: 12px">{{ tr('发送请求后在此查看解码后的响应首部与正文。', 'Decoded response headers and body appear here after sending a request.') }}</div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('并发多路复用', 'Multiplex Batch')" name="batch">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('单连接并发批量请求（每行一条：METHOD PATH）', 'Concurrent batch on one connection (one per line: METHOD PATH)') }}</span>
            <el-button size="small" type="primary" :loading="busy" :disabled="status.state !== 'connected'" @click="doBatch">{{ tr('并发发送', 'Send Batch') }}</el-button>
          </div>
          <el-input v-model="batchText" type="textarea" :rows="4" class="mono" style="margin-bottom: 8px" />
          <el-table :data="batchResults" border stripe size="small" max-height="240" :empty-text="tr('尚未执行并发请求', 'No batch requests sent yet')">
            <el-table-column prop="streamId" :label="tr('流ID', 'Stream ID')" width="84" align="center" class-name="mono" />
            <el-table-column prop="status" label=":status" width="80" align="center" class-name="mono" />
            <el-table-column prop="hdrFrames" :label="tr('HDR帧', 'HDR')" width="70" align="center" class-name="mono" />
            <el-table-column prop="dataFrames" :label="tr('DATA帧', 'DATA')" width="74" align="center" class-name="mono" />
            <el-table-column prop="bodyLen" :label="tr('字节', 'Bytes')" width="80" align="right" class-name="mono" />
            <el-table-column prop="durationMs" :label="tr('耗时(ms)', 'Time(ms)')" width="88" align="right" class-name="mono" />
            <el-table-column prop="body" :label="tr('响应摘要 / 错误', 'Summary / Error')" min-width="220" class-name="mono">
              <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.error || row.body }}</span></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('控制帧与原始 HEX', 'Control Frames & Raw HEX')" name="control">
        <div class="section-card">
          <div class="section-title"><span>PING / SETTINGS / WINDOW_UPDATE / RST_STREAM / GOAWAY</span></div>
          <div style="display: flex; flex-direction: column; gap: 8px">
            <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
              <span class="muted" style="width: 120px">PING</span>
              <el-input v-model="pingOpaqueHex" class="mono" :placeholder="tr('8B HEX (留空自动递增)', '8B HEX (empty = auto)')" style="width: 220px" />
              <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="doPing">{{ tr('发送 PING', 'Send PING') }}</el-button>
              <span v-if="pingResult" class="mono ok" style="font-size: 12px">{{ pingResult }}</span>
            </div>
            <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
              <span class="muted" style="width: 120px">SETTINGS</span>
              <el-select v-model="settingForm.id" style="width: 240px">
                <el-option :value="1" label="1 HEADER_TABLE_SIZE" />
                <el-option :value="2" label="2 ENABLE_PUSH" />
                <el-option :value="3" label="3 MAX_CONCURRENT_STREAMS" />
                <el-option :value="4" label="4 INITIAL_WINDOW_SIZE" />
                <el-option :value="5" label="5 MAX_FRAME_SIZE" />
                <el-option :value="6" label="6 MAX_HEADER_LIST_SIZE" />
              </el-select>
              <el-input-number v-model="settingForm.value" :min="0" :max="2147483647" style="width: 140px" />
              <el-button size="small" :disabled="status.state !== 'connected'" @click="doSendSettings">{{ tr('发送 SETTINGS', 'Send SETTINGS') }}</el-button>
            </div>
            <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
              <span class="muted" style="width: 120px">WINDOW_UPDATE</span>
              <el-input-number v-model="winForm.streamId" :min="0" style="width: 110px" />
              <el-input-number v-model="winForm.increment" :min="1" :max="2147483647" style="width: 140px" />
              <el-button size="small" :disabled="status.state !== 'connected'" @click="doWindowUpdate">{{ tr('发送 WINDOW_UPDATE', 'Send WINDOW_UPDATE') }}</el-button>
            </div>
            <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
              <span class="muted" style="width: 120px">RST_STREAM</span>
              <el-input-number v-model="rstForm.streamId" :min="1" style="width: 110px" />
              <el-input-number v-model="rstForm.errorCode" :min="0" :max="13" style="width: 110px" />
              <el-button size="small" type="warning" :disabled="status.state !== 'connected'" @click="doRstStream">{{ tr('发送 RST_STREAM', 'Send RST_STREAM') }}</el-button>
            </div>
            <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
              <span class="muted" style="width: 120px">GOAWAY</span>
              <el-input-number v-model="goawayForm.lastStreamId" :min="0" style="width: 110px" />
              <el-input-number v-model="goawayForm.errorCode" :min="0" :max="13" style="width: 100px" />
              <el-input v-model="goawayForm.debug" placeholder="debug data" style="width: 160px" />
              <el-button size="small" type="danger" :disabled="status.state !== 'connected'" @click="doGoAway">{{ tr('发送 GOAWAY', 'Send GOAWAY') }}</el-button>
            </div>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('自定义原始 HTTP/2 帧 HEX', 'Custom Raw HTTP/2 Frame HEX') }}</span></div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" class="mono" :placeholder="tr('9B 帧头 + 载荷 HEX（默认示例为 PING 帧）', '9B header + payload HEX (default = PING frame)')" />
            <el-button type="primary" :disabled="status.state !== 'connected'" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
