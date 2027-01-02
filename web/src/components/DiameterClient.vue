<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('ops')

const config = reactive({
  host: '127.0.0.1',
  port: 3868,
  transport: 'tcp',
  originHost: 'nas01.example.com',
  originRealm: 'example.com',
  destinationHost: 'ocs.example.com',
  destinationRealm: 'example.com',
  hostIp: '127.0.0.1',
  vendorId: 10415,
  productName: 'ProtoSim-Diameter-Client',
  authAppIds: [1, 4],
  autoCer: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
  maxMessageBytes: 1048576,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  localAddr: '',
  peerState: 'CLOSED',
  peerOriginHost: '',
  peerOriginRealm: '',
  peerProductName: '',
  activeSessionId: '',
  lastCcReqNum: 0,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const history = ref([])
const lastAvps = ref([])
const lastRawHex = ref('')
const lastSummary = ref('')

const aarForm = reactive({
  username: 'alice',
  password: 'alice123',
  sessionId: '',
})

const ccrForm = reactive({
  reqType: 1,
  reqNum: 0,
  sessionId: '',
  username: 'alice',
  subId: '13800138001',
  serviceCtx: 'data.gprs@example.com',
  reqOctets: 10485760,
  reqSec: 300,
  usedOctets: 0,
  usedSec: 0,
  termCause: 1,
})

const strForm = reactive({
  sessionId: '',
  username: 'alice',
  termCause: 1,
})

const customForm = reactive({
  commandCode: 272,
  appId: 4,
  proxiable: true,
  avps: [
    { code: 263, vendorId: 0, mandatory: true, dataType: 'utf8', value: 'nas01.example.com;1;999' },
    { code: 264, vendorId: 0, mandatory: true, dataType: 'utf8', value: 'nas01.example.com' },
    { code: 296, vendorId: 0, mandatory: true, dataType: 'utf8', value: 'example.com' },
    { code: 283, vendorId: 0, mandatory: true, dataType: 'utf8', value: 'example.com' },
    { code: 416, vendorId: 0, mandatory: true, dataType: 'uint32', value: '1' },
    { code: 415, vendorId: 0, mandatory: true, dataType: 'uint32', value: '0' },
  ],
})

const rawHexInput = ref('')

const ccReqTypeOptions = computed(() => [
  { value: 1, label: tr('1 INITIAL_REQUEST (初始)', '1 INITIAL_REQUEST') },
  { value: 2, label: tr('2 UPDATE_REQUEST (更新)', '2 UPDATE_REQUEST') },
  { value: 3, label: tr('3 TERMINATION_REQUEST (结束)', '3 TERMINATION_REQUEST') },
  { value: 4, label: tr('4 EVENT_REQUEST (一次性事件)', '4 EVENT_REQUEST') },
])

const termCauseOptions = computed(() => [
  { value: 1, label: '1 DIAMETER_LOGOUT' },
  { value: 2, label: '2 SERVICE_NOT_PROVIDED' },
  { value: 3, label: '3 BAD_ANSWER' },
  { value: 4, label: '4 ADMINISTRATIVE' },
  { value: 5, label: '5 LINK_BROKEN' },
  { value: 6, label: '6 AUTH_EXPIRED' },
  { value: 8, label: '8 SESSION_TIMEOUT' },
])

const avpTypeOptions = computed(() => [
  { value: 'utf8', label: 'UTF8String' },
  { value: 'uint32', label: 'Unsigned32 / Enum' },
  { value: 'int32', label: 'Integer32' },
  { value: 'uint64', label: 'Unsigned64' },
  { value: 'address', label: 'Address (IP)' },
  { value: 'hex', label: 'OctetString (HEX)' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

const flatAvpRows = computed(() => {
  const rows = []
  const walk = (list, depth) => {
    for (const a of list || []) {
      rows.push({ ...a, depth, indent: `${'  '.repeat(depth)}${depth > 0 ? '└ ' : ''}` })
      if (Array.isArray(a.children) && a.children.length) {
        walk(a.children, depth + 1)
      }
    }
  }
  walk(lastAvps.value, 0)
  return rows
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 3868,
    vendorId: Number(config.vendorId) || 10415,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    maxMessageBytes: Number(config.maxMessageBytes) || 1048576,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) {
    Object.assign(status, s.status)
    if (s.status.activeSessionId && !strForm.sessionId) strForm.sessionId = s.status.activeSessionId
  }
  if (Array.isArray(s.history)) history.value = s.history
  if (Array.isArray(s.lastAvps)) lastAvps.value = s.lastAvps
  if (s.lastRawHex !== undefined) lastRawHex.value = s.lastRawHex
  if (s.lastSummary !== undefined) lastSummary.value = s.lastSummary
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 Diameter 服务端', 'Please connect to the Diameter server first'))
    return false
  }
  return true
}

function notifyResult(res) {
  if (!res) return
  const ok = res.resultCode >= 2000 && res.resultCode < 3000
  ElMessage[ok ? 'success' : 'warning'](`${res.command}: ${res.resultCode} ${res.resultName || ''} (${res.latencyMs}ms)`)
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onCER() {
  if (!ensureConnected()) return
  try { const r = await invoke('send_cer'); applySnap(r, false); notifyResult(r?.result) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onDWR() {
  if (!ensureConnected()) return
  try { const r = await invoke('send_dwr'); applySnap(r, false); notifyResult(r?.result) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onDPR() {
  if (!ensureConnected()) return
  try { const r = await invoke('send_dpr', { cause: 0 }); applySnap(r, false); notifyResult(r?.result) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onAAR() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('send_aar', {
      username: aarForm.username.trim(),
      password: aarForm.password,
      sessionId: aarForm.sessionId.trim(),
      extraAvps: [],
    })
    applySnap(r, false)
    if (r?.status?.activeSessionId) {
      strForm.sessionId = r.status.activeSessionId
      ccrForm.sessionId = r.status.activeSessionId
    }
    notifyResult(r?.result)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onCCR() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('send_ccr', {
      reqType: Number(ccrForm.reqType) || 1,
      reqNum: Number(ccrForm.reqNum) || 0,
      sessionId: ccrForm.sessionId.trim(),
      username: ccrForm.username.trim(),
      subId: ccrForm.subId.trim(),
      serviceCtx: ccrForm.serviceCtx.trim(),
      reqOctets: Number(ccrForm.reqOctets) || 0,
      reqSec: Number(ccrForm.reqSec) || 0,
      usedOctets: Number(ccrForm.usedOctets) || 0,
      usedSec: Number(ccrForm.usedSec) || 0,
      termCause: Number(ccrForm.termCause) || 1,
      extraAvps: [],
    })
    applySnap(r, false)
    if (r?.result?.resultCode === 2001) {
      if (ccrForm.reqType === 1) {
        ccrForm.reqNum = 1
        ccrForm.sessionId = r?.status?.activeSessionId || ccrForm.sessionId
        strForm.sessionId = ccrForm.sessionId
      } else if (ccrForm.reqType === 2) {
        ccrForm.reqNum = (Number(ccrForm.reqNum) || 0) + 1
      } else if (ccrForm.reqType === 3) {
        ccrForm.reqNum = 0
        ccrForm.sessionId = ''
      }
    }
    notifyResult(r?.result)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSTR() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('send_str', {
      sessionId: strForm.sessionId.trim(),
      username: strForm.username.trim(),
      termCause: Number(strForm.termCause) || 1,
    })
    applySnap(r, false)
    notifyResult(r?.result)
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addCustomAVP() {
  customForm.avps.push({ code: 281, vendorId: 0, mandatory: false, dataType: 'utf8', value: '' })
}
function removeCustomAVP(idx) {
  customForm.avps.splice(idx, 1)
}
async function onSendCustom() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('send_custom', {
      commandCode: Number(customForm.commandCode) || 272,
      appId: Number(customForm.appId) || 0,
      proxiable: Boolean(customForm.proxiable),
      avps: customForm.avps.map((a) => ({
        code: Number(a.code) || 0,
        vendorId: Number(a.vendorId) || 0,
        mandatory: Boolean(a.mandatory),
        dataType: a.dataType,
        value: String(a.value ?? ''),
      })),
    })
    applySnap(r, false)
    notifyResult(r?.result)
    tab.value = 'avp'
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSendRaw() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_raw', { hex: rawHexInput.value }), false)
    ElMessage.success(tr('已发送原始 Diameter HEX 报文', 'Raw Diameter HEX sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onClearHistory() {
  try { applySnap(await invoke('clear_history'), false) } catch {}
}
function inspectHistoryRow(row) {
  lastAvps.value = Array.isArray(row?.avps) ? row.avps : []
  lastRawHex.value = row?.rawHex || ''
  lastSummary.value = `${row?.command || ''} hbh=${row?.hopByHopId || ''} rc=${row?.resultCode || ''}`
  tab.value = 'avp'
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('diameter:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <el-tag size="small" :type="status.peerState === 'OPEN' ? 'success' : 'info'" class="mono">Peer: {{ status.peerState }}</el-tag>
          <span v-if="status.peerOriginHost" class="muted mono" style="font-size: 11px">{{ status.peerOriginHost }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :disabled="status.state !== 'connected'" @click="onCER">CER</el-button>
          <el-button size="small" :disabled="status.state !== 'connected'" @click="onDWR">DWR</el-button>
          <el-button size="small" type="warning" :disabled="status.state !== 'connected'" @click="onDPR">DPR</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="96px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 125px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 90px" /></el-form-item>
        <el-form-item label="Origin-Host"><el-input v-model="config.originHost" :disabled="running" class="mono" style="width: 155px" /></el-form-item>
        <el-form-item label="Origin-Realm"><el-input v-model="config.originRealm" :disabled="running" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item label="Dest-Host"><el-input v-model="config.destinationHost" :disabled="running" class="mono" style="width: 145px" /></el-form-item>
        <el-form-item label="Dest-Realm"><el-input v-model="config.destinationRealm" :disabled="running" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('自动 CER', 'Auto CER')"><el-checkbox v-model="config.autoCer" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 94px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('AAR / CCR / STR', 'AAR / CCR / STR')" name="ops">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('认证授权 (AAR / AAA, App=1, 密码日志脱敏)', 'Authentication (AAR / AAA, App=1, Password Redacted)') }}</span></div>
            <el-form inline size="small" label-width="92px">
              <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="aarForm.username" class="mono" style="width: 130px" /></el-form-item>
              <el-form-item :label="tr('口令', 'Password')"><el-input v-model="aarForm.password" type="password" show-password class="mono" style="width: 145px" /></el-form-item>
              <el-form-item label="Session-Id"><el-input v-model="aarForm.sessionId" class="mono" :placeholder="tr('留空自动生成', 'Auto if blank')" style="width: 220px" /></el-form-item>
              <el-form-item><el-button type="primary" :disabled="status.state !== 'connected'" @click="onAAR">{{ tr('发送 AAR', 'Send AAR') }}</el-button></el-form-item>
            </el-form>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('在线计费控制 (CCR / CCA, App=4, RFC 8506)', 'Credit-Control (CCR / CCA, App=4, RFC 8506)') }}</span></div>
            <el-form inline size="small" label-width="110px">
              <el-form-item :label="tr('请求类型', 'Request Type')">
                <el-select v-model="ccrForm.reqType" style="width: 215px">
                  <el-option v-for="o in ccReqTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item label="CC-Req-Number"><el-input-number v-model="ccrForm.reqNum" :min="0" style="width: 90px" /></el-form-item>
              <el-form-item label="Session-Id"><el-input v-model="ccrForm.sessionId" class="mono" :placeholder="tr('留空自动生成/复用', 'Auto / reuse active')" style="width: 210px" /></el-form-item>
              <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="ccrForm.username" class="mono" style="width: 120px" /></el-form-item>
              <el-form-item label="Subscription-Id"><el-input v-model="ccrForm.subId" class="mono" style="width: 140px" /></el-form-item>
              <el-form-item label="Service-Ctx"><el-input v-model="ccrForm.serviceCtx" class="mono" style="width: 180px" /></el-form-item>
              <el-form-item :label="tr('请求流量 (B)', 'Req Octets')"><el-input-number v-model="ccrForm.reqOctets" :min="0" :step="1048576" style="width: 135px" /></el-form-item>
              <el-form-item :label="tr('请求时长 (s)', 'Req Time (s)')"><el-input-number v-model="ccrForm.reqSec" :min="0" :step="60" style="width: 105px" /></el-form-item>
              <el-form-item :label="tr('已用流量 (B)', 'Used Octets')"><el-input-number v-model="ccrForm.usedOctets" :min="0" :step="1048576" style="width: 135px" /></el-form-item>
              <el-form-item :label="tr('已用时长 (s)', 'Used Time (s)')"><el-input-number v-model="ccrForm.usedSec" :min="0" :step="60" style="width: 105px" /></el-form-item>
              <el-form-item v-if="ccrForm.reqType === 3" :label="tr('结束原因', 'Term Cause')">
                <el-select v-model="ccrForm.termCause" style="width: 195px">
                  <el-option v-for="o in termCauseOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item><el-button type="primary" :disabled="status.state !== 'connected'" @click="onCCR">{{ tr('发送 CCR', 'Send CCR') }}</el-button></el-form-item>
            </el-form>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('会话终止 (STR / STA)', 'Session Termination (STR / STA)') }}</span></div>
            <el-form inline size="small" label-width="96px">
              <el-form-item label="Session-Id"><el-input v-model="strForm.sessionId" class="mono" style="width: 240px" /></el-form-item>
              <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="strForm.username" class="mono" style="width: 120px" /></el-form-item>
              <el-form-item :label="tr('结束原因', 'Term Cause')">
                <el-select v-model="strForm.termCause" style="width: 205px">
                  <el-option v-for="o in termCauseOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item><el-button type="warning" :disabled="status.state !== 'connected'" @click="onSTR">{{ tr('发送 STR', 'Send STR') }}</el-button></el-form-item>
            </el-form>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('AVP 查看器与构造器', 'AVP Viewer & Builder')" name="avp">
        <div style="display: grid; grid-template-columns: 1fr 1.15fr; gap: 10px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column">
            <div class="section-title">
              <span>{{ tr('自定义 AVP 命令构造', 'Custom AVP Builder') }}</span>
              <div class="toolbar-group">
                <el-button size="small" :icon="Plus" @click="addCustomAVP">{{ tr('加 AVP', 'Add AVP') }}</el-button>
                <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="onSendCustom">{{ tr('发送', 'Send') }}</el-button>
              </div>
            </div>
            <el-form inline size="small" label-width="82px" style="margin-bottom: 6px">
              <el-form-item label="Cmd Code"><el-input-number v-model="customForm.commandCode" :min="1" style="width: 96px" /></el-form-item>
              <el-form-item label="App ID"><el-input-number v-model="customForm.appId" :min="0" style="width: 82px" /></el-form-item>
              <el-form-item label="P-bit"><el-checkbox v-model="customForm.proxiable" /></el-form-item>
            </el-form>
            <el-table :data="customForm.avps" border size="small" max-height="290">
              <el-table-column label="Code" width="76"><template #default="{ row }"><el-input-number v-model="row.code" :min="1" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
              <el-table-column label="Vendor" width="72"><template #default="{ row }"><el-input-number v-model="row.vendorId" :min="0" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
              <el-table-column label="M" width="38" align="center"><template #default="{ row }"><el-checkbox v-model="row.mandatory" /></template></el-table-column>
              <el-table-column :label="tr('类型', 'Type')" width="118">
                <template #default="{ row }">
                  <el-select v-model="row.dataType" size="small" style="width: 100%">
                    <el-option v-for="o in avpTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column :label="tr('值', 'Value')" min-width="115"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
              <el-table-column width="38" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="removeCustomAVP($index)" /></template></el-table-column>
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column">
            <div class="section-title">
              <span>{{ tr('AVP 解析视图（递归含 Grouped）', 'AVP Viewer (Recursive Grouped)') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ lastSummary }}</span>
            </div>
            <el-table :data="flatAvpRows" border stripe size="small" max-height="270" :empty-text="tr('发送请求或点击历史记录查看 AVP', 'Send a command or click a history row')">
              <el-table-column :label="tr('AVP 名称', 'AVP Name')" min-width="185" class-name="mono">
                <template #default="{ row }"><span style="white-space: pre">{{ row.indent }}</span>{{ row.name }} ({{ row.code }})</template>
              </el-table-column>
              <el-table-column prop="flagText" label="Flags" width="60" align="center" class-name="mono" />
              <el-table-column prop="length" label="Len" width="54" align="right" class-name="mono" />
              <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="95" class-name="mono" />
              <el-table-column :label="tr('解析值', 'Value')" min-width="155">
                <template #default="{ row }">
                  <div class="mono" style="white-space: normal; word-break: break-all">
                    <el-tag v-if="row.redacted" size="small" type="warning">{{ row.value }}</el-tag>
                    <span v-else>{{ row.value }}</span>
                  </div>
                </template>
              </el-table-column>
            </el-table>
            <div v-if="lastRawHex" class="muted mono" style="font-size: 11px; margin-top: 6px; word-break: break-all">
              HEX ({{ tr('已脱敏', 'Redacted') }}): {{ lastRawHex }}
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('事务历史与原始 HEX', 'History & Raw HEX')" name="history">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 0; display: flex; flex-direction: column">
            <div class="section-title">
              <span>{{ tr(`交互历史 (${history.length}) — 点击行在 AVP 查看器中展开`, `History (${history.length}) — click row to inspect AVPs`) }}</span>
              <el-button size="small" :icon="Delete" @click="onClearHistory">{{ tr('清空', 'Clear') }}</el-button>
            </div>
            <div class="table-scroll" style="flex: 1">
              <el-table :data="history" height="100%" border stripe size="small" @row-click="inspectHistoryRow" :empty-text="tr('暂无交互记录', 'No transactions yet')">
                <el-table-column prop="time" :label="tr('时间', 'Time')" width="98" class-name="mono" />
                <el-table-column prop="command" :label="tr('命令', 'Cmd')" width="70" align="center" class-name="mono" />
                <el-table-column prop="appId" label="App" width="54" align="right" class-name="mono" />
                <el-table-column prop="hopByHopId" label="Hop-by-Hop" width="106" class-name="mono" />
                <el-table-column :label="tr('结果码', 'Result-Code')" min-width="210">
                  <template #default="{ row }">
                    <el-tag size="small" :type="row.resultCode >= 2000 && row.resultCode < 3000 ? 'success' : 'danger'" class="mono">
                      {{ row.resultCode }} {{ row.resultName }}
                    </el-tag>
                    <el-tag v-if="row.errorFlag" size="small" type="danger" style="margin-left: 4px">E=1</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="sessionId" label="Session-Id" min-width="175" class-name="mono" show-overflow-tooltip />
                <el-table-column prop="latencyMs" :label="tr('耗时(ms)', 'RTT (ms)')" width="84" align="right" class-name="mono" />
              </el-table>
            </div>
            <div style="display: flex; gap: 8px; margin-top: 8px">
              <el-input v-model="rawHexInput" class="mono" :placeholder="tr('自定义原始 Diameter 报文 HEX（20B 报头 + AVP）', 'Custom raw Diameter packet HEX (20B header + AVPs)')" />
              <el-button type="primary" :disabled="status.state !== 'connected'" @click="onSendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
