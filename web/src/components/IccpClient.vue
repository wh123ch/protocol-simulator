<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Search, Delete, Plus, Download, Upload } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import { mergePollResults } from '../utils/polls'

defineProps({ running: Boolean })

const tab = ref('browse')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 102,
  tlsMode: 'off',
  skipTlsVerify: true,
  certsDir: '',
  connectTimeoutMs: 5000,
  responseTimeoutMs: 4000,
  maxPduSize: 65000,
  maxOutstanding: 10,
  tpduSize: 1024,
  callingTsap: '00 01',
  calledTsap: '00 01',
  callingSsel: '00 01',
  calledSsel: '00 01',
  callingPsel: '00 00 00 01',
  calledPsel: '00 00 00 01',
  callingApTitle: '1.1.1.999.2',
  callingAeQual: 12,
  calledApTitle: '1.1.1.999.1',
  calledAeQual: 12,
  authEnabled: false,
  authPassword: '',
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  keepAliveSec: 30,
  autoBootstrap: true,
  autoResubscribe: true,
  compatLegacyVersionVar: false,
  compatTwoFieldDataSetName: false,
  showImPayloadInLog: false,
})

const status = reactive({
  state: 'stopped', connected: false, remoteAddr: '', localAddr: '', tlsActive: false,
  tpduSize: 1024, maxPduSize: 65000, peerVersion: '', peerFeatures: '', bilateralTableId: '',
  lastError: '', totalSent: 0, totalOk: 0, totalErr: 0, reports: 0, events: 0, infoMessagesCount: 0,
})

const browsed = reactive({ domains: [], vmdVars: [], aaVars: [], domVars: {}, domDS: {} })
const selectedDomain = ref('__ALL__')
const lastInfo = ref(null)
const reports = ref([])
const events = ref([])
const infoMessages = ref([])
const polls = ref([])

const opForm = reactive({
  scope: 'domain', domainId: 'ICC1', itemId: 'PT_Real', valueType: 'float32', rawValue: '231.5',
  dsDomain: 'ICC1', dsName: 'DS_Dyn1', dsMembers: 'ICC1/Transfer_Set_Name\nICC1/Transfer_Set_Time_Stamp\nICC1/DSConditions_Detected\nICC1/PT_RealQ',
})
const opResult = ref(null)

const dstsForm = reactive({
  domain: 'ICC1', tsName: 'DSTransferSet1', dsDomain: 'ICC1', dsName: 'DS_Meas',
  interval: 2, integrityCheck: 10, bufferTime: 0, tle: 60,
  rbe: true, condInterval: true, condIntegrity: false, condChange: true,
})

const imForm = reactive({ domain: 'ICC1', infoRef: 1, localRef: 1, msgId: 1, capacity: 64, text: 'Hello ICCP' })

const ctrlForm = reactive({
  domain: 'ICC1', device: 'CB_101', valueType: 'integer', rawValue: '2',
  tag: 1, armed: true, reason: 'Planned work',
})
const ctrlResult = ref(null)

const transportOptions = computed(() => [
  { value: 'off', label: 'TCP' },
  { value: 'tls', label: 'TLS' },
  { value: 'mtls', label: 'mTLS' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已关联', 'Associated')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return mapStatus(tr('未连接', 'Disconnected'))
  }
})

const browseVarRows = computed(() => {
  const rows = []
  if (selectedDomain.value === '__ALL__' || selectedDomain.value === '__VCC__') {
    for (const v of browsed.vmdVars || []) rows.push({ scope: 'vmd', domainId: '', itemId: v })
    for (const v of browsed.aaVars || []) rows.push({ scope: 'aa', domainId: '', itemId: v })
  }
  for (const d of browsed.domains || []) {
    if (selectedDomain.value !== '__ALL__' && selectedDomain.value !== d) continue
    for (const v of browsed.domVars?.[d] || []) rows.push({ scope: 'domain', domainId: d, itemId: v })
  }
  return rows
})

const browseDSRows = computed(() => {
  const rows = []
  for (const d of browsed.domains || []) {
    for (const ds of browsed.domDS?.[d] || []) rows.push({ scope: 'domain', domainId: d, itemId: ds })
  }
  return rows
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || (config.tlsMode !== 'off' ? 3782 : 102),
    reconnectIntervalMs: Math.min(60000, Math.max(500, Number(config.reconnectIntervalMs) || 3000)),
  }
}
defineExpose({ buildConfigPayload })

function applySnap(snap, includeConfig = false) {
  if (!snap) return
  if (includeConfig && snap.config) Object.assign(config, snap.config)
  if (snap.status) Object.assign(status, snap.status)
  if (Array.isArray(snap.reports)) reports.value = snap.reports
  if (Array.isArray(snap.events)) events.value = snap.events
  if (Array.isArray(snap.infoMessages)) infoMessages.value = snap.infoMessages
  if (Array.isArray(snap.polls)) mergePollResults(polls.value, snap.polls)
}

function formatDV(v) {
  if (!v) return '-'
  if (v.type === 'boolean') return String(Boolean(v.boolVal))
  if (v.type === 'bit-string') return `b'${v.strVal || ''}'`
  if (v.type === 'integer' || v.type === 'bcd') return String(v.intVal ?? 0)
  if (v.type === 'unsigned') return String(v.uintVal ?? 0)
  if (v.type === 'float32' || v.type === 'float64') return String(v.floatVal ?? 0)
  if (v.type === 'structure' || v.type === 'array') return JSON.stringify(v.children || [])
  return v.strVal ?? ''
}

function buildDV(type, raw) {
  const s = String(raw ?? '').trim()
  if (type === 'boolean') return { type, boolVal: ['1', 'true', 'yes', 'on'].includes(s.toLowerCase()) }
  if (type === 'integer') return { type, intVal: Number.parseInt(s, 10) || 0 }
  if (type === 'unsigned') return { type, uintVal: Math.max(0, Number.parseInt(s, 10) || 0) }
  if (type === 'float32' || type === 'float64') return { type, floatVal: Number(s) || 0 }
  return { type, strVal: String(raw ?? '') }
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先建立 ICCP 关联', 'Please establish an ICCP association first'))
    return false
  }
  return true
}

function onTransportChange(v) {
  if (v !== 'off' && config.port === 102) config.port = 3782
  if (v === 'off' && config.port === 3782) config.port = 102
}

async function onReconnect() { try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function onClearStats() { try { applySnap(await invoke('clear_stats'), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function onClearReports() { try { applySnap(await invoke('clear_reports'), false) } catch (e) { ElMessage.error(formatError(e)) } }

async function onIdentify() {
  if (!ensureConnected()) return
  try { lastInfo.value = await invoke('identify') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onBrowse() {
  if (!ensureConnected()) return
  try {
    const res = await invoke('browse_model')
    Object.assign(browsed, res)
    ElMessage.success(tr(`发现 ${browsed.domains.length} 个 Domain`, `Found ${browsed.domains.length} domain(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function targetObj() {
  if (opForm.scope === 'vmd') return { scope: 'vmd', itemId: opForm.itemId.trim() }
  if (opForm.scope === 'aa') return { scope: 'aa', itemId: opForm.itemId.trim() }
  return { scope: 'domain', domainId: opForm.domainId.trim(), itemId: opForm.itemId.trim() }
}

async function pickAndRead(row) {
  opForm.scope = row.scope
  opForm.domainId = row.domainId
  opForm.itemId = row.itemId
  tab.value = 'ops'
  await onReadVar()
}

async function onReadVar() {
  if (!ensureConnected()) return
  try { opResult.value = { kind: 'Read', ...(await invoke('read', { isListName: false, variables: [targetObj()] })) } } catch (e) { ElMessage.error(formatError(e)) }
}

async function onVarAttrs() {
  if (!ensureConnected()) return
  try { opResult.value = { kind: 'VarAttrs', ...(await invoke('get_var_attrs', targetObj())) } } catch (e) { ElMessage.error(formatError(e)) }
}

async function onWriteVar() {
  if (!ensureConnected()) return
  try { opResult.value = { kind: 'Write', ...(await invoke('write', { spec: { isListName: false, variables: [targetObj()] }, values: [buildDV(opForm.valueType, opForm.rawValue)] })) } } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDefineDS() {
  if (!ensureConnected()) return
  try {
    const members = opForm.dsMembers.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean).map((line) => {
      const idx = line.indexOf('/')
      return idx > 0 ? { scope: 'domain', domainId: line.slice(0, idx), itemId: line.slice(idx + 1) } : { scope: 'vmd', itemId: line }
    })
    opResult.value = { kind: 'DefineDS', ...(await invoke('define_dataset', { listName: { scope: 'domain', domainId: opForm.dsDomain, itemId: opForm.dsName }, members })) }
    ElMessage.success(tr('已定义 DataSet', 'DataSet defined'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReadDS(row) {
  if (!ensureConnected()) return
  try {
    opResult.value = { kind: 'ReadDS', ...(await invoke('read', { isListName: true, listName: row })) }
    tab.value = 'ops'
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDeleteDS(row) {
  if (!ensureConnected()) return
  try {
    await invoke('delete_dataset', row)
    await onBrowse()
  } catch (e) { ElMessage.error(formatError(e)) }
}

function buildDSTSParams(active) {
  let mask = 0
  if (dstsForm.condInterval) mask |= 0x80
  if (dstsForm.condIntegrity) mask |= 0x40
  if (dstsForm.condChange) mask |= 0x20
  return {
    dataSetName: { scope: 'domain', domainId: dstsForm.dsDomain, itemId: dstsForm.dsName },
    startTime: 0,
    interval: Number(dstsForm.interval) || 0,
    tle: Number(dstsForm.tle) || 60,
    bufferTime: Number(dstsForm.bufferTime) || 0,
    integrityCheck: Number(dstsForm.integrityCheck) || 0,
    dsConditionsRequested: mask,
    blockData: false,
    critical: false,
    rbe: Boolean(dstsForm.rbe),
    allChangesReported: false,
    status: active,
    eventCodeRequested: 0,
  }
}

async function onAllocDSTS() {
  if (!ensureConnected()) return
  try {
    const res = await invoke('alloc_dsts', { domain: dstsForm.domain })
    if (res?.transferSet?.itemId) dstsForm.tsName = res.transferSet.itemId
    ElMessage.success(tr(`已分配 ${dstsForm.tsName}`, `Allocated ${dstsForm.tsName}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onStartDSTS() {
  if (!ensureConnected()) return
  try {
    await invoke('start_dsts', { domain: dstsForm.domain, tsName: dstsForm.tsName, params: buildDSTSParams(true) })
    ElMessage.success(tr(`已启动 ${dstsForm.tsName}`, `Started ${dstsForm.tsName}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onStopDSTS() {
  if (!ensureConnected()) return
  try {
    await invoke('stop_dsts', { domain: dstsForm.domain, tsName: dstsForm.tsName, params: buildDSTSParams(false) })
    ElMessage.success(tr(`已停止 ${dstsForm.tsName}`, `Stopped ${dstsForm.tsName}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSetIM(en) {
  if (!ensureConnected()) return
  try {
    await invoke('set_im_transfer', { enabled: en })
    ElMessage.success(en ? tr('已开启 IM_Transfer_Set', 'IM_Transfer_Set enabled') : tr('已关闭 IM_Transfer_Set', 'IM_Transfer_Set disabled'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendIM() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_im', { ...imForm, infoRef: Number(imForm.infoRef), localRef: Number(imForm.localRef), msgId: Number(imForm.msgId), capacity: Number(imForm.capacity) }), false)
    ElMessage.success(tr('已发送信息报文', 'Info message sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSelectSBO() {
  if (!ensureConnected()) return
  try { ctrlResult.value = { kind: 'SelectSBO', ...(await invoke('select_sbo', { domain: ctrlForm.domain, device: ctrlForm.device })) } } catch (e) { ElMessage.error(formatError(e)) }
}

async function onOperate() {
  if (!ensureConnected()) return
  try { ctrlResult.value = { kind: 'Operate', ...(await invoke('operate', { domain: ctrlForm.domain, device: ctrlForm.device, value: buildDV(ctrlForm.valueType, ctrlForm.rawValue) })) } } catch (e) { ElMessage.error(formatError(e)) }
}

async function onGetTag() {
  if (!ensureConnected()) return
  try { ctrlResult.value = { kind: 'GetTag', ...(await invoke('get_tag', { domain: ctrlForm.domain, device: ctrlForm.device })) } } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSetTag() {
  if (!ensureConnected()) return
  try { ctrlResult.value = { kind: 'SetTag', ...(await invoke('set_tag', { domain: ctrlForm.domain, device: ctrlForm.device, tag: { tag: Number(ctrlForm.tag), armed: ctrlForm.armed, reason: ctrlForm.reason } })) } } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({ id: `iccp-poll-${Date.now()}`, name: `Poll ${polls.value.length + 1}`, enabled: false, isListName: false, scope: 'domain', domainId: 'ICC1', itemId: 'PT_RealQ', intervalMs: 1000, okCount: 0, errCount: 0, lastLatencyMs: 0, lastValue: '', lastError: '' })
}
async function savePolls() {
  try { polls.value = (await invoke('set_polls', polls.value)) || []; ElMessage.success(tr('轮询任务已保存', 'Poll tasks saved')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function exportPolls() {
  const saved = await saveTextFile('iccp-poll-tasks.json', JSON.stringify(polls.value, null, 2))
  if (saved) ElMessage.success(tr(`已导出至 ${saved}`, `Exported to ${saved}`))
}
async function importPolls() {
  try {
    const txt = await openTextFile(tr('导入 ICCP 轮询任务', 'Import ICCP Poll Tasks'), '*.json')
    if (!txt) return
    polls.value = (await invoke('set_polls', JSON.parse(txt))) || []
  } catch (e) { ElMessage.error(formatError(e)) }
}

let pollTimer = null
const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('iccp:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(async () => {
    try { applySnap(await invoke('get_snapshot'), false) } catch {}
  }, 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="toolbar" style="margin-bottom: 6px">
        <div class="toolbar-group">
          <span class="muted">{{ tr('服务端', 'Server') }}</span><el-input v-model="config.host" :disabled="running" class="mono" style="width: 120px" size="small" />
          <span class="muted">{{ tr('传输层', 'Transport') }}</span>
          <el-select v-model="config.tlsMode" :disabled="running" style="width: 82px" size="small" @change="onTransportChange">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
          <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" size="small" />
          <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 88px" size="small" />
          <el-button link type="primary" size="small" @click="showAdv = !showAdv">{{ showAdv ? tr('收起高级参数', 'Hide Adv') : tr('展开 OSI/认证/兼容', 'OSI / Auth / Compat') }}</el-button>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
          <el-button size="small" @click="onClearStats">{{ tr('清零', 'Reset') }}</el-button>
        </div>
      </div>

      <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
        <el-form inline label-width="112px" size="small">
          <el-form-item label="Calling AP-Title"><el-input v-model="config.callingApTitle" :disabled="running" class="mono" style="width: 120px" /></el-form-item>
          <el-form-item label="Calling AE-Qual"><el-input-number v-model="config.callingAeQual" :disabled="running" :min="0" style="width: 80px" /></el-form-item>
          <el-form-item :label="tr('ACSE 认证', 'ACSE Auth')">
            <el-switch v-model="config.authEnabled" :disabled="running" />
            <el-input v-if="config.authEnabled" v-model="config.authPassword" :disabled="running" show-password style="width: 120px; margin-left: 6px" />
          </el-form-item>
          <el-form-item :label="tr('跳过证书校验', 'Skip TLS Verify')"><el-checkbox v-model="config.skipTlsVerify" :disabled="running" /></el-form-item>
          <el-form-item :label="tr('兼容选项', 'Compat')">
            <el-checkbox v-model="config.compatLegacyVersionVar">TASE2_Version</el-checkbox>
            <el-checkbox v-model="config.compatTwoFieldDataSetName">2-field DSName</el-checkbox>
            <el-checkbox v-model="config.showImPayloadInLog">{{ tr('明文 IM 日志', 'IM Debug Text') }}</el-checkbox>
          </el-form-item>
        </el-form>
      </div>

      <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding-top: 6px; border-top: 1px dashed var(--border); font-size: 12px">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-tag v-if="status.tlsActive" type="success" size="small">TLS</el-tag>
        <span v-if="status.peerVersion" class="mono muted">Ver={{ status.peerVersion }}</span>
        <span v-if="status.peerFeatures" class="mono muted">Feat={{ status.peerFeatures }}</span>
        <span v-if="status.bilateralTableId" class="mono muted">BLT={{ status.bilateralTableId }}</span>
        <span class="mono muted">TX={{ status.totalSent }} OK={{ status.totalOk }} ERR={{ status.totalErr }} RPT={{ status.reports }} EVT={{ status.events }} IM={{ status.infoMessagesCount }}</span>
        <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('浏览 (Block 1)', 'Browse (Block 1)')" name="browse">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto">
          <div class="toolbar" style="margin-bottom: 0">
            <div class="toolbar-group">
              <el-button size="small" @click="onIdentify">Identify</el-button>
              <el-button size="small" type="primary" :icon="Search" @click="onBrowse">{{ tr('浏览模型', 'Browse Model') }}</el-button>
              <el-select v-model="selectedDomain" size="small" style="width: 140px">
                <el-option value="__ALL__" :label="tr('全部', 'All')" />
                <el-option value="__VCC__" label="VCC / AA" />
                <el-option v-for="d in browsed.domains" :key="d" :value="d" :label="d" />
              </el-select>
            </div>
            <span v-if="lastInfo?.identify" class="mono muted">{{ lastInfo.identify.vendorName }} / {{ lastInfo.identify.modelName }} / {{ lastInfo.identify.revision }}</span>
          </div>
          <el-table :data="browseVarRows" border stripe size="small" max-height="220">
            <el-table-column label="Scope/Domain" width="120" class-name="mono"><template #default="{ row }">{{ row.domainId || row.scope }}</template></el-table-column>
            <el-table-column prop="itemId" label="ItemID" min-width="240" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="100" align="center">
              <template #default="{ row }"><el-button link type="primary" @click="pickAndRead(row)">{{ tr('读取', 'Read') }}</el-button></template>
            </el-table-column>
          </el-table>
          <el-table :data="browseDSRows" border stripe size="small" max-height="150">
            <el-table-column prop="domainId" label="Domain" width="120" class-name="mono" />
            <el-table-column prop="itemId" label="DataSet" min-width="220" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="140" align="center">
              <template #default="{ row }">
                <el-button link type="primary" @click="onReadDS(row)">{{ tr('读取', 'Read') }}</el-button>
                <el-button link type="danger" @click="onDeleteDS(row)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('读写 / DataSet', 'Read/Write / DataSet')" name="ops">
        <div style="display: flex; flex-direction: column; gap: 8px; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <el-form inline size="small" label-width="76px">
              <el-form-item label="Scope"><el-select v-model="opForm.scope" style="width: 90px"><el-option value="domain" label="domain" /><el-option value="vmd" label="vmd" /><el-option value="aa" label="aa" /></el-select></el-form-item>
              <el-form-item v-if="opForm.scope === 'domain'" label="Domain"><el-input v-model="opForm.domainId" class="mono" style="width: 100px" /></el-form-item>
              <el-form-item label="ItemID"><el-input v-model="opForm.itemId" class="mono" style="width: 185px" /></el-form-item>
              <el-form-item><el-button type="primary" @click="onReadVar">Read</el-button><el-button @click="onVarAttrs">GetVarAttrs</el-button></el-form-item>
            </el-form>
            <el-form inline size="small" label-width="76px" style="margin-top: 6px">
              <el-form-item :label="tr('类型', 'Type')"><el-select v-model="opForm.valueType" style="width: 115px"><el-option value="float32" label="float32" /><el-option value="integer" label="integer" /><el-option value="boolean" label="boolean" /><el-option value="bit-string" label="bit-string" /><el-option value="visible-string" label="visible-string" /></el-select></el-form-item>
              <el-form-item :label="tr('值', 'Value')"><el-input v-model="opForm.rawValue" class="mono" style="width: 180px" /></el-form-item>
              <el-form-item><el-button type="warning" @click="onWriteVar">Write</el-button></el-form-item>
            </el-form>
          </div>
          <div v-if="opResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ opResult.kind }}</span><span class="mono muted">{{ (opResult.latencyMs ?? 0).toFixed(2) }} ms</span></div>
            <div v-if="opResult.typeSpec" class="mono">{{ opResult.typeSpec }}</div>
            <el-table v-else-if="opResult.results?.length" :data="opResult.results" size="small" border>
              <el-table-column type="index" width="44" />
              <el-table-column label="OK" width="66" align="center"><template #default="{ row }"><el-tag size="small" :type="row.ok ? 'success' : 'danger'">{{ row.ok ? 'OK' : 'ERR' }}</el-tag></template></el-table-column>
              <el-table-column :label="tr('结果', 'Result')" min-width="240" class-name="mono"><template #default="{ row }">{{ row.ok ? (row.value ? formatDV(row.value) : 'OK') : row.errorName }}</template></el-table-column>
            </el-table>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>DefineNamedVariableList</span><el-button size="small" type="primary" @click="onDefineDS">{{ tr('创建 DataSet', 'Define') }}</el-button></div>
            <el-form inline size="small" label-width="76px">
              <el-form-item label="Domain"><el-input v-model="opForm.dsDomain" class="mono" style="width: 110px" /></el-form-item>
              <el-form-item :label="tr('名称', 'Name')"><el-input v-model="opForm.dsName" class="mono" style="width: 140px" /></el-form-item>
            </el-form>
            <el-input v-model="opForm.dsMembers" type="textarea" :rows="3" class="mono" />
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`DSTS 报告 (${reports.length})`, `DSTS Reports (${reports.length})`)" name="dsts">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <el-form inline size="small" label-width="78px">
              <el-form-item label="Domain"><el-input v-model="dstsForm.domain" class="mono" style="width: 82px" /></el-form-item>
              <el-form-item label="DSTS"><el-input v-model="dstsForm.tsName" class="mono" style="width: 132px" /></el-form-item>
              <el-form-item label="DataSet"><el-input v-model="dstsForm.dsName" class="mono" style="width: 110px" /></el-form-item>
              <el-form-item :label="tr('周期(s)', 'Int(s)')"><el-input-number v-model="dstsForm.interval" :min="0" style="width: 72px" /></el-form-item>
              <el-form-item :label="tr('缓冲(s)', 'Buf(s)')"><el-input-number v-model="dstsForm.bufferTime" :min="0" style="width: 72px" /></el-form-item>
              <el-form-item>
                <el-checkbox v-model="dstsForm.rbe">RBE</el-checkbox>
                <el-checkbox v-model="dstsForm.condInterval">Interval</el-checkbox>
                <el-checkbox v-model="dstsForm.condChange">Change</el-checkbox>
              </el-form-item>
            </el-form>
            <div class="toolbar-group" style="margin-top: 6px">
              <el-button size="small" @click="onAllocDSTS">{{ tr('申请 Next_DSTS', 'Alloc Next_DSTS') }}</el-button>
              <el-button size="small" type="primary" @click="onStartDSTS">{{ tr('启动 DSTS', 'Start DSTS') }}</el-button>
              <el-button size="small" type="warning" @click="onStopDSTS">{{ tr('停止 DSTS', 'Stop DSTS') }}</el-button>
              <el-button size="small" :icon="Delete" @click="onClearReports">{{ tr('清空记录', 'Clear') }}</el-button>
            </div>
          </div>
          <div class="table-scroll">
            <el-table :data="reports" height="100%" border stripe size="small">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="98" class-name="mono" />
              <el-table-column prop="target" :label="tr('目标', 'Target')" width="180" class-name="mono" />
              <el-table-column :label="tr('内容', 'Values')" min-width="260" class-name="mono">
                <template #default="{ row }">{{ (row.results || []).map((r) => (r.ok && r.value ? formatDV(r.value) : r.errorName)).join(' | ') }}</template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`信息报文 IM (${infoMessages.length})`, `Info Msg (${infoMessages.length})`)" name="im">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center">
              <el-button size="small" @click="onSetIM(true)">{{ tr('开启 IM_Transfer_Set', 'Start IM_TS') }}</el-button>
              <el-button size="small" @click="onSetIM(false)">{{ tr('关闭', 'Stop') }}</el-button>
              <el-input v-model="imForm.domain" class="mono" style="width: 78px" size="small" />
              <el-select v-model="imForm.capacity" size="small" style="width: 112px"><el-option :value="64" label="Info_Buff_64" /><el-option :value="128" label="Info_Buff_128" /></el-select>
              <el-input v-model="imForm.text" style="flex: 1; min-width: 160px" size="small" />
              <el-button size="small" type="primary" :icon="Promotion" @click="onSendIM">{{ tr('发送 IM', 'Send IM') }}</el-button>
            </div>
          </div>
          <div class="table-scroll">
            <el-table :data="infoMessages" height="100%" border stripe size="small">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column prop="direction" :label="tr('方向', 'Dir')" width="60" align="center" />
              <el-table-column prop="bufferName" label="Buffer" width="120" class-name="mono" />
              <el-table-column prop="payloadText" :label="tr('内容（默认脱敏）', 'Payload (redacted)')" min-width="200" class-name="mono" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`控制 / 事件 (Block 5: ${events.length})`, `Control / Events (${events.length})`)" name="control">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <el-form inline size="small" label-width="68px">
              <el-form-item label="Domain"><el-input v-model="ctrlForm.domain" class="mono" style="width: 82px" /></el-form-item>
              <el-form-item :label="tr('设备', 'Device')"><el-input v-model="ctrlForm.device" class="mono" style="width: 120px" /></el-form-item>
              <el-form-item :label="tr('类型', 'Type')"><el-select v-model="ctrlForm.valueType" style="width: 96px"><el-option value="integer" label="int16" /><el-option value="float32" label="float32" /></el-select></el-form-item>
              <el-form-item :label="tr('命令值', 'Val')"><el-input v-model="ctrlForm.rawValue" class="mono" style="width: 82px" /></el-form-item>
              <el-form-item>
                <el-button @click="onSelectSBO">Select SBO</el-button>
                <el-button type="primary" @click="onOperate">Operate</el-button>
                <el-button @click="onGetTag">Get Tag</el-button>
              </el-form-item>
            </el-form>
            <el-form inline size="small" label-width="68px" style="margin-top: 6px">
              <el-form-item label="Tag">
                <el-select v-model="ctrlForm.tag" style="width: 165px">
                  <el-option :value="0" label="0: NO_TAG" />
                  <el-option :value="1" label="1: OPEN_CLOSE_INHIBIT" />
                  <el-option :value="2" label="2: CLOSE_INHIBIT" />
                </el-select>
              </el-form-item>
              <el-form-item label="Armed"><el-switch v-model="ctrlForm.armed" /></el-form-item>
              <el-form-item :label="tr('原因', 'Reason')"><el-input v-model="ctrlForm.reason" style="width: 160px" /></el-form-item>
              <el-form-item><el-button type="warning" @click="onSetTag">Set Tag</el-button></el-form-item>
            </el-form>
            <div v-if="ctrlResult" class="mono muted" style="font-size: 11px; margin-top: 6px">{{ ctrlResult.kind }}: {{ JSON.stringify(ctrlResult.tag || ctrlResult.results) }}</div>
          </div>
          <div class="table-scroll">
            <el-table :data="events" height="100%" border stripe size="small" :empty-text="tr('暂无 EventNotification', 'No EventNotification yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column label="Enrollment" width="140" class-name="mono"><template #default="{ row }">{{ row.event?.enrollment?.itemId }}</template></el-table-column>
              <el-table-column label="Condition" min-width="180" class-name="mono"><template #default="{ row }">{{ row.event?.condition?.itemId }}</template></el-table-column>
              <el-table-column label="State/Sev" width="90" class-name="mono"><template #default="{ row }">{{ row.event?.currentState }}/{{ row.event?.severity }}</template></el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`周期轮询 (${polls.length})`, `Polling (${polls.length})`)" name="polls">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="toolbar" style="margin-bottom: 0">
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
              <el-button size="small" type="primary" @click="savePolls">{{ tr('保存生效', 'Save & Apply') }}</el-button>
            </div>
            <div class="toolbar-group">
              <el-button size="small" :icon="Upload" @click="importPolls">{{ tr('导入', 'Import') }}</el-button>
              <el-button size="small" :icon="Download" @click="exportPolls">{{ tr('导出', 'Export') }}</el-button>
            </div>
          </div>
          <div class="table-scroll">
            <el-table :data="polls" height="100%" border stripe size="small">
              <el-table-column :label="tr('启用', 'On')" width="52" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
              <el-table-column :label="tr('任务', 'Name')" width="100"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
              <el-table-column label="Domain" width="90"><template #default="{ row }"><el-input v-model="row.domainId" size="small" class="mono" /></template></el-table-column>
              <el-table-column label="ItemID" width="145"><template #default="{ row }"><el-input v-model="row.itemId" size="small" class="mono" /></template></el-table-column>
              <el-table-column :label="tr('周期(ms)', 'Interval')" width="90"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
              <el-table-column prop="lastValue" :label="tr('最近值', 'Last Value')" min-width="150" class-name="mono" />
              <el-table-column :label="tr('成功/失败', 'OK/Err')" width="84" align="center" class-name="mono"><template #default="{ row }">{{ row.okCount }}/{{ row.errCount }}</template></el-table-column>
              <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
