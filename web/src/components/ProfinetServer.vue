<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete, Bell } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const listenAddr = ref('')
const rtAddr = ref('')
const ars = ref([])
const slots = ref([])
const records = ref([])
const alarms = ref([])
const conns = ref([])

const alarmForm = reactive({ slot: 1, subslot: 1, alarmType: 0x0001, message: 'Wire break Ch0' })
const gsdmlXml = ref('<ISO15745Profile><DeviceIdentity VendorID="0x002A" DeviceID="0x0301"/><ModuleItem ID="ID_DI8" ModuleIdentNumber="0x10"/></ISO15745Profile>')
const gsdmlRes = ref(null)

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
  activeARs: 0, requests: 0, reads: 0, writes: 0, rtFrames: 0, alarms: 0, errors: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: ['127.0.0.1', '::1'], ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0', transport: 'udp', port: 34964, rtPort: 34962, stationName: 'protosim-pnio-dev1',
  vendorId: 42, deviceId: 769, orderId: '6ES7-155-6AU01-0BN0', serialNumber: 'PS-PNIO-20260001',
  hwRevision: 2, swRevisionPrefix: 'V', swRevision: '4.2.1',
  tagFunction: 'LINE1-IO-STATION', tagLocation: '+CAB01-A01', imDate: '2026-12-20 12:00',
  imDescriptor: '', imSignature: '',
  enableL2: false, l2Adapter: '', l2Mac: '', l2Ip: '192.168.0.10', l2Mask: '255.255.255.0', l2Gw: '192.168.0.1',
  slots: [], records: [], governance: defaultGovernance(),
})

const extraStats = computed(() => [
  { label: tr('活动 AR', 'Active ARs'), value: stats.activeARs ?? 0, tone: 'ok' },
  { label: tr('RPC 读/写', 'RPC R/W'), value: `${stats.reads ?? 0}/${stats.writes ?? 0}` },
  { label: tr('RT 帧', 'RT Frames'), value: stats.rtFrames ?? 0 },
  { label: tr('报警记录', 'Alarms'), value: stats.alarms ?? 0, tone: stats.alarms ? 'warn' : '' },
])

const opOptions = computed(() => [
  { value: 'Connect', label: 'Connect (Op 0)' },
  { value: 'Release', label: 'Release (Op 1)' },
  { value: 'Read', label: 'Read (Op 2)' },
  { value: 'Write', label: 'Write (Op 3)' },
  { value: 'Control', label: 'Control (Op 4)' },
  { value: 'ReadImplicit', label: 'ReadImplicit (Op 5)' },
  { value: 'RT-IO', label: 'RT_CLASS_UDP (34962)' },
])

const errorCodeOptions = computed(() => [
  { value: '0xDE80B000', label: tr('0xDE80B000 Read 无效索引', '0xDE80B000 Read Invalid Index') },
  { value: '0xDE80B200', label: tr('0xDE80B200 Read 无效槽位', '0xDE80B200 Read Invalid Slot') },
  { value: '0xDF80B600', label: tr('0xDF80B600 Write 拒绝访问/只读', '0xDF80B600 Write Access Denied / Read-Only') },
  { value: '0xDE814005', label: tr('0xDE814005 CMRPC 未知 ARUUID', '0xDE814005 CMRPC Unknown ARUUID') },
  { value: '0xDE80C200', label: tr('0xDE80C200 资源忙 (busy)', '0xDE80C200 Resource Busy') },
])

const simTargets = computed(() =>
  (config.slots || []).map((s) => ({ value: `${s.slot}:${s.subslot}`, label: `Slot ${s.slot}/${s.subslot} (${s.name})` })),
)

function syncGovFromServer(gov) {
  const g = gov || {}
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  Object.assign(config.governance, {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: [...wl],
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildGovernancePayload() {
  const g = config.governance
  const wl = String(g.ipWhitelistText ?? '').split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Math.max(0, Number(g.responseDelayMs) || 0),
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  }
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port),
    rtPort: Number(config.rtPort),
    vendorId: Number(config.vendorId),
    deviceId: Number(config.deviceId),
    hwRevision: Number(config.hwRevision),
    slots: config.slots.map((s) => ({ ...s, api: Number(s.api || 0), slot: Number(s.slot), subslot: Number(s.subslot), iops: Number(s.iops || 0x80), iocs: Number(s.iocs || 0x80) })),
    records: config.records.map((r) => ({ ...r, api: Number(r.api || 0), slot: Number(r.slot), subslot: Number(r.subslot), index: Number(r.index) })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyCfg(c) {
  if (!c) return
  const { governance, ...rest } = c
  Object.assign(config, rest)
  config.transport = 'udp'
  config.slots = Array.isArray(c.slots) ? c.slots.map((s) => ({ ...s })) : []
  config.records = Array.isArray(c.records) ? c.records.map((r) => ({ ...r })) : []
  syncGovFromServer(governance)
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  rtAddr.value = s.rtAddr || ''
  ars.value = Array.isArray(s.ars) ? s.ars : []
  slots.value = Array.isArray(s.slots) ? s.slots : []
  records.value = Array.isArray(s.records) ? s.records : []
  alarms.value = Array.isArray(s.alarms) ? s.alarms : []
  conns.value = Array.isArray(s.conns) ? s.conns : []
  if (s.stats) Object.assign(stats, s.stats)
}

async function onUpdateSlot(row) {
  try {
    slots.value = await invoke('update_slot', { api: row.api || 0, slot: row.slot, subslot: row.subslot, inputHex: row.inputHex, iops: row.iops || 0x80 })
    ElMessage.success(tr(`Slot ${row.slot}/${row.subslot} 输入映像已更新`, `Slot ${row.slot}/${row.subslot} input image updated`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onRaiseAlarm() {
  try {
    await invoke('raise_alarm', { ...alarmForm, slot: Number(alarmForm.slot), subslot: Number(alarmForm.subslot), alarmType: Number(alarmForm.alarmType) })
    await loadSnapshot(false)
    ElMessage.success(tr('已触发 RTA Alarm（若存在 RT 对端将同步推送 RTA-PDU）', 'RTA Alarm raised (RTA-PDU pushed if RT peer active)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAckAlarm(seq) {
  try { await invoke('ack_alarm', { seq }); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onParseGsdml() {
  try { gsdmlRes.value = await invoke('parse_gsdml', { xml: gsdmlXml.value }) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDCPHello() {
  try { await invoke('dcp_hello'); ElMessage.success(tr('已广播 PN-DCP Hello (0xFEFC)', 'Broadcasted PN-DCP Hello (0xFEFC)')) } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    if (s?.stats) Object.assign(stats, s.stats)
    ElMessage.success(tr('治理与仿真规则已保存并生效', 'Governance & simulation rules saved and active'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    const s = await invoke('reset_stats')
    if (s?.stats) Object.assign(stats, s.stats)
    if (Array.isArray(s?.conns)) conns.value = s.conns
    ElMessage.success(tr('统计已清零', 'Stats reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSave() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success(tr('已保存 profinet-io-server.json', 'Saved profinet-io-server.json'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReset() {
  try { applyCfg(await invoke('reset_config')); ElMessage.success(tr('已恢复默认配置', 'Default config restored')) } catch (e) { ElMessage.error(formatError(e)) }
}

function addSlot() { config.slots.push({ api: 0, slot: config.slots.length, subslot: 1, name: 'IO Module', inputHex: '00', outputHex: '', iops: 0x80, iocs: 0x80 }) }
function addRecord() { config.records.push({ api: 0, slot: 0, subslot: 1, index: 0x0002, name: 'Custom Record', dataHex: '01 02 03 04', writable: true }) }

function alarmTypeLabel(t) {
  return { 1: 'Diagnosis(0x0001)', 2: 'Process(0x0002)', 3: 'Pull(0x0003)', 4: 'Plug(0x0004)', 5: 'Status(0x0005)', 6: 'Update(0x0006)' }[t] || `0x${Number(t || 0).toString(16).toUpperCase().padStart(4, '0')}`
}

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('pnio:ars', (l) => { if (Array.isArray(l)) ars.value = l }))
  unsubs.push(onEvent('pnio:slots', (l) => { if (Array.isArray(l)) slots.value = l }))
  unsubs.push(onEvent('pnio:records', (l) => { if (Array.isArray(l)) records.value = l }))
  unsubs.push(onEvent('pnio:alarms', (l) => { if (Array.isArray(l)) alarms.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('IO Device 监控与槽位', 'IO Device Monitor & Slots')" name="overview">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('活动 AR', 'Active ARs') }}</div><div class="stat-val ok">{{ stats.activeARs }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('RPC 请求 / 读 / 写', 'RPC Req / Read / Write') }}</div><div class="stat-val">{{ stats.requests }} / {{ stats.reads }} / {{ stats.writes }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('RT_CLASS_UDP 帧', 'RT_CLASS_UDP Frames') }}</div><div class="stat-val">{{ stats.rtFrames }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('错误', 'Errors') }}</div><div class="stat-val" :class="stats.errors ? 'err' : ''">{{ stats.errors }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">DCE/RPC: {{ listenAddr || `${config.host}:${config.port}` }} | RT_CLASS_UDP/RTA: {{ rtAddr || `${config.host}:${config.rtPort}` }}</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <div class="section-title">{{ tr('槽位 / 子槽位映像（标准 UDP 34962 RT_CLASS_UDP/RTA；可在「服务配置」中开启 Npcap 二层 0x8892 支持 DCP/RT Class 1/PTCP）', 'Slot / Subslot Image (Std UDP 34962 RT_CLASS_UDP/RTA; enable Npcap L2 0x8892 in Server Config for DCP/RT Class 1/PTCP)') }}</div>
      <el-table :data="slots" border stripe size="small" max-height="210">
        <el-table-column prop="slot" label="Slot" width="55" align="center" />
        <el-table-column prop="subslot" label="Sub" width="55" align="center" />
        <el-table-column prop="name" :label="tr('模块名称', 'Module Name')" width="150" />
        <el-table-column label="Input (Hex)" min-width="150"><template #default="{ row }"><el-input v-model="row.inputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column prop="outputHex" label="Output (Hex)" min-width="120" class-name="mono" />
        <el-table-column label="IOPS/IOCS" width="95" align="center" class-name="mono"><template #default="{ row }">0x{{ (row.iops || 0).toString(16).toUpperCase().padStart(2,'0') }} / 0x{{ (row.iocs || 0).toString(16).toUpperCase().padStart(2,'0') }}</template></el-table-column>
        <el-table-column :label="tr('操作', 'Actions')" width="72"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdateSlot(row)">{{ tr('写入', 'Write') }}</el-button></template></el-table-column>
      </el-table>
      <div class="section-title" style="margin-top: 8px">{{ tr('活动 AR 会话', 'Active AR Sessions') }} ({{ ars.length }})</div>
      <el-table :data="ars" border stripe size="small" max-height="150" :empty-text="tr('暂无 IO Controller 建立 AR', 'No IO Controller AR established')">
        <el-table-column prop="arUuid" label="ARUUID" min-width="250" class-name="mono" />
        <el-table-column prop="stationName" :label="tr('Controller 站名', 'Controller Name')" width="145" />
        <el-table-column :label="tr('状态', 'Status')" width="105"><template #default="{ row }">{{ mapStatus(row.state) }}</template></el-table-column>
        <el-table-column prop="remoteAddr" :label="tr('来源地址', 'Remote Addr')" width="140" class-name="mono" />
      </el-table>
    </el-tab-pane>

    <el-tab-pane :label="tr('RTA 报警与 GSDML', 'RTA Alarms & GSDML')" name="alarm">
      <div class="section-card">
        <div class="section-title">{{ tr('触发 RTA-PDU 报警（IEC 61158-6-10 标准 AlarmType）', 'Raise RTA-PDU Alarm (IEC 61158-6-10 AlarmType)') }}</div>
        <div class="toolbar-group">
          <span class="muted">Slot</span><el-input-number v-model="alarmForm.slot" :min="0" size="small" style="width: 72px" controls-position="right" />
          <span class="muted">Sub</span><el-input-number v-model="alarmForm.subslot" :min="1" size="small" style="width: 72px" controls-position="right" />
          <el-select v-model="alarmForm.alarmType" size="small" style="width: 195px">
            <el-option :value="0x0001" :label="tr('0x0001 Diagnosis (低)', '0x0001 Diagnosis (Low)')" />
            <el-option :value="0x0002" :label="tr('0x0002 Process (高)', '0x0002 Process (High)')" />
            <el-option :value="0x0003" label="0x0003 Pull" />
            <el-option :value="0x0004" label="0x0004 Plug" />
            <el-option :value="0x0005" label="0x0005 Status" />
            <el-option :value="0x0006" label="0x0006 Update" />
          </el-select>
          <el-input v-model="alarmForm.message" size="small" style="width: 210px" :placeholder="tr('报警文本', 'Alarm message')" />
          <el-button size="small" type="warning" :icon="Bell" @click="onRaiseAlarm">{{ tr('触发报警', 'Raise Alarm') }}</el-button>
        </div>
        <el-table :data="alarms" border stripe size="small" max-height="170" style="margin-top: 8px" :empty-text="tr('暂无报警记录', 'No alarms')">
          <el-table-column prop="seq" label="Seq" width="56" align="center" class-name="mono" />
          <el-table-column label="Slot/Sub" width="76" align="center" class-name="mono"><template #default="{ row }">{{ row.slot }}/{{ row.subslot }}</template></el-table-column>
          <el-table-column label="AlarmType" width="140"><template #default="{ row }">{{ alarmTypeLabel(row.alarmType) }}</template></el-table-column>
          <el-table-column prop="message" :label="tr('信息', 'Message')" min-width="160" />
          <el-table-column :label="tr('状态', 'Status')" width="82" align="center"><template #default="{ row }"><el-tag size="small" :type="row.acked ? 'success' : 'danger'">{{ row.acked ? tr('已确认', 'Acked') : tr('活动', 'Active') }}</el-tag></template></el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="72"><template #default="{ row }"><el-button v-if="!row.acked" size="small" link type="primary" @click="onAckAlarm(row.seq)">{{ tr('确认', 'Ack') }}</el-button></template></el-table-column>
        </el-table>
      </div>
      <div class="section-card">
        <div class="section-title">{{ tr('GSDML XML 摘要解析', 'GSDML XML Summary Parser') }} <el-button size="small" type="primary" @click="onParseGsdml">{{ tr('解析', 'Parse') }}</el-button></div>
        <el-input v-model="gsdmlXml" type="textarea" :rows="3" class="mono" />
        <div v-if="gsdmlRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ JSON.stringify(gsdmlRes, null, 2) }}</div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="`${listenAddr || `${config.host}:${config.port}`} / RT:${rtAddr || `${config.host}:${config.rtPort}`}`"
        :stats="stats"
        :conns="conns"
        identity-label="IO Controller"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('对端 IP:端口或空=全部', 'Peer IP:port or empty = all')"
        :sim-targets="simTargets"
        :sim-note="tr('按周期自动更新槽位 InputHex（支持 slot:subslot 如 1:1 或 3:1）。', 'Periodically updates slot InputHex (supports slot:subslot e.g. 1:1 or 3:1).')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置与 I&M', 'Server Config & I&M')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'profinet-io-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" @click="onReset">{{ tr('恢复默认', 'Reset Defaults') }}</el-button>
          <el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="125px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width: 120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="UDP" style="width: 85px"><el-option value="UDP" label="UDP" /></el-select></el-form-item>
          <el-form-item :label="tr('DCE/RPC 端口', 'DCE/RPC Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="RT_CLASS_UDP"><el-input-number v-model="config.rtPort" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('站名', 'Station Name')"><el-input v-model="config.stationName" style="width: 165px" class="mono" /></el-form-item>
          <el-form-item label="OrderID"><el-input v-model="config.orderId" style="width: 170px" class="mono" /></el-form-item>
          <el-form-item label="SerialNo"><el-input v-model="config.serialNumber" style="width: 155px" class="mono" /></el-form-item>
          <el-form-item label="TagFunction"><el-input v-model="config.tagFunction" style="width: 165px" class="mono" /></el-form-item>
          <el-form-item label="TagLocation"><el-input v-model="config.tagLocation" style="width: 155px" class="mono" /></el-form-item>
        </el-form>
        <div class="section-title" style="margin-top: 8px">{{ tr('二层 EtherType 0x8892 (Npcap: PN-DCP / RT Class 1 / PTCP)', 'L2 EtherType 0x8892 (Npcap: PN-DCP / RT Class 1 / PTCP)') }}</div>
        <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
          <el-checkbox v-model="config.enableL2" :disabled="running" size="small">{{ tr('启用 Npcap 二层 0x8892', 'Enable Npcap L2 0x8892') }}</el-checkbox>
          <L2AdapterBar v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running || !config.enableL2" />
          <el-button size="small" :disabled="!running || !config.enableL2" @click="onDCPHello">{{ tr('广播 DCP Hello', 'Broadcast DCP Hello') }}</el-button>
        </div>
        <el-form v-if="config.enableL2" size="small" :inline="true" label-width="110px" style="margin-top: 6px">
          <el-form-item label="DCP IP"><el-input v-model="config.l2Ip" style="width: 125px" class="mono" /></el-form-item>
          <el-form-item :label="tr('子网掩码', 'Subnet Mask')"><el-input v-model="config.l2Mask" style="width: 125px" class="mono" /></el-form-item>
          <el-form-item :label="tr('默认网关', 'Gateway')"><el-input v-model="config.l2Gw" style="width: 125px" class="mono" /></el-form-item>
        </el-form>
      </div>
      <div class="toolbar"><span class="section-title">{{ tr('槽位定义', 'Slot Definitions') }}</span><el-button size="small" :icon="Plus" @click="addSlot">{{ tr('新增槽位', 'Add Slot') }}</el-button></div>
      <el-table :data="config.slots" border stripe size="small" max-height="170">
        <el-table-column label="Slot" width="75"><template #default="{ row }"><el-input-number v-model="row.slot" :min="0" :max="65535" size="small" controls-position="right" style="width: 55px" /></template></el-table-column>
        <el-table-column label="Sub" width="75"><template #default="{ row }"><el-input-number v-model="row.subslot" :min="1" :max="65535" size="small" controls-position="right" style="width: 55px" /></template></el-table-column>
        <el-table-column :label="tr('名称', 'Name')" width="150"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="Input Hex" min-width="140"><template #default="{ row }"><el-input v-model="row.inputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.slots.splice($index, 1)" /></template></el-table-column>
      </el-table>
      <div class="toolbar" style="margin-top: 8px"><span class="section-title">{{ tr('自定义 Record 索引', 'Custom Record Indices') }}</span><el-button size="small" :icon="Plus" @click="addRecord">{{ tr('新增 Record', 'Add Record') }}</el-button></div>
      <el-table :data="config.records" border stripe size="small" max-height="150">
        <el-table-column label="Slot" width="70"><template #default="{ row }"><el-input-number v-model="row.slot" :min="0" size="small" controls-position="right" style="width: 52px" /></template></el-table-column>
        <el-table-column label="Index" width="85"><template #default="{ row }"><el-input-number v-model="row.index" :min="0" :max="65535" size="small" controls-position="right" style="width: 68px" /></template></el-table-column>
        <el-table-column :label="tr('名称', 'Name')" width="135"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="Data Hex" min-width="140"><template #default="{ row }"><el-input v-model="row.dataHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('可写', 'Writable')" width="76" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.records.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
