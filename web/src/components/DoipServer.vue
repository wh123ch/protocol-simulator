<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import { tr, mapStatus } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('ecus')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const udpAddr = ref('')
const certPath = ref('')
const selectedEcuAddr = ref('0E01')

const ecus = ref([])
const sessions = ref([])
const conns = ref([])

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
})

const extra = reactive({
  udpDiscCount: 0,
  diagCount: 0,
  posAckCount: 0,
  negAckCount: 0,
  nrcCount: 0,
  aliveChecks: 0,
  routedSockets: 0,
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
  port: 13400,
  transport: 'both',
  useTls: false,
  certDir: '',
  protoVer: 2,
  vin: 'LSVPROTO000000001',
  gatewayAddr: '0E00',
  eid: '001122334455',
  gid: 'AABBCCDDEEFF',
  nodeType: 0,
  powerMode: 1,
  furtherAction: 0,
  syncStatus: 0,
  maxSockets: 16,
  maxDataSize: 4096,
  s3TimeoutMs: 5000,
  p2ServerMs: 50,
  p2StarServerMs: 5000,
  allowWwhObd: true,
  requireKnownSa: false,
  allowedSas: '0E80,0E81',
  ecus: [],
  governance: defaultGovernance(),
})

const didForm = reactive({ did: '0100', value: '80' })
const dtcForm = reactive({ code: '010200', label: 'P0102', description: 'Mass Air Flow Circuit Low', status: 0x2f, snapshotDid: '0100', snapshotVal: '00 50' })

const currentEcu = computed(() => ecus.value.find((e) => e.logicalAddr === selectedEcuAddr.value) || ecus.value[0] || null)

const extraStats = computed(() => [
  { label: tr('UDP 发现', 'UDP Disc'), value: extra.udpDiscCount },
  { label: tr('诊断请求 / ACK', 'Diag / ACK'), value: `${extra.diagCount} / ${extra.posAckCount}`, tone: 'ok' },
  { label: tr('Diag NACK / NRC', 'NACK / NRC'), value: `${extra.negAckCount} / ${extra.nrcCount}`, tone: extra.nrcCount > 0 ? 'warn' : '' },
  { label: tr('存活检查 / 路由', 'Alive / Routed'), value: `${extra.aliveChecks} / ${extra.routedSockets}` },
])

const opOptions = computed(() => [
  { value: '0x0001', label: tr('0x0001 车辆识别请求', '0x0001 Vehicle ID Req') },
  { value: '0x0005', label: tr('0x0005 路由激活请求', '0x0005 Routing Act Req') },
  { value: '0x4001', label: tr('0x4001 实体状态查询', '0x4001 Entity Status Req') },
  { value: '0x8001', label: tr('0x8001 诊断消息', '0x8001 Diag Message') },
  { value: '0x10', label: 'UDS 0x10 DiagnosticSessionControl' },
  { value: '0x11', label: 'UDS 0x11 ECUReset' },
  { value: '0x14', label: 'UDS 0x14 ClearDTC' },
  { value: '0x19', label: 'UDS 0x19 ReadDTCInformation' },
  { value: '0x22', label: 'UDS 0x22 ReadDID' },
  { value: '0x27', label: 'UDS 0x27 SecurityAccess' },
  { value: '0x2E', label: 'UDS 0x2E WriteDID' },
  { value: '0x31', label: 'UDS 0x31 RoutineControl' },
  { value: '0x34', label: 'UDS 0x34 RequestDownload' },
  { value: '0x36', label: 'UDS 0x36 TransferData' },
  { value: '0x37', label: 'UDS 0x37 RequestTransferExit' },
  { value: '0x3E', label: 'UDS 0x3E TesterPresent' },
  { value: '0x85', label: 'UDS 0x85 ControlDTCSetting' },
])

const errorCodeOptions = computed(() => [
  { value: '0x11', label: tr('0x11 服务不支持 (SNS)', '0x11 ServiceNotSupported') },
  { value: '0x12', label: tr('0x12 子功能不支持 (SFNS)', '0x12 SubFuncNotSupported') },
  { value: '0x13', label: tr('0x13 长度/格式错误 (IMLOIF)', '0x13 InvalidLengthFormat') },
  { value: '0x22', label: tr('0x22 条件不满足 (CNC)', '0x22 ConditionsNotCorrect') },
  { value: '0x31', label: tr('0x31 请求超出范围 (ROOR)', '0x31 RequestOutOfRange') },
  { value: '0x33', label: tr('0x33 安全访问拒绝 (SAD)', '0x33 SecurityAccessDenied') },
  { value: '0x35', label: tr('0x35 无效密钥 (IK)', '0x35 InvalidKey') },
  { value: '0x78', label: tr('0x78 响应挂起 (RCRRP)', '0x78 ResponsePending') },
  { value: '0x7E', label: tr('0x7E 会话不支持子功能 (SFNSIAS)', '0x7E SubFuncNotInSession') },
  { value: '0x7F', label: tr('0x7F 会话不支持服务 (SNSIAS)', '0x7F ServiceNotInSession') },
])

const simTargets = computed(() => [
  { value: '0E01:0100', label: tr('ECM 车速 (0E01:0100)', 'ECM VehicleSpeed (0E01:0100)') },
  { value: '0E01:0101', label: tr('ECM 转速 (0E01:0101)', 'ECM EngineRPM (0E01:0101)') },
  { value: '0E02:0100', label: tr('BCM 车速 (0E02:0100)', 'BCM VehicleSpeed (0E02:0100)') },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const wl = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: wl,
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildGovernancePayload() {
  const wl = String(config.governance.ipWhitelistText || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(config.governance.simRules) ? config.governance.simRules.map((r) => ({ ...r })) : [],
  }
}

function applyConfig(c) {
  if (!c) return
  Object.assign(config, {
    ...c,
    port: Number(c.port) || 13400,
    protoVer: Number(c.protoVer) || 2,
    nodeType: Number(c.nodeType) || 0,
    powerMode: Number(c.powerMode ?? 1),
    maxSockets: Number(c.maxSockets) || 16,
    maxDataSize: Number(c.maxDataSize) || 4096,
    s3TimeoutMs: Number(c.s3TimeoutMs) || 5000,
    p2ServerMs: Number(c.p2ServerMs) || 50,
    p2StarServerMs: Number(c.p2StarServerMs) || 5000,
    ecus: Array.isArray(c.ecus) ? c.ecus.map((e) => ({ ...e, dids: [...(e.dids || [])], dtcs: [...(e.dtcs || [])] })) : [],
  })
  syncGov(c.governance)
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 13400,
    protoVer: Number(config.protoVer) || 2,
    nodeType: Number(config.nodeType) || 0,
    powerMode: Number(config.powerMode ?? 1),
    maxSockets: Number(config.maxSockets) || 16,
    maxDataSize: Number(config.maxDataSize) || 4096,
    s3TimeoutMs: Number(config.s3TimeoutMs) || 5000,
    p2ServerMs: Number(config.p2ServerMs) || 50,
    p2StarServerMs: Number(config.p2StarServerMs) || 5000,
    ecus: config.ecus.map((e) => ({ ...e })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) applyConfig(snap.config)
    configPath.value = snap.configPath || snap.defaultConfigPath || ''
    defaultConfigPath.value = snap.defaultConfigPath || ''
    listenAddr.value = snap.listenAddr || ''
    udpAddr.value = snap.udpAddr || ''
    certPath.value = snap.certPath || ''
    ecus.value = Array.isArray(snap.ecus) ? snap.ecus : []
    if (!ecus.value.some((e) => e.logicalAddr === selectedEcuAddr.value) && ecus.value.length > 0) {
      selectedEcuAddr.value = ecus.value[0].logicalAddr
    }
    sessions.value = Array.isArray(snap.sessions) ? snap.sessions : []
    conns.value = Array.isArray(snap.conns) ? snap.conns : []
    if (snap.stats) Object.assign(stats, snap.stats)
    if (snap.extraStats) Object.assign(extra, snap.extraStats)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success(tr('已保存 doip-server.json', 'Saved doip-server.json'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSaveGovernance() {
  try {
    await invoke('save_governance', buildGovernancePayload())
    await loadSnapshot(false)
    ElMessage.success(tr('治理与仿真策略已应用', 'Governance & simulation applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onResetStats() {
  try { await invoke('reset_stats'); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDisconnectConn(id) {
  try { await invoke('disconnect_conn', { id }); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAliveCheckAll() {
  try {
    const r = await invoke('alive_check_all')
    ElMessage.success(tr(`已向 ${r?.sent ?? 0} 个激活连接发送存活检查`, `Sent Alive Check to ${r?.sent ?? 0} activated connection(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSetDID() {
  if (!currentEcu.value) return
  try {
    await invoke('set_did', { ecu: currentEcu.value.logicalAddr, did: didForm.did, value: didForm.value })
    await loadSnapshot(false)
    ElMessage.success(tr('DID 已更新', 'DID updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAddDTC() {
  if (!currentEcu.value) return
  try {
    await invoke('upsert_dtc', { ecu: currentEcu.value.logicalAddr, dtc: { ...dtcForm, status: Number(dtcForm.status) } })
    await loadSnapshot(false)
    ElMessage.success(tr('DTC 已写入', 'DTC added/updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearDTCs() {
  if (!currentEcu.value) return
  try {
    await invoke('clear_dtc', { ecu: currentEcu.value.logicalAddr })
    await loadSnapshot(false)
    ElMessage.success(tr('DTC 已清空', 'DTCs cleared'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onImport() {
  const p = await pickOpenFile(tr('导入 DoIP 配置', 'Import DoIP Config'), '*.json')
  if (!p) return
  try {
    const r = await invoke('load_config_file', { path: p })
    configPath.value = r.configPath
    applyConfig(r.config)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onExport() {
  const p = await pickSaveFile('doip-server.json', '*.json')
  if (!p) return
  try {
    const r = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    configPath.value = r.configPath
    ElMessage.success(tr('配置已导出', 'Config exported'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onResetConfig() {
  try {
    const r = await invoke('reset_config')
    applyConfig(r.config)
    ElMessage.success(tr('已恢复默认配置', 'Restored defaults'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addECU() {
  config.ecus.push({ logicalAddr: `0E0${config.ecus.length}`, name: `ECU-${config.ecus.length + 1}`, dids: [], dtcs: [] })
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('doip:ecus', (l) => { if (Array.isArray(l)) ecus.value = l }))
  unsubs.push(onEvent('doip:sessions', (l) => { if (Array.isArray(l)) sessions.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('虚拟 ECU / DID / DTC', 'Virtual ECUs / DIDs / DTCs')" name="ecus">
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">{{ tr('选择 ECU:', 'Select ECU:') }}</span>
          <el-select v-model="selectedEcuAddr" size="small" style="width: 220px">
            <el-option v-for="e in ecus" :key="e.logicalAddr" :value="e.logicalAddr" :label="`0x${e.logicalAddr} — ${e.name}`" />
          </el-select>
          <el-tag v-if="currentEcu" size="small" type="info">{{ currentEcu.sessionName }}</el-tag>
          <el-tag v-if="currentEcu" size="small" :type="currentEcu.secLevel > 0 ? 'success' : 'warning'">
            {{ tr(`安全级别: L${currentEcu.secLevel}`, `SecLevel: L${currentEcu.secLevel}`) }}
          </el-tag>
          <el-tag v-if="currentEcu" size="small" :type="currentEcu.dtcSettingOn ? 'success' : 'danger'">
            {{ tr(`DTC记录: ${currentEcu.dtcSettingOn ? '开' : '关'}`, `DTC Log: ${currentEcu.dtcSettingOn ? 'ON' : 'OFF'}`) }}
          </el-tag>
          <el-tag v-if="currentEcu && currentEcu.dlBytes > 0" size="small" type="primary">
            {{ tr(`已接收刷写: ${currentEcu.dlBytes} B`, `Downloaded: ${currentEcu.dlBytes} B`) }}
          </el-tag>
        </div>
        <div class="toolbar-group">
          <el-button size="small" @click="onAliveCheckAll">{{ tr('发送 Alive Check (0x0007)', 'Send Alive Check (0x0007)') }}</el-button>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title">
          <span>{{ tr('DID 数据标识符表 (0x22 / 0x2E)', 'DID Table (0x22 / 0x2E)') }}</span>
          <div class="toolbar-group">
            <el-input v-model="didForm.did" size="small" class="mono" style="width: 90px" placeholder="0100" />
            <el-input v-model="didForm.value" size="small" class="mono" style="width: 150px" :placeholder="tr('新值', 'New value')" />
            <el-button size="small" type="primary" @click="onSetDID">{{ tr('更新 DID', 'Update DID') }}</el-button>
          </div>
        </div>
        <el-table :data="currentEcu?.dids || []" border stripe size="small" max-height="190" :empty-text="tr('无 DID 记录', 'No DIDs')">
          <el-table-column prop="did" label="DID" width="80" class-name="mono" />
          <el-table-column prop="name" :label="tr('名称', 'Name')" width="150" />
          <el-table-column prop="value" :label="tr('当前值', 'Value')" min-width="180" class-name="mono" />
          <el-table-column prop="encoding" :label="tr('编码', 'Encoding')" width="84" />
          <el-table-column :label="tr('可写 / 会话 / 安全', 'RW / Sess / Sec')" width="150">
            <template #default="{ row }">
              {{ row.writable ? 'RW' : 'RO' }} / ≥0x0{{ row.minSess || 1 }} / L{{ row.secLevel || 0 }}
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title">
          <span>{{ tr('DTC 故障码表 (0x19 / 0x14)', 'DTC Table (0x19 / 0x14)') }}</span>
          <div class="toolbar-group">
            <el-input v-model="dtcForm.code" size="small" class="mono" style="width: 82px" placeholder="010200" />
            <el-input v-model="dtcForm.label" size="small" class="mono" style="width: 78px" placeholder="P0102" />
            <el-input v-model="dtcForm.description" size="small" style="width: 170px" :placeholder="tr('描述', 'Description')" />
            <el-input-number v-model="dtcForm.status" :min="0" :max="255" size="small" style="width: 85px" controls-position="right" />
            <el-button size="small" type="primary" :icon="Plus" @click="onAddDTC">{{ tr('添加/更新', 'Add/Update') }}</el-button>
            <el-button size="small" type="danger" :icon="Delete" @click="onClearDTCs">{{ tr('清空', 'Clear') }}</el-button>
          </div>
        </div>
        <el-table :data="currentEcu?.dtcs || []" border stripe size="small" max-height="150" :empty-text="tr('无故障码', 'No DTCs')">
          <el-table-column prop="code" label="DTC HEX" width="100" class-name="mono" />
          <el-table-column prop="label" :label="tr('标准码', 'Code')" width="90" class-name="mono" />
          <el-table-column prop="description" :label="tr('说明', 'Description')" min-width="200" />
          <el-table-column :label="tr('状态字节', 'Status')" width="90" class-name="mono">
            <template #default="{ row }">0x{{ Number(row.status || 0).toString(16).toUpperCase().padStart(2, '0') }}</template>
          </el-table-column>
          <el-table-column :label="tr('快照', 'Snapshot')" width="150" class-name="mono">
            <template #default="{ row }">{{ row.snapshotDid }}: {{ row.snapshotVal }}</template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`已连接 DoIP 会话 (${sessions.length})`, `Connected DoIP Sessions (${sessions.length})`) }}</span>
          <span class="muted mono" style="font-size: 12px">TCP: {{ listenAddr || `${config.host}:${config.port}` }} | UDP: {{ udpAddr || '-' }}</span>
        </div>
        <el-table :data="sessions" border stripe size="small" max-height="130" :empty-text="tr('暂无 TCP 连接', 'No TCP connections')">
          <el-table-column prop="id" label="ID" width="95" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('客户端地址', 'Remote Addr')" min-width="150" class-name="mono" />
          <el-table-column :label="tr('路由状态', 'Routing')" width="110">
            <template #default="{ row }">{{ mapStatus(row.activated ? '已连接' : '未连接') }}</template>
          </el-table-column>
          <el-table-column prop="sourceAddr" label="SA" width="90" class-name="mono" />
          <el-table-column prop="createdAt" :label="tr('接入时间', 'Created')" width="100" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="stats">
      <ServerConnStatsPane
        mode="dual"
        :transport="config.transport"
        :running="running"
        :listen-addr="listenAddr || udpAddr"
        :stats="stats"
        :conns="conns"
        :extra-stats="extraStats"
        :governance="config.governance"
        :identity-label="tr('源地址 / 路由状态', 'Source Addr / Routing')"
        @reset-stats="onResetStats"
        @disconnect-conn="onDisconnectConn"
        @save-governance="onSaveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'doip-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addECU">{{ tr('新增 ECU', 'Add ECU') }}</el-button>
          <el-button size="small" :icon="Upload" @click="onImport">{{ tr('导入', 'Import') }}</el-button>
          <el-button size="small" :icon="Download" @click="onExport">{{ tr('导出', 'Export') }}</el-button>
          <el-button size="small" @click="onResetConfig">{{ tr('默认', 'Reset') }}</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>

      <div class="section-card">
        <el-form size="small" :inline="true" label-width="126px">
          <el-form-item :label="tr('监听地址', 'Bind Address')">
            <el-input v-model="config.host" style="width: 132px" class="mono" />
          </el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" style="width: 120px">
              <el-option value="both" label="TCP + UDP" />
              <el-option value="tcp" label="TCP" />
              <el-option value="udp" label="UDP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('端口', 'Port')">
            <el-input-number v-model="config.port" :min="1" :max="65535" style="width: 112px" />
          </el-form-item>
          <el-form-item :label="tr('启用 TLS (0x03)', 'Enable TLS (0x03)')">
            <el-switch v-model="config.useTls" />
          </el-form-item>
          <el-form-item :label="tr('协议版本', 'ProtoVer')">
            <el-select v-model="config.protoVer" style="width: 135px">
              <el-option :value="2" label="0x02 (2012)" />
              <el-option :value="3" label="0x03 (2019 TLS)" />
            </el-select>
          </el-form-item>
          <el-form-item label="VIN (17B)">
            <el-input v-model="config.vin" style="width: 190px" class="mono" maxlength="17" />
          </el-form-item>
          <el-form-item :label="tr('网关逻辑地址', 'Gateway LA')">
            <el-input v-model="config.gatewayAddr" style="width: 96px" class="mono" />
          </el-form-item>
          <el-form-item label="EID (6B)">
            <el-input v-model="config.eid" style="width: 132px" class="mono" />
          </el-form-item>
          <el-form-item label="GID (6B)">
            <el-input v-model="config.gid" style="width: 132px" class="mono" />
          </el-form-item>
          <el-form-item :label="tr('电源模式', 'Power Mode')">
            <el-select v-model="config.powerMode" style="width: 130px">
              <el-option :value="0" :label="tr('0 未就绪', '0 Not Ready')" />
              <el-option :value="1" :label="tr('1 就绪', '1 Ready')" />
              <el-option :value="2" :label="tr('2 不支持', '2 Not Supported')" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('最大并发套接字', 'Max Sockets')">
            <el-input-number v-model="config.maxSockets" :min="1" :max="64" style="width: 100px" />
          </el-form-item>
          <el-form-item :label="tr('最大数据长度', 'Max Data Size')">
            <el-input-number v-model="config.maxDataSize" :min="64" :max="65536" style="width: 120px" />
          </el-form-item>
          <el-form-item :label="tr('S3 会话超时(ms)', 'S3 Timeout(ms)')">
            <el-input-number v-model="config.s3TimeoutMs" :min="500" :max="60000" :step="500" style="width: 120px" />
          </el-form-item>
          <el-form-item :label="tr('允许 WWH-OBD', 'Allow WWH-OBD')">
            <el-switch v-model="config.allowWwhObd" />
          </el-form-item>
          <el-form-item :label="tr('校验 SA 白名单', 'Check SA List')">
            <el-switch v-model="config.requireKnownSa" />
          </el-form-item>
          <el-form-item v-if="config.requireKnownSa" :label="tr('允许的 SA', 'Allowed SAs')">
            <el-input v-model="config.allowedSas" style="width: 160px" class="mono" placeholder="0E80,0E81" />
          </el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 12px; margin-top: 6px">
          {{ tr('自动 TLS 证书：', 'Auto TLS Cert: ') }}{{ certPath }}
        </div>
      </div>

      <el-table :data="config.ecus" border stripe size="small" max-height="220">
        <el-table-column :label="tr('逻辑地址', 'Logical Addr')" width="130">
          <template #default="{ row }"><el-input v-model="row.logicalAddr" size="small" class="mono" /></template>
        </el-table-column>
        <el-table-column :label="tr('ECU 名称', 'ECU Name')" min-width="200">
          <template #default="{ row }"><el-input v-model="row.name" size="small" /></template>
        </el-table-column>
        <el-table-column :label="tr('DID / DTC 数量', 'DID / DTC Count')" width="130">
          <template #default="{ row }">{{ (row.dids || []).length }} / {{ (row.dtcs || []).length }}</template>
        </el-table-column>
        <el-table-column :label="tr('操作', 'Action')" width="70" align="center">
          <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="config.ecus.splice($index, 1)" /></template>
        </el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="faults">
      <ServerFaultSimPane
        mode="dual"
        :transport="config.transport === 'both' ? 'tcp' : config.transport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :sim-targets="simTargets"
        :show-sim="true"
        :target-placeholder="tr('TA 如 0x0E01 或留空', 'TA e.g. 0x0E01 or empty')"
        :sim-note="tr('仿真目标格式: <ECU>:<DID> (仅对 uint16 类型 DID 生效，如 0E01:0100 车速、0E01:0101 转速)', 'Sim target format: <ECU>:<DID> (uint16 DIDs only, e.g. 0E01:0100 speed, 0E01:0101 RPM)')"
        @save-governance="onSaveGovernance"
      />
    </el-tab-pane>
  </el-tabs>
</template>
