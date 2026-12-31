<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, FolderOpened, DocumentChecked, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('model')
const domainFilter = ref('__ALL__')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const certPaths = reactive({ dir: '', caCert: '', serverCert: '', clientCert: '', serverFingerprint: '', clientFingerprint: '' })
const conns = ref([])

const ALL_20_TYPES = [
  'Data_Real', 'Data_Discrete', 'Data_State', 'Data_StateSupplemental',
  'Data_RealQ', 'Data_DiscreteQ', 'Data_StateQ', 'Data_StateSupplementalQ',
  'Data_RealQTimeTag', 'Data_DiscreteQTimeTag', 'Data_StateQTimeTag', 'Data_StateSupplementalQTimeTag',
  'Data_RealExtended', 'Data_DiscreteExtended', 'Data_StateExtended', 'Data_StateSupplementalExtended',
  'Data_RealQTimeTagExtended', 'Data_DiscreteQTimeTagExtended', 'Data_StateQTimeTagExtended', 'Data_StateSupplementalQTimeTagExtended',
]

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
  port: 102,
  tlsMode: 'off',
  tlsPort: 3782,
  certsDir: '',
  pinnedFingerprints: [],
  maxPduSize: 65000,
  maxOutstanding: 10,
  tpduSize: 1024,
  localTsap: '00 01',
  localSsel: '00 01',
  localPsel: '00 00 00 01',
  localApTitle: '1.1.1.999.1',
  localAeQual: 12,
  keepAliveSec: 30,
  getNameListPage: 50,
  authEnabled: false,
  authPassword: '',
  enabledBlocks: [1, 2, 4, 5],
  sboTimeoutSec: 30,
  compatLegacyVersionVar: false,
  compatTwoFieldDataSetName: false,
  showImPayloadInLog: false,
  dropReportPct: 0,
  forceBadQuality: false,
  duplicateStartAllow: false,
  postStopReportCount: 0,
  sboForceExpire: false,
  governance: defaultGovernance(),
})
const pinnedText = ref('')

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0,
  rxBytes: 0, txBytes: 0, totalErrors: 0, droppedFrames: 0, rejectedConns: 0,
  faultHits: 0, lastSummary: '', totalReports: 0, totalControls: 0, totalIM: 0, activeTransferSets: 0,
})

const model = reactive({
  identify: { vendorName: 'ProtoSim', modelName: 'ICCP-TASE2-SIM-01', revision: '2014.1' },
  domains: [],
  points: [],
  datasets: [],
  transferSets: [],
  devices: [],
  bilateralTables: [],
  infoMessages: [],
})

const pointDlg = ref(false)
const pointForm = reactive({
  domain: 'ICC1', name: '', pointType: 'Data_RealQ',
  realVal: 0, discVal: 0, stateVal: 1, suppByte: 0, flags: 3, timestamp: 0, timeMs: 0, cov: 0,
  writable: true, description: '',
})

const dsDlg = ref(false)
const dsForm = reactive({ domain: 'ICC1', name: '', deletable: true, membersText: '' })

const bltDlg = ref(false)
const bltForm = reactive({
  id: '', name: '', enabled: true, apTitle: '', aeQual: 12, certFingerprint: '', remoteIp: '',
  allowedDomainsText: 'ICC1', domainDefaultAccess: 'ro', datasetOpsAllowed: true,
  allowedDevicesText: '', imAllowed: true,
})

const tagDlg = ref(false)
const tagForm = reactive({ domain: 'ICC1', name: '', tag: 0, armed: false, reason: '' })

const imForm = reactive({ domain: 'ICC1', infoRef: 1, localRef: 1, msgId: 1, capacity: 64, text: 'Dispatch Notice' })

const opOptions = computed(() => [
  { value: 'READ', label: tr('READ (读取)', 'READ') },
  { value: 'WRITE', label: tr('WRITE (写入/DSTS/控制)', 'WRITE (DSTS/Control)') },
  { value: 'GETNAMELIST', label: 'GetNameList' },
  { value: 'GETVARIABLEACCESSATTRIBUTES', label: 'GetVariableAccessAttributes' },
  { value: 'DEFINENAMEDVARIABLELIST', label: 'DefineNamedVariableList' },
  { value: 'DELETENAMEDVARIABLELIST', label: 'DeleteNamedVariableList' },
])

const errorCodeOptions = computed(() => [
  { value: '0', label: tr('0 (other/general)', '0 (other/general)') },
  { value: '2', label: tr('2 (temporarily-unavailable)', '2 (temporarily-unavailable)') },
  { value: '3', label: tr('3 (object-access-denied)', '3 (object-access-denied)') },
  { value: '10', label: tr('10 (object-non-existent)', '10 (object-non-existent)') },
])

const transportOptions = computed(() => [
  { value: 'off', label: 'TCP (102)' },
  { value: 'tls', label: 'TLS (3782)' },
  { value: 'mtls', label: 'mTLS (3782)' },
])

const extraStats = computed(() => [
  { label: tr('主动报告数', 'Reports Sent'), value: stats.totalReports ?? 0, tone: 'ok' },
  { label: tr('活动 DSTS', 'Active DSTS'), value: stats.activeTransferSets ?? 0 },
  { label: tr('控制操作', 'Controls'), value: stats.totalControls ?? 0 },
  { label: tr('信息报文 IM', 'Info Messages'), value: stats.totalIM ?? 0 },
])

const simTargets = computed(() =>
  (model.points || []).map((p) => {
    const key = p.domain ? `${p.domain}/${p.name}` : p.name
    return { value: key, label: `${key} (${p.pointType})` }
  }),
)

const filteredPoints = computed(() => {
  if (domainFilter.value === '__ALL__') return model.points
  if (domainFilter.value === '__VCC__') return model.points.filter((p) => !p.domain)
  return model.points.filter((p) => p.domain === domainFilter.value)
})

function formatPointValue(row) {
  const v = row.value || {}
  const tp = row.pointType || ''
  let base = ''
  if (tp.startsWith('Data_Real')) base = Number(v.realVal ?? 0).toFixed(2)
  else if (tp.startsWith('Data_Discrete')) base = String(v.discVal ?? 0)
  else if (tp.startsWith('Data_StateSupplemental')) base = `supp=0x${Number(v.suppByte ?? 0).toString(16).toUpperCase().padStart(2, '0')}`
  else base = ['BETWEEN', 'CLOSED', 'OPEN', 'INVALID'][Number(v.stateVal ?? 0) & 3]
  const flagsHex = `0x${Number(v.flags ?? 0).toString(16).toUpperCase().padStart(2, '0')}`
  const extra = []
  if (tp.includes('Q') || tp.includes('Extended') || tp === 'Data_State') extra.push(`flags=${flagsHex}`)
  if (tp.endsWith('Extended') && !tp.includes('QTimeTagExtended')) extra.push(`COV=${v.cov ?? 0}`)
  if (tp.includes('QTimeTagExtended')) extra.push(`${v.timeMs ?? 0}ms`)
  return extra.length ? `${base} [${extra.join(', ')}]` : base
}

function tagLabel(v) {
  return [tr('0:无挂牌', '0:NO_TAG'), tr('1:分合闭锁', '1:OPEN_CLOSE_INHIBIT'), tr('2:合闸闭锁', '2:CLOSE_INHIBIT')][v] || String(v)
}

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
  const wl = String(config.governance.ipWhitelistText || '').split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl.length ? wl : ['127.0.0.1', '::1'],
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(config.governance.simRules) ? config.governance.simRules.map((r) => ({ ...r })) : [],
  }
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 102,
    tlsPort: Number(config.tlsPort) || 3782,
    pinnedFingerprints: pinnedText.value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(snap, includeConfig = false) {
  if (!snap) return
  if (snap.stats) Object.assign(stats, snap.stats)
  if (Array.isArray(snap.conns)) conns.value = snap.conns
  if (snap.listenAddr !== undefined) listenAddr.value = snap.listenAddr
  if (snap.certPaths) Object.assign(certPaths, snap.certPaths)
  if (snap.configPath !== undefined) configPath.value = snap.configPath
  if (snap.defaultConfigPath !== undefined) defaultConfigPath.value = snap.defaultConfigPath
  if (snap.model) {
    if (snap.model.identify) Object.assign(model.identify, snap.model.identify)
    model.domains = Array.isArray(snap.model.domains) ? snap.model.domains : []
    model.points = Array.isArray(snap.model.points) ? snap.model.points : []
    model.datasets = Array.isArray(snap.model.datasets) ? snap.model.datasets : []
    model.transferSets = Array.isArray(snap.model.transferSets) ? snap.model.transferSets : []
    model.devices = Array.isArray(snap.model.devices) ? snap.model.devices : []
    model.bilateralTables = Array.isArray(snap.model.bilateralTables) ? snap.model.bilateralTables : []
    model.infoMessages = Array.isArray(snap.model.infoMessages) ? snap.model.infoMessages : []
  }
  if (includeConfig && snap.config) {
    const { governance, pinnedFingerprints, ...rest } = snap.config
    Object.assign(config, rest)
    pinnedText.value = (Array.isArray(pinnedFingerprints) ? pinnedFingerprints : []).join('\n')
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(tr(`加载 ICCP 服务端状态失败: ${formatError(e)}`, `Failed to load ICCP server state: ${formatError(e)}`))
  }
}

async function saveConfig() {
  try {
    applyData(await invoke('update_config', buildConfigPayload()), false)
    ElMessage.success(tr('ICCP 服务端配置已应用并保存', 'ICCP server config applied and saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与仿真规则已应用', 'Governance & simulation rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() { try { applyData(await invoke('reset_stats'), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }

async function saveConfigFile() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('已保存配置文件', 'Config file saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadConfigFile() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseConfigFile() {
  try {
    const chosen = await pickOpenFile(tr('选择 ICCP 服务端配置文件', 'Select ICCP Server Config File'), '*.json')
    if (chosen) applyData(await invoke('load_config_file', { path: chosen }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsConfigFile() {
  try {
    const chosen = await pickSaveFile('iccp-server.json', '*.json')
    if (chosen) applyData(await invoke('save_config_file', { path: chosen, config: buildConfigPayload() }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetConfigPath() { try { applyData(await invoke('reset_config_path'), true) } catch (e) { ElMessage.error(formatError(e)) } }

async function saveIdentify() {
  try {
    applyData(await invoke('set_identify', { ...model.identify }), false)
    ElMessage.success(tr('已保存 Identify', 'Identify saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function addDomain() {
  try {
    const { value } = await ElMessageBox.prompt(tr('输入 ICC Domain 名称', 'Enter ICC Domain name'), tr('新增 Domain', 'Add Domain'), {
      confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel'), inputValue: 'ICC3',
    })
    applyData(await invoke('add_domain', { name: value.trim() }), false)
  } catch {}
}

function openNewPoint() {
  Object.assign(pointForm, {
    domain: domainFilter.value === '__ALL__' || domainFilter.value === '__VCC__' ? 'ICC1' : domainFilter.value,
    name: '', pointType: 'Data_RealQ', realVal: 0, discVal: 0, stateVal: 1, suppByte: 0, flags: 3, timeMs: 0, cov: 0,
    writable: true, description: '',
  })
  pointDlg.value = true
}

function openEditPoint(row) {
  const v = row.value || {}
  Object.assign(pointForm, {
    domain: row.domain || '', name: row.name, pointType: row.pointType,
    realVal: Number(v.realVal ?? 0), discVal: Number(v.discVal ?? 0), stateVal: Number(v.stateVal ?? 0),
    suppByte: Number(v.suppByte ?? 0), flags: Number(v.flags ?? 3), timeMs: Number(v.timeMs ?? 0), cov: Number(v.cov ?? 0),
    writable: Boolean(row.writable), description: row.description || '',
  })
  pointDlg.value = true
}

async function submitPoint() {
  try {
    applyData(await invoke('upsert_point', {
      domain: pointForm.domain.trim(),
      name: pointForm.name.trim(),
      pointType: pointForm.pointType,
      writable: pointForm.writable,
      description: pointForm.description,
      value: {
        realVal: Number(pointForm.realVal) || 0,
        discVal: Number(pointForm.discVal) || 0,
        stateVal: Number(pointForm.stateVal) || 0,
        suppByte: Number(pointForm.suppByte) || 0,
        flags: Number(pointForm.flags) || 0,
        timeMs: Number(pointForm.timeMs) || 0,
        cov: Number(pointForm.cov) || 0,
      },
    }), false)
    pointDlg.value = false
    ElMessage.success(tr('点位已保存', 'Point saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deletePoint(row) {
  try { applyData(await invoke('delete_point', { domain: row.domain || '', name: row.name }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

function openNewDS() {
  dsForm.domain = model.domains[0] || 'ICC1'
  dsForm.name = 'DS_Custom'
  dsForm.deletable = true
  dsForm.membersText = 'ICC1/Transfer_Set_Name\nICC1/Transfer_Set_Time_Stamp\nICC1/DSConditions_Detected\nICC1/PT_RealQ'
  dsDlg.value = true
}

async function submitDS() {
  try {
    const members = dsForm.membersText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean).map((line) => {
      const idx = line.indexOf('/')
      return idx > 0 ? { scope: 'domain', domainId: line.slice(0, idx), itemId: line.slice(idx + 1) } : { scope: 'vmd', itemId: line }
    })
    applyData(await invoke('save_dataset', { domain: dsForm.domain.trim(), name: dsForm.name.trim(), deletable: dsForm.deletable, members }), false)
    dsDlg.value = false
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteDS(row) {
  try { applyData(await invoke('delete_dataset', { domain: row.domain, name: row.name }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function pushReport(row) {
  try {
    const res = await invoke('push_report', { domain: row.domain, dataset: row.name })
    ElMessage.success(tr(`已推送至 ${res?.sent ?? 0} 个客户端`, `Pushed to ${res?.sent ?? 0} client(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function triggerOpReq(slot) {
  try {
    const res = await invoke('trigger_operator_request', { domain: slot?.domain || '', tsName: slot?.name || '' })
    ElMessage.success(tr(`已触发 ${res?.sent ?? 0} 条 operator-request 报告`, `Triggered ${res?.sent ?? 0} operator-request report(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function openEditBLT(row) {
  if (!row) {
    Object.assign(bltForm, {
      id: 'BLT-NEW', name: '', enabled: true, apTitle: '', aeQual: 12, certFingerprint: '', remoteIp: '',
      allowedDomainsText: 'ICC1', domainDefaultAccess: 'ro', datasetOpsAllowed: false, allowedDevicesText: '', imAllowed: false,
    })
  } else {
    Object.assign(bltForm, {
      id: row.id, name: row.name, enabled: Boolean(row.enabled), apTitle: row.apTitle || '', aeQual: Number(row.aeQual) || 0,
      certFingerprint: row.certFingerprint || '', remoteIp: row.remoteIp || '',
      allowedDomainsText: (row.allowedDomains || []).join('\n'),
      domainDefaultAccess: row.domainDefaultAccess || 'none',
      datasetOpsAllowed: Boolean(row.datasetOpsAllowed),
      allowedDevicesText: (row.allowedDevices || []).join('\n'),
      imAllowed: Boolean(row.imAllowed),
    })
  }
  bltDlg.value = true
}

async function submitBLT() {
  try {
    applyData(await invoke('upsert_blt', {
      id: bltForm.id.trim(), name: bltForm.name, enabled: bltForm.enabled,
      apTitle: bltForm.apTitle.trim(), aeQual: Number(bltForm.aeQual) || 0,
      certFingerprint: bltForm.certFingerprint.trim(), remoteIp: bltForm.remoteIp.trim(),
      allowedDomains: bltForm.allowedDomainsText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean),
      domainDefaultAccess: bltForm.domainDefaultAccess,
      pointAccess: {},
      datasetOpsAllowed: bltForm.datasetOpsAllowed,
      allowedDevices: bltForm.allowedDevicesText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean),
      imAllowed: bltForm.imAllowed,
    }), false)
    bltDlg.value = false
    ElMessage.success(tr('BLT 已保存', 'BLT saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteBLT(id) {
  try { applyData(await invoke('delete_blt', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

function openTagDlg(dev) {
  Object.assign(tagForm, { domain: dev.domain || '', name: dev.name, tag: Number(dev.tagValue) || 0, armed: Boolean(dev.tagArmed), reason: dev.tagReason || '' })
  tagDlg.value = true
}

async function submitTag() {
  try {
    applyData(await invoke('set_device_tag', {
      domain: tagForm.domain, name: tagForm.name,
      tag: { tag: Number(tagForm.tag), armed: tagForm.armed, reason: tagForm.reason },
    }), false)
    tagDlg.value = false
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendEvtNotif(dev, suffix) {
  try {
    const r = await invoke('send_event_notification', { domain: dev.domain || '', device: dev.name, suffix })
    ElMessage.success(tr(`已发送事件通知 (${r?.sent ?? 0})`, `EventNotification sent (${r?.sent ?? 0})`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendIM() {
  try {
    const r = await invoke('send_im', { ...imForm, infoRef: Number(imForm.infoRef), localRef: Number(imForm.localRef), msgId: Number(imForm.msgId), capacity: Number(imForm.capacity) })
    applyData(r, false)
    ElMessage.success(tr(`已推送信息报文 (${r?.sent ?? 0})`, `Info message pushed (${r?.sent ?? 0})`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearIMs() { try { applyData(await invoke('clear_ims'), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function loadDemo() { try { applyData(await invoke('load_demo'), false); ElMessage.success(tr('已重置示例模型', 'Demo model reloaded')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => loadSnapshot(false))
let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('iccp:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('数据模型 (Block 1 / 5)', 'Data Model (Block 1 / 5)')" name="model">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
          <div class="toolbar" style="margin-bottom: 0">
            <div class="toolbar-group">
              <span class="muted">Identify:</span>
              <el-input v-model="model.identify.vendorName" :placeholder="tr('厂商', 'Vendor')" style="width: 110px" size="small" />
              <el-input v-model="model.identify.modelName" :placeholder="tr('型号', 'Model')" style="width: 140px" size="small" />
              <el-input v-model="model.identify.revision" :placeholder="tr('版本', 'Rev')" style="width: 82px" size="small" />
              <el-button size="small" @click="saveIdentify">{{ tr('保存标识', 'Save') }}</el-button>
            </div>
            <div class="toolbar-group">
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
              <el-button size="small" @click="loadDemo">{{ tr('加载示例', 'Load Demo') }}</el-button>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">Domain:</span>
            <el-select v-model="domainFilter" style="width: 140px" size="small">
              <el-option value="__ALL__" :label="tr('全部', 'All')" />
              <el-option value="__VCC__" label="VCC (VMD)" />
              <el-option v-for="d in model.domains" :key="d" :value="d" :label="d" />
            </el-select>
            <el-button size="small" :icon="Plus" @click="addDomain">{{ tr('新增 Domain', 'Add Domain') }}</el-button>
          </div>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openNewPoint">{{ tr('新增点位', 'Add Point') }}</el-button>
            <el-button size="small" :icon="Plus" @click="openNewDS">{{ tr('新增 DataSet', 'Add DataSet') }}</el-button>
          </div>
        </div>

        <el-table :data="filteredPoints" border stripe size="small" max-height="230" :empty-text="tr('暂无点位', 'No points')">
          <el-table-column label="Domain" width="82" class-name="mono"><template #default="{ row }">{{ row.domain || 'VCC' }}</template></el-table-column>
          <el-table-column prop="name" :label="tr('点名', 'Name')" width="155" class-name="mono" />
          <el-table-column prop="pointType" :label="tr('TASE.2 类型', 'TASE.2 Type')" width="205" class-name="mono" />
          <el-table-column :label="tr('当前值 / 品质 / COV', 'Value / Quality / COV')" min-width="200" class-name="mono">
            <template #default="{ row }">{{ formatPointValue(row) }}</template>
          </el-table-column>
          <el-table-column :label="tr('读写', 'R/W')" width="60" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.writable ? 'success' : 'info'">{{ row.writable ? 'RW' : 'RO' }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Action')" width="110" align="center">
            <template #default="{ row }">
              <el-button link type="primary" @click="openEditPoint(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" @click="deletePoint(row)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>

        <div class="section-title" style="margin-bottom: 0">{{ tr(`数据集 DataSets (${model.datasets.length})`, `DataSets (${model.datasets.length})`) }}</div>
        <el-table :data="model.datasets" border stripe size="small" max-height="135" :empty-text="tr('暂无数据集', 'No datasets')">
          <el-table-column prop="domain" label="Domain" width="86" class-name="mono" />
          <el-table-column prop="name" :label="tr('名称', 'Name')" width="140" class-name="mono" />
          <el-table-column :label="tr('成员', 'Members')" min-width="220" class-name="mono">
            <template #default="{ row }">{{ (row.members || []).map((m) => (m.domainId ? `${m.domainId}/${m.itemId}` : m.itemId)).join(', ') }}</template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Action')" width="145" align="center">
            <template #default="{ row }">
              <el-button link type="primary" :icon="Promotion" @click="pushReport(row)">{{ tr('推送', 'Push') }}</el-button>
              <el-button link type="danger" @click="deleteDS(row)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>

        <div class="section-title" style="margin-bottom: 0">{{ tr(`Block 5 可控设备 (${model.devices.length})`, `Block 5 Devices (${model.devices.length})`) }}</div>
        <el-table :data="model.devices" border stripe size="small" max-height="145" :empty-text="tr('暂无设备', 'No devices')">
          <el-table-column prop="name" :label="tr('设备', 'Device')" width="120" class-name="mono" />
          <el-table-column prop="deviceType" :label="tr('类型', 'Type')" width="180" class-name="mono" />
          <el-table-column label="SBO" width="62" align="center"><template #default="{ row }">{{ row.sboEnabled ? 'YES' : 'NO' }}</template></el-table-column>
          <el-table-column label="Tag" width="150" class-name="mono"><template #default="{ row }">{{ tagLabel(row.tagValue) }}</template></el-table-column>
          <el-table-column prop="lastValue" :label="tr('当前值', 'Value')" width="84" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" min-width="210" align="center">
            <template #default="{ row }">
              <el-button link type="warning" @click="openTagDlg(row)">{{ tr('挂牌 Tag', 'Tag') }}</el-button>
              <el-button link type="success" @click="sendEvtNotif(row, '_success')">_success</el-button>
              <el-button link type="danger" @click="sendEvtNotif(row, '_fail')">_fail</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr(`双边表 BLT (${model.bilateralTables.length})`, `Bilateral Tables (${model.bilateralTables.length})`)" name="blt">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="toolbar" style="margin-bottom: 0">
          <span class="muted">{{ tr('默认拒绝 (Default-Deny)：连接 AP-Title/AE-Qual/证书指纹/IP 必须命中启用中的双边表', 'Default-Deny: Peer AP-Title / AE-Qual / cert fingerprint / IP must match an enabled BLT') }}</span>
          <el-button type="primary" size="small" :icon="Plus" @click="openEditBLT(null)">{{ tr('新增 BLT', 'Add BLT') }}</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="model.bilateralTables" height="100%" border stripe size="small">
            <el-table-column prop="id" label="BLT ID" width="110" class-name="mono" />
            <el-table-column :label="tr('启用', 'On')" width="56" align="center"><template #default="{ row }">{{ row.enabled ? '✓' : '—' }}</template></el-table-column>
            <el-table-column prop="apTitle" label="AP-Title" width="130" class-name="mono" />
            <el-table-column prop="aeQual" label="AE-Qual" width="76" class-name="mono" />
            <el-table-column :label="tr('允许域', 'Domains')" width="110" class-name="mono"><template #default="{ row }">{{ (row.allowedDomains || []).join(', ') }}</template></el-table-column>
            <el-table-column prop="domainDefaultAccess" :label="tr('默认权限', 'Access')" width="84" align="center" class-name="mono" />
            <el-table-column label="DS/IM" width="84" align="center"><template #default="{ row }">{{ row.datasetOpsAllowed ? 'DS ' : '' }}{{ row.imAllowed ? 'IM' : '' }}</template></el-table-column>
            <el-table-column :label="tr('允许设备', 'Devices')" min-width="170" class-name="mono"><template #default="{ row }">{{ (row.allowedDevices || []).join(', ') || '-' }}</template></el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="110" align="center">
              <template #default="{ row }">
                <el-button link type="primary" @click="openEditBLT(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" @click="deleteBLT(row.id)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('DSTS / 信息报文 (Block 2 / 4)', 'DSTS / Info Msg (Block 2 / 4)')" name="dsts">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 10px; height: 100%">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('Block 2 DSTransferSet 实例', 'Block 2 DSTransferSet Slots') }}</span>
            <el-button size="small" :icon="Promotion" @click="triggerOpReq(null)">{{ tr('触发全部 Operator-Request', 'Trigger All Operator-Request') }}</el-button>
          </div>
          <el-table :data="model.transferSets" border stripe size="small" max-height="185">
            <el-table-column prop="domain" label="Domain" width="84" class-name="mono" />
            <el-table-column prop="name" label="DSTS" width="136" class-name="mono" />
            <el-table-column :label="tr('状态', 'State')" width="84" align="center">
              <template #default="{ row }"><el-tag size="small" :type="row.active ? 'success' : 'info'">{{ row.active ? 'ACTIVE' : 'IDLE' }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('数据集', 'DataSet')" width="130" class-name="mono"><template #default="{ row }">{{ row.params?.dataSetName?.itemId || '-' }}</template></el-table-column>
            <el-table-column :label="tr('间隔/RBE', 'Interval/RBE')" width="110" class-name="mono"><template #default="{ row }">{{ row.params?.interval ?? 0 }}s / {{ row.params?.rbe ? 'RBE' : 'ALL' }}</template></el-table-column>
            <el-table-column prop="sentCount" :label="tr('已发', 'Sent')" width="70" align="right" class-name="mono" />
            <el-table-column prop="ownerConnId" :label="tr('所属会话', 'Owner')" min-width="110" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="96" align="center">
              <template #default="{ row }"><el-button link type="primary" :disabled="!row.active" @click="triggerOpReq(row)">{{ tr('手动触发', 'Trigger') }}</el-button></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`Block 4 信息报文 (${model.infoMessages.length})`, `Block 4 Info Messages (${model.infoMessages.length})`) }}</span>
            <el-button size="small" :icon="Delete" @click="clearIMs">{{ tr('清空', 'Clear') }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px">
            <el-input v-model="imForm.domain" placeholder="ICC1" class="mono" style="width: 82px" size="small" />
            <el-input-number v-model="imForm.infoRef" :min="0" size="small" controls-position="right" style="width: 78px" />
            <el-input-number v-model="imForm.msgId" :min="0" size="small" controls-position="right" style="width: 78px" />
            <el-select v-model="imForm.capacity" size="small" style="width: 112px">
              <el-option :value="64" label="Info_Buff_64" />
              <el-option :value="128" label="Info_Buff_128" />
              <el-option :value="256" label="Info_Buff_256" />
            </el-select>
            <el-input v-model="imForm.text" :placeholder="tr('信息报文内容', 'Info message text')" style="flex: 1; min-width: 180px" size="small" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendIM">{{ tr('推送 IM', 'Push IM') }}</el-button>
          </div>
          <el-table :data="model.infoMessages" border stripe size="small" max-height="190" :empty-text="tr('暂无信息报文', 'No info messages')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
            <el-table-column prop="direction" :label="tr('方向', 'Dir')" width="62" align="center" />
            <el-table-column prop="bufferName" :label="tr('缓冲区', 'Buffer')" width="120" class-name="mono" />
            <el-table-column :label="tr('报头 (Ref/Local/ID/Size)', 'Header')" width="175" class-name="mono">
              <template #default="{ row }">{{ row.header?.infoRef }}/{{ row.header?.localRef }}/{{ row.header?.msgId }}/{{ row.header?.msgSize }}B</template>
            </el-table-column>
            <el-table-column prop="payloadText" :label="tr('内容（默认脱敏）', 'Payload (redacted by default)')" min-width="180" class-name="mono" />
            <el-table-column :label="tr('校验', 'Valid')" width="64" align="center">
              <template #default="{ row }"><el-tag size="small" :type="row.valid ? 'success' : 'danger'">{{ row.valid ? 'OK' : 'ERR' }}</el-tag></template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('BLT / AP-Title', 'BLT / AP-Title')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation & Faults')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('客户端IP或空=全部', 'Client IP or blank = all')"
        :show-sim="true"
        :sim-targets="simTargets"
        :sim-note="tr('仿真更新会自动递增 COV 并触发 Block 2 RBE 报告推送', 'Simulation updates bump COV and trigger Block 2 RBE reports automatically')"
        @save-governance="saveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('ICCP 专项异常注入', 'ICCP Protocol Fault Knobs') }}</span>
              <el-button size="small" type="primary" @click="saveConfig">{{ tr('应用', 'Apply') }}</el-button>
            </div>
            <el-form inline label-width="165px">
              <el-form-item :label="tr('报告丢弃率 (%)', 'Report Drop (%)')"><el-input-number v-model="config.dropReportPct" :min="0" :max="100" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('Stop 后在途报告数', 'Post-Stop Reports')"><el-input-number v-model="config.postStopReportCount" :min="0" :max="10" style="width: 90px" /></el-form-item>
              <el-form-item :label="tr('强制品质 SUSPECT', 'Force SUSPECT')"><el-switch v-model="config.forceBadQuality" /></el-form-item>
              <el-form-item :label="tr('允许重复 Start', 'Allow Dup Start')"><el-switch v-model="config.duplicateStartAllow" /></el-form-item>
              <el-form-item :label="tr('强制 SBO 超时', 'Force SBO Expire')"><el-switch v-model="config.sboForceExpire" /></el-form-item>
            </el-form>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 10px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('配置文件 (iccp-server.json)', 'Config File (iccp-server.json)') }}</span></div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
            <el-button type="primary" :icon="DocumentChecked" @click="saveConfigFile">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="reloadConfigFile">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="browseConfigFile">{{ tr('打开', 'Open') }}</el-button>
            <el-button :icon="Download" @click="saveAsConfigFile">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="resetConfigPath">{{ tr('恢复默认', 'Restore Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('监听、TLS 与 TASE.2 兼容选项', 'Listen, TLS & TASE.2 Compatibility') }}</div>
          <el-form label-width="175px">
            <el-row :gutter="14">
              <el-col :span="12"><el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item></el-col>
              <el-col :span="12">
                <el-form-item :label="tr('传输层协议', 'Transport')">
                  <el-select v-model="config.tlsMode" :disabled="running" style="width: 140px">
                    <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="12"><el-form-item :label="tr('TCP 端口', 'TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('TLS 端口', 'TLS Port')"><el-input-number v-model="config.tlsPort" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="Local AP-Title"><el-input v-model="config.localApTitle" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="Local AE-Qual"><el-input-number v-model="config.localAeQual" :min="0" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('SBO 超时 (秒)', 'SBO Timeout (s)')"><el-input-number v-model="config.sboTimeoutSec" :min="1" :max="300" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('GetNameList 分页', 'GetNameList Page')"><el-input-number v-model="config.getNameListPage" :min="1" :max="500" /></el-form-item></el-col>
              <el-col :span="12">
                <el-form-item :label="tr('ACSE 密码认证', 'ACSE Auth')">
                  <el-switch v-model="config.authEnabled" />
                  <el-input v-if="config.authEnabled" v-model="config.authPassword" show-password style="width: 150px; margin-left: 8px" />
                </el-form-item>
              </el-col>
              <el-col :span="12"><el-form-item :label="tr('证书目录', 'Certs Dir')"><el-input v-model="config.certsDir" class="mono" /></el-form-item></el-col>
            </el-row>
            <el-form-item :label="tr('兼容与脱敏选项', 'Compat & Redaction')">
              <div style="display: flex; gap: 16px; flex-wrap: wrap">
                <el-checkbox v-model="config.compatLegacyVersionVar">{{ tr('兼容 TASE2_Version', 'Legacy TASE2_Version') }}</el-checkbox>
                <el-checkbox v-model="config.compatTwoFieldDataSetName">{{ tr('兼容 2 字段 DataSetName', 'Legacy 2-field DataSetName') }}</el-checkbox>
                <el-checkbox v-model="config.showImPayloadInLog">{{ tr('调试明文显示 IM 载荷', 'Show IM payload (debug)') }}</el-checkbox>
              </div>
            </el-form-item>
            <el-form-item v-if="config.tlsMode === 'mtls'" :label="tr('客户端指纹白名单', 'Pinned Fingerprints')">
              <el-input v-model="pinnedText" type="textarea" :rows="2" class="mono" :placeholder="tr('每行一个 SHA-256 指纹，留空信任 CA 签发', 'One SHA-256 fingerprint per line; blank trusts CA')" />
            </el-form-item>
          </el-form>
          <div v-if="certPaths.serverFingerprint" class="muted mono" style="font-size: 11px; margin-bottom: 8px">
            Server FP: {{ certPaths.serverFingerprint }}
          </div>
          <el-button type="primary" @click="saveConfig">{{ tr('应用配置并保存', 'Apply & Save Config') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="pointDlg" :title="tr('编辑 ICCP 点位', 'Edit ICCP Point')" width="460px">
    <el-form label-width="110px">
      <el-form-item label="Domain"><el-input v-model="pointForm.domain" :placeholder="tr('留空=VCC', 'Blank = VCC')" class="mono" /></el-form-item>
      <el-form-item :label="tr('点名', 'Name')"><el-input v-model="pointForm.name" class="mono" /></el-form-item>
      <el-form-item :label="tr('类型', 'Type')">
        <el-select v-model="pointForm.pointType" style="width: 100%"><el-option v-for="t in ALL_20_TYPES" :key="t" :value="t" :label="t" /></el-select>
      </el-form-item>
      <el-form-item v-if="pointForm.pointType.startsWith('Data_Real')" :label="tr('浮点值', 'Real')"><el-input-number v-model="pointForm.realVal" :controls="false" style="width: 100%" /></el-form-item>
      <el-form-item v-else-if="pointForm.pointType.startsWith('Data_Discrete')" :label="tr('整数值', 'Discrete')"><el-input-number v-model="pointForm.discVal" :controls="false" style="width: 100%" /></el-form-item>
      <el-form-item v-else-if="pointForm.pointType.startsWith('Data_StateSupplemental')" label="Supp Byte"><el-input-number v-model="pointForm.suppByte" :min="0" :max="255" style="width: 100%" /></el-form-item>
      <el-form-item v-else :label="tr('状态 (0..3)', 'State (0..3)')"><el-input-number v-model="pointForm.stateVal" :min="0" :max="3" /></el-form-item>
      <el-form-item label="DataFlags (0-255)"><el-input-number v-model="pointForm.flags" :min="0" :max="255" /></el-form-item>
      <el-form-item :label="tr('允许写入', 'Writable')"><el-switch v-model="pointForm.writable" /></el-form-item>
      <el-form-item :label="tr('说明', 'Desc')"><el-input v-model="pointForm.description" /></el-form-item>
    </el-form>
    <template #footer><el-button @click="pointDlg = false">{{ tr('取消', 'Cancel') }}</el-button><el-button type="primary" @click="submitPoint">{{ tr('保存', 'Save') }}</el-button></template>
  </el-dialog>

  <el-dialog v-model="dsDlg" :title="tr('新增 DataSet', 'Add DataSet')" width="460px">
    <el-form label-width="96px">
      <el-form-item label="Domain"><el-input v-model="dsForm.domain" class="mono" /></el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="dsForm.name" class="mono" /></el-form-item>
      <el-form-item :label="tr('成员', 'Members')"><el-input v-model="dsForm.membersText" type="textarea" :rows="5" class="mono" /></el-form-item>
    </el-form>
    <template #footer><el-button @click="dsDlg = false">{{ tr('取消', 'Cancel') }}</el-button><el-button type="primary" @click="submitDS">{{ tr('保存', 'Save') }}</el-button></template>
  </el-dialog>

  <el-dialog v-model="bltDlg" :title="tr('编辑双边表 BLT', 'Edit Bilateral Table')" width="480px">
    <el-form label-width="115px">
      <el-form-item label="BLT ID"><el-input v-model="bltForm.id" class="mono" /></el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="bltForm.name" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="bltForm.enabled" /></el-form-item>
      <el-form-item label="AP-Title"><el-input v-model="bltForm.apTitle" class="mono" /></el-form-item>
      <el-form-item label="AE-Qual"><el-input-number v-model="bltForm.aeQual" :min="0" /></el-form-item>
      <el-form-item :label="tr('允许域', 'Domains')"><el-input v-model="bltForm.allowedDomainsText" type="textarea" :rows="2" class="mono" /></el-form-item>
      <el-form-item :label="tr('默认权限', 'Default Access')">
        <el-select v-model="bltForm.domainDefaultAccess" style="width: 120px">
          <el-option value="none" label="none" />
          <el-option value="ro" label="ro" />
          <el-option value="rw" label="rw" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('允许操作', 'Ops')">
        <el-checkbox v-model="bltForm.datasetOpsAllowed">{{ tr('数据集增删', 'DataSet Ops') }}</el-checkbox>
        <el-checkbox v-model="bltForm.imAllowed">{{ tr('信息报文 IM', 'Info Message') }}</el-checkbox>
      </el-form-item>
      <el-form-item :label="tr('允许设备', 'Devices')"><el-input v-model="bltForm.allowedDevicesText" type="textarea" :rows="2" class="mono" /></el-form-item>
    </el-form>
    <template #footer><el-button @click="bltDlg = false">{{ tr('取消', 'Cancel') }}</el-button><el-button type="primary" @click="submitBLT">{{ tr('保存', 'Save') }}</el-button></template>
  </el-dialog>

  <el-dialog v-model="tagDlg" :title="tr('设备挂牌 Tag', 'Device Tag')" width="380px">
    <el-form label-width="88px">
      <el-form-item label="Tag">
        <el-select v-model="tagForm.tag" style="width: 100%">
          <el-option :value="0" :label="tr('0 - NO_TAG', '0 - NO_TAG')" />
          <el-option :value="1" :label="tr('1 - OPEN_AND_CLOSE_INHIBIT', '1 - OPEN_AND_CLOSE_INHIBIT')" />
          <el-option :value="2" :label="tr('2 - CLOSE_ONLY_INHIBIT', '2 - CLOSE_ONLY_INHIBIT')" />
        </el-select>
      </el-form-item>
      <el-form-item label="Armed"><el-switch v-model="tagForm.armed" /></el-form-item>
      <el-form-item :label="tr('原因', 'Reason')"><el-input v-model="tagForm.reason" /></el-form-item>
    </el-form>
    <template #footer><el-button @click="tagDlg = false">{{ tr('取消', 'Cancel') }}</el-button><el-button type="primary" @click="submitTag">{{ tr('保存', 'Save') }}</el-button></template>
  </el-dialog>
</template>
