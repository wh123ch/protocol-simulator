<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Upload, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('devices')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const filesDir = ref('')
const files = ref([])
const history = ref([])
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
  crcErrors: 0,
  addrMismatch: 0,
  lastSync: '',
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
  port: 2404,
  transport: 'tcp',
  t0: 30,
  t1: 15,
  t2: 10,
  t3: 20,
  k: 12,
  w: 8,
  allowRemoteWrite: true,
  strictDevAddr: true,
  fileStoreDir: '',
  devices: [],
  substationGroups: [],
  governance: defaultGovernance(),
})

const pushForm = reactive({
  kind: 'asdu2',
  devAddr: 1,
  fun: 178,
  inf: 104,
  dpi: 2,
  retMs: 32,
  fan: 108,
  scl: 12.64,
  fileName: 'fault_report_01.txt',
  bayName: '大乙一线',
  waveFileName: '20260416143025123',
  group: 15,
  entry: 1,
  value: 18.75,
})

const extraStats = computed(() => [
  { label: tr('帧头/长度错', 'Header/Len Err'), value: stats.crcErrors ?? 0, tone: 'err' },
  { label: tr('地址/条目未命中', 'Addr/Entry Miss'), value: stats.addrMismatch ?? 0, tone: 'warn' },
])

const opOptions = computed(() => [
  { value: 'ASDU6', label: tr('ASDU6 广播对时', 'ASDU6 Time Sync') },
  { value: 'ASDU7', label: tr('ASDU7 总召唤', 'ASDU7 General Interrogation') },
  { value: 'ASDU10', label: tr('ASDU10 通用写定值', 'ASDU10 Generic Write') },
  { value: 'ASDU13', label: tr('ASDU13 召唤录波文件', 'ASDU13 Fetch Disturbance') },
  { value: 'ASDU15', label: tr('ASDU15 召唤录波列表', 'ASDU15 List Disturbance') },
  { value: 'ASDU17', label: tr('ASDU17 召唤故障历史', 'ASDU17 Query Fault History') },
  { value: 'ASDU21', label: tr('ASDU21 通用分类读', 'ASDU21 Generic Read') },
  { value: 'ASDU101', label: tr('ASDU101 召唤一般列表', 'ASDU101 List General Files') },
  { value: 'ASDU103', label: tr('ASDU103 召唤一般文件', 'ASDU103 Fetch General File') },
])

const errorCodeOptions = computed(() => [
  { value: '0x29', label: tr('COT=41 (0x29) 写否定确认', 'COT=41 (0x29) Write NACK') },
  { value: '0x2B', label: tr('COT=43 (0x2B) 无所请求数据', 'COT=43 (0x2B) No Data') },
  { value: '0x2C', label: tr('COT=44 (0x2C) 通用写确认', 'COT=44 (0x2C) Generic Write ACK') },
])

const simTargets = computed(() => [
  { value: '1:12:1', label: tr('装置1 模拟量 Ia (1:12:1)', 'Dev1 Analog Ia (1:12:1)') },
  { value: '1:12:3', label: tr('装置1 模拟量 Uab (1:12:3)', 'Dev1 Analog Uab (1:12:3)') },
  { value: '1:12:4', label: tr('装置1 系统频率 (1:12:4)', 'Dev1 Frequency (1:12:4)') },
  { value: '1:0:2', label: tr('装置1 断路器合位DPI (1:0:2)', 'Dev1 Breaker Closed DPI (1:0:2)') },
  { value: '2:12:1', label: tr('装置2 高压侧电流 Ia (2:12:1)', 'Dev2 HV Current Ia (2:12:1)') },
])

const runStatusText = (s) => ({ 0: tr('停用', 'Disabled'), 1: tr('运行', 'Running'), 2: tr('调试', 'Testing'), 3: tr('检修(COT=7)', 'Maint (COT=7)') }[s] ?? String(s))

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
  const wl = String(g.ipWhitelistText ?? '')
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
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
    transport: 'tcp',
    port: Number(config.port) || 2404,
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyStatsPayload(p) {
  if (p?.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p?.conns)) conns.value = p.conns
  if (p?.listenAddr) listenAddr.value = p.listenAddr
  if (p?.filesDir !== undefined) filesDir.value = p.filesDir
  if (Array.isArray(p?.files)) files.value = p.files
  if (Array.isArray(p?.history)) history.value = p.history
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance, ...rest } = s.config
      Object.assign(config, rest)
      syncGovFromServer(governance)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    applyStatsPayload(s)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (r?.configPath) configPath.value = r.configPath
    applyStatsPayload(r)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    applyStatsPayload(s)
    ElMessage.success(tr('治理与仿真配置已保存并实时生效', 'Governance & simulation saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try { applyStatsPayload(await invoke('reset_stats')); ElMessage.success(tr('统计已清零', 'Statistics cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try { applyStatsPayload(await invoke('disconnect_conn', { id })); ElMessage.success(tr('已请求断开连接', 'Disconnect requested')) } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() {
  try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 QGDW273 配置文件', 'Select QGDW273 config file'), '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('qgdw273-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存为配置文件', 'Saved config file as')) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Reset to default config')) } catch (e) { ElMessage.error(formatError(e)) }
}

async function pushEvent() {
  try {
    const s = await invoke('push_event', { ...pushForm })
    applyStatsPayload(s)
    ElMessage.success(tr(`已向激活链路广播 ${pushForm.kind.toUpperCase()}`, `Broadcast ${pushForm.kind.toUpperCase()} to active links`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function importFile(category) {
  try {
    const src = await pickOpenFile(category === 'disturbance' ? tr('导入录波文件', 'Import disturbance file') : tr('导入归档文件', 'Import archive file'), '*.*')
    if (!src) return
    applyStatsPayload(await invoke('import_file', { category, srcPath: src }))
    ElMessage.success(tr('文件已导入', 'File imported'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteFile(row) {
  try {
    applyStatsPayload(await invoke('delete_file', { category: row.category, name: row.name }))
    ElMessage.success(tr(`已删除 ${row.name}`, `Deleted ${row.name}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('qgdw273:data', (p) => { applyStatsPayload(p) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('装置与事件上送', 'Devices & Events')" name="devices">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ tr('TCP 连接', 'TCP Conns') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('发送报文', 'TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('最近对时', 'Last Sync') }}</div><div class="stat-val mono" style="font-size: 12px">{{ stats.lastSync || tr('未对时', 'Not synced') }}</div></div>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('接入二次装置模型（可在下方调整检修/通信状态后保存）', 'Connected IED Models (adjust maintenance / comm status then save)') }}</span>
          <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存装置状态', 'Save Device State') }}</el-button>
        </div>
        <el-table :data="config.devices" border stripe size="small">
          <el-table-column prop="devAddr" :label="tr('ASDU 地址', 'ASDU Addr')" width="96" align="center" class-name="mono" />
          <el-table-column prop="name" :label="tr('装置名称', 'Device Name')" min-width="180" />
          <el-table-column prop="model" :label="tr('型号', 'Model')" width="110" class-name="mono" />
          <el-table-column prop="identifier" :label="tr('15位标识码', '15-char ID')" width="150" class-name="mono" />
          <el-table-column :label="tr('通信状态(FUN=253)', 'Comm (FUN=253)')" width="155" align="center">
            <template #default="{ row }"><el-switch v-model="row.commOnline" :active-text="tr('在线', 'Online')" :inactive-text="tr('中断', 'Offline')" /></template>
          </el-table-column>
          <el-table-column :label="tr('运行状态(FUN=251)', 'Run State (FUN=251)')" width="160">
            <template #default="{ row }">
              <el-select v-model="row.runStatus" size="small" style="width: 100%">
                <el-option :value="0" :label="tr('0 停用', '0 Disabled')" />
                <el-option :value="1" :label="tr('1 正常', '1 Normal')" />
                <el-option :value="2" :label="tr('2 调试', '2 Testing')" />
                <el-option :value="3" :label="tr('3 检修 (COT=7)', '3 Maint (COT=7)')" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="tr('当前定值区', 'Active Group')" width="115" align="center" class-name="mono">
            <template #default="{ row }">{{ row.activeGroup }} ({{ row.minGroup }}~{{ row.maxGroup }})</template>
          </el-table-column>
          <el-table-column :label="tr('状态', 'Status')" width="130" align="center">
            <template #default="{ row }">{{ runStatusText(row.runStatus) }}</template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card">
        <div class="section-title"><span>{{ tr('手动主动上送（监视方向 ASDU1 / 2 / 4 / 10 / 12 / 105）', 'Manual Event Push (Monitor dir ASDU1 / 2 / 4 / 10 / 12 / 105)') }}</span></div>
        <el-form inline label-width="102px">
          <el-form-item :label="tr('事件类型', 'Event Type')">
            <el-select v-model="pushForm.kind" style="width: 240px">
              <el-option value="asdu1" :label="tr('ASDU1 告警/自检/变位', 'ASDU1 Alarm / Self-Test / Change')" />
              <el-option value="asdu2" :label="tr('ASDU2 保护动作事件', 'ASDU2 Protection Trip Event')" />
              <el-option value="asdu4" :label="tr('ASDU4 故障测距值', 'ASDU4 Fault Location')" />
              <el-option value="asdu10_fault" :label="tr('ASDU10 突发故障量', 'ASDU10 Spontaneous Fault Qty')" />
              <el-option value="asdu12" :label="tr('ASDU12 简要录波报告', 'ASDU12 Brief Disturbance Report')" />
              <el-option value="asdu105" :label="tr('ASDU105 故障归档通知', 'ASDU105 Fault Archive Notice')" />
              <el-option value="config_change" :label="tr('ASDU1 配置改变(FUN=0,INF=1)', 'ASDU1 Config Change (FUN=0,INF=1)')" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('装置地址', 'Dev Addr')"><el-input-number v-model="pushForm.devAddr" :min="0" :max="254" style="width: 92px" /></el-form-item>
          <el-form-item label="FUN"><el-input-number v-model="pushForm.fun" :min="0" :max="255" style="width: 90px" /></el-form-item>
          <el-form-item label="INF"><el-input-number v-model="pushForm.inf" :min="0" :max="255" style="width: 90px" /></el-form-item>
          <el-form-item label="DPI">
            <el-select v-model="pushForm.dpi" style="width: 95px"><el-option :value="1" label="1 OFF" /><el-option :value="2" label="2 ON" /></el-select>
          </el-form-item>
          <el-form-item v-if="pushForm.kind === 'asdu4' || pushForm.kind === 'asdu12'" :label="tr('测距(km)', 'Dist (km)')">
            <el-input-number v-model="pushForm.scl" :precision="2" style="width: 105px" />
          </el-form-item>
          <el-form-item v-if="pushForm.kind === 'asdu105'" :label="tr('文件名', 'File Name')">
            <el-input v-model="pushForm.fileName" class="mono" style="width: 180px" />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="pushEvent">{{ tr('立即上送', 'Push Now') }}</el-button>
          </el-form-item>
        </el-form>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('录波与归档文件', 'Disturbance & Archive Files')" name="files">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('文件目录：', 'File Dir: ') }}<span class="mono muted">{{ filesDir }}</span></span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Upload" @click="importFile('disturbance')">{{ tr('导入录波文件', 'Import Disturbance') }}</el-button>
            <el-button size="small" :icon="Upload" @click="importFile('general')">{{ tr('导入归档文件', 'Import Archive') }}</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" :empty-text="tr('暂无文件', 'No files')">
          <el-table-column prop="category" :label="tr('分类', 'Category')" width="115">
            <template #default="{ row }">{{ row.category === 'disturbance' ? tr('录波文件', 'Disturbance') : tr('一般归档', 'Archive') }}</template>
          </el-table-column>
          <el-table-column prop="name" :label="tr('文件名', 'File Name')" min-width="220" class-name="mono" />
          <el-table-column prop="size" :label="tr('大小(B)', 'Size(B)')" width="100" align="right" class-name="mono" />
          <el-table-column prop="modTime" :label="tr('修改时间', 'Modified')" width="160" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="84" align="center">
            <template #default="{ row }">
              <el-button link type="danger" :icon="Delete" @click="deleteFile(row)">{{ tr('删除', 'Delete') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('链路状态', 'Link State')"
        :extra-stats="extraStats"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('dev:1 或空=全部', 'dev:1 or empty=all')"
        :sim-targets="simTargets"
        :show-auto-push="true"
        :sim-note="tr('目标格式：装置号:组号:条目号（如 1:12:1 模拟量）；组号为 0 时表示状态量索引（如 1:0:2）。勾选主动上送后自动广播 ASDU10/ASDU1。', 'Target format: dev:group:entry (e.g. 1:12:1 analog); group 0 denotes status index (e.g. 1:0:2). Auto-push broadcasts ASDU10/ASDU1.')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (qgdw273-server.json)', 'Default: protocolSim/qgdw273-server.json next to executable') }}</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('监听与 APCI 参数（Q/GDW 273-2009 附录 A）', 'Listen & APCI Parameters (Q/GDW 273-2009 Annex A)') }}</div>
        <el-form inline label-width="136px">
          <el-form-item :label="tr('监听地址', 'Listen Addr')"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
          <el-form-item label="t0 / t1 (s)">
            <el-input-number v-model="config.t0" :min="1" :max="255" :controls="false" style="width: 62px" />
            <span style="margin: 0 4px">/</span>
            <el-input-number v-model="config.t1" :min="1" :max="255" :controls="false" style="width: 62px" />
          </el-form-item>
          <el-form-item label="t2 / t3 (s)">
            <el-input-number v-model="config.t2" :min="1" :max="255" :controls="false" style="width: 62px" />
            <span style="margin: 0 4px">/</span>
            <el-input-number v-model="config.t3" :min="1" :max="255" :controls="false" style="width: 62px" />
          </el-form-item>
          <el-form-item label="k / w">
            <el-input-number v-model="config.k" :min="1" :max="32767" :controls="false" style="width: 68px" />
            <span style="margin: 0 4px">/</span>
            <el-input-number v-model="config.w" :min="1" :max="32767" :controls="false" style="width: 68px" />
          </el-form-item>
          <el-form-item :label="tr('允许远方改定值', 'Remote Setting Write')">
            <el-switch v-model="config.allowRemoteWrite" :active-text="tr('允许', 'Allow')" :inactive-text="tr('关闭(COT=41)', 'Off (COT=41)')" />
          </el-form-item>
          <el-form-item :label="tr('严格校验地址', 'Strict Addr Check')">
            <el-switch v-model="config.strictDevAddr" />
          </el-form-item>
          <el-form-item :label="tr('自定义文件目录', 'Custom File Dir')">
            <el-input v-model="config.fileStoreDir" class="mono" :placeholder="tr('留空则使用 protocolSim/qgdw273-files', 'Empty uses protocolSim/qgdw273-files')" style="width: 280px" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
