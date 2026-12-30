<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Upload, Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('points')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const points = ref([])
const files = ref([])

const KIND_OPTIONS = computed(() => [
  { value: 'sp', label: tr('单点遥信 (SP / T1,2,30)', 'Single Point (SP / T1,2,30)') },
  { value: 'dp', label: tr('双点遥信 (DP / T3,4,31)', 'Double Point (DP / T3,4,31)') },
  { value: 'st', label: tr('步位置 (ST / T5,6,32)', 'Step Position (ST / T5,6,32)') },
  { value: 'bo', label: tr('32位比特串 (BO / T7,8,33)', '32-bit Bitstring (BO / T7,8,33)') },
  { value: 'ps', label: tr('成组单点 (PS / T20)', 'Packed SP (PS / T20)') },
  { value: 'me_nva', label: tr('归一化遥测 (T9,10,21,34)', 'Normalized Meas (T9,10,21,34)') },
  { value: 'me_sva', label: tr('标度化遥测 (T11,12,35)', 'Scaled Meas (T11,12,35)') },
  { value: 'me_short', label: tr('短浮点遥测 (T13,14,36)', 'Short Float Meas (T13,14,36)') },
  { value: 'it', label: tr('累计量/遥脉 (T15,16,37)', 'Integrated Totals (T15,16,37)') },
  { value: 'ep_event', label: tr('保护事件 (T17,38)', 'Protection Event (T17,38)') },
  { value: 'ep_start', label: tr('保护启动成组 (T18,39)', 'Protection Start (T18,39)') },
  { value: 'ep_output', label: tr('保护出口成组 (T19,40)', 'Protection Output (T19,40)') },
])

const opOptions = computed(() => [
  { value: 'FC0', label: tr('FC=0 复位远方链路', 'FC=0 Reset Remote Link') },
  { value: 'FC2', label: tr('FC=2 测试链路', 'FC=2 Test Link') },
  { value: 'FC3', label: tr('FC=3 确认用户数据', 'FC=3 User Data Confirm') },
  { value: 'FC4', label: tr('FC=4 无回答/广播', 'FC=4 No Reply / Broadcast') },
  { value: 'FC9', label: tr('FC=9 请求链路状态', 'FC=9 Request Link Status') },
  { value: 'FC10', label: tr('FC=10 召唤1级数据', 'FC=10 Request Class 1') },
  { value: 'FC11', label: tr('FC=11 召唤2级数据', 'FC=11 Request Class 2') },
  { value: 'T100', label: tr('T100 总召唤', 'T100 General Interrogation') },
  { value: 'T101', label: tr('T101 计数量召唤', 'T101 Counter Interrogation') },
  { value: 'T102', label: tr('T102 读命令', 'T102 Read Cmd') },
  { value: 'T103', label: tr('T103 时钟同步', 'T103 Clock Sync') },
  { value: 'T104', label: tr('T104 测试命令', 'T104 Test Cmd') },
  { value: 'T106', label: tr('T106 延时获得', 'T106 Delay Acquisition') },
  { value: 'T45', label: tr('T45 单点遥控', 'T45 Single Cmd') },
  { value: 'T46', label: tr('T46 双点遥控', 'T46 Double Cmd') },
  { value: 'T50', label: tr('T50 短浮点设点', 'T50 Short Float Setpoint') },
])

const errorCodeOptions = computed(() => [
  { value: '46', label: tr('COT=46 未知公共地址', 'COT=46 Unknown CA') },
  { value: '47', label: tr('COT=47 未知信息体地址', 'COT=47 Unknown IOA') },
  { value: '44', label: tr('COT=44 未知类型标识', 'COT=44 Unknown TypeID') },
])

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  faultHits: 0,
  lastSummary: '',
  broadcastCount: 0,
  addrMismatchCnt: 0,
  csErrCount: 0,
  spontCount: 0,
  class1Queue: 0,
  class2Queue: 0,
  linkUp: false,
  lastClockSync: '',
})

const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  linkMode: 'unbalanced',
  linkAddrLen: 1,
  linkAddr: 1,
  remoteLinkAddr: 1,
  useSingleCharAck: true,
  ackTimeoutMs: 1000,
  repeatTimeoutMs: 3000,
  idleTimeoutMs: 5000,
  commonAddress: 1,
  strictCa: true,
  sendInitEnd: true,
  useTimeTagOnGi: false,
  useCp24Time: false,
  fileDir: '',
  allowFileWrite: true,
  appParams: { sizeCot: 2, sizeCa: 2, sizeIoa: 3, oa: 0 },
  governance: defaultGovernance(),
})

const simTargets = computed(() => (points.value || []).map((p) => ({ value: String(p.ioa), label: `IOA=${p.ioa} ${p.name}` })))
const extraStats = computed(() => [
  { label: tr('链路状态', 'Link Status'), value: stats.linkUp ? tr('已就绪', 'Ready') : tr('未复位', 'Not Reset'), tone: stats.linkUp ? 'ok' : '' },
  { label: tr('1级 / 2级队列', 'Class 1 / Class 2'), value: `${stats.class1Queue} / ${stats.class2Queue}` },
  { label: tr('广播帧', 'Broadcast'), value: stats.broadcastCount ?? 0 },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatchCnt ?? 0, tone: (stats.addrMismatchCnt ?? 0) > 0 ? 'warn' : '' },
  { label: tr('CS/帧错', 'CS/Frame Err'), value: stats.csErrCount ?? 0, tone: (stats.csErrCount ?? 0) > 0 ? 'err' : '' },
  { label: tr('突发上报', 'Spont Sent'), value: stats.spontCount ?? 0, tone: 'ok' },
])

const editVisible = ref(false)
const editPt = reactive({ ca: 1, ioa: 1, kind: 'sp', name: '', boolVal: false, dpi: 1, stepVal: 0, intVal: 0, floatVal: 0, uintVal: 0, group: 1, writable: true, description: '' })

function openAddPoint() {
  Object.assign(editPt, { ca: config.commonAddress || 1, ioa: 100, kind: 'me_short', name: tr('新测点', 'New Point'), boolVal: false, dpi: 1, stepVal: 0, intVal: 0, floatVal: 0, uintVal: 0, group: 3, writable: true, description: '' })
  editVisible.value = true
}
function openEditPoint(row) {
  Object.assign(editPt, { ...row })
  editVisible.value = true
}
async function commitPoint() {
  try {
    applyData(await invoke('upsert_point', { ...editPt }), false)
    editVisible.value = false
    ElMessage.success(tr('点位已更新', 'Point updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deletePoint(row) {
  try {
    applyData(await invoke('delete_point', { ca: row.ca, ioa: row.ioa }), false)
    ElMessage.success(tr('点位已删除', 'Point deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function pushSpont(row) {
  try {
    applyData(await invoke('push_spontaneous', { ca: row.ca, ioa: row.ioa }), false)
    ElMessage.success(tr(`已入队突发上报 IOA=${row.ioa}`, `Queued spontaneous push IOA=${row.ioa}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function fmtVal(row) {
  if (row.kind === 'sp') return row.boolVal ? tr('1 (合/ON)', '1 (Close/ON)') : tr('0 (分/OFF)', '0 (Open/OFF)')
  if (row.kind === 'dp') return `${row.dpi} (${row.dpi === 2 ? tr('合', 'Close') : row.dpi === 1 ? tr('分', 'Open') : tr('过渡', 'Trans')})`
  if (row.kind === 'st') return String(row.stepVal)
  if (row.kind === 'bo' || row.kind === 'ps') return '0x' + (row.uintVal >>> 0).toString(16).toUpperCase().padStart(8, '0')
  if (row.kind === 'me_sva' || row.kind === 'it') return String(row.intVal)
  if (row.kind === 'me_nva' || row.kind === 'me_short') return Number(row.floatVal || 0).toFixed(3)
  return `Q=0x${(row.qualifier || 0).toString(16).toUpperCase()}`
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    linkAddrLen: Number(config.linkAddrLen),
    linkAddr: Number(config.linkAddr) || 0,
    remoteLinkAddr: Number(config.remoteLinkAddr) || 0,
    commonAddress: Number(config.commonAddress) || 1,
    appParams: {
      sizeCot: Number(config.appParams.sizeCot) || 2,
      sizeCa: Number(config.appParams.sizeCa) || 2,
      sizeIoa: Number(config.appParams.sizeIoa) || 3,
      oa: Number(config.appParams.oa) || 0,
    },
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.points)) points.value = p.points
  if (Array.isArray(p.files)) files.value = p.files
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, appParams, ...rest } = p.config
    Object.assign(config, rest)
    if (appParams) Object.assign(config.appParams, appParams)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload(), points: points.value }), false)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('仿真/异常注入规则已生效', 'Simulation/fault rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats cleared')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 IEC101 配置文件', 'Select IEC 101 Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('iec101-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload(), points: points.value }), false); ElMessage.success(tr('已另存为', 'Saved as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

async function importFile() {
  try {
    const p = await pickOpenFile(tr('选择要导入到 IEC101 文件库的文件', 'Select File to Import into IEC 101 Store'), '*')
    if (!p) return
    applyData(await invoke('import_file', { path: p, nof: 0 }), false)
    ElMessage.success(tr('文件已导入', 'File imported'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteFile(nof) {
  try {
    applyData(await invoke('delete_file', { nof }), false)
    ElMessage.success(tr(`已删除 NOF=${nof}`, `Deleted NOF=${nof}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function onLinkModeChange(val) {
  if (val === 'unbalanced' && Number(config.linkAddrLen) === 0) {
    config.linkAddrLen = 1
  }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('iec101:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('点表与仿真', 'Points & Sim')" name="points">
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`IEC101 子站点表（${points.length} 点，${config.linkMode === 'balanced' ? '平衡式主动上送' : '非平衡式入队1级等待召唤'}）`, `IEC 101 Outstation Points (${points.length}, ${config.linkMode === 'balanced' ? 'balanced auto-push' : 'unbalanced Class 1 queue'})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openAddPoint">{{ tr('新增点位', 'Add Point') }}</el-button>
            <el-button size="small" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存到配置', 'Save to Config') }}</el-button>
          </div>
        </div>
        <el-table :data="points" border stripe size="small" max-height="390" :empty-text="tr('暂无点位', 'No points')">
          <el-table-column prop="ca" label="CA" width="58" align="center" class-name="mono" />
          <el-table-column prop="ioa" label="IOA" width="80" align="right" class-name="mono" />
          <el-table-column prop="kind" :label="tr('类型', 'Type')" width="92" class-name="mono" />
          <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="150" show-overflow-tooltip />
          <el-table-column :label="tr('当前值', 'Value')" width="132" class-name="mono">
            <template #default="{ row }">{{ fmtVal(row) }}</template>
          </el-table-column>
          <el-table-column prop="group" :label="tr('组', 'Grp')" width="52" align="center" />
          <el-table-column :label="tr('可控', 'Ctrl')" width="58" align="center"><template #default="{ row }">{{ row.writable ? tr('是', 'Yes') : tr('否', 'No') }}</template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="88" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="175" align="center">
            <template #default="{ row }">
              <el-button link type="success" size="small" :icon="Promotion" :disabled="!running" @click="pushSpont(row)">{{ tr('突发', 'Push') }}</el-button>
              <el-button link type="primary" size="small" @click="openEditPoint(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" @click="deletePoint(row)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('文件传输', 'File Transfer')" name="files">
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('文件目录（默认 protocolSim/iec101-files/）', 'File Directory (default protocolSim/iec101-files/)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Upload" @click="importFile">{{ tr('导入文件', 'Import File') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" max-height="320" :empty-text="tr('目录为空', 'Directory is empty')">
          <el-table-column prop="nof" label="NOF" width="80" class-name="mono" />
          <el-table-column prop="fileName" :label="tr('文件名', 'File Name')" min-width="200" class-name="mono" />
          <el-table-column prop="size" :label="tr('大小(B)', 'Size (B)')" width="100" align="right" class-name="mono" />
          <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="165" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="84" align="center">
            <template #default="{ row }"><el-button link type="danger" size="small" @click="deleteFile(row.nof)">{{ tr('删除', 'Delete') }}</el-button></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="serial"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="serial"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :sim-targets="simTargets"
        :show-sim="true"
        :show-auto-push="true"
        :target-placeholder="tr('链路地址或空=全部', 'Link addr or blank=all')"
        :sim-note="tr('目标填写点位 IOA（如 16385），开启主动上送后每次更新自动入队突发上报 (COT=3)。', 'Target is point IOA (e.g. 16385). With auto-push enabled, each update queues a spontaneous report (COT=3).')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (iec101-server.json)', 'Defaults to protocolSim next to the binary (iec101-server.json)') }}</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Restore Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('纯串口与 FT 1.2 链路参数（IEC 60870-5-101，无 TCP 透传）', 'Serial & FT 1.2 Link Parameters (IEC 60870-5-101, no TCP)') }}</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
        <el-form inline label-width="142px" style="margin-top: 10px">
          <el-form-item :label="tr('传输模式', 'Link Mode')">
            <el-select v-model="config.linkMode" :disabled="running" style="width: 175px" @change="onLinkModeChange">
              <el-option value="unbalanced" :label="tr('非平衡式 (主从轮询)', 'Unbalanced (Polled)')" />
              <el-option value="balanced" :label="tr('平衡式 (点对点双向)', 'Balanced (P2P)')" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('链路地址长度', 'Link Addr Size')">
            <el-select v-model="config.linkAddrLen" :disabled="running" style="width: 140px">
              <el-option v-if="config.linkMode === 'balanced'" :value="0" :label="tr('0 字节 (仅平衡)', '0 B (balanced)')" />
              <el-option :value="1" :label="tr('1 字节', '1 Byte')" />
              <el-option :value="2" :label="tr('2 字节', '2 Bytes')" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('本站链路地址', 'Local Link Addr')"><el-input-number v-model="config.linkAddr" :min="0" :max="65534" style="width: 100px" /></el-form-item>
          <el-form-item v-if="config.linkMode === 'balanced'" :label="tr('对端链路地址', 'Peer Link Addr')"><el-input-number v-model="config.remoteLinkAddr" :min="0" :max="65534" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('单字符确认 0xE5', 'Single-char 0xE5')"><el-switch v-model="config.useSingleCharAck" /></el-form-item>
          <el-form-item :label="tr('公共地址 CA', 'Common Addr CA')"><el-input-number v-model="config.commonAddress" :min="1" :max="65534" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('严格匹配 CA', 'Strict CA Match')"><el-switch v-model="config.strictCa" /></el-form-item>
          <el-form-item :label="tr('复位发初始化结束', 'Send Init End')"><el-switch v-model="config.sendInitEnd" /></el-form-item>
          <el-form-item :label="tr('总召带时标', 'GI w/ Timestamp')"><el-switch v-model="config.useTimeTagOnGi" /></el-form-item>
          <el-form-item :label="tr('短时标 CP24', 'Short Time CP24')"><el-switch v-model="config.useCp24Time" active-text="TA_1" inactive-text="CP56" /></el-form-item>
          <el-form-item :label="tr('允许删除文件', 'Allow File Delete')"><el-switch v-model="config.allowFileWrite" /></el-form-item>
        </el-form>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('COT 长度', 'COT Size')"><el-select v-model="config.appParams.sizeCot" :disabled="running" style="width: 82px"><el-option :value="1" label="1 B" /><el-option :value="2" label="2 B" /></el-select></el-form-item>
          <el-form-item :label="tr('CA 长度', 'CA Size')"><el-select v-model="config.appParams.sizeCa" :disabled="running" style="width: 82px"><el-option :value="1" label="1 B" /><el-option :value="2" label="2 B" /></el-select></el-form-item>
          <el-form-item :label="tr('IOA 长度', 'IOA Size')"><el-select v-model="config.appParams.sizeIoa" :disabled="running" style="width: 82px"><el-option :value="1" label="1 B" /><el-option :value="2" label="2 B" /><el-option :value="3" label="3 B" /></el-select></el-form-item>
          <el-form-item :label="tr('源站地址 OA', 'Originator OA')"><el-input-number v-model="config.appParams.oa" :min="0" :max="255" style="width: 86px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editVisible" :title="tr('编辑 IEC101 点位', 'Edit IEC 101 Point')" width="480px" destroy-on-close>
    <el-form :model="editPt" label-width="115px" size="small">
      <el-form-item label="CA / IOA">
        <el-input-number v-model="editPt.ca" :min="1" :max="65534" style="width: 110px; margin-right: 8px" />
        <el-input-number v-model="editPt.ioa" :min="0" :max="16777215" style="width: 140px" />
      </el-form-item>
      <el-form-item :label="tr('类型', 'Type')">
        <el-select v-model="editPt.kind" style="width: 100%">
          <el-option v-for="o in KIND_OPTIONS" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="editPt.name" /></el-form-item>
      <el-form-item v-if="editPt.kind === 'sp'" :label="tr('布尔值', 'Boolean')"><el-switch v-model="editPt.boolVal" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'dp'" :label="tr('双点值', 'Double Point')"><el-input-number v-model="editPt.dpi" :min="0" :max="3" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'st'" :label="tr('档位', 'Step Pos')"><el-input-number v-model="editPt.stepVal" :min="-64" :max="63" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'bo' || editPt.kind === 'ps'" :label="tr('整数位串', 'Bitstring')"><el-input-number v-model="editPt.uintVal" :min="0" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'me_sva' || editPt.kind === 'it'" :label="tr('整数值', 'Integer')"><el-input-number v-model="editPt.intVal" /></el-form-item>
      <el-form-item v-else :label="tr('浮点值', 'Float')"><el-input-number v-model="editPt.floatVal" :step="0.1" /></el-form-item>
      <el-form-item :label="tr('分组 / 可控', 'Group / Ctrl')">
        <el-input-number v-model="editPt.group" :min="0" :max="16" style="width: 90px; margin-right: 12px" />
        <el-checkbox v-model="editPt.writable">{{ tr('允许遥控/设点', 'Allow control/setpoint') }}</el-checkbox>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="editVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitPoint">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
