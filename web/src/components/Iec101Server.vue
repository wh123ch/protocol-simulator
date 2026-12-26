<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Upload, Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const KIND_OPTIONS = [
  { value: 'sp', label: '单点遥信 (SP / T1,2,30)' },
  { value: 'dp', label: '双点遥信 (DP / T3,4,31)' },
  { value: 'st', label: '步位置 (ST / T5,6,32)' },
  { value: 'bo', label: '32位比特串 (BO / T7,8,33)' },
  { value: 'ps', label: '成组单点 (PS / T20)' },
  { value: 'me_nva', label: '归一化遥测 (T9,10,21,34)' },
  { value: 'me_sva', label: '标度化遥测 (T11,12,35)' },
  { value: 'me_short', label: '短浮点遥测 (T13,14,36)' },
  { value: 'it', label: '累计量/遥脉 (T15,16,37)' },
  { value: 'ep_event', label: '保护事件 (T17,38)' },
  { value: 'ep_start', label: '保护启动成组 (T18,39)' },
  { value: 'ep_output', label: '保护出口成组 (T19,40)' },
]

const opOptions = [
  { value: 'FC0', label: 'FC=0 复位远方链路' },
  { value: 'FC2', label: 'FC=2 测试链路' },
  { value: 'FC3', label: 'FC=3 确认用户数据' },
  { value: 'FC4', label: 'FC=4 无回答/广播' },
  { value: 'FC9', label: 'FC=9 请求链路状态' },
  { value: 'FC10', label: 'FC=10 召唤1级数据' },
  { value: 'FC11', label: 'FC=11 召唤2级数据' },
  { value: 'T100', label: 'T100 总召唤' },
  { value: 'T101', label: 'T101 计数量召唤' },
  { value: 'T102', label: 'T102 读命令' },
  { value: 'T103', label: 'T103 时钟同步' },
  { value: 'T104', label: 'T104 测试命令' },
  { value: 'T106', label: 'T106 延时获得' },
  { value: 'T45', label: 'T45 单点遥控' },
  { value: 'T46', label: 'T46 双点遥控' },
  { value: 'T50', label: 'T50 短浮点设点' },
]

const errorCodeOptions = [
  { value: '46', label: 'COT=46 未知公共地址' },
  { value: '47', label: 'COT=47 未知信息体地址' },
  { value: '44', label: 'COT=44 未知类型标识' },
]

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
  { label: '链路状态', value: stats.linkUp ? '已就绪' : '未复位', tone: stats.linkUp ? 'ok' : '' },
  { label: '1级 / 2级队列', value: `${stats.class1Queue} / ${stats.class2Queue}` },
  { label: '广播帧', value: stats.broadcastCount ?? 0 },
  { label: '地址不匹配', value: stats.addrMismatchCnt ?? 0, tone: (stats.addrMismatchCnt ?? 0) > 0 ? 'warn' : '' },
  { label: 'CS/帧错', value: stats.csErrCount ?? 0, tone: (stats.csErrCount ?? 0) > 0 ? 'err' : '' },
  { label: '突发上报', value: stats.spontCount ?? 0, tone: 'ok' },
])

const editVisible = ref(false)
const editPt = reactive({ ca: 1, ioa: 1, kind: 'sp', name: '', boolVal: false, dpi: 1, stepVal: 0, intVal: 0, floatVal: 0, uintVal: 0, group: 1, writable: true, description: '' })

function openAddPoint() {
  Object.assign(editPt, { ca: config.commonAddress || 1, ioa: 100, kind: 'me_short', name: '新测点', boolVal: false, dpi: 1, stepVal: 0, intVal: 0, floatVal: 0, uintVal: 0, group: 3, writable: true, description: '' })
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
    ElMessage.success('点位已更新')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deletePoint(row) {
  try {
    applyData(await invoke('delete_point', { ca: row.ca, ioa: row.ioa }), false)
    ElMessage.success('点位已删除')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function pushSpont(row) {
  try {
    applyData(await invoke('push_spontaneous', { ca: row.ca, ioa: row.ioa }), false)
    ElMessage.success(`已入队突发上报 IOA=${row.ioa}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

function fmtVal(row) {
  if (row.kind === 'sp') return row.boolVal ? '1 (合/ON)' : '0 (分/OFF)'
  if (row.kind === 'dp') return `${row.dpi} (${row.dpi === 2 ? '合' : row.dpi === 1 ? '分' : '过渡'})`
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
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('仿真/异常注入规则已生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 IEC101 配置文件', '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('iec101-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload(), points: points.value }), false); ElMessage.success('已另存为') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认') } catch (e) { ElMessage.error(formatError(e)) } }

async function importFile() {
  try {
    const p = await pickOpenFile('选择要导入到 IEC101 文件库的文件', '*')
    if (!p) return
    applyData(await invoke('import_file', { path: p, nof: 0 }), false)
    ElMessage.success('文件已导入')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteFile(nof) {
  try {
    applyData(await invoke('delete_file', { nof }), false)
    ElMessage.success(`已删除 NOF=${nof}`)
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
    <el-tab-pane label="点表与仿真" name="points">
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>IEC101 子站点表（{{ points.length }} 点，{{ config.linkMode === 'balanced' ? '平衡式主动上送' : '非平衡式入队1级等待召唤' }}）</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openAddPoint">新增点位</el-button>
            <el-button size="small" :icon="DocumentChecked" @click="saveCfg">保存到配置</el-button>
          </div>
        </div>
        <el-table :data="points" border stripe size="small" max-height="390" empty-text="暂无点位">
          <el-table-column prop="ca" label="CA" width="58" align="center" class-name="mono" />
          <el-table-column prop="ioa" label="IOA" width="80" align="right" class-name="mono" />
          <el-table-column prop="kind" label="类型" width="88" class-name="mono" />
          <el-table-column prop="name" label="名称" min-width="150" show-overflow-tooltip />
          <el-table-column label="当前值" width="128" class-name="mono">
            <template #default="{ row }">{{ fmtVal(row) }}</template>
          </el-table-column>
          <el-table-column prop="group" label="组" width="50" align="center" />
          <el-table-column label="可控" width="54" align="center"><template #default="{ row }">{{ row.writable ? '是' : '否' }}</template></el-table-column>
          <el-table-column prop="updatedAt" label="更新时间" width="86" class-name="mono" />
          <el-table-column label="操作" width="160" align="center">
            <template #default="{ row }">
              <el-button link type="success" size="small" :icon="Promotion" :disabled="!running" @click="pushSpont(row)">突发</el-button>
              <el-button link type="primary" size="small" @click="openEditPoint(row)">编辑</el-button>
              <el-button link type="danger" size="small" @click="deletePoint(row)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="文件传输" name="files">
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>文件目录（默认 protocolSim/iec101-files/）</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Upload" @click="importFile">导入文件</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" max-height="320" empty-text="目录为空">
          <el-table-column prop="nof" label="NOF" width="80" class-name="mono" />
          <el-table-column prop="fileName" label="文件名" min-width="200" class-name="mono" />
          <el-table-column prop="size" label="大小(B)" width="100" align="right" class-name="mono" />
          <el-table-column prop="modifiedAt" label="修改时间" width="165" class-name="mono" />
          <el-table-column label="操作" width="76" align="center">
            <template #default="{ row }"><el-button link type="danger" size="small" @click="deleteFile(row.nof)">删除</el-button></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="serial"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="serial"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :sim-targets="simTargets"
        :show-sim="true"
        :show-auto-push="true"
        target-placeholder="链路地址或空=全部"
        sim-note="目标填写点位 IOA（如 16385），开启主动上送后每次更新自动入队突发上报 (COT=3)。"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (iec101-server.json)</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">纯串口与 FT 1.2 链路参数（IEC 60870-5-101，无 TCP 透传）</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
        <el-form inline label-width="110px" style="margin-top: 10px">
          <el-form-item label="传输模式">
            <el-select v-model="config.linkMode" :disabled="running" style="width: 150px" @change="onLinkModeChange">
              <el-option value="unbalanced" label="非平衡式 (主从轮询)" />
              <el-option value="balanced" label="平衡式 (点对点双向)" />
            </el-select>
          </el-form-item>
          <el-form-item label="链路地址长度">
            <el-select v-model="config.linkAddrLen" :disabled="running" style="width: 115px">
              <el-option v-if="config.linkMode === 'balanced'" :value="0" label="0 字节 (仅平衡)" />
              <el-option :value="1" label="1 字节" />
              <el-option :value="2" label="2 字节" />
            </el-select>
          </el-form-item>
          <el-form-item label="本站链路地址"><el-input-number v-model="config.linkAddr" :min="0" :max="65534" style="width: 100px" /></el-form-item>
          <el-form-item v-if="config.linkMode === 'balanced'" label="对端链路地址"><el-input-number v-model="config.remoteLinkAddr" :min="0" :max="65534" style="width: 100px" /></el-form-item>
          <el-form-item label="单字符确认 0xE5"><el-switch v-model="config.useSingleCharAck" /></el-form-item>
          <el-form-item label="公共地址 CA"><el-input-number v-model="config.commonAddress" :min="1" :max="65534" style="width: 100px" /></el-form-item>
          <el-form-item label="严格匹配 CA"><el-switch v-model="config.strictCa" /></el-form-item>
          <el-form-item label="复位发初始化结束"><el-switch v-model="config.sendInitEnd" /></el-form-item>
          <el-form-item label="总召带时标"><el-switch v-model="config.useTimeTagOnGi" /></el-form-item>
          <el-form-item label="短时标 CP24"><el-switch v-model="config.useCp24Time" active-text="TA_1" inactive-text="CP56" /></el-form-item>
          <el-form-item label="允许删除文件"><el-switch v-model="config.allowFileWrite" /></el-form-item>
        </el-form>
        <el-form inline label-width="110px">
          <el-form-item label="COT 长度"><el-select v-model="config.appParams.sizeCot" :disabled="running" style="width: 82px"><el-option :value="1" label="1 B" /><el-option :value="2" label="2 B" /></el-select></el-form-item>
          <el-form-item label="CA 长度"><el-select v-model="config.appParams.sizeCa" :disabled="running" style="width: 82px"><el-option :value="1" label="1 B" /><el-option :value="2" label="2 B" /></el-select></el-form-item>
          <el-form-item label="IOA 长度"><el-select v-model="config.appParams.sizeIoa" :disabled="running" style="width: 82px"><el-option :value="1" label="1 B" /><el-option :value="2" label="2 B" /><el-option :value="3" label="3 B" /></el-select></el-form-item>
          <el-form-item label="源站地址 OA"><el-input-number v-model="config.appParams.oa" :min="0" :max="255" style="width: 86px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editVisible" title="编辑 IEC101 点位" width="480px" destroy-on-close>
    <el-form :model="editPt" label-width="88px" size="small">
      <el-form-item label="CA / IOA">
        <el-input-number v-model="editPt.ca" :min="1" :max="65534" style="width: 110px; margin-right: 8px" />
        <el-input-number v-model="editPt.ioa" :min="0" :max="16777215" style="width: 140px" />
      </el-form-item>
      <el-form-item label="类型">
        <el-select v-model="editPt.kind" style="width: 100%">
          <el-option v-for="o in KIND_OPTIONS" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item label="名称"><el-input v-model="editPt.name" /></el-form-item>
      <el-form-item v-if="editPt.kind === 'sp'" label="布尔值"><el-switch v-model="editPt.boolVal" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'dp'" label="双点值"><el-input-number v-model="editPt.dpi" :min="0" :max="3" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'st'" label="档位"><el-input-number v-model="editPt.stepVal" :min="-64" :max="63" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'bo' || editPt.kind === 'ps'" label="整数位串"><el-input-number v-model="editPt.uintVal" :min="0" /></el-form-item>
      <el-form-item v-else-if="editPt.kind === 'me_sva' || editPt.kind === 'it'" label="整数值"><el-input-number v-model="editPt.intVal" /></el-form-item>
      <el-form-item v-else label="浮点值"><el-input-number v-model="editPt.floatVal" :step="0.1" /></el-form-item>
      <el-form-item label="分组 / 可控">
        <el-input-number v-model="editPt.group" :min="0" :max="16" style="width: 90px; margin-right: 12px" />
        <el-checkbox v-model="editPt.writable">允许遥控/设点</el-checkbox>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="editVisible = false">取消</el-button>
      <el-button type="primary" @click="commitPoint">保存</el-button>
    </template>
  </el-dialog>
</template>
