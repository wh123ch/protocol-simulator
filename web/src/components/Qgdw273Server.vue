<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Upload, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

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
  { label: '帧头/长度错', value: stats.crcErrors ?? 0, tone: 'err' },
  { label: '地址/条目未命中', value: stats.addrMismatch ?? 0, tone: 'warn' },
])

const opOptions = [
  { value: 'ASDU6', label: 'ASDU6 广播对时' },
  { value: 'ASDU7', label: 'ASDU7 总召唤' },
  { value: 'ASDU10', label: 'ASDU10 通用写定值' },
  { value: 'ASDU13', label: 'ASDU13 召唤录波文件' },
  { value: 'ASDU15', label: 'ASDU15 召唤录波列表' },
  { value: 'ASDU17', label: 'ASDU17 召唤故障历史' },
  { value: 'ASDU21', label: 'ASDU21 通用分类读' },
  { value: 'ASDU101', label: 'ASDU101 召唤一般列表' },
  { value: 'ASDU103', label: 'ASDU103 召唤一般文件' },
]

const errorCodeOptions = [
  { value: '0x29', label: 'COT=41 (0x29) 写否定确认' },
  { value: '0x2B', label: 'COT=43 (0x2B) 无所请求数据' },
  { value: '0x2C', label: 'COT=44 (0x2C) 通用写确认' },
]

const simTargets = [
  { value: '1:12:1', label: '装置1 模拟量 Ia (1:12:1)' },
  { value: '1:12:3', label: '装置1 模拟量 Uab (1:12:3)' },
  { value: '1:12:4', label: '装置1 系统频率 (1:12:4)' },
  { value: '1:0:2', label: '装置1 断路器合位DPI (1:0:2)' },
  { value: '2:12:1', label: '装置2 高压侧电流 Ia (2:12:1)' },
]

const runStatusText = (s) => ({ 0: '停用', 1: '运行', 2: '调试', 3: '检修(COT=7)' }[s] ?? String(s))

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
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    applyStatsPayload(s)
    ElMessage.success('治理与仿真配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try { applyStatsPayload(await invoke('reset_stats')); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try { applyStatsPayload(await invoke('disconnect_conn', { id })); ElMessage.success('已请求断开连接') } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() {
  try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 QGDW273 配置文件', '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('qgdw273-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success('已另存为配置文件') }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success('已恢复默认配置') } catch (e) { ElMessage.error(formatError(e)) }
}

async function pushEvent() {
  try {
    const s = await invoke('push_event', { ...pushForm })
    applyStatsPayload(s)
    ElMessage.success(`已向激活链路广播 ${pushForm.kind.toUpperCase()}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function importFile(category) {
  try {
    const src = await pickOpenFile(`导入${category === 'disturbance' ? '录波' : '归档'}文件`, '*.*')
    if (!src) return
    applyStatsPayload(await invoke('import_file', { category, srcPath: src }))
    ElMessage.success('文件已导入')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteFile(row) {
  try {
    applyStatsPayload(await invoke('delete_file', { category: row.category, name: row.name }))
    ElMessage.success(`已删除 ${row.name}`)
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
    <el-tab-pane label="装置与事件上送" name="devices">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">TCP 连接</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">发送报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">最近对时</div><div class="stat-val mono" style="font-size: 12px">{{ stats.lastSync || '未对时' }}</div></div>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>接入二次装置模型（可在下方调整检修/通信状态后保存）</span>
          <el-button size="small" type="primary" @click="saveCfg">保存装置状态</el-button>
        </div>
        <el-table :data="config.devices" border stripe size="small">
          <el-table-column prop="devAddr" label="ASDU 地址" width="90" align="center" class-name="mono" />
          <el-table-column prop="name" label="装置名称" min-width="180" />
          <el-table-column prop="model" label="型号" width="110" class-name="mono" />
          <el-table-column prop="identifier" label="15位标识码" width="150" class-name="mono" />
          <el-table-column label="通信状态(FUN=253)" width="130" align="center">
            <template #default="{ row }"><el-switch v-model="row.commOnline" active-text="在线" inactive-text="中断" /></template>
          </el-table-column>
          <el-table-column label="运行状态(FUN=251)" width="145">
            <template #default="{ row }">
              <el-select v-model="row.runStatus" size="small" style="width: 100%">
                <el-option :value="0" label="0 停用" />
                <el-option :value="1" label="1 正常" />
                <el-option :value="2" label="2 调试" />
                <el-option :value="3" label="3 检修 (COT=7)" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="当前定值区" width="100" align="center" class-name="mono">
            <template #default="{ row }">{{ row.activeGroup }} ({{ row.minGroup }}~{{ row.maxGroup }})</template>
          </el-table-column>
          <el-table-column label="状态" width="105" align="center">
            <template #default="{ row }">{{ runStatusText(row.runStatus) }}</template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card">
        <div class="section-title"><span>手动主动上送（监视方向 ASDU1 / 2 / 4 / 10 / 12 / 105）</span></div>
        <el-form inline label-width="82px">
          <el-form-item label="事件类型">
            <el-select v-model="pushForm.kind" style="width: 210px">
              <el-option value="asdu1" label="ASDU1 告警/自检/变位" />
              <el-option value="asdu2" label="ASDU2 保护动作事件" />
              <el-option value="asdu4" label="ASDU4 故障测距值" />
              <el-option value="asdu10_fault" label="ASDU10 突发故障量" />
              <el-option value="asdu12" label="ASDU12 简要录波报告" />
              <el-option value="asdu105" label="ASDU105 故障归档通知" />
              <el-option value="config_change" label="ASDU1 配置改变(FUN=0,INF=1)" />
            </el-select>
          </el-form-item>
          <el-form-item label="装置地址"><el-input-number v-model="pushForm.devAddr" :min="0" :max="254" style="width: 92px" /></el-form-item>
          <el-form-item label="FUN"><el-input-number v-model="pushForm.fun" :min="0" :max="255" style="width: 90px" /></el-form-item>
          <el-form-item label="INF"><el-input-number v-model="pushForm.inf" :min="0" :max="255" style="width: 90px" /></el-form-item>
          <el-form-item label="DPI">
            <el-select v-model="pushForm.dpi" style="width: 95px"><el-option :value="1" label="1 OFF" /><el-option :value="2" label="2 ON" /></el-select>
          </el-form-item>
          <el-form-item v-if="pushForm.kind === 'asdu4' || pushForm.kind === 'asdu12'" label="测距(km)">
            <el-input-number v-model="pushForm.scl" :precision="2" style="width: 105px" />
          </el-form-item>
          <el-form-item v-if="pushForm.kind === 'asdu105'" label="文件名">
            <el-input v-model="pushForm.fileName" class="mono" style="width: 180px" />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="pushEvent">立即上送</el-button>
          </el-form-item>
        </el-form>
      </div>
    </el-tab-pane>

    <el-tab-pane label="录波与归档文件" name="files">
      <div class="section-card">
        <div class="section-title">
          <span>文件目录：<span class="mono muted">{{ filesDir }}</span></span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Upload" @click="importFile('disturbance')">导入录波文件</el-button>
            <el-button size="small" :icon="Upload" @click="importFile('general')">导入归档文件</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" empty-text="暂无文件">
          <el-table-column prop="category" label="分类" width="110">
            <template #default="{ row }">{{ row.category === 'disturbance' ? '录波文件' : '一般归档' }}</template>
          </el-table-column>
          <el-table-column prop="name" label="文件名" min-width="220" class-name="mono" />
          <el-table-column prop="size" label="大小(B)" width="100" align="right" class-name="mono" />
          <el-table-column prop="modTime" label="修改时间" width="160" class-name="mono" />
          <el-table-column label="操作" width="76" align="center">
            <template #default="{ row }">
              <el-button link type="danger" :icon="Delete" @click="deleteFile(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="链路状态"
        :extra-stats="extraStats"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="dev:1 或空=全部"
        :sim-targets="simTargets"
        :show-auto-push="true"
        sim-note="目标格式：装置号:组号:条目号（如 1:12:1 模拟量）；组号为 0 时表示状态量索引（如 1:0:2）。勾选主动上送后自动广播 ASDU10/ASDU1。"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (qgdw273-server.json)</span></div>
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
        <div class="section-title">监听与 APCI 参数（Q/GDW 273-2009 附录 A）</div>
        <el-form inline label-width="110px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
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
          <el-form-item label="允许远方改定值">
            <el-switch v-model="config.allowRemoteWrite" active-text="允许" inactive-text="关闭(COT=41)" />
          </el-form-item>
          <el-form-item label="严格校验地址">
            <el-switch v-model="config.strictDevAddr" />
          </el-form-item>
          <el-form-item label="自定义文件目录">
            <el-input v-model="config.fileStoreDir" class="mono" placeholder="留空则使用 protocolSim/qgdw273-files" style="width: 280px" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
