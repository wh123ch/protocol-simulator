<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('station')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const passwordHex = ref('1234')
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
  addrMismatch: 0,
  crcErrors: 0,
})
const liveTelemetry = reactive({ waterLevel: 12.345, rainfall: 25.4, voltage: 12.6 })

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
  port: 6510,
  transport: 'tcp',
  centerAddr: 1,
  station: '0012345678',
  password: 0x1234,
  waterLevel: 12.345,
  rainfall: 25.4,
  voltage: 12.6,
  governance: defaultGovernance(),
})

const extraStats = computed(() => [
  { label: '地址/密码不匹配', value: stats.addrMismatch ?? 0, tone: 'warn' },
  { label: 'CRC 错误', value: stats.crcErrors ?? 0, tone: 'err' },
])

const opOptions = [
  { value: '0x2F', label: '0x2F 链路维持报(心跳)' },
  { value: '0x30', label: '0x30 测试报' },
  { value: '0x32', label: '0x32 定时报' },
  { value: '0x33', label: '0x33 加报报' },
  { value: '0x34', label: '0x34 小时报' },
  { value: '0x37', label: '0x37 查询实时数据' },
]

const errorCodeOptions = [
  { value: '0x04', label: 'EOT (0x04) 传输结束拒绝' },
  { value: '0x1B', label: 'ESC (0x1B) 否认/终止' },
  { value: '0x15', label: 'NAK (0x15) 否定应答' },
]

const simTargets = [
  { value: 'waterLevel', label: '河道水位 (m)' },
  { value: 'rainfall', label: '降水量 (mm)' },
  { value: 'voltage', label: '电源电压 (V)' },
]

function syncPwdFromConfig() { passwordHex.value = Number(config.password || 0).toString(16).toUpperCase().padStart(4, '0') }
function parsePwdHex() {
  const clean = String(passwordHex.value || '').replace(/[^0-9a-fA-F]/g, '')
  const v = parseInt(clean || '0', 16)
  return Number.isFinite(v) ? (v & 0xFFFF) : 0x1234
}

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
    port: Number(config.port) || 6510,
    centerAddr: Number(config.centerAddr) || 1,
    password: parsePwdHex(),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyStatsPayload(p) {
  if (p?.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p?.conns)) conns.value = p.conns
  if (p?.listenAddr) listenAddr.value = p.listenAddr
  if (p?.telemetry) {
    if (p.telemetry.waterLevel !== undefined) liveTelemetry.waterLevel = p.telemetry.waterLevel
    if (p.telemetry.rainfall !== undefined) liveTelemetry.rainfall = p.telemetry.rainfall
    if (p.telemetry.voltage !== undefined) liveTelemetry.voltage = p.telemetry.voltage
  } else if (p?.config) {
    if (p.config.waterLevel !== undefined) liveTelemetry.waterLevel = p.config.waterLevel
    if (p.config.rainfall !== undefined) liveTelemetry.rainfall = p.config.rainfall
    if (p.config.voltage !== undefined) liveTelemetry.voltage = p.config.voltage
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance, ...rest } = s.config
      Object.assign(config, rest)
      syncPwdFromConfig()
      syncGovFromServer(governance)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    applyStatsPayload(s)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (r?.configPath) configPath.value = r.configPath
    liveTelemetry.waterLevel = config.waterLevel
    liveTelemetry.rainfall = config.rainfall
    liveTelemetry.voltage = config.voltage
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
  try {
    const s = await invoke('reset_stats')
    applyStatsPayload(s)
    ElMessage.success('统计已清零')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try {
    const s = await invoke('disconnect_conn', { id })
    applyStatsPayload(s)
    ElMessage.success('已请求断开连接')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 SL 651 配置文件', '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('sl651-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success('已另存为配置文件') }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success('已恢复默认配置')
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('sl651:data', (p) => { applyStatsPayload(p) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="水文监测站要素" name="station">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ config.transport === 'udp' ? 'UDP模式' : 'TCP连接' }}</div><div class="stat-val ok">{{ config.transport === 'udp' ? (running ? '监听中' : '未启动') : stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">应答报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="section-card">
        <el-form inline label-width="105px">
          <el-form-item label="中心站地址"><el-input-number v-model="config.centerAddr" :min="1" :max="255" style="width: 100px" /></el-form-item>
          <el-form-item label="遥测站(10位BCD)"><el-input v-model="config.station" class="mono" style="width: 135px" /></el-form-item>
          <el-form-item label="密码(HEX)"><el-input v-model="passwordHex" maxlength="4" class="mono" placeholder="1234" style="width: 90px" /></el-form-item>
          <el-form-item label="河道水位(m)"><el-input-number v-model="config.waterLevel" :precision="3" :step="0.1" style="width: 120px" /></el-form-item>
          <el-form-item label="降水量(mm)"><el-input-number v-model="config.rainfall" :precision="1" :step="1" style="width: 110px" /></el-form-item>
          <el-form-item label="电源电压(V)"><el-input-number v-model="config.voltage" :precision="2" :step="0.1" style="width: 110px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存水文要素</el-button>
        <div class="muted mono" style="margin-top: 8px; font-size: 12px">
          当前实时遥测值：水位 {{ Number(liveTelemetry.waterLevel ?? 0).toFixed(3) }} m · 降水 {{ Number(liveTelemetry.rainfall ?? 0).toFixed(1) }} mm · 电压 {{ Number(liveTelemetry.voltage ?? 0).toFixed(2) }} V
        </div>
        <div v-if="stats.lastSummary" class="muted mono" style="margin-top: 4px; font-size: 12px">最近报文：{{ stats.lastSummary }}</div>
      </div>
    </el-tab-pane>
    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="config.transport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="遥测站号"
        :extra-stats="extraStats"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>
    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="config.transport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="遥测站号或空=全部"
        :sim-targets="simTargets"
        sim-note="服务运行期间按规则实时更新水位/降水/电压（不覆盖正在编辑的表单），FC=0x37 召测立即返回仿真值。"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (sl651-server.json)</span></div>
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
        <div class="section-title">监听参数</div>
        <el-form inline label-width="96px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
