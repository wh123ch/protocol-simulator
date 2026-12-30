<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('points')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')

const opOptions = computed(() => [
  { value: '0x11', label: tr('0x11 读数据', '0x11 Read Data') },
  { value: '0x12', label: tr('0x12 读后续数据', '0x12 Read Subsequent Data') },
  { value: '0x13', label: tr('0x13 读通信地址', '0x13 Read Address') },
  { value: '0x14', label: tr('0x14 写数据', '0x14 Write Data') },
  { value: '0x15', label: tr('0x15 写通信地址', '0x15 Write Address') },
  { value: '0x16', label: tr('0x16 冻结命令', '0x16 Freeze') },
  { value: '0x1C', label: tr('0x1C 拉合闸控制', '0x1C Relay Control') },
])
const errorCodeOptions = computed(() => [
  { value: '0x01', label: tr('0x01 非法数据/其他错误', '0x01 Illegal Data / Other Error') },
  { value: '0x02', label: tr('0x02 无请求数据', '0x02 No Requested Data') },
  { value: '0x04', label: tr('0x04 密码错/未授权', '0x04 Bad Password / Unauthorized') },
  { value: '0x08', label: tr('0x08 通信速率不能更改', '0x08 Baud Rate Cannot Change') },
  { value: '0x10', label: tr('0x10 年时区数超', '0x10 Year Time-Zone Exceeded') },
  { value: '0x20', label: tr('0x20 日时段数超', '0x20 Day Period Exceeded') },
  { value: '0x40', label: tr('0x40 费率数超', '0x40 Tariff Count Exceeded') },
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
  broadcastCount: 0,
  addrMismatchCount: 0,
  csErrCount: 0,
  points: 0,
})
const config = reactive({ portName: '', baudRate: 2400, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, meterAddr: '000000000001', points: [] })
const governance = reactive(defaultGovernance())

const simTargets = computed(() => (config.points || []).map((p) => ({ value: p.di, label: `${p.di} ${p.name}` })))
const extraStats = computed(() => [
  { label: tr('广播帧', 'Broadcasts'), value: stats.broadcastCount ?? 0 },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatchCount ?? 0, tone: (stats.addrMismatchCount ?? 0) > 0 ? 'warn' : '' },
  { label: tr('CS 校验错', 'CS Errors'), value: stats.csErrCount ?? 0, tone: (stats.csErrCount ?? 0) > 0 ? 'err' : '' },
])

function applyGovernanceSnapshot(g) {
  const d = defaultGovernance()
  const src = g || {}
  governance.maxConnections = Number(src.maxConnections) || d.maxConnections
  governance.ipWhitelistEnabled = Boolean(src.ipWhitelistEnabled)
  governance.ipWhitelist = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  governance.responseDelayMs = Number(src.responseDelayMs) || 0
  governance.disabledOps = Array.isArray(src.disabledOps) ? [...src.disabledOps] : []
  governance.faultRules = Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : []
  governance.simRules = Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : []
}

function buildGovernancePayload() {
  return {
    maxConnections: Number(governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(governance.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(governance.ipWhitelist) ? [...governance.ipWhitelist] : ['127.0.0.1', '::1'],
    responseDelayMs: Number(governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(governance.disabledOps) ? [...governance.disabledOps] : [],
    faultRules: (governance.faultRules || []).map((r) => ({
      ...r,
      delayMs: Number(r.delayMs) || 0,
      probPct: Number(r.probPct) || 0,
      remaining: Number(r.remaining) || 0,
    })),
    simRules: (governance.simRules || []).map((r) => ({
      ...r,
      min: Number(r.min) || 0,
      max: Number(r.max) || 0,
      step: Number(r.step) || 0,
      intervalMs: Number(r.intervalMs) || 1000,
    })),
  }
}

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 2400,
    dataBits: Number(config.dataBits) || 8,
    points: config.points.map((p) => ({ ...p })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance: g, ...rest } = s.config
      Object.assign(config, rest)
      applyGovernanceSnapshot(g)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    listenAddr.value = s?.listenAddr || ''
    if (s?.stats) Object.assign(stats, s.stats)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) applyGovernanceSnapshot(s.config.governance)
    if (s?.listenAddr) listenAddr.value = s.listenAddr
    if (s?.stats) Object.assign(stats, s.stats)
    ElMessage.success(tr('仿真与异常注入配置已保存并应用', 'Simulation & fault rules saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try {
    const s = await invoke('reset_stats')
    if (s?.stats) Object.assign(stats, s.stats)
    if (s?.listenAddr) listenAddr.value = s.listenAddr
    ElMessage.success(tr('统计已清零', 'Statistics cleared'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveCfg() { try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 DL/T 645 配置文件', 'Select DL/T 645 config file'), '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('dlt645-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dlt645:data', (p) => {
    if (p?.stats) Object.assign(stats, p.stats)
    if (p?.listenAddr) listenAddr.value = p.listenAddr
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('电表数据标识点表 (DI)', 'Meter DI Points')" name="points">
      <div class="toolbar">
        <div class="toolbar-group"><span class="muted">{{ tr('当前表地址(12位BCD):', 'Meter Addr (12-digit BCD):') }}</span><el-input v-model="config.meterAddr" class="mono" style="width: 145px" /><el-button type="primary" @click="saveCfg">{{ tr('保存表值', 'Save Values') }}</el-button></div>
        <span class="muted mono">{{ tr(`收=${stats.totalRx} 发=${stats.totalTx} | 默认 2400 8E1`, `RX=${stats.totalRx} TX=${stats.totalTx} | Default 2400 8E1`) }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="config.points" height="100%" border stripe>
          <el-table-column prop="di" :label="tr('DI (高→低)', 'DI (MSB→LSB)')" width="120" class-name="mono" />
          <el-table-column prop="name" :label="tr('数据项名称', 'Data Item')" width="170" />
          <el-table-column :label="tr('当前值 (BCD)', 'Value (BCD)')" width="170"><template #default="{ row }"><el-input v-model="row.value" class="mono" /></template></el-table-column>
          <el-table-column prop="unit" :label="tr('单位 / 精度', 'Unit / Scale')" min-width="140" class-name="mono" />
          <el-table-column prop="bytes" :label="tr('字节数', 'Bytes')" width="80" align="center" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="stats">
      <ServerConnStatsPane
        mode="serial"
        :show-access-control="false"
        :can-disconnect="false"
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
        :governance="governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :sim-targets="simTargets"
        :target-placeholder="tr('DI(如 00000000)或表地址', 'DI (e.g. 00000000) or addr')"
        :sim-note="tr('按周期更新对应 DI 标识的整数 BCD 点表值（仅在服务端运行期间生效，并保留非负整数）', 'Periodically updates integer BCD point values for the matching DI while the server is running (non-negative integers).')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (dlt645-server.json)', 'Default: protocolSim/dlt645-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('串口参数（纯串口，默认 2400 8E1）', 'Serial Parameters (Serial only, default 2400 8E1)') }}</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
