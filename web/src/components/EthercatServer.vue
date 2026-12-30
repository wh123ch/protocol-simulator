<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('slaves')
const configPath = ref('')
const listenAddr = ref('')
const slaves = ref([])
const conns = ref([])

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
})

function defaultGovernance() {
  return {
    maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: ['127.0.0.1', '::1'], ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  transport: 'udp',
  port: 34980,
  l2Adapter: '',
  l2Mac: '',
  fileDir: '',
  slaves: [],
  governance: defaultGovernance(),
})

const extraStats = computed(() => [
  { label: tr('级联从站', 'Cascaded Slaves'), value: slaves.value.length, tone: 'ok' },
  { label: tr('OP 状态', 'OP State'), value: slaves.value.filter((s) => s.state === 'OP').length },
  { label: tr('异常状态', 'Error State'), value: slaves.value.filter((s) => String(s.state || '').includes('ERR')).length, tone: slaves.value.some((s) => String(s.state || '').includes('ERR')) ? 'warn' : '' },
])

const opOptions = computed(() => [
  { value: 'APRD', label: 'APRD (0x01)' },
  { value: 'APWR', label: 'APWR (0x02)' },
  { value: 'APRW', label: 'APRW (0x03)' },
  { value: 'FPRD', label: 'FPRD (0x04)' },
  { value: 'FPWR', label: 'FPWR (0x05)' },
  { value: 'FPRW', label: 'FPRW (0x06)' },
  { value: 'BRD', label: 'BRD (0x07)' },
  { value: 'BWR', label: 'BWR (0x08)' },
  { value: 'BRW', label: 'BRW (0x09)' },
  { value: 'LRD', label: 'LRD (0x0A)' },
  { value: 'LWR', label: 'LWR (0x0B)' },
  { value: 'LRW', label: 'LRW (0x0C)' },
  { value: 'ARMW', label: 'ARMW (0x0D)' },
  { value: 'FRMW', label: 'FRMW (0x0E)' },
])

const errorCodeOptions = computed(() => [
  { value: '0x0000', label: tr('WKC=0 (模拟无应答/从站掉线)', 'WKC=0 (No reply / slave offline)') },
])

const simTargets = computed(() =>
  (config.slaves || []).map((s, idx) => ({ value: String(idx), label: `${tr('从站', 'Slave')} #${idx} (${s.name})` })),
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
    port: Number(config.port),
    slaves: config.slaves.map((s, i) => ({
      ...s,
      position: i,
      alias: Number(s.alias || 0),
      vendorId: Number(s.vendorId || 0),
      productCode: Number(s.productCode || 0),
      revisionNo: Number(s.revisionNo || 0),
      serialNo: Number(s.serialNo || 0),
      hasDC: Boolean(s.hasDC),
    })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyCfg(c) {
  if (!c) return
  const { governance, ...rest } = c
  Object.assign(config, rest)
  config.slaves = Array.isArray(c.slaves) ? c.slaves.map((s) => ({ ...s })) : []
  syncGovFromServer(governance)
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  slaves.value = Array.isArray(s.slaves) ? s.slaves : []
  conns.value = Array.isArray(s.conns) ? s.conns : []
  if (s.stats) Object.assign(stats, s.stats)
}

async function onUpdateSlaveInput(row) {
  try {
    slaves.value = await invoke('update_slave_input', { position: row.position, inputHex: row.inputHex })
    ElMessage.success(tr(`从站 #${row.position} TxPDO 输入已更新`, `Slave #${row.position} TxPDO input updated`))
  } catch (e) { ElMessage.error(formatError(e)) }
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

async function onDisconnectConn(id) {
  try {
    await invoke('disconnect_conn', { id })
    await loadSnapshot(false)
    ElMessage.success(tr('已断开客户端连接', 'Client disconnected'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSave() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success(tr('已保存 ethercat-server.json', 'Saved ethercat-server.json'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReset() {
  try { applyCfg(await invoke('reset_config')); ElMessage.success(tr('已恢复默认配置', 'Default config restored')) } catch (e) { ElMessage.error(formatError(e)) }
}

function addSlave() {
  const idx = config.slaves.length
  config.slaves.push({
    position: idx,
    alias: idx,
    name: `Virtual IO Slave #${idx}`,
    vendorId: 0x00000002,
    productCode: 0x0BC03052,
    revisionNo: 0x00110000,
    serialNo: 0x20260001 + idx,
    hasDC: true,
    inputHex: '00 00',
    outputHex: '00 00',
  })
}

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('ecat:slaves', (l) => { if (Array.isArray(l)) slaves.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('级联从站与 I/O 映像', 'Cascaded Slaves & I/O Image')" name="slaves">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('级联虚拟从站', 'Virtual Slaves') }}</div><div class="stat-val ok">{{ slaves.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('RX / TX 帧', 'RX / TX Frames') }}</div><div class="stat-val">{{ stats.totalRx }} / {{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('活跃连接 (TCP)', 'Active Conns (TCP)') }}</div><div class="stat-val">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('错误 / 丢弃', 'Errors / Dropped') }}</div><div class="stat-val" :class="stats.totalErrors ? 'err' : ''">{{ stats.totalErrors }} / {{ stats.droppedFrames }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">{{ tr('监听', 'Listen') }}: {{ listenAddr || `${config.transport}://${config.host}:${config.port}` }}{{ tr('（支持 UDP/TCP 34980 与 Npcap 二层 EtherType 0x88A4）', ' (UDP/TCP 34980 & Npcap L2 EtherType 0x88A4)') }}</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <el-table :data="slaves" border stripe size="small" max-height="320" :empty-text="tr('未配置虚拟从站', 'No virtual slaves configured')">
        <el-table-column prop="position" label="Pos" width="52" align="center" class-name="mono" />
        <el-table-column prop="name" :label="tr('从站名称', 'Slave Name')" min-width="155" />
        <el-table-column :label="tr('站地址', 'Station Addr')" width="102" align="center" class-name="mono">
          <template #default="{ row }">0x{{ Number(row.stationAddr || 0).toString(16).toUpperCase().padStart(4, '0') }}</template>
        </el-table-column>
        <el-table-column :label="tr('ESM 状态', 'ESM State')" width="98" align="center">
          <template #default="{ row }">
            <el-tag size="small" :type="row.state === 'OP' ? 'success' : String(row.state).includes('ERR') ? 'danger' : 'info'">{{ row.state }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="alStatusCode" label="AL Status Code" min-width="165" class-name="mono" />
        <el-table-column label="DC" width="52" align="center"><template #default="{ row }">{{ row.hasDC ? '✓' : '-' }}</template></el-table-column>
        <el-table-column prop="eoeIp" label="EoE IP" width="115" class-name="mono" />
        <el-table-column label="TxPDO Input (Hex)" min-width="145">
          <template #default="{ row }"><el-input v-model="row.inputHex" size="small" class="mono" /></template>
        </el-table-column>
        <el-table-column prop="outputHex" label="RxPDO Out" min-width="105" class-name="mono" />
        <el-table-column :label="tr('操作', 'Actions')" width="72"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdateSlaveInput(row)">{{ tr('写入', 'Write') }}</el-button></template></el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        :mode="config.transport === 'tcp' ? 'tcp' : 'udp'"
        :running="running"
        :listen-addr="listenAddr || `${config.host}:${config.port}`"
        :stats="stats"
        :conns="conns"
        identity-label="EtherCAT Master"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="onDisconnectConn"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        :mode="config.transport === 'tcp' ? 'tcp' : 'udp'"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('对端 IP:端口或空=全部', 'Peer IP:port or empty = all')"
        :sim-targets="simTargets"
        :sim-note="tr('按周期自动更新指定级联从站 TxPDO InputHex（SM3 0x1180 及 CoE 对象 0x6000:01）。', 'Periodically updates target slave TxPDO InputHex (SM3 0x1180 & CoE 0x6000:01).')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'ethercat-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" @click="onReset">{{ tr('恢复默认', 'Reset Defaults') }}</el-button>
          <el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="115px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" style="width: 155px">
              <el-option value="udp" label="UDP (34980)" />
              <el-option value="tcp" label="TCP (34980)" />
              <el-option value="both" label="UDP + TCP" />
              <el-option value="l2" label="L2 0x88A4 (Npcap)" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.transport !== 'l2'" :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('FoE 文件目录', 'FoE File Dir')"><el-input v-model="config.fileDir" style="width: 240px" :placeholder="tr('默认 protocolSim/ethercat-files', 'Default: protocolSim/ethercat-files')" /></el-form-item>
        </el-form>
        <L2AdapterBar v-if="config.transport === 'l2'" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" style="margin-top: 6px" />
      </div>
      <div class="toolbar" style="margin-top: 8px">
        <span class="section-title">{{ tr('级联虚拟 ESC 从站列表', 'Cascaded Virtual ESC Slaves') }}</span>
        <el-button size="small" :icon="Plus" @click="addSlave">{{ tr('新增从站', 'Add Slave') }}</el-button>
      </div>
      <el-table :data="config.slaves" border stripe size="small" max-height="220">
        <el-table-column type="index" label="#" width="42" align="center" />
        <el-table-column :label="tr('名称', 'Name')" min-width="160"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="Alias" width="76"><template #default="{ row }"><el-input-number v-model="row.alias" :min="0" :max="65535" size="small" controls-position="right" style="width: 58px" /></template></el-table-column>
        <el-table-column label="DC" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.hasDC" /></template></el-table-column>
        <el-table-column label="TxPDO In (Hex)" min-width="120"><template #default="{ row }"><el-input v-model="row.inputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="RxPDO Out (Hex)" min-width="120"><template #default="{ row }"><el-input v-model="row.outputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.slaves.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
