<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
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
  { label: '级联从站', value: slaves.value.length, tone: 'ok' },
  { label: 'OP 状态', value: slaves.value.filter((s) => s.state === 'OP').length },
  { label: '异常状态', value: slaves.value.filter((s) => String(s.state || '').includes('ERR')).length, tone: slaves.value.some((s) => String(s.state || '').includes('ERR')) ? 'warn' : '' },
])

const opOptions = [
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
]

const errorCodeOptions = [
  { value: '0x0000', label: 'WKC=0 (模拟无应答/从站掉线)' },
]

const simTargets = computed(() =>
  (config.slaves || []).map((s, idx) => ({ value: String(idx), label: `从站 #${idx} (${s.name})` })),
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
    ElMessage.success(`从站 #${row.position} TxPDO 输入已更新`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    if (s?.stats) Object.assign(stats, s.stats)
    ElMessage.success('治理与仿真规则已保存并生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    const s = await invoke('reset_stats')
    if (s?.stats) Object.assign(stats, s.stats)
    if (Array.isArray(s?.conns)) conns.value = s.conns
    ElMessage.success('统计已清零')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDisconnectConn(id) {
  try {
    await invoke('disconnect_conn', { id })
    await loadSnapshot(false)
    ElMessage.success('已断开客户端连接')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSave() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success('已保存 ethercat-server.json')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReset() {
  try { applyCfg(await invoke('reset_config')); ElMessage.success('已恢复默认配置') } catch (e) { ElMessage.error(formatError(e)) }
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
    <el-tab-pane label="级联从站与 I/O 映像" name="slaves">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">级联虚拟从站</div><div class="stat-val ok">{{ slaves.length }}</div></div>
        <div class="stat-card"><div class="stat-label">RX / TX 帧</div><div class="stat-val">{{ stats.totalRx }} / {{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">活跃连接 (TCP)</div><div class="stat-val">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">错误 / 丢弃</div><div class="stat-val" :class="stats.totalErrors ? 'err' : ''">{{ stats.totalErrors }} / {{ stats.droppedFrames }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">监听: {{ listenAddr || `${config.transport}://${config.host}:${config.port}` }}（支持 UDP/TCP 34980 与 Npcap 二层 EtherType 0x88A4）</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <el-table :data="slaves" border stripe size="small" max-height="320" empty-text="未配置虚拟从站">
        <el-table-column prop="position" label="Pos" width="52" align="center" class-name="mono" />
        <el-table-column prop="name" label="从站名称" min-width="155" />
        <el-table-column label="站地址" width="80" align="center" class-name="mono">
          <template #default="{ row }">0x{{ Number(row.stationAddr || 0).toString(16).toUpperCase().padStart(4, '0') }}</template>
        </el-table-column>
        <el-table-column label="ESM 状态" width="95" align="center">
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
        <el-table-column label="操作" width="66"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdateSlaveInput(row)">写入</el-button></template></el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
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

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        :mode="config.transport === 'tcp' ? 'tcp' : 'udp'"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="对端 IP:端口或空=全部"
        :sim-targets="simTargets"
        sim-note="按周期自动更新指定级联从站 TxPDO InputHex（SM3 0x1180 及 CoE 对象 0x6000:01）。"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar">
        <span class="muted">配置：<span class="mono">{{ configPath || 'ethercat-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" @click="onReset">恢复默认</el-button>
          <el-button size="small" type="primary" @click="onSave">保存配置</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="100px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 130px" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" style="width: 155px">
              <el-option value="udp" label="UDP (34980)" />
              <el-option value="tcp" label="TCP (34980)" />
              <el-option value="both" label="UDP + TCP" />
              <el-option value="l2" label="L2 0x88A4 (Npcap)" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.transport !== 'l2'" label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="FoE 文件目录"><el-input v-model="config.fileDir" style="width: 240px" placeholder="默认 protocolSim/ethercat-files" /></el-form-item>
        </el-form>
        <L2AdapterBar v-if="config.transport === 'l2'" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" style="margin-top: 6px" />
      </div>
      <div class="toolbar" style="margin-top: 8px">
        <span class="section-title">级联虚拟 ESC 从站列表</span>
        <el-button size="small" :icon="Plus" @click="addSlave">新增从站</el-button>
      </div>
      <el-table :data="config.slaves" border stripe size="small" max-height="220">
        <el-table-column type="index" label="#" width="42" align="center" />
        <el-table-column label="名称" min-width="160"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="Alias" width="76"><template #default="{ row }"><el-input-number v-model="row.alias" :min="0" :max="65535" size="small" controls-position="right" style="width: 58px" /></template></el-table-column>
        <el-table-column label="DC" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.hasDC" /></template></el-table-column>
        <el-table-column label="TxPDO In (Hex)" min-width="120"><template #default="{ row }"><el-input v-model="row.inputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="RxPDO Out (Hex)" min-width="120"><template #default="{ row }"><el-input v-model="row.outputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.slaves.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
