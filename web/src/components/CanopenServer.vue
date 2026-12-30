<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Warning } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

defineProps({ running: Boolean })
const tab = ref('nodes')
const configPath = ref('')
const listenAddr = ref('')
const nodes = ref([])
const bitrateOptions = [10000, 20000, 50000, 100000, 125000, 250000, 500000, 800000, 1000000]
const emcyForm = reactive({ nodeId: 1, errCodeHex: '2310', errReg: 0x02, infoCodeHex: '12345678' })

const opOptions = [
  { value: '0x000', label: 'NMT (0x000)' },
  { value: '0x080', label: 'SYNC (0x080)' },
  { value: '0x601', label: 'RSDO Node 1 (0x601)' },
  { value: '0x602', label: 'RSDO Node 2 (0x602)' },
  { value: '0x7E5', label: 'LSS (0x7E5)' },
]
const errorCodeOptions = [{ value: '0x06020000', label: 'SDO Abort: Object not found' }]

function defaultGovernance() {
  return { maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: [], responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [] }
}

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
})

const config = reactive({
  portName: '', baudRate: 115200, dataBits: 8, parity: 'N', stopBits: '1', timeoutMs: 1000, frameGapMs: 0,
  canBitrate: 500000, nodes: [], governance: defaultGovernance(),
})

const extraStats = computed(() => [
  { label: tr('虚拟节点', 'Virtual Nodes'), value: nodes.value.length, tone: 'ok' },
  { label: 'Operational', value: nodes.value.filter((n) => String(n.nmtState).includes('Operational') && !String(n.nmtState).includes('Pre')).length },
  { label: tr('累计 EMCY', 'Total EMCY'), value: nodes.value.reduce((a, b) => a + (b.emcyCount || 0), 0), tone: nodes.value.some((n) => n.emcyCount > 0) ? 'warn' : '' },
])

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 115200,
    dataBits: Number(config.dataBits) || 8,
    canBitrate: Number(config.canBitrate) || 500000,
    nodes: config.nodes.map((n) => ({ ...n, nodeId: Number(n.nodeId), heartbeatMs: Number(n.heartbeatMs || 0), syncCntOvf: Number(n.syncCntOvf || 0) })),
    governance: { ...config.governance, responseDelayMs: Number(config.governance.responseDelayMs) || 0 },
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) {
    const { governance, ...rest } = s.config
    Object.assign(config, rest)
    config.nodes = Array.isArray(s.config.nodes) ? s.config.nodes.map((n) => ({ ...n })) : []
    if (governance) Object.assign(config.governance, governance)
  }
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  nodes.value = Array.isArray(s.nodes) ? s.nodes : []
  if (s.stats) Object.assign(stats, s.stats)
}

async function onEmitEMCY() {
  try {
    await invoke('emit_emcy', {
      nodeId: Number(emcyForm.nodeId),
      errCode: parseInt(String(emcyForm.errCodeHex).replace(/^0x/i, ''), 16) || 0x1000,
      errReg: Number(emcyForm.errReg),
      infoCode: parseInt(String(emcyForm.infoCodeHex).replace(/^0x/i, ''), 16) || 0,
    })
    await loadSnapshot(false)
    ElMessage.success(tr('已发送 EMCY 紧急报文并写入 0x1003 FIFO', 'EMCY sent and recorded in 0x1003 FIFO'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 canopen-server.json', 'Saved canopen-server.json')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onReset() {
  try { await invoke('reset_config'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Default config restored')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try { await invoke('save_governance', config.governance); await loadSnapshot(false); ElMessage.success(tr('治理规则已保存', 'Governance rules saved')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { await invoke('reset_stats'); await loadSnapshot(false); ElMessage.success(tr('统计已清零', 'Stats reset')) }
  catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('co:nodes', (l) => { if (Array.isArray(l)) nodes.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('虚拟从站节点与 EMCY', 'Virtual Slaves & EMCY')" name="nodes">
      <div class="toolbar">
        <span class="muted mono">{{ tr('SLCAN 串口', 'SLCAN Serial') }}: {{ listenAddr || config.portName || tr('未打开', 'Closed') }}</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <el-table :data="nodes" border stripe size="small" max-height="230">
        <el-table-column prop="nodeId" label="Node-ID" width="76" align="center" class-name="mono" />
        <el-table-column prop="name" :label="tr('节点名称', 'Node Name')" min-width="155" />
        <el-table-column :label="tr('NMT 状态', 'NMT State')" min-width="155"><template #default="{ row }">{{ mapStatus(row.nmtState) }}</template></el-table-column>
        <el-table-column prop="inputHex" label="0x6000:01 (In)" width="110" class-name="mono" />
        <el-table-column prop="outputHex" label="0x6200:01 (Out)" width="110" class-name="mono" />
        <el-table-column prop="errorReg" label="0x1001" width="72" class-name="mono" />
        <el-table-column prop="emcyCount" label="EMCY" width="60" align="center" />
        <el-table-column label="LSS" width="80" align="center"><template #default="{ row }">{{ row.lssSelected ? tr('选中', 'Selected') : '-' }}</template></el-table-column>
      </el-table>
      <div class="section-card" style="margin-top: 8px">
        <div class="section-title">{{ tr('触发 EMCY 紧急报文 (COB-ID 0x080+NodeID，同步写入 OD 0x1001 / 0x1003)', 'Emit EMCY Emergency (COB-ID 0x080+NodeID, updates OD 0x1001 / 0x1003)') }}</div>
        <div class="toolbar-group">
          <span class="muted">Node-ID</span><el-input-number v-model="emcyForm.nodeId" :min="1" :max="127" size="small" style="width: 72px" controls-position="right" />
          <span class="muted">ErrorCode(Hex)</span><el-input v-model="emcyForm.errCodeHex" size="small" style="width: 85px" class="mono" />
          <span class="muted">ErrReg</span><el-input-number v-model="emcyForm.errReg" :min="0" :max="255" size="small" style="width: 72px" controls-position="right" />
          <span class="muted">Info(Hex)</span><el-input v-model="emcyForm.infoCodeHex" size="small" style="width: 110px" class="mono" />
          <el-button size="small" type="warning" :icon="Warning" @click="onEmitEMCY">{{ tr('发送 EMCY', 'Send EMCY') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="stats">
      <ServerConnStatsPane mode="serial" :show-access-control="false" :can-disconnect="false" :running="running" :listen-addr="listenAddr" :stats="stats" :extra-stats="extraStats" @reset-stats="resetStats" />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane mode="serial" :governance="config.governance" :op-options="opOptions" :error-code-options="errorCodeOptions" :target-placeholder="tr('可留空=全部', 'Optional = all')" :sim-note="tr('按周期自动更新所有节点 OD 0x6000:01 (小端 UINT16)，收到 SYNC 后自动推送 TPDO1。', 'Periodically updates OD 0x6000:01 (LE UINT16) on all nodes; sends TPDO1 on SYNC.')" @save-governance="saveGovernance" />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'canopen-server.json' }}</span>{{ tr('（复用 SLCAN 串口，无传输层协议）', ' (Uses SLCAN serial, no transport layer)') }}</span>
        <div class="toolbar-group"><el-button size="small" @click="onReset">{{ tr('恢复默认', 'Reset Defaults') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      </div>
      <div class="section-card">
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
        <div class="toolbar-group" style="margin-top: 8px">
          <span class="muted">{{ tr('CAN 总线速率', 'CAN Bitrate') }}</span>
          <el-select v-model="config.canBitrate" :disabled="running" size="small" style="width: 120px">
            <el-option v-for="b in bitrateOptions" :key="b" :value="b" :label="`${b/1000} kbps`" />
          </el-select>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
