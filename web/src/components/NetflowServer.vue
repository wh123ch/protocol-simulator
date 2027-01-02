<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })

const tab = ref('flows')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const flows = ref([])
const options = ref([])
const templates = ref([])
const counters = ref([])
const topTalkers = ref([])
const missingTemplates = ref([])
const seqAlerts = ref([])
const selectedFlow = ref(null)
const detailOpen = ref(false)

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
  nf9Packets: 0,
  ipfixPackets: 0,
  sflowPackets: 0,
  flowsDecoded: 0,
  countersUpdated: 0,
  templatesCached: 0,
  missingTemplates: 0,
  seqGaps: 0,
  malformed: 0,
  faultDropped: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 64,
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
  port: 2055,
  format: 'all',
  transport: 'both',
  netflow9Port: 2055,
  ipfixPort: 4739,
  ipfixTcpEnabled: true,
  ipfixTcpPort: 0,
  sflowPort: 6343,
  templateTimeoutSec: 1800,
  ringBufferSize: 500,
  governance: defaultGovernance(),
})

const filters = reactive({
  format: '',
  ip: '',
  port: '',
  proto: '',
})

const formatOptions = computed(() => [
  { value: 'all', label: tr('全部并发 (NFv9 + IPFIX + sFlow)', 'All (NFv9 + IPFIX + sFlow)') },
  { value: 'netflow9', label: 'NetFlow v9 (UDP 2055)' },
  { value: 'ipfix', label: 'IPFIX (UDP/TCP 4739)' },
  { value: 'sflow5', label: 'sFlow v5 (UDP 6343)' },
])

const transportOptions = computed(() => [
  { value: 'both', label: tr('UDP + IPFIX TCP (双栈)', 'UDP + IPFIX TCP (Both)') },
  { value: 'udp', label: tr('仅 UDP', 'UDP Only') },
  { value: 'tcp', label: tr('仅 IPFIX TCP', 'IPFIX TCP Only') },
])

const flowFilterFormatOptions = computed(() => [
  { value: '', label: tr('全部格式', 'All Formats') },
  { value: 'netflow9', label: 'NetFlow v9' },
  { value: 'ipfix', label: 'IPFIX' },
  { value: 'sflow5', label: 'sFlow v5' },
])

const opOptions = computed(() => [
  { value: 'netflow9', label: 'NetFlow v9' },
  { value: 'ipfix', label: 'IPFIX' },
  { value: 'sflow5', label: 'sFlow v5' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP (IPFIX)' },
])

const govTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

const extraStats = computed(() => [
  { label: 'NetFlow v9', value: stats.nf9Packets ?? 0, tone: 'ok' },
  { label: 'IPFIX', value: stats.ipfixPackets ?? 0, tone: 'ok' },
  { label: 'sFlow v5', value: stats.sflowPackets ?? 0, tone: 'ok' },
  { label: tr('已解码流', 'Decoded Flows'), value: stats.flowsDecoded ?? 0 },
  { label: tr('计数器更新', 'Counter Updates'), value: stats.countersUpdated ?? 0 },
  { label: tr('缓存模板', 'Cached Templates'), value: stats.templatesCached ?? 0 },
  { label: tr('缺失模板', 'Missing Tmpl'), value: stats.missingTemplates ?? 0, tone: (stats.missingTemplates ?? 0) > 0 ? 'warn' : '' },
  { label: tr('序号异常', 'Seq Anomalies'), value: stats.seqGaps ?? 0, tone: (stats.seqGaps ?? 0) > 0 ? 'err' : '' },
])

const filteredFlows = computed(() => {
  const ipKw = filters.ip.trim().toLowerCase()
  const portKw = filters.port.trim()
  const protoKw = filters.proto.trim().toLowerCase()
  return flows.value.filter((row) => {
    if (filters.format && row.format !== filters.format) return false
    if (ipKw && !`${row.srcIp || ''} ${row.dstIp || ''}`.toLowerCase().includes(ipKw)) return false
    if (portKw && `${row.srcPort}` !== portKw && `${row.dstPort}` !== portKw) return false
    if (protoKw && !String(row.protocolName || '').toLowerCase().includes(protoKw) && String(row.protocol) !== protoKw) return false
    return true
  })
})

function formatBadge(fmt) {
  if (fmt === 'ipfix') return 'success'
  if (fmt === 'sflow5') return 'warning'
  return 'primary'
}

function fmtSpeed(bps) {
  const v = Number(bps || 0)
  if (v >= 1e9) return `${(v / 1e9).toFixed(1)} Gbps`
  if (v >= 1e6) return `${(v / 1e6).toFixed(0)} Mbps`
  return `${v} bps`
}

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  if (v < 1024 * 1024 * 1024) return `${(v / 1024 / 1024).toFixed(2)} MB`
  return `${(v / 1024 / 1024 / 1024).toFixed(2)} GB`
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
    simRules: [],
  })
}

function buildGovernancePayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 64,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl.length ? wl : ['127.0.0.1', '::1'],
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.netflow9Port) || 2055,
    format: config.format,
    transport: config.transport,
    netflow9Port: Number(config.netflow9Port) || 2055,
    ipfixPort: Number(config.ipfixPort) || 4739,
    ipfixTcpEnabled: Boolean(config.ipfixTcpEnabled),
    ipfixTcpPort: Number(config.ipfixTcpPort) || 0,
    sflowPort: Number(config.sflowPort) || 6343,
    templateTimeoutSec: Number(config.templateTimeoutSec) || 0,
    ringBufferSize: Number(config.ringBufferSize) || 500,
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.flows)) flows.value = p.flows
  if (Array.isArray(p.options)) options.value = p.options
  if (Array.isArray(p.templates)) templates.value = p.templates
  if (Array.isArray(p.counters)) counters.value = p.counters
  if (Array.isArray(p.topTalkers)) topTalkers.value = p.topTalkers
  if (Array.isArray(p.missingTemplates)) missingTemplates.value = p.missingTemplates
  if (Array.isArray(p.seqAlerts)) seqAlerts.value = p.seqAlerts
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

function openFlowDetail(row) {
  selectedFlow.value = row
  detailOpen.value = true
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('采集器配置已保存', 'Collector config saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入已保存并生效', 'Access controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function clearFlows() {
  try { applyData(await invoke('clear_flows'), false); ElMessage.success(tr('流记录已清空', 'Flow records cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function clearCounters() {
  try { applyData(await invoke('clear_counters'), false); ElMessage.success(tr('接口计数器已清空', 'Counters cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function clearTemplates() {
  try { applyData(await invoke('clear_templates'), false); ElMessage.success(tr('缓存模板已清空', 'Cached templates cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择配置文件', 'Select Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('netflow-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('netflow:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('已解码流记录', 'Decoded Flows')" name="flows">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px; display: flex; flex-wrap: wrap; align-items: center; gap: 8px; justify-content: space-between">
          <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
            <el-select v-model="filters.format" size="small" style="width: 132px">
              <el-option v-for="o in flowFilterFormatOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-input v-model="filters.ip" size="small" class="mono" style="width: 155px" :placeholder="tr('源/目的 IP 过滤', 'Src/Dst IP filter')" clearable />
            <el-input v-model="filters.port" size="small" class="mono" style="width: 96px" :placeholder="tr('端口', 'Port')" clearable />
            <el-input v-model="filters.proto" size="small" class="mono" style="width: 96px" :placeholder="tr('协议', 'Proto')" clearable />
          </div>
          <div class="toolbar-group">
            <el-tag type="info" size="small">{{ tr('单向采集器', 'Simplex Collector') }}</el-tag>
            <el-tag v-if="missingTemplates.length" type="warning" size="small">
              {{ tr(`缺失模板 ${missingTemplates.length}`, `Miss Tmpl ${missingTemplates.length}`) }}
            </el-tag>
            <el-tag v-if="seqAlerts.length" type="danger" size="small">
              {{ tr(`序号告警 ${seqAlerts.length}`, `Seq Alerts ${seqAlerts.length}`) }}
            </el-tag>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" :icon="Delete" @click="clearFlows">{{ tr('清空', 'Clear') }}</el-button>
          </div>
        </div>

        <div v-if="topTalkers.length" class="section-card" style="margin-bottom: 0; padding: 6px 10px">
          <div class="section-title" style="margin-bottom: 4px">
            <span>{{ tr('Top Talkers (按累计字节降序)', 'Top Talkers (by cumulative bytes)') }}</span>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 6px">
            <el-tag v-for="(tt, idx) in topTalkers.slice(0, 6)" :key="idx" size="small" class="mono" type="primary">
              {{ tt.srcIp }} → {{ tt.dstIp }}:{{ tt.dstPort }} ({{ tt.protocolName }}) · {{ fmtBytes(tt.bytes) }} / {{ tt.flows }}f
            </el-tag>
          </div>
        </div>

        <div class="table-scroll" style="flex: 1; min-height: 200px">
          <el-table :data="filteredFlows" height="100%" border stripe size="small" :empty-text="tr('暂未收到流记录', 'No flow records decoded yet')" @row-click="openFlowDetail">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="94" class-name="mono" />
            <el-table-column :label="tr('格式', 'Format')" width="96" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="formatBadge(row.format)" class="mono">{{ row.format }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('域 / 模板', 'Dom / Tmpl')" width="106" class-name="mono">
              <template #default="{ row }">{{ row.domainId }} / {{ row.templateId || '-' }}</template>
            </el-table-column>
            <el-table-column :label="tr('源地址', 'Source')" min-width="155" class-name="mono">
              <template #default="{ row }">{{ row.srcIp }}<span v-if="row.srcPort">:{{ row.srcPort }}</span></template>
            </el-table-column>
            <el-table-column :label="tr('目的地址', 'Destination')" min-width="155" class-name="mono">
              <template #default="{ row }">{{ row.dstIp }}<span v-if="row.dstPort">:{{ row.dstPort }}</span></template>
            </el-table-column>
            <el-table-column prop="protocolName" :label="tr('协议', 'Proto')" width="72" align="center" class-name="mono" />
            <el-table-column :label="tr('字节 / 包数', 'Bytes / Pkts')" width="128" align="right" class-name="mono">
              <template #default="{ row }">{{ fmtBytes(row.bytes) }} / {{ row.packets }}</template>
            </el-table-column>
            <el-table-column :label="tr('接口 / 标志', 'If / Flags')" min-width="136" class-name="mono">
              <template #default="{ row }">
                {{ row.inputIf }}→{{ row.outputIf }}
                <span v-if="row.tcpFlagsStr && row.tcpFlagsStr !== '-'"> [{{ row.tcpFlagsStr }}]</span>
                <span v-if="row.samplingRate"> 1:{{ row.samplingRate }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="tr('扩展/应用', 'Ext / App')" min-width="130">
              <template #default="{ row }">
                <el-tag v-if="row.enterprise" size="small" type="success" style="margin-right: 4px">ENT</el-tag>
                <span v-if="row.appName">{{ row.appName }} ({{ row.appLatencyMs }}ms)</span>
                <span v-else-if="row.srcVlan">VLAN {{ row.srcVlan }}</span>
                <span v-else class="muted">—</span>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div v-if="missingTemplates.length || seqAlerts.length" class="section-card" style="margin-bottom: 0; max-height: 112px; overflow: auto; font-size: 11px">
          <div v-for="m in missingTemplates.slice(0, 6)" :key="'m-' + m.id" style="color: var(--warn)">
            [{{ m.time }}] {{ m.message }}
          </div>
          <div v-for="s in seqAlerts.slice(0, 6)" :key="'s-' + s.id" style="color: var(--err)">
            [{{ s.time }}] {{ s.message }}
          </div>
        </div>
      </div>

      <el-drawer v-model="detailOpen" :title="tr('流记录逐字段详情', 'Flow Record Field Detail')" size="520px">
        <template v-if="selectedFlow">
          <div style="display: flex; flex-direction: column; gap: 8px; font-size: 12px">
            <div class="mono muted">
              {{ selectedFlow.format.toUpperCase() }} ({{ selectedFlow.transport.toUpperCase() }}) · Peer={{ selectedFlow.peer }} · Dom={{ selectedFlow.domainId }} · Seq={{ selectedFlow.seqNum }}
            </div>
            <div v-if="selectedFlow.rawSummary" class="section-card" style="margin-bottom: 0">
              <strong>{{ tr('原始包头解析：', 'Raw Header Dissect: ') }}</strong><span class="mono">{{ selectedFlow.rawSummary }}</span>
            </div>
            <el-table :data="selectedFlow.fields || []" border stripe size="small" max-height="460">
              <el-table-column prop="name" :label="tr('字段名', 'Field')" min-width="165" class-name="mono" />
              <el-table-column prop="value" :label="tr('解码值', 'Value')" min-width="180" class-name="mono" />
              <el-table-column prop="rawHex" label="HEX" width="110" class-name="mono" />
            </el-table>
          </div>
        </template>
      </el-drawer>
    </el-tab-pane>

    <el-tab-pane :label="tr('sFlow 接口计数器', 'sFlow Counters')" name="counters">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px; display: flex; justify-content: space-between; align-items: center">
          <span>{{ tr(`接口计数器 (${counters.length}) 与 Options 记录 (${options.length})`, `Interface Counters (${counters.length}) & Options Records (${options.length})`) }}</span>
          <el-button size="small" :icon="Delete" @click="clearCounters">{{ tr('清空计数器', 'Clear Counters') }}</el-button>
        </div>
        <div class="table-scroll" style="flex: 1; min-height: 180px">
          <el-table :data="counters" height="100%" border stripe size="small" :empty-text="tr('暂未收到 sFlow Counter Sample', 'No sFlow Counter Samples received')">
            <el-table-column prop="agentAddr" :label="tr('代理 IP', 'Agent IP')" width="120" class-name="mono" />
            <el-table-column prop="ifIndex" label="ifIndex" width="76" align="center" class-name="mono" />
            <el-table-column :label="tr('速率', 'Speed')" width="96" class-name="mono">
              <template #default="{ row }">{{ fmtSpeed(row.ifSpeed) }}</template>
            </el-table-column>
            <el-table-column :label="tr('状态', 'Status')" width="92" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.operUp ? 'success' : 'danger'">{{ row.adminUp ? 'UP' : 'DN' }}/{{ row.operUp ? 'UP' : 'DN' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('入字节 / 包', 'In Octets / Pkts')" min-width="145" align="right" class-name="mono">
              <template #default="{ row }">{{ fmtBytes(row.inOctets) }} / {{ row.inUcastPkts }}</template>
            </el-table-column>
            <el-table-column :label="tr('出字节 / 包', 'Out Octets / Pkts')" min-width="145" align="right" class-name="mono">
              <template #default="{ row }">{{ fmtBytes(row.outOctets) }} / {{ row.outUcastPkts }}</template>
            </el-table-column>
            <el-table-column :label="tr('错/丢 (入/出)', 'Err/Drop (I/O)')" width="118" align="center" class-name="mono">
              <template #default="{ row }">{{ row.inErrors }}/{{ row.inDiscards }} · {{ row.outErrors }}/{{ row.outDiscards }}</template>
            </el-table-column>
            <el-table-column :label="tr('CPU (5s/1m)', 'CPU (5s/1m)')" width="112" align="center" class-name="mono">
              <template #default="{ row }">{{ row.hasProcessor ? `${row.cpu5sPct.toFixed(1)}% / ${row.cpu1mPct.toFixed(1)}%` : '—' }}</template>
            </el-table-column>
            <el-table-column prop="updateCount" :label="tr('次数', 'Hits')" width="62" align="right" class-name="mono" />
          </el-table>
        </div>

        <div v-if="options.length" class="section-card" style="margin-bottom: 0; max-height: 180px; overflow: auto">
          <div class="section-title"><span>{{ tr('NetFlow v9 / IPFIX Options Data 记录', 'NetFlow v9 / IPFIX Options Data Records') }}</span></div>
          <div v-for="o in options.slice(0, 20)" :key="o.id" class="mono" style="font-size: 11px; margin-bottom: 4px">
            [{{ o.time }}] {{ o.format.toUpperCase() }} dom={{ o.domainId }} tmpl={{ o.templateId }} →
            {{ (o.fields || []).map((kv) => `${kv.name}=${kv.value}`).join(', ') }}
          </div>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('缓存模板', 'Cached Templates')" name="templates">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px; display: flex; justify-content: space-between; align-items: center">
          <span>{{ tr(`按 (对端, 域 ID, 模板 ID) 动态缓存 (${templates.length})`, `Dynamically cached per (Peer, Domain ID, Template ID) (${templates.length})`) }}</span>
          <el-button size="small" :icon="Delete" @click="clearTemplates">{{ tr('清空全部模板', 'Clear Templates') }}</el-button>
        </div>
        <div class="table-scroll" style="flex: 1; min-height: 220px">
          <el-table :data="templates" height="100%" border stripe size="small" :empty-text="tr('尚未学习任何 NetFlow v9 / IPFIX 模板', 'No NetFlow v9 / IPFIX templates cached yet')">
            <el-table-column type="expand">
              <template #default="{ row }">
                <div style="padding: 6px 12px">
                  <el-table :data="row.fields || []" size="small" border>
                    <el-table-column prop="typeId" label="IE / Type" width="90" class-name="mono" />
                    <el-table-column prop="name" :label="tr('字段名', 'Field Name')" min-width="190" class-name="mono" />
                    <el-table-column prop="length" :label="tr('长度(B)', 'Len(B)')" width="88" class-name="mono" />
                    <el-table-column :label="tr('企业号(PEN)', 'Enterprise PEN')" width="130" class-name="mono">
                      <template #default="{ row: f }">{{ f.enterprise ? f.enterpriseNumber : 'IANA' }}</template>
                    </el-table-column>
                    <el-table-column :label="tr('作用域', 'Scope')" width="82" align="center">
                      <template #default="{ row: f }">{{ f.isScope ? 'SCOPE' : '-' }}</template>
                    </el-table-column>
                  </el-table>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="format" :label="tr('格式', 'Format')" width="96" class-name="mono" />
            <el-table-column prop="peer" :label="tr('对端', 'Peer')" width="142" class-name="mono" />
            <el-table-column prop="domainId" :label="tr('域 ID', 'Domain')" width="80" align="center" class-name="mono" />
            <el-table-column prop="templateId" :label="tr('模板 ID', 'Tmpl ID')" width="88" align="center" class-name="mono" />
            <el-table-column :label="tr('类型', 'Type')" width="102" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.isOptions ? 'warning' : 'success'">{{ row.isOptions ? tr('选项模板', 'Options') : tr('数据模板', 'Flow') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('字段数', 'Fields')" width="78" align="center" class-name="mono">
              <template #default="{ row }">{{ (row.fields || []).length }}</template>
            </el-table-column>
            <el-table-column prop="useCount" :label="tr('命中次数', 'Hits')" width="86" align="right" class-name="mono" />
            <el-table-column prop="refreshCnt" :label="tr('刷新', 'Refresh')" width="72" align="right" class-name="mono" />
            <el-table-column prop="lastSeenAt" :label="tr('最近更新', 'Last Seen')" width="102" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="govTransport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :show-access-control="config.transport !== 'udp'"
        :identity-label="tr('导出器 / 域标识', 'Exporter / Domain')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        :mode="govTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :target-placeholder="tr('对端 IP:端口或空=全部', 'Peer IP:port or blank')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/netflow-server.json', 'Defaults to protocolSim/netflow-server.json') }}</span>
        </div>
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
        <div class="section-title">{{ tr('监听与端口参数（NetFlow v9: 2055 / IPFIX: 4739 / sFlow v5: 6343）', 'Listen & Ports (NFv9: 2055 / IPFIX: 4739 / sFlow v5: 6343)') }}</div>
        <el-form inline label-width="162px">
          <el-form-item :label="tr('监听地址', 'Listen Host')">
            <el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" />
          </el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 210px">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('采集格式模式', 'Format Mode')">
            <el-select v-model="config.format" :disabled="running" style="width: 235px">
              <el-option v-for="o in formatOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('NetFlow v9 端口', 'NetFlow v9 Port')">
            <el-input-number v-model="config.netflow9Port" :min="1" :max="65535" :disabled="running" style="width: 112px" />
          </el-form-item>
          <el-form-item :label="tr('IPFIX UDP 端口', 'IPFIX UDP Port')">
            <el-input-number v-model="config.ipfixPort" :min="1" :max="65535" :disabled="running" style="width: 112px" />
          </el-form-item>
          <el-form-item :label="tr('启用 IPFIX TCP', 'Enable IPFIX TCP')">
            <el-switch v-model="config.ipfixTcpEnabled" :disabled="running" />
          </el-form-item>
          <el-form-item :label="tr('IPFIX TCP 覆盖端口', 'IPFIX TCP Override')">
            <el-input-number v-model="config.ipfixTcpPort" :min="0" :max="65535" :disabled="running" style="width: 112px" />
          </el-form-item>
          <el-form-item :label="tr('sFlow v5 端口', 'sFlow v5 Port')">
            <el-input-number v-model="config.sflowPort" :min="1" :max="65535" :disabled="running" style="width: 112px" />
          </el-form-item>
          <el-form-item :label="tr('模板过期秒数 (0=永久)', 'Template TTL (s)')">
            <el-input-number v-model="config.templateTimeoutSec" :min="0" :max="86400" :step="60" style="width: 120px" />
          </el-form-item>
          <el-form-item :label="tr('流记录环形缓冲', 'Flow Ring Buffer')">
            <el-input-number v-model="config.ringBufferSize" :min="50" :max="5000" :step="50" style="width: 120px" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
