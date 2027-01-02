<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('zones')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const certPath = ref('')
const conns = ref([])
const zones = ref([])
const records = ref([])
const queries = ref([])
const recordFilter = ref('')
const selectedZone = ref('')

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
  udpReqs: 0,
  tcpReqs: 0,
  dotReqs: 0,
  nxdomain: 0,
  nodata: 0,
  refused: 0,
  servfail: 0,
  truncated: 0,
  edns: 0,
  badPackets: 0,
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
  port: 53,
  transport: 'both',
  enableDoT: false,
  dotPort: 853,
  certFile: '',
  keyFile: '',
  defaultTTL: 300,
  maxUDPPayload: 512,
  forceTruncate: false,
  authoritative: true,
  recursionAvailable: false,
  defaultRCode: 'REFUSED',
  governance: defaultGovernance(),
})

const govTransport = computed(() => (config.transport === 'udp' && !config.enableDoT ? 'udp' : 'tcp'))

const rrTypeOptions = computed(() => [
  { value: 'A', label: 'A (IPv4)' },
  { value: 'AAAA', label: 'AAAA (IPv6)' },
  { value: 'CNAME', label: tr('CNAME (别名)', 'CNAME (Alias)') },
  { value: 'NS', label: tr('NS (域名服务器)', 'NS (Name Server)') },
  { value: 'SOA', label: tr('SOA (起始授权)', 'SOA (Start of Auth)') },
  { value: 'PTR', label: tr('PTR (反向指针)', 'PTR (Reverse Ptr)') },
  { value: 'MX', label: tr('MX (邮件交换)', 'MX (Mail Exch.)') },
  { value: 'TXT', label: tr('TXT (文本)', 'TXT (Text)') },
  { value: 'SRV', label: tr('SRV (服务定位)', 'SRV (Service)') },
])

const opOptions = computed(() => [
  { value: 'A', label: 'A' },
  { value: 'AAAA', label: 'AAAA' },
  { value: 'CNAME', label: 'CNAME' },
  { value: 'NS', label: 'NS' },
  { value: 'SOA', label: 'SOA' },
  { value: 'PTR', label: 'PTR' },
  { value: 'MX', label: 'MX' },
  { value: 'TXT', label: 'TXT' },
  { value: 'SRV', label: 'SRV' },
  { value: 'ANY', label: 'ANY' },
  { value: 'IQUERY', label: 'IQUERY (Opcode 1)' },
  { value: 'STATUS', label: 'STATUS (Opcode 2)' },
])

const errorCodeOptions = computed(() => [
  { value: 'FORMERR', label: tr('1 FORMERR (格式错误)', '1 FORMERR (Format error)') },
  { value: 'SERVFAIL', label: tr('2 SERVFAIL (服务故障)', '2 SERVFAIL (Server failure)') },
  { value: 'NXDOMAIN', label: tr('3 NXDOMAIN (域名不存在)', '3 NXDOMAIN (No such domain)') },
  { value: 'NOTIMP', label: tr('4 NOTIMP (未实现)', '4 NOTIMP (Not implemented)') },
  { value: 'REFUSED', label: tr('5 REFUSED (拒绝请求)', '5 REFUSED (Refused)') },
])

const negativeRCodeOptions = computed(() => [
  { value: '', label: tr('正常解析', 'Normal Resolution') },
  { value: 'NXDOMAIN', label: 'NXDOMAIN (3)' },
  { value: 'SERVFAIL', label: 'SERVFAIL (2)' },
  { value: 'REFUSED', label: 'REFUSED (5)' },
])

const defaultRCodeOptions = computed(() => [
  { value: 'REFUSED', label: tr('REFUSED (5) 拒绝非本机域', 'REFUSED (5) Refuse external') },
  { value: 'NXDOMAIN', label: tr('NXDOMAIN (3) 域名不存在', 'NXDOMAIN (3) Not found') },
  { value: 'SERVFAIL', label: tr('SERVFAIL (2) 服务故障', 'SERVFAIL (2) Server fail') },
])

const extraStats = computed(() => [
  { label: 'UDP / TCP / DoT', value: `${stats.udpReqs} / ${stats.tcpReqs} / ${stats.dotReqs}`, tone: 'ok' },
  { label: 'NXDOMAIN / NODATA', value: `${stats.nxdomain} / ${stats.nodata}` },
  { label: 'REFUSED / SERVFAIL', value: `${stats.refused} / ${stats.servfail}`, tone: (stats.servfail ?? 0) > 0 ? 'warn' : '' },
  { label: 'TC / EDNS0', value: `${stats.truncated} / ${stats.edns}` },
  { label: tr('畸形包', 'Malformed'), value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
])

const filteredRecords = computed(() => {
  const kw = recordFilter.value.trim().toLowerCase()
  const z = selectedZone.value
  return records.value.filter((r) => {
    if (z && r.zone !== z) return false
    if (!kw) return true
    return `${r.name} ${r.type} ${r.value} ${r.note}`.toLowerCase().includes(kw)
  })
})

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function govPayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: [...(config.governance.disabledOps || [])],
    faultRules: (config.governance.faultRules || []).map((r) => ({ ...r })),
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 53,
    transport: config.transport || 'both',
    enableDoT: Boolean(config.enableDoT),
    dotPort: Number(config.dotPort) || 853,
    certFile: config.certFile,
    keyFile: config.keyFile,
    defaultTTL: Number(config.defaultTTL) || 300,
    maxUDPPayload: Number(config.maxUDPPayload) || 512,
    forceTruncate: Boolean(config.forceTruncate),
    authoritative: Boolean(config.authoritative),
    recursionAvailable: Boolean(config.recursionAvailable),
    defaultRCode: config.defaultRCode || 'REFUSED',
    zones: zones.value.map((z) => ({ ...z })),
    records: records.value.map((r) => ({ ...r })),
    governance: govPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.zones)) zones.value = p.zones
  if (Array.isArray(p.records)) records.value = p.records
  if (Array.isArray(p.queries)) queries.value = p.queries
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, zones: _z, records: _r, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success(tr('DNS 配置已保存并生效', 'DNS config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', govPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理 / 异常注入规则已保存并生效', 'Governance & fault rules saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function clearQueries() { try { applyData(await invoke('clear_queries'), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false); ElMessage.success(tr('已断开连接', 'Connection closed')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 DNS 配置文件', 'Select DNS Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('dns-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

// Zone dialog
const zoneDialog = ref(false)
const zoneForm = reactive({
  origin: 'example.local.',
  mname: 'ns1.example.local.',
  rname: 'admin.example.local.',
  serial: 2027010101,
  refresh: 3600,
  retry: 600,
  expire: 604800,
  minimum: 300,
  defaultTTL: 300,
  negativeRCode: '',
})
function openAddZone() {
  Object.assign(zoneForm, { origin: '', mname: '', rname: '', serial: 2027010101, refresh: 3600, retry: 600, expire: 604800, minimum: 300, defaultTTL: 300, negativeRCode: '' })
  zoneDialog.value = true
}
function openEditZone(z) {
  Object.assign(zoneForm, { ...z })
  zoneDialog.value = true
}
async function saveZone() {
  try {
    applyData(await invoke('upsert_zone', { ...zoneForm }), false)
    zoneDialog.value = false
    ElMessage.success(tr('区域已保存', 'Zone saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteZone(origin) {
  try {
    await ElMessageBox.confirm(tr(`确认删除区域 ${origin} 及其下全部记录？`, `Delete zone ${origin} and all its records?`), tr('删除区域', 'Delete Zone'), {
      type: 'warning',
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    applyData(await invoke('delete_zone', { origin }), false)
    if (selectedZone.value === origin) selectedZone.value = ''
    ElMessage.success(tr('已删除区域', 'Zone deleted'))
  } catch (e) { if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e)) }
}

// Record dialog
const recDialog = ref(false)
const recForm = reactive({
  id: '',
  zone: 'example.local.',
  name: '',
  type: 'A',
  class: 'IN',
  ttl: 300,
  value: '',
  priority: 10,
  weight: 0,
  port: 0,
  enabled: true,
  note: '',
})
function openAddRecord() {
  const z = selectedZone.value || zones.value[0]?.origin || 'example.local.'
  Object.assign(recForm, { id: '', zone: z, name: `host.${z}`, type: 'A', class: 'IN', ttl: 300, value: '192.168.1.55', priority: 10, weight: 0, port: 0, enabled: true, note: '' })
  recDialog.value = true
}
function openEditRecord(r) {
  Object.assign(recForm, { ...r })
  recDialog.value = true
}
async function saveRecord() {
  try {
    applyData(await invoke('upsert_record', {
      ...recForm,
      ttl: Number(recForm.ttl) || 0,
      priority: Number(recForm.priority) || 0,
      weight: Number(recForm.weight) || 0,
      port: Number(recForm.port) || 0,
    }), false)
    recDialog.value = false
    ElMessage.success(tr('记录已保存并持久化', 'Record saved and persisted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteRecord(id) {
  try {
    applyData(await invoke('delete_record', { id }), false)
    ElMessage.success(tr('记录已删除', 'Record deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetZones() {
  try {
    await ElMessageBox.confirm(tr('确定重置为默认示例区域与记录？', 'Reset to default seeded zones and records?'), tr('重置示例', 'Reset Seed'), {
      type: 'warning',
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    applyData(await invoke('reset_zones'), false)
    ElMessage.success(tr('已重置示例数据', 'Seed data restored'))
  } catch (e) { if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e)) }
}

function rcodeTagType(rc) {
  if (rc === 'NOERROR') return 'success'
  if (rc === 'NXDOMAIN' || rc === 'REFUSED') return 'warning'
  return 'danger'
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dns:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('区域与记录', 'Zones & Records')" name="zones">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr(`权威区域（${zones.length}）`, `Authoritative Zones (${zones.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openAddZone">{{ tr('新增区域', 'Add Zone') }}</el-button>
            <el-button size="small" @click="resetZones">{{ tr('重置示例', 'Reset Seed') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="zones" border stripe size="small" max-height="155" :empty-text="tr('暂无区域', 'No zones configured')">
          <el-table-column prop="origin" :label="tr('区域 Origin', 'Origin')" min-width="190" class-name="mono" />
          <el-table-column prop="mname" label="SOA MNAME" min-width="160" class-name="mono" />
          <el-table-column prop="serial" label="Serial" width="110" class-name="mono" align="right" />
          <el-table-column prop="defaultTTL" label="TTL(s)" width="76" class-name="mono" align="right" />
          <el-table-column :label="tr('异常应答覆盖', 'Negative Override')" width="130" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.negativeRCode" size="small" type="warning">{{ row.negativeRCode }}</el-tag>
              <span v-else class="muted">{{ tr('正常', 'Normal') }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="170" align="center">
            <template #default="{ row }">
              <el-button link size="small" @click="selectedZone = selectedZone === row.origin ? '' : row.origin">
                {{ selectedZone === row.origin ? tr('全部', 'All') : tr('筛选', 'Filter') }}
              </el-button>
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditZone(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteZone(row.origin)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`资源记录（${filteredRecords.length}/${records.length}）`, `Resource Records (${filteredRecords.length}/${records.length})`) }}</span>
          <div class="toolbar-group">
            <el-select v-model="selectedZone" clearable :placeholder="tr('全部区域', 'All zones')" size="small" style="width: 175px">
              <el-option v-for="z in zones" :key="z.origin" :value="z.origin" :label="z.origin" />
            </el-select>
            <el-input v-model="recordFilter" clearable size="small" :placeholder="tr('搜索域名/类型/值', 'Search name/type/value')" style="width: 185px" />
            <el-button size="small" type="primary" :icon="Plus" @click="openAddRecord">{{ tr('新增记录', 'Add Record') }}</el-button>
          </div>
        </div>
        <el-table :data="filteredRecords" border stripe size="small" max-height="250" :empty-text="tr('暂无资源记录', 'No resource records')">
          <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="195" class-name="mono" />
          <el-table-column prop="type" :label="tr('类型', 'Type')" width="78" align="center" class-name="mono" />
          <el-table-column prop="ttl" label="TTL" width="68" align="right" class-name="mono" />
          <el-table-column :label="tr('记录值 (RDATA)', 'Value (RDATA)')" min-width="200" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">
                <span v-if="row.type === 'MX'">{{ row.priority }} {{ row.value }}</span>
                <span v-else-if="row.type === 'SRV'">{{ row.priority }} {{ row.weight }} {{ row.port }} {{ row.value }}</span>
                <span v-else>{{ row.value }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column prop="note" :label="tr('备注', 'Note')" min-width="100" />
          <el-table-column :label="tr('启用', 'On')" width="56" align="center">
            <template #default="{ row }">
              <el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('是', 'Y') : tr('否', 'N') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="120" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditRecord(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteRecord(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('查询日志与统计', 'Query Log & Stats')" name="queries">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card">
          <div class="stat-label">UDP / TCP / DoT</div>
          <div class="stat-val ok mono">{{ stats.udpReqs }} / {{ stats.tcpReqs }} / {{ stats.dotReqs }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">NXDOMAIN / NODATA</div>
          <div class="stat-val warn mono">{{ stats.nxdomain }} / {{ stats.nodata }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">REFUSED / SERVFAIL</div>
          <div class="stat-val mono" :class="(stats.servfail ?? 0) > 0 ? 'err' : ''">{{ stats.refused }} / {{ stats.servfail }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">TC / EDNS0 / {{ tr('畸形', 'Bad') }}</div>
          <div class="stat-val mono">{{ stats.truncated }} / {{ stats.edns }} / {{ stats.badPackets }}</div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 0; flex: 1; display: flex; flex-direction: column">
        <div class="section-title">
          <span>{{ tr(`最近 DNS 查询（${queries.length}）`, `Recent DNS Queries (${queries.length})`) }}</span>
          <el-button size="small" :icon="Delete" @click="clearQueries">{{ tr('清空记录', 'Clear Log') }}</el-button>
        </div>
        <el-table :data="queries" border stripe size="small" max-height="320" :empty-text="tr('暂无查询记录', 'No queries received yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="peer" :label="tr('来源地址', 'Peer')" min-width="140" class-name="mono" />
          <el-table-column prop="transport" :label="tr('传输', 'Proto')" width="70" align="center" class-name="mono" />
          <el-table-column prop="qname" :label="tr('查询域名', 'QNAME')" min-width="180" class-name="mono" />
          <el-table-column prop="qtype" :label="tr('类型', 'Type')" width="74" align="center" class-name="mono" />
          <el-table-column label="RCODE" width="102" align="center">
            <template #default="{ row }"><el-tag :type="rcodeTagType(row.rcode)" size="small">{{ row.rcode }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="answers" :label="tr('应答数', 'AN')" width="66" align="right" class-name="mono" />
          <el-table-column label="TC/EDNS" width="84" align="center" class-name="mono">
            <template #default="{ row }">{{ row.truncated ? 'TC ' : '' }}{{ row.edns ? 'OPT' : '' }}</template>
          </el-table-column>
          <el-table-column :label="tr('耗时(ms)', 'Lat(ms)')" width="84" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.latencyMs || 0).toFixed(2) }}</template>
          </el-table-column>
        </el-table>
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
        :identity-label="tr('传输 / 查询类型', 'Transport / QTYPE')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="govTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('域名 / 对端或空=全部', 'QNAME / peer or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (dns-server.json)', 'Defaults to protocolSim/dns-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与协议参数（RFC 1035 / 3596 / 6891 / 7858）', 'Listen & Protocol Settings (RFC 1035 / 3596 / 6891 / 7858)') }}</div>
        <el-form inline label-width="154px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 126px">
              <el-option value="both" label="UDP + TCP" />
              <el-option value="udp" label="UDP" />
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('启用 DoT (TLS)', 'Enable DoT (TLS)')"><el-switch v-model="config.enableDoT" :disabled="running" active-text="RFC 7858" /></el-form-item>
          <el-form-item :label="tr('DoT 端口', 'DoT Port')"><el-input-number v-model="config.dotPort" :min="1" :max="65535" :disabled="running || !config.enableDoT" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('默认 TTL (秒)', 'Default TTL (s)')"><el-input-number v-model="config.defaultTTL" :min="1" :max="604800" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('UDP 载荷上限(B)', 'Max UDP Size (B)')"><el-input-number v-model="config.maxUDPPayload" :min="512" :max="4096" :step="64" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('域外默认 RCODE', 'External RCODE')">
            <el-select v-model="config.defaultRCode" style="width: 225px">
              <el-option v-for="o in defaultRCodeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('权威应答 (AA)', 'Authoritative (AA)')"><el-switch v-model="config.authoritative" /></el-form-item>
          <el-form-item :label="tr('可递归标志 (RA)', 'Recursion Avail (RA)')"><el-switch v-model="config.recursionAvailable" /></el-form-item>
          <el-form-item :label="tr('强制 TC 截断', 'Force TC Trunc.')"><el-switch v-model="config.forceTruncate" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 8px">{{ tr('当前 DoT 自签名证书：', 'Current DoT self-signed cert: ') }}{{ certPath }}</div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('开启 DoT 后将在 protocolSim/dns-certs/ 自动生成并持久化 ECDSA P-256 自签名证书；TCP 与 DoT 均采用 2 字节大端长度前缀（RFC 1035 §4.2.2 / RFC 7858 §3.3）。「强制 TC 截断」用于验证客户端收到 UDP TC=1 后回退 TCP 重试。', 'When DoT is enabled, a self-signed ECDSA P-256 certificate persists in protocolSim/dns-certs/. Both TCP and DoT use the 2-byte big-endian length prefix (RFC 1035 §4.2.2 / RFC 7858 §3.3). Force TC Truncation helps verify client UDP->TCP fallback.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="zoneDialog" :title="tr('新增 / 编辑权威区域', 'Add / Edit Zone')" width="520px">
    <el-form label-width="132px">
      <el-form-item :label="tr('区域 Origin', 'Origin')"><el-input v-model="zoneForm.origin" class="mono" placeholder="example.local." /></el-form-item>
      <el-form-item label="SOA MNAME"><el-input v-model="zoneForm.mname" class="mono" /></el-form-item>
      <el-form-item label="SOA RNAME"><el-input v-model="zoneForm.rname" class="mono" /></el-form-item>
      <el-form-item label="Serial"><el-input-number v-model="zoneForm.serial" :min="1" style="width: 180px" /></el-form-item>
      <el-form-item :label="tr('默认 TTL (秒)', 'Default TTL (s)')"><el-input-number v-model="zoneForm.defaultTTL" :min="1" style="width: 140px" /></el-form-item>
      <el-form-item :label="tr('否定响应覆盖', 'Negative Override')">
        <el-select v-model="zoneForm.negativeRCode" style="width: 210px">
          <el-option v-for="o in negativeRCodeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="zoneDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveZone">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="recDialog" :title="tr('新增 / 编辑资源记录', 'Add / Edit Resource Record')" width="560px">
    <el-form label-width="116px">
      <el-form-item :label="tr('所属区域', 'Zone')">
        <el-select v-model="recForm.zone" filterable allow-create style="width: 100%">
          <el-option v-for="z in zones" :key="z.origin" :value="z.origin" :label="z.origin" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('域名 (FQDN)', 'Domain Name')"><el-input v-model="recForm.name" class="mono" /></el-form-item>
      <el-form-item :label="tr('记录类型', 'Type')">
        <el-select v-model="recForm.type" style="width: 190px">
          <el-option v-for="o in rrTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item label="TTL (s)"><el-input-number v-model="recForm.ttl" :min="0" style="width: 130px" /></el-form-item>
      <el-form-item v-if="recForm.type === 'MX' || recForm.type === 'SRV'" :label="tr('优先级', 'Priority')"><el-input-number v-model="recForm.priority" :min="0" :max="65535" /></el-form-item>
      <el-form-item v-if="recForm.type === 'SRV'" :label="tr('权重 / 端口', 'Weight / Port')">
        <el-input-number v-model="recForm.weight" :min="0" :max="65535" style="width: 110px; margin-right: 8px" />
        <el-input-number v-model="recForm.port" :min="0" :max="65535" style="width: 110px" />
      </el-form-item>
      <el-form-item :label="tr('记录值', 'Value')"><el-input v-model="recForm.value" class="mono" /></el-form-item>
      <el-form-item :label="tr('备注', 'Note')"><el-input v-model="recForm.note" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="recForm.enabled" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="recDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveRecord">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
