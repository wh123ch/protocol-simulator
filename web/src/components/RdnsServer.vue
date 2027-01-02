<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('ptrs')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const zones = ref([])
const ptrRecords = ref([])
const delegations = ref([])
const forwardRecords = ref([])
const queries = ref([])
const ptrFilter = ref('')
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
  ptrHits: 0,
  delegations: 0,
  forwardHits: 0,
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
  defaultTTL: 300,
  maxUDPPayload: 512,
  forceTruncate: false,
  authoritative: true,
  recursionAvailable: false,
  defaultRCode: 'REFUSED',
  serveForwardFCrDNS: true,
  governance: defaultGovernance(),
})

const govTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

const opOptions = computed(() => [
  { value: 'PTR', label: 'PTR' },
  { value: 'CNAME', label: 'CNAME' },
  { value: 'SOA', label: 'SOA' },
  { value: 'NS', label: 'NS' },
  { value: 'A', label: tr('A (FCrDNS 正向)', 'A (FCrDNS Forward)') },
  { value: 'AAAA', label: tr('AAAA (FCrDNS 正向)', 'AAAA (FCrDNS Forward)') },
  { value: 'ANY', label: 'ANY' },
])

const errorCodeOptions = computed(() => [
  { value: 'FORMERR', label: tr('1 FORMERR (格式错误)', '1 FORMERR (Format error)') },
  { value: 'SERVFAIL', label: tr('2 SERVFAIL (服务故障)', '2 SERVFAIL (Server failure)') },
  { value: 'NXDOMAIN', label: tr('3 NXDOMAIN (无记录)', '3 NXDOMAIN (Not found)') },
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
  { value: 'REFUSED', label: tr('REFUSED (5) 拒绝非本机反向区', 'REFUSED (5) Refuse external') },
  { value: 'NXDOMAIN', label: tr('NXDOMAIN (3) 不存在', 'NXDOMAIN (3) Not found') },
  { value: 'SERVFAIL', label: tr('SERVFAIL (2) 服务故障', 'SERVFAIL (2) Server fail') },
])

const sepOptions = computed(() => [
  { value: '/', label: tr('/ (RFC 2317 §4 示例)', '/ (RFC 2317 §4 example)') },
  { value: '-', label: tr('- (兼容性推荐)', '- (Conservative)') },
])

const fwdTypeOptions = computed(() => [
  { value: 'A', label: 'A (IPv4)' },
  { value: 'AAAA', label: 'AAAA (IPv6)' },
])

const extraStats = computed(() => [
  { label: 'UDP / TCP', value: `${stats.udpReqs} / ${stats.tcpReqs}`, tone: 'ok' },
  { label: tr('PTR / RFC2317 / 正向', 'PTR / RFC2317 / Fwd'), value: `${stats.ptrHits} / ${stats.delegations} / ${stats.forwardHits}` },
  { label: 'NXDOMAIN / NODATA', value: `${stats.nxdomain} / ${stats.nodata}` },
  { label: 'REFUSED / SERVFAIL', value: `${stats.refused} / ${stats.servfail}`, tone: (stats.servfail ?? 0) > 0 ? 'warn' : '' },
  { label: tr('TC / 畸形', 'TC / Malformed'), value: `${stats.truncated} / ${stats.badPackets}`, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
])

const filteredPTRs = computed(() => {
  const kw = ptrFilter.value.trim().toLowerCase()
  const z = selectedZone.value
  return ptrRecords.value.filter((r) => {
    if (z && r.zone !== z) return false
    if (!kw) return true
    return `${r.ip} ${r.reverseName} ${r.target} ${r.note}`.toLowerCase().includes(kw)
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
    defaultTTL: Number(config.defaultTTL) || 300,
    maxUDPPayload: Number(config.maxUDPPayload) || 512,
    forceTruncate: Boolean(config.forceTruncate),
    authoritative: Boolean(config.authoritative),
    recursionAvailable: Boolean(config.recursionAvailable),
    defaultRCode: config.defaultRCode || 'REFUSED',
    serveForwardFCrDNS: Boolean(config.serveForwardFCrDNS),
    zones: zones.value.map((z) => ({ ...z })),
    ptrRecords: ptrRecords.value.map((p) => ({ ...p })),
    delegations: delegations.value.map((d) => ({ ...d })),
    forwardRecords: forwardRecords.value.map((f) => ({ ...f })),
    governance: govPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.zones)) zones.value = p.zones
  if (Array.isArray(p.ptrRecords)) ptrRecords.value = p.ptrRecords
  if (Array.isArray(p.delegations)) delegations.value = p.delegations
  if (Array.isArray(p.forwardRecords)) forwardRecords.value = p.forwardRecords
  if (Array.isArray(p.queries)) queries.value = p.queries
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, zones: _z, ptrRecords: _p, delegations: _d, forwardRecords: _f, ...rest } = p.config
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
    ElMessage.success(tr('rDNS 配置已保存并生效', 'rDNS config saved and applied'))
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
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 rDNS 配置文件', 'Select rDNS Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('rdns-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

async function resetSeed() {
  try {
    await ElMessageBox.confirm(tr('确定重置为默认反向区域、PTR、RFC 2317 委派和正向表？', 'Reset to default seeded reverse zones, PTRs, RFC 2317 delegations, and forward map?'), tr('重置示例', 'Reset Seed'), {
      type: 'warning',
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    applyData(await invoke('reset_seed'), false)
    ElMessage.success(tr('已重置示例数据', 'Seed data restored'))
  } catch (e) { if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e)) }
}

// Zone dialog
const zoneDialog = ref(false)
const zoneForm = reactive({ origin: '', cidr: '192.168.10.0/24', mname: 'ns1.example.local.', rname: 'admin.example.local.', nsText: 'ns1.example.local.', serial: 2027010101, defaultTTL: 300, negativeRCode: '' })
function openAddZone() {
  Object.assign(zoneForm, { origin: '', cidr: '', mname: 'ns1.example.local.', rname: 'admin.example.local.', nsText: 'ns1.example.local.', serial: 2027010101, defaultTTL: 300, negativeRCode: '' })
  zoneDialog.value = true
}
function openEditZone(z) {
  Object.assign(zoneForm, { ...z, nsText: Array.isArray(z.ns) ? z.ns.join('\n') : '' })
  zoneDialog.value = true
}
async function saveZone() {
  try {
    const ns = zoneForm.nsText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
    applyData(await invoke('upsert_zone', { ...zoneForm, ns, serial: Number(zoneForm.serial) || 2027010101, defaultTTL: Number(zoneForm.defaultTTL) || 300 }), false)
    zoneDialog.value = false
    ElMessage.success(tr('反向区域已保存', 'Reverse zone saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteZone(origin) {
  try {
    await ElMessageBox.confirm(tr(`确认删除区域 ${origin} 及其关联 PTR？`, `Delete zone ${origin} and its PTR records?`), tr('删除区域', 'Delete Zone'), {
      type: 'warning',
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    applyData(await invoke('delete_zone', { origin }), false)
    if (selectedZone.value === origin) selectedZone.value = ''
    ElMessage.success(tr('已删除区域', 'Zone deleted'))
  } catch (e) { if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e)) }
}

// PTR dialog
const ptrDialog = ref(false)
const ptrForm = reactive({ id: '', zone: '', ip: '', reverseName: '', target: '', ttl: 300, enabled: true, note: '' })
function openAddPTR() {
  Object.assign(ptrForm, { id: '', zone: selectedZone.value || '', ip: '192.168.1.30', reverseName: '', target: 'app.example.local.', ttl: 300, enabled: true, note: '' })
  ptrDialog.value = true
}
function openEditPTR(r) { Object.assign(ptrForm, { ...r }); ptrDialog.value = true }
async function savePTR() {
  try {
    applyData(await invoke('upsert_ptr', { ...ptrForm, ttl: Number(ptrForm.ttl) || 300 }), false)
    ptrDialog.value = false
    ElMessage.success(tr('PTR 记录已保存', 'PTR record saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deletePTR(id) {
  try { applyData(await invoke('delete_ptr', { id }), false); ElMessage.success(tr('PTR 已删除', 'PTR deleted')) } catch (e) { ElMessage.error(formatError(e)) }
}

// RFC 2317 Delegation dialog
const delDialog = ref(false)
const delForm = reactive({ id: '', cidr: '192.0.2.192/26', separator: '/', targetNSText: 'ns1.sub2.example.local.', ttl: 300, followCNAME: true, enabled: true, note: '' })
function openAddDel() {
  Object.assign(delForm, { id: '', cidr: '192.0.2.192/26', separator: '/', targetNSText: 'ns1.sub2.example.local.', ttl: 300, followCNAME: true, enabled: true, note: '' })
  delDialog.value = true
}
function openEditDel(d) {
  Object.assign(delForm, { ...d, targetNSText: Array.isArray(d.targetNS) ? d.targetNS.join('\n') : '' })
  delDialog.value = true
}
async function saveDel() {
  try {
    const targetNS = delForm.targetNSText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
    applyData(await invoke('upsert_delegation', { ...delForm, targetNS, ttl: Number(delForm.ttl) || 300 }), false)
    delDialog.value = false
    ElMessage.success(tr('RFC 2317 委派已保存', 'RFC 2317 delegation saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteDel(id) {
  try { applyData(await invoke('delete_delegation', { id }), false); ElMessage.success(tr('委派已删除', 'Delegation deleted')) } catch (e) { ElMessage.error(formatError(e)) }
}

// Forward map dialog (FCrDNS)
const fwdDialog = ref(false)
const fwdForm = reactive({ id: '', hostname: '', type: 'A', ip: '', ttl: 300, enabled: true, note: '' })
function openAddFwd() {
  Object.assign(fwdForm, { id: '', hostname: 'app.example.local.', type: 'A', ip: '192.168.1.30', ttl: 300, enabled: true, note: '' })
  fwdDialog.value = true
}
function openEditFwd(f) { Object.assign(fwdForm, { ...f }); fwdDialog.value = true }
async function saveFwd() {
  try {
    applyData(await invoke('upsert_forward', { ...fwdForm, ttl: Number(fwdForm.ttl) || 300 }), false)
    fwdDialog.value = false
    ElMessage.success(tr('正向记录已保存', 'Forward record saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteFwd(id) {
  try { applyData(await invoke('delete_forward', { id }), false); ElMessage.success(tr('正向记录已删除', 'Forward record deleted')) } catch (e) { ElMessage.error(formatError(e)) }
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
  unsubs.push(onEvent('rdns:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('反向 PTR 与区域', 'PTR Table & Zones')" name="ptrs">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr(`反向区域（${zones.length}）`, `Reverse Zones (${zones.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openAddZone">{{ tr('新增区域', 'Add Zone') }}</el-button>
            <el-button size="small" @click="resetSeed">{{ tr('重置示例', 'Reset Seed') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="zones" border stripe size="small" max-height="155" :empty-text="tr('暂无反向区域', 'No reverse zones')">
          <el-table-column prop="origin" :label="tr('反向区域 Origin', 'Zone Origin')" min-width="210" class-name="mono" />
          <el-table-column prop="cidr" label="CIDR" width="138" class-name="mono" />
          <el-table-column :label="tr('类型', 'Kind')" width="96" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.isClassless" size="small" type="warning">RFC 2317</el-tag>
              <el-tag v-else size="small" type="info">{{ tr('标准', 'Standard') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="defaultTTL" label="TTL(s)" width="74" align="right" class-name="mono" />
          <el-table-column :label="tr('异常覆盖', 'Override')" width="102" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.negativeRCode" size="small" type="warning">{{ row.negativeRCode }}</el-tag>
              <span v-else class="muted">{{ tr('正常', 'Normal') }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="166" align="center">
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
          <span>{{ tr(`反向 PTR 记录（${filteredPTRs.length}/${ptrRecords.length}）`, `Reverse PTR Records (${filteredPTRs.length}/${ptrRecords.length})`) }}</span>
          <div class="toolbar-group">
            <el-select v-model="selectedZone" clearable :placeholder="tr('全部区域', 'All zones')" size="small" style="width: 195px">
              <el-option v-for="z in zones" :key="z.origin" :value="z.origin" :label="z.origin" />
            </el-select>
            <el-input v-model="ptrFilter" clearable size="small" :placeholder="tr('搜索 IP / 反向名 / 主机名', 'Search IP / reverse / target')" style="width: 195px" />
            <el-button size="small" type="primary" :icon="Plus" @click="openAddPTR">{{ tr('新增 PTR', 'Add PTR') }}</el-button>
          </div>
        </div>
        <el-table :data="filteredPTRs" border stripe size="small" max-height="250" :empty-text="tr('暂无 PTR 记录', 'No PTR records')">
          <el-table-column prop="ip" label="IP" width="136" class-name="mono" />
          <el-table-column :label="tr('反向域名 (in-addr / ip6.arpa)', 'Reverse Name')" min-width="230" class-name="mono">
            <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.reverseName }}</div></template>
          </el-table-column>
          <el-table-column prop="target" :label="tr('目标主机名 (PTR)', 'PTR Hostname')" min-width="175" class-name="mono" />
          <el-table-column prop="ttl" label="TTL" width="66" align="right" class-name="mono" />
          <el-table-column prop="note" :label="tr('备注', 'Note')" min-width="108" />
          <el-table-column :label="tr('启用', 'On')" width="56" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('是', 'Y') : tr('否', 'N') }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="118" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditPTR(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deletePTR(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('RFC 2317 委派 & 正向表', 'RFC 2317 & FCrDNS Map')" name="rfc2317">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr(`RFC 2317 无类 CIDR CNAME 委派（${delegations.length}）`, `RFC 2317 Classless Delegations (${delegations.length})`) }}</span>
          <el-button size="small" type="primary" :icon="Plus" @click="openAddDel">{{ tr('新增委派', 'Add Delegation') }}</el-button>
        </div>
        <el-table :data="delegations" border stripe size="small" max-height="170" :empty-text="tr('暂无无类委派条目', 'No classless delegations')">
          <el-table-column prop="cidr" label="CIDR (/25~/31)" width="132" class-name="mono" />
          <el-table-column prop="parentOrigin" :label="tr('父区', 'Parent Zone')" min-width="165" class-name="mono" />
          <el-table-column prop="childOrigin" :label="tr('子区', 'Child Zone')" min-width="200" class-name="mono" />
          <el-table-column :label="tr('模式', 'Mode')" width="128" align="center">
            <template #default="{ row }">
              <el-tag :type="row.followCNAME ? 'success' : 'warning'" size="small">{{ row.followCNAME ? tr('共驻(CNAME+PTR)', 'Co-located') : tr('转介(CNAME+NS)', 'Referral') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="note" :label="tr('备注', 'Note')" min-width="110" />
          <el-table-column :label="tr('操作', 'Actions')" width="118" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditDel(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteDel(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`嵌入式正向表（用于本地 FCrDNS 校验，${forwardRecords.length}）`, `Embedded Forward Map for FCrDNS (${forwardRecords.length})`) }}</span>
          <el-button size="small" type="primary" :icon="Plus" @click="openAddFwd">{{ tr('新增正向记录', 'Add A/AAAA') }}</el-button>
        </div>
        <el-table :data="forwardRecords" border stripe size="small" max-height="230" :empty-text="tr('暂无正向映射', 'No forward records')">
          <el-table-column prop="hostname" :label="tr('主机名', 'Hostname')" min-width="200" class-name="mono" />
          <el-table-column prop="type" :label="tr('类型', 'Type')" width="78" align="center" class-name="mono" />
          <el-table-column prop="ip" label="IP" min-width="160" class-name="mono" />
          <el-table-column prop="ttl" label="TTL" width="66" align="right" class-name="mono" />
          <el-table-column prop="note" :label="tr('备注', 'Note')" min-width="130" />
          <el-table-column :label="tr('启用', 'On')" width="56" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('是', 'Y') : tr('否', 'N') }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="118" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditFwd(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteFwd(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('查询日志与统计', 'Query Log & Stats')" name="queries">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card">
          <div class="stat-label">UDP / TCP</div>
          <div class="stat-val ok mono">{{ stats.udpReqs }} / {{ stats.tcpReqs }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('PTR 命中 / RFC 2317 / 正向', 'PTR / RFC2317 / Fwd') }}</div>
          <div class="stat-val ok mono">{{ stats.ptrHits }} / {{ stats.delegations }} / {{ stats.forwardHits }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">NXDOMAIN / NODATA</div>
          <div class="stat-val warn mono">{{ stats.nxdomain }} / {{ stats.nodata }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">REFUSED / SERVFAIL / {{ tr('畸形', 'Bad') }}</div>
          <div class="stat-val mono" :class="(stats.badPackets ?? 0) > 0 ? 'err' : ''">{{ stats.refused }} / {{ stats.servfail }} / {{ stats.badPackets }}</div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`最近 rDNS 查询（${queries.length}）`, `Recent rDNS Queries (${queries.length})`) }}</span>
          <el-button size="small" :icon="Delete" @click="clearQueries">{{ tr('清空记录', 'Clear Log') }}</el-button>
        </div>
        <el-table :data="queries" border stripe size="small" max-height="320" :empty-text="tr('暂无查询记录', 'No queries yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="peer" :label="tr('来源', 'Peer')" min-width="135" class-name="mono" />
          <el-table-column prop="transport" :label="tr('传输', 'Proto')" width="68" align="center" class-name="mono" />
          <el-table-column prop="parsedIP" :label="tr('解析 IP', 'Parsed IP')" width="132" class-name="mono" />
          <el-table-column prop="qname" :label="tr('查询名', 'QNAME')" min-width="180" class-name="mono" />
          <el-table-column prop="qtype" :label="tr('类型', 'Type')" width="70" align="center" class-name="mono" />
          <el-table-column label="RCODE" width="98" align="center">
            <template #default="{ row }"><el-tag :type="rcodeTagType(row.rcode)" size="small">{{ row.rcode }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('标记', 'Flags')" width="88" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.delegated" size="small" type="warning">2317</el-tag>
              <el-tag v-else-if="row.forward" size="small" type="info">FWD</el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="tr('耗时(ms)', 'Lat(ms)')" width="82" align="right" class-name="mono">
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
        :identity-label="tr('查询类型 / 目标 IP', 'QTYPE / Target IP')"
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
        :target-placeholder="tr('IP / 域名 / 对端或空=全部', 'IP / QNAME / peer or blank')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (rdns-server.json)', 'Defaults to protocolSim/rdns-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与 rDNS 参数（RFC 1035 §3.5 / 2317 / 3596）', 'Listen & rDNS Settings (RFC 1035 §3.5 / 2317 / 3596)') }}</div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 126px">
              <el-option value="both" label="UDP + TCP" />
              <el-option value="udp" label="UDP" />
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('默认 TTL (秒)', 'Default TTL (s)')"><el-input-number v-model="config.defaultTTL" :min="1" :max="604800" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('UDP 载荷上限(B)', 'Max UDP Size (B)')"><el-input-number v-model="config.maxUDPPayload" :min="512" :max="4096" :step="64" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('域外默认 RCODE', 'External RCODE')">
            <el-select v-model="config.defaultRCode" style="width: 235px">
              <el-option v-for="o in defaultRCodeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('权威应答 (AA)', 'Authoritative (AA)')"><el-switch v-model="config.authoritative" /></el-form-item>
          <el-form-item :label="tr('可递归标志 (RA)', 'Recursion Avail (RA)')"><el-switch v-model="config.recursionAvailable" /></el-form-item>
          <el-form-item :label="tr('强制 TC 截断', 'Force TC Trunc.')"><el-switch v-model="config.forceTruncate" /></el-form-item>
          <el-form-item :label="tr('内置正向 A/AAAA', 'Serve Forward Map')"><el-switch v-model="config.serveForwardFCrDNS" :active-text="tr('FCrDNS 开箱即用', 'FCrDNS local')" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('复用 protocols/dns 线格式编解码与严格 TCP 2B 大端分帧（io.ReadFull）。开启「内置正向 A/AAAA」后，客户端可直接在本地对 PTR 结果完成 FCrDNS 一致性校验。', 'Reuses protocols/dns wire codec with strict 2B BE TCP framing (io.ReadFull). Enabling Serve Forward Map allows out-of-the-box local FCrDNS verification.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="zoneDialog" :title="tr('新增 / 编辑反向区域', 'Add / Edit Reverse Zone')" width="520px">
    <el-form label-width="136px">
      <el-form-item label="CIDR"><el-input v-model="zoneForm.cidr" class="mono" placeholder="192.168.10.0/24 / 2001:db8::/32" /></el-form-item>
      <el-form-item :label="tr('Origin (可选)', 'Origin (optional)')"><el-input v-model="zoneForm.origin" class="mono" :placeholder="tr('留空自动根据 CIDR 生成', 'Auto-computed from CIDR if blank')" /></el-form-item>
      <el-form-item label="SOA MNAME"><el-input v-model="zoneForm.mname" class="mono" /></el-form-item>
      <el-form-item label="SOA RNAME"><el-input v-model="zoneForm.rname" class="mono" /></el-form-item>
      <el-form-item :label="tr('NS 列表 (每行一个)', 'NS List (per line)')"><el-input v-model="zoneForm.nsText" type="textarea" :rows="2" class="mono" /></el-form-item>
      <el-form-item label="Serial / TTL">
        <el-input-number v-model="zoneForm.serial" :min="1" style="width: 170px; margin-right: 8px" />
        <el-input-number v-model="zoneForm.defaultTTL" :min="1" style="width: 110px" />
      </el-form-item>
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

  <el-dialog v-model="ptrDialog" :title="tr('新增 / 编辑 PTR 记录', 'Add / Edit PTR Record')" width="560px">
    <el-form label-width="132px">
      <el-form-item :label="tr('IP 地址', 'IP Address')"><el-input v-model="ptrForm.ip" class="mono" placeholder="192.168.1.30 / 2001:db8::30" /></el-form-item>
      <el-form-item :label="tr('反向域名 (可选)', 'Reverse Name (opt.)')"><el-input v-model="ptrForm.reverseName" class="mono" :placeholder="tr('留空自动转换 (自动适配 RFC 2317 子区)', 'Auto-generated if blank')" /></el-form-item>
      <el-form-item :label="tr('目标主机名', 'Target Hostname')"><el-input v-model="ptrForm.target" class="mono" placeholder="app.example.local." /></el-form-item>
      <el-form-item label="TTL (s)"><el-input-number v-model="ptrForm.ttl" :min="0" style="width: 130px" /></el-form-item>
      <el-form-item :label="tr('备注', 'Note')"><el-input v-model="ptrForm.note" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="ptrForm.enabled" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="ptrDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="savePTR">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="delDialog" :title="tr('新增 / 编辑 RFC 2317 无类委派', 'Add / Edit RFC 2317 Delegation')" width="540px">
    <el-form label-width="142px">
      <el-form-item :label="tr('IPv4 CIDR (/25~/31)', 'IPv4 CIDR (/25../31)')"><el-input v-model="delForm.cidr" class="mono" placeholder="192.0.2.192/26" /></el-form-item>
      <el-form-item :label="tr('子区标签分隔符', 'Label Separator')">
        <el-select v-model="delForm.separator" style="width: 240px">
          <el-option v-for="o in sepOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('子区 NS (每行一个)', 'Target NS (per line)')"><el-input v-model="delForm.targetNSText" type="textarea" :rows="2" class="mono" /></el-form-item>
      <el-form-item :label="tr('跟随 CNAME (§5.1)', 'Follow CNAME (§5.1)')"><el-switch v-model="delForm.followCNAME" :active-text="tr('返回 CNAME+PTR', 'CNAME+PTR')" :inactive-text="tr('仅 CNAME+NS', 'CNAME+NS')" /></el-form-item>
      <el-form-item label="TTL (s)"><el-input-number v-model="delForm.ttl" :min="1" style="width: 130px" /></el-form-item>
      <el-form-item :label="tr('备注', 'Note')"><el-input v-model="delForm.note" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="delForm.enabled" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="delDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveDel">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="fwdDialog" :title="tr('新增 / 编辑正向 A/AAAA 记录', 'Add / Edit Forward A/AAAA Record')" width="500px">
    <el-form label-width="124px">
      <el-form-item :label="tr('主机名', 'Hostname')"><el-input v-model="fwdForm.hostname" class="mono" placeholder="app.example.local." /></el-form-item>
      <el-form-item :label="tr('记录类型', 'Type')">
        <el-select v-model="fwdForm.type" style="width: 160px">
          <el-option v-for="o in fwdTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item label="IP"><el-input v-model="fwdForm.ip" class="mono" placeholder="192.168.1.30" /></el-form-item>
      <el-form-item label="TTL (s)"><el-input-number v-model="fwdForm.ttl" :min="0" style="width: 120px" /></el-form-item>
      <el-form-item :label="tr('备注', 'Note')"><el-input v-model="fwdForm.note" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="fwdForm.enabled" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="fwdDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveFwd">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
