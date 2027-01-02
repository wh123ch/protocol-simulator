<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit, Promotion, CircleClose } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('services')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const services = ref([])
const customRecords = ref([])
const records = ref([])
const queries = ref([])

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
  quReqs: 0,
  qmReqs: 0,
  legacyReqs: 0,
  enumHits: 0,
  announces: 0,
  goodbyes: 0,
  ignored: 0,
  badPackets: 0,
  kaSuppressed: 0,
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
  host: '127.0.0.1',
  port: 5353,
  transport: 'udp',
  multicastEnabled: false,
  multicastAddr: '224.0.0.251',
  multicastInterface: '',
  announceTarget: '',
  announceOnStart: true,
  goodbyeOnStop: true,
  announceIntervalSec: 0,
  knownAnswerSuppress: true,
  cacheFlushUnique: true,
  defaultHostTTL: 120,
  defaultSharedTTL: 4500,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: 'ENUM', label: tr('ENUM (_services._dns-sd._udp.local.)', 'ENUM (_services._dns-sd._udp.local.)') },
  { value: 'PTR', label: 'PTR' },
  { value: 'SRV', label: 'SRV' },
  { value: 'TXT', label: 'TXT' },
  { value: 'A', label: 'A (IPv4)' },
  { value: 'AAAA', label: 'AAAA (IPv6)' },
  { value: 'ANY', label: 'ANY' },
])

const errorCodeOptions = computed(() => [
  { value: 'FORMERR', label: tr('1 FORMERR (格式错误)', '1 FORMERR (Format error)') },
  { value: 'SERVFAIL', label: tr('2 SERVFAIL (服务故障)', '2 SERVFAIL (Server failure)') },
  { value: 'NXDOMAIN', label: tr('3 NXDOMAIN (域名不存在)', '3 NXDOMAIN (Not found)') },
  { value: 'NOTIMP', label: tr('4 NOTIMP (未实现)', '4 NOTIMP (Not implemented)') },
  { value: 'REFUSED', label: tr('5 REFUSED (拒绝请求)', '5 REFUSED (Refused)') },
])

const customTypeOptions = computed(() => [
  { value: 'A', label: 'A (IPv4)' },
  { value: 'AAAA', label: 'AAAA (IPv6)' },
  { value: 'PTR', label: 'PTR' },
  { value: 'TXT', label: 'TXT' },
])

const extraStats = computed(() => [
  { label: 'QU / QM / Legacy', value: `${stats.quReqs} / ${stats.qmReqs} / ${stats.legacyReqs}`, tone: 'ok' },
  { label: tr('元枚举 (ENUM)', 'Meta ENUM'), value: `${stats.enumHits}` },
  { label: tr('通告 / Goodbye', 'Announce / Goodbye'), value: `${stats.announces} / ${stats.goodbyes}` },
  { label: tr('KA 抑制 / 畸形', 'KA Supp / Bad'), value: `${stats.kaSuppressed} / ${stats.badPackets}`, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
])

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
    port: Number(config.port) || 5353,
    multicastEnabled: Boolean(config.multicastEnabled),
    multicastAddr: config.multicastAddr || '224.0.0.251',
    multicastInterface: config.multicastInterface.trim(),
    announceTarget: config.announceTarget.trim(),
    announceOnStart: Boolean(config.announceOnStart),
    goodbyeOnStop: Boolean(config.goodbyeOnStop),
    announceIntervalSec: Number(config.announceIntervalSec) || 0,
    knownAnswerSuppress: Boolean(config.knownAnswerSuppress),
    cacheFlushUnique: Boolean(config.cacheFlushUnique),
    defaultHostTTL: Number(config.defaultHostTTL) || 120,
    defaultSharedTTL: Number(config.defaultSharedTTL) || 4500,
    services: services.value.map((s) => ({ ...s, txt: Array.isArray(s.txt) ? [...s.txt] : [] })),
    customRecords: customRecords.value.map((r) => ({ ...r })),
    governance: govPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.services)) services.value = p.services
  if (Array.isArray(p.customRecords)) customRecords.value = p.customRecords
  if (Array.isArray(p.records)) records.value = p.records
  if (Array.isArray(p.queries)) queries.value = p.queries
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, services: _s, customRecords: _c, ...rest } = p.config
    Object.assign(config, rest, { transport: 'udp' })
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success(tr('mDNS 配置已保存并生效', 'mDNS config saved and applied'))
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
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 mDNS 配置文件', 'Select mDNS Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('mdns-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

async function sendAnnounce(serviceId = '') {
  try {
    const r = await invoke('announce', { serviceId })
    applyData(r, false)
    ElMessage.success(tr(`已触发主动通告（发送 ${r.sent ?? 0} 包）`, `Announce sent (${r.sent ?? 0} pkt)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendGoodbye(serviceId = '') {
  try {
    const r = await invoke('goodbye', { serviceId })
    applyData(r, false)
    ElMessage.success(tr(`已发送 Goodbye (TTL=0)（发送 ${r.sent ?? 0} 包）`, `Goodbye (TTL=0) sent (${r.sent ?? 0} pkt)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetSeed() {
  try {
    await ElMessageBox.confirm(tr('确定重置为默认预置的 3 个 .local. 服务？', 'Reset to the 3 default pre-seeded .local. services?'), tr('重置示例', 'Reset Seed'), {
      type: 'warning',
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    applyData(await invoke('reset_seed'), false)
    ElMessage.success(tr('已重置示例服务', 'Seed services restored'))
  } catch (e) { if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e)) }
}

// Service dialog
const svcDialog = ref(false)
const svcForm = reactive({
  id: '',
  enabled: true,
  instanceName: '',
  serviceType: '_http._tcp',
  domain: 'local.',
  hostname: '',
  port: 8080,
  priority: 0,
  weight: 0,
  ipv4: '192.168.1.110',
  ipv6: '',
  txtText: 'path=/\nver=1.0',
  ptrTTL: 4500,
  srvTTL: 120,
  txtTTL: 4500,
  hostTTL: 120,
  note: '',
})
function openAddSvc() {
  Object.assign(svcForm, {
    id: '', enabled: true, instanceName: 'device', serviceType: '_http._tcp', domain: 'local.',
    hostname: 'device.local.', port: 8080, priority: 0, weight: 0, ipv4: '192.168.1.110', ipv6: '',
    txtText: 'path=/\nver=1.0', ptrTTL: config.defaultSharedTTL, srvTTL: config.defaultHostTTL,
    txtTTL: config.defaultSharedTTL, hostTTL: config.defaultHostTTL, note: '',
  })
  svcDialog.value = true
}
function openEditSvc(s) {
  Object.assign(svcForm, { ...s, txtText: Array.isArray(s.txt) ? s.txt.join('\n') : '' })
  svcDialog.value = true
}
async function saveSvc() {
  try {
    const txt = svcForm.txtText.split(/[\r\n]+/).map((x) => x.trim()).filter(Boolean)
    applyData(await invoke('upsert_service', {
      ...svcForm,
      port: Number(svcForm.port) || 8080,
      priority: Number(svcForm.priority) || 0,
      weight: Number(svcForm.weight) || 0,
      ptrTTL: Number(svcForm.ptrTTL) || 4500,
      srvTTL: Number(svcForm.srvTTL) || 120,
      txtTTL: Number(svcForm.txtTTL) || 4500,
      hostTTL: Number(svcForm.hostTTL) || 120,
      txt,
    }), false)
    svcDialog.value = false
    ElMessage.success(tr('服务记录已保存', 'Service saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteSvc(id) {
  try {
    applyData(await invoke('delete_service', { id }), false)
    ElMessage.success(tr('服务已删除（运行中已发送 Goodbye）', 'Service deleted (Goodbye sent if running)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

// Custom record dialog
const recDialog = ref(false)
const recForm = reactive({ id: '', enabled: true, name: 'gateway.local.', type: 'A', value: '192.168.1.1', ttl: 120, cacheFlush: true, note: '' })
function openAddRec() {
  Object.assign(recForm, { id: '', enabled: true, name: 'gateway.local.', type: 'A', value: '192.168.1.1', ttl: config.defaultHostTTL, cacheFlush: true, note: '' })
  recDialog.value = true
}
function openEditRec(r) { Object.assign(recForm, { ...r }); recDialog.value = true }
async function saveRec() {
  try {
    applyData(await invoke('upsert_custom', { ...recForm, ttl: Number(recForm.ttl) || 120 }), false)
    recDialog.value = false
    ElMessage.success(tr('自定义记录已保存', 'Custom record saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteRec(id) {
  try { applyData(await invoke('delete_custom', { id }), false); ElMessage.success(tr('已删除记录', 'Record deleted')) } catch (e) { ElMessage.error(formatError(e)) }
}

function fmtSvcFQDN(s) { return `${s.instanceName}.${s.serviceType}.${(s.domain || 'local.').replace(/\.$/, '')}.` }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('mdns:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('服务与记录', 'Services & Records')" name="services">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr(`DNS-SD 服务实例（${services.length}）`, `DNS-SD Service Instances (${services.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="success" :icon="Promotion" :disabled="!running" @click="sendAnnounce('')">{{ tr('广播通告', 'Announce All') }}</el-button>
            <el-button size="small" type="warning" :icon="CircleClose" :disabled="!running" @click="sendGoodbye('')">{{ tr('发送 Goodbye (TTL=0)', 'Goodbye All (TTL=0)') }}</el-button>
            <el-button size="small" type="primary" :icon="Plus" @click="openAddSvc">{{ tr('新增服务', 'Add Service') }}</el-button>
            <el-button size="small" @click="resetSeed">{{ tr('重置示例', 'Reset Seed') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="services" border stripe size="small" max-height="190" :empty-text="tr('暂无服务实例', 'No services configured')">
          <el-table-column :label="tr('实例全名 (FQDN)', 'Instance FQDN')" min-width="220" class-name="mono">
            <template #default="{ row }">{{ fmtSvcFQDN(row) }}</template>
          </el-table-column>
          <el-table-column :label="tr('主机:端口', 'Host:Port')" min-width="160" class-name="mono">
            <template #default="{ row }">{{ row.hostname }}:{{ row.port }}</template>
          </el-table-column>
          <el-table-column :label="tr('IPv4 / IPv6', 'IPv4 / IPv6')" min-width="165" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">{{ [row.ipv4, row.ipv6].filter(Boolean).join(' / ') || '—' }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('TXT 属性', 'TXT')" min-width="175" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">{{ (row.txt || []).join('; ') || '—' }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('启用', 'On')" width="56" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('是', 'Y') : tr('否', 'N') }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="225" align="center">
            <template #default="{ row }">
              <el-button link type="success" size="small" :disabled="!running" @click="sendAnnounce(row.id)">{{ tr('通告', 'Ann') }}</el-button>
              <el-button link type="warning" size="small" :disabled="!running" @click="sendGoodbye(row.id)">{{ tr('告别', 'Bye') }}</el-button>
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditSvc(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteSvc(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr(`自定义 .local. 记录（${customRecords.length}）`, `Custom .local. Records (${customRecords.length})`) }}</span>
          <el-button size="small" type="primary" :icon="Plus" @click="openAddRec">{{ tr('新增记录', 'Add Record') }}</el-button>
        </div>
        <el-table :data="customRecords" border stripe size="small" max-height="120" :empty-text="tr('暂无自定义记录', 'No custom records')">
          <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="190" class-name="mono" />
          <el-table-column prop="type" :label="tr('类型', 'Type')" width="72" align="center" class-name="mono" />
          <el-table-column prop="value" :label="tr('值', 'Value')" min-width="170" class-name="mono" />
          <el-table-column prop="ttl" label="TTL" width="66" align="right" class-name="mono" />
          <el-table-column :label="tr('刷缓存', 'CF')" width="72" align="center">
            <template #default="{ row }"><el-tag :type="row.cacheFlush ? 'warning' : 'info'" size="small">{{ row.cacheFlush ? 'CF=1' : 'CF=0' }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="118" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditRec(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteRec(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`当前发布资源记录快照（含 _services._dns-sd._udp.local.，${records.length}）`, `Published Resource Records (${records.length})`) }}</span>
        </div>
        <el-table :data="records" border stripe size="small" max-height="185" :empty-text="tr('暂无发布记录', 'No records published')">
          <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="210" class-name="mono" />
          <el-table-column prop="type" :label="tr('类型', 'Type')" width="68" align="center" class-name="mono" />
          <el-table-column prop="ttl" label="TTL" width="68" align="right" class-name="mono" />
          <el-table-column label="Cache-Flush" width="96" align="center">
            <template #default="{ row }"><el-tag :type="row.cacheFlush ? 'warning' : 'info'" size="small">{{ row.cacheFlush ? '0x8000' : tr('共享', 'Shared') }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('值 (RDATA)', 'Value (RDATA)')" min-width="220" class-name="mono">
            <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
          </el-table-column>
          <el-table-column prop="source" :label="tr('来源', 'Source')" min-width="120" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('查询日志与统计', 'Query Log & Stats')" name="queries">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">QU / QM / Legacy</div><div class="stat-val ok mono">{{ stats.quReqs }} / {{ stats.qmReqs }} / {{ stats.legacyReqs }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('元枚举 (ENUM)', 'Meta ENUM') }}</div><div class="stat-val mono">{{ stats.enumHits }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('主动通告 / Goodbye', 'Announce / Goodbye') }}</div><div class="stat-val ok mono">{{ stats.announces }} / {{ stats.goodbyes }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('KA 抑制 / 畸形', 'KA Supp / Bad') }}</div><div class="stat-val mono" :class="(stats.badPackets ?? 0) > 0 ? 'err' : ''">{{ stats.kaSuppressed }} / {{ stats.badPackets }}</div></div>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`最近 mDNS 查询（${queries.length}）`, `Recent mDNS Queries (${queries.length})`) }}</span>
          <el-button size="small" :icon="Delete" @click="clearQueries">{{ tr('清空记录', 'Clear Log') }}</el-button>
        </div>
        <el-table :data="queries" border stripe size="small" max-height="330" :empty-text="tr('暂无查询记录', 'No queries yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="peer" :label="tr('来源', 'Peer')" min-width="135" class-name="mono" />
          <el-table-column prop="qname" :label="tr('查询名', 'QNAME')" min-width="210" class-name="mono" />
          <el-table-column prop="qtype" :label="tr('类型', 'Type')" width="68" align="center" class-name="mono" />
          <el-table-column label="QU" width="58" align="center">
            <template #default="{ row }"><el-tag :type="row.qu ? 'warning' : 'info'" size="small">{{ row.qu ? 'QU' : 'QM' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="replyMode" :label="tr('应答模式', 'Reply Mode')" width="112" align="center" class-name="mono" />
          <el-table-column :label="tr('AN/AR', 'AN/AR')" width="70" align="center" class-name="mono">
            <template #default="{ row }">{{ row.answers }}/{{ row.additional }}</template>
          </el-table-column>
          <el-table-column :label="tr('耗时(ms)', 'Lat(ms)')" width="82" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.latencyMs || 0).toFixed(2) }}</template>
          </el-table-column>
          <el-table-column prop="note" :label="tr('备注', 'Note')" min-width="120" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('最近查询类型 / 域名', 'Last Query Type / Name')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('域名 / 对端或空=全部', 'QNAME / peer or blank')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (mdns-server.json)', 'Defaults to protocolSim/mdns-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与 mDNS 参数（RFC 6762 / 6763）', 'Listen & mDNS Settings (RFC 6762 / 6763)') }}</div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 100px">
              <el-option value="udp" label="UDP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 108px" /></el-form-item>
          <el-form-item :label="tr('启用组播 (LAN)', 'Enable Multicast')"><el-switch v-model="config.multicastEnabled" :disabled="running" :active-text="tr('224.0.0.251', '224.0.0.251')" :inactive-text="tr('单播回环', 'Loopback')" /></el-form-item>
          <el-form-item :label="tr('组播地址', 'Multicast Addr')"><el-input v-model="config.multicastAddr" :disabled="running || !config.multicastEnabled" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('组播网卡 (可选)', 'Multicast Iface')"><el-input v-model="config.multicastInterface" :disabled="running || !config.multicastEnabled" style="width: 140px" class="mono" :placeholder="tr('留空自动选择', 'Auto')" /></el-form-item>
          <el-form-item :label="tr('单播通告目标', 'Announce Target')"><el-input v-model="config.announceTarget" style="width: 185px" class="mono" :placeholder="tr('可选 ip:port 逗号分隔', 'Optional ip:port list')" /></el-form-item>
          <el-form-item :label="tr('主机记录 TTL(s)', 'Host TTL (s)')"><el-input-number v-model="config.defaultHostTTL" :min="1" :max="604800" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('共享记录 TTL(s)', 'Shared TTL (s)')"><el-input-number v-model="config.defaultSharedTTL" :min="1" :max="604800" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('周期通告(s, 0=关)', 'Periodic Ann (s)')"><el-input-number v-model="config.announceIntervalSec" :min="0" :max="3600" :disabled="running" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('启动时 Announce', 'Announce on Start')"><el-switch v-model="config.announceOnStart" /></el-form-item>
          <el-form-item :label="tr('停止时 Goodbye', 'Goodbye on Stop')"><el-switch v-model="config.goodbyeOnStop" /></el-form-item>
          <el-form-item :label="tr('Cache-Flush (0x8000)', 'Cache-Flush (0x8000)')"><el-switch v-model="config.cacheFlushUnique" /></el-form-item>
          <el-form-item :label="tr('Known-Answer 抑制', 'Known-Answer Supp.')"><el-switch v-model="config.knownAnswerSuppress" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('默认关闭组播（multicastEnabled=false），以便在 Windows/CI 的 127.0.0.1 回环环境稳定收发并测试 Announce/Goodbye；开启组播后将加入 IPv4 链路本地组播 224.0.0.251:5353，与真实局域网 mDNS 设备互通（复用 protocols/dns 线格式编解码）。', 'Multicast defaults to OFF (multicastEnabled=false) for reliable 127.0.0.1 loopback testing on Windows/CI. Enable it to join 224.0.0.251:5353 on a real LAN (reuses protocols/dns wire codec with zero edits).') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="svcDialog" :title="tr('新增 / 编辑 DNS-SD 服务', 'Add / Edit DNS-SD Service')" width="560px">
    <el-form label-width="136px">
      <el-form-item :label="tr('实例名', 'Instance Name')"><el-input v-model="svcForm.instanceName" class="mono" placeholder="protosim" /></el-form-item>
      <el-form-item :label="tr('服务类型', 'Service Type')"><el-input v-model="svcForm.serviceType" class="mono" placeholder="_http._tcp" /></el-form-item>
      <el-form-item :label="tr('域 / 主机名', 'Domain / Host')">
        <el-input v-model="svcForm.domain" class="mono" style="width: 110px; margin-right: 8px" placeholder="local." />
        <el-input v-model="svcForm.hostname" class="mono" style="width: 240px" placeholder="protosim.local." />
      </el-form-item>
      <el-form-item :label="tr('端口 / 权重 / 优先级', 'Port / Prio / Weight')">
        <el-input-number v-model="svcForm.port" :min="1" :max="65535" style="width: 110px; margin-right: 8px" />
        <el-input-number v-model="svcForm.priority" :min="0" :max="65535" style="width: 96px; margin-right: 8px" />
        <el-input-number v-model="svcForm.weight" :min="0" :max="65535" style="width: 96px" />
      </el-form-item>
      <el-form-item label="IPv4 / IPv6">
        <el-input v-model="svcForm.ipv4" class="mono" style="width: 165px; margin-right: 8px" placeholder="192.168.1.100" />
        <el-input v-model="svcForm.ipv6" class="mono" style="width: 185px" placeholder="fe80::100" />
      </el-form-item>
      <el-form-item :label="tr('TXT (每行一条)', 'TXT (one per line)')"><el-input v-model="svcForm.txtText" type="textarea" :rows="3" class="mono" /></el-form-item>
      <el-form-item :label="tr('TTL (PTR/SRV/TXT/A)', 'TTL (PTR/SRV/TXT/A)')">
        <el-input-number v-model="svcForm.ptrTTL" :min="1" :controls="false" style="width: 78px; margin-right: 6px" />
        <el-input-number v-model="svcForm.srvTTL" :min="1" :controls="false" style="width: 78px; margin-right: 6px" />
        <el-input-number v-model="svcForm.txtTTL" :min="1" :controls="false" style="width: 78px; margin-right: 6px" />
        <el-input-number v-model="svcForm.hostTTL" :min="1" :controls="false" style="width: 78px" />
      </el-form-item>
      <el-form-item :label="tr('备注 / 启用', 'Note / Enabled')">
        <el-input v-model="svcForm.note" style="width: 260px; margin-right: 12px" />
        <el-switch v-model="svcForm.enabled" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="svcDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveSvc">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="recDialog" :title="tr('新增 / 编辑自定义记录', 'Add / Edit Custom Record')" width="500px">
    <el-form label-width="124px">
      <el-form-item :label="tr('域名', 'Name')"><el-input v-model="recForm.name" class="mono" placeholder="gateway.local." /></el-form-item>
      <el-form-item :label="tr('类型', 'Type')">
        <el-select v-model="recForm.type" style="width: 160px">
          <el-option v-for="o in customTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('值', 'Value')"><el-input v-model="recForm.value" class="mono" placeholder="192.168.1.1" /></el-form-item>
      <el-form-item label="TTL (s)"><el-input-number v-model="recForm.ttl" :min="1" style="width: 120px" /></el-form-item>
      <el-form-item label="Cache-Flush"><el-switch v-model="recForm.cacheFlush" :active-text="tr('0x8000 唯一', '0x8000 Unique')" /></el-form-item>
      <el-form-item :label="tr('备注 / 启用', 'Note / Enabled')">
        <el-input v-model="recForm.note" style="width: 210px; margin-right: 12px" />
        <el-switch v-model="recForm.enabled" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="recDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveRec">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
