<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Delete, Key } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })

const tab = ref('logs')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const logs = ref([])
const facilityCounts = ref([])
const severityCounts = ref([])
const selectedLog = ref(null)
const detailOpen = ref(false)
const showAllFacilities = ref(false)

const cert = reactive({
  certPath: '',
  keyPath: '',
  subject: '',
  notBefore: '',
  notAfter: '',
  sha1Fingerprint: '',
  sha256Fingerprint: '',
})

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
  highSeverity: 0,
  fmt5424: 0,
  fmt3164: 0,
  fmt3164NonStd: 0,
  fmtRaw: 0,
  truncated: 0,
  malformed: 0,
  oversizeDropped: 0,
  oversizeTruncated: 0,
  framingViolations: 0,
  faultDropped: 0,
  faultTruncated: 0,
  faultDisconnected: 0,
  rxMsgPerSec: 0,
  rxBytesPerSec: 0,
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
  port: 1514,
  udpPort: 0,
  tcpPort: 0,
  tlsPort: 6514,
  transport: 'both',
  maxFrameBytes: 8192,
  oversizePolicy: 'truncate',
  acceptedTrailers: 'auto',
  strictFraming: false,
  ringBufferSize: 500,
  idleTimeoutSec: 0,
  certsDir: '',
  clientAuthMode: 'none',
  allowedFingerprints: [],
  allowedFingerprintsText: '',
  governance: defaultGovernance(),
})

const filters = reactive({
  maxSeverity: -1,
  facility: -1,
  format: '',
  peer: '',
  keyword: '',
})

const transportOptions = computed(() => [
  { value: 'both', label: tr('TCP + UDP (双栈监听)', 'TCP + UDP (Dual)') },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP (RFC 6587)' },
  { value: 'tls', label: 'TLS (RFC 5425)' },
])

const oversizeOptions = computed(() => [
  { value: 'truncate', label: tr('truncate (末尾截断)', 'truncate (at end)') },
  { value: 'drop', label: tr('drop (静默丢弃)', 'drop (silent)') },
])

const trailerOptions = computed(() => [
  { value: 'auto', label: tr('auto (LF / NUL / CRLF)', 'auto (LF / NUL / CRLF)') },
  { value: 'lf', label: 'LF (0x0A)' },
  { value: 'nul', label: 'NUL (0x00)' },
  { value: 'crlf', label: 'CRLF (0x0D 0x0A)' },
])

const clientAuthOptions = computed(() => [
  { value: 'none', label: tr('none (不校验客户端证书)', 'none (no client cert)') },
  { value: 'request', label: tr('request (请求并记录指纹)', 'request (record fingerprint)') },
  { value: 'fingerprint', label: tr('fingerprint (指纹白名单)', 'fingerprint (allowlist)') },
])

const severityOptions = computed(() => [
  { value: -1, label: tr('全部级别', 'All Severities') },
  { value: 0, label: tr('≤0 Emergency (紧急)', '≤0 Emergency') },
  { value: 1, label: tr('≤1 Alert (警报)', '≤1 Alert') },
  { value: 2, label: tr('≤2 Critical (严重)', '≤2 Critical') },
  { value: 3, label: tr('≤3 Error (错误)', '≤3 Error') },
  { value: 4, label: tr('≤4 Warning (警告)', '≤4 Warning') },
  { value: 5, label: tr('≤5 Notice (通知)', '≤5 Notice') },
  { value: 6, label: tr('≤6 Informational (信息)', '≤6 Informational') },
  { value: 7, label: tr('≤7 Debug (调试)', '≤7 Debug') },
])

const formatOptions = computed(() => [
  { value: '', label: tr('全部格式', 'All Formats') },
  { value: 'rfc5424', label: 'RFC 5424' },
  { value: 'rfc3164', label: 'RFC 3164' },
  { value: 'rfc3164-nonstandard', label: tr('RFC 3164 非标', 'RFC 3164 Non-Std') },
  { value: 'raw', label: tr('原始/畸形', 'Raw / Malformed') },
  { value: 'empty', label: tr('空帧', 'Empty') },
])

const opOptions = computed(() => [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'tls', label: 'TLS' },
  { value: 'rfc5424', label: 'RFC 5424' },
  { value: 'rfc3164', label: 'RFC 3164' },
  { value: 'raw', label: tr('raw (原始/畸形)', 'raw (malformed)') },
  { value: 'sev0', label: 'sev0 Emergency' },
  { value: 'sev1', label: 'sev1 Alert' },
  { value: 'sev2', label: 'sev2 Critical' },
  { value: 'sev3', label: 'sev3 Error' },
  { value: 'sev4', label: 'sev4 Warning' },
  { value: 'sev5', label: 'sev5 Notice' },
  { value: 'sev6', label: 'sev6 Informational' },
  { value: 'sev7', label: 'sev7 Debug' },
])

const govTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

const extraStats = computed(() => [
  { label: tr('高危 (Sev 0..3)', 'High Sev (0..3)'), value: stats.highSeverity ?? 0, tone: (stats.highSeverity ?? 0) > 0 ? 'err' : '' },
  { label: 'RFC 5424', value: stats.fmt5424 ?? 0, tone: 'ok' },
  { label: 'RFC 3164', value: stats.fmt3164 ?? 0 },
  { label: tr('畸形/原始', 'Malformed/Raw'), value: stats.malformed ?? 0, tone: (stats.malformed ?? 0) > 0 ? 'warn' : '' },
  { label: tr('截断帧', 'Truncated'), value: stats.truncated ?? 0, tone: (stats.truncated ?? 0) > 0 ? 'warn' : '' },
  { label: tr('TLS 分帧违规', 'TLS Framing Viol.'), value: stats.framingViolations ?? 0, tone: (stats.framingViolations ?? 0) > 0 ? 'err' : '' },
  { label: tr('速率 (msg/s)', 'Rate (msg/s)'), value: Number(stats.rxMsgPerSec || 0).toFixed(1) },
])

const filteredLogs = computed(() => {
  const kw = filters.keyword.trim().toLowerCase()
  const peer = filters.peer.trim().toLowerCase()
  return logs.value.filter((row) => {
    if (filters.maxSeverity >= 0 && (!row.hasPri || row.severity > filters.maxSeverity)) return false
    if (filters.facility >= 0 && (!row.hasPri || row.facility !== filters.facility)) return false
    if (filters.format && row.format !== filters.format) return false
    if (peer && !String(row.remoteAddr || '').toLowerCase().includes(peer)) return false
    if (kw) {
      const hay = `${row.msg || ''} ${row.hostname || ''} ${row.appName || ''} ${row.msgId || ''} ${row.tag || ''} ${row.remoteAddr || ''}`.toLowerCase()
      if (!hay.includes(kw)) return false
    }
    return true
  })
})

const visibleFacilities = computed(() => {
  if (showAllFacilities.value) return facilityCounts.value
  return facilityCounts.value.filter((f) => Number(f.count || 0) > 0)
})

function severityTagType(sev, hasPri) {
  if (!hasPri) return 'info'
  if (sev <= 2) return 'danger'
  if (sev <= 4) return 'warning'
  if (sev === 5) return 'primary'
  return 'info'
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
  const fps = String(config.allowedFingerprintsText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    host: config.host,
    port: Number(config.port) || 1514,
    udpPort: Number(config.udpPort) || 0,
    tcpPort: Number(config.tcpPort) || 0,
    tlsPort: Number(config.tlsPort) || 6514,
    transport: config.transport,
    maxFrameBytes: Number(config.maxFrameBytes) || 8192,
    oversizePolicy: config.oversizePolicy,
    acceptedTrailers: config.acceptedTrailers,
    strictFraming: Boolean(config.strictFraming),
    ringBufferSize: Number(config.ringBufferSize) || 500,
    idleTimeoutSec: Number(config.idleTimeoutSec) || 0,
    certsDir: config.certsDir,
    clientAuthMode: config.clientAuthMode,
    allowedFingerprints: fps,
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.logs)) logs.value = p.logs
  if (Array.isArray(p.facilityCounts)) facilityCounts.value = p.facilityCounts
  if (Array.isArray(p.severityCounts)) severityCounts.value = p.severityCounts
  if (p.cert) Object.assign(cert, p.cert)
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, allowedFingerprints, ...rest } = p.config
    Object.assign(config, rest)
    const fps = Array.isArray(allowedFingerprints) ? [...allowedFingerprints] : []
    config.allowedFingerprints = fps
    config.allowedFingerprintsText = fps.join('\n')
    syncGov(governance)
  }
}

function openDetail(row) {
  selectedLog.value = row
  detailOpen.value = true
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('Syslog 配置已保存并实时生效', 'Syslog config saved and applied'))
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
async function clearLogs() {
  try { applyData(await invoke('clear_logs'), false); ElMessage.success(tr('收集日志已清空', 'Collected logs cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function regenCert() {
  try {
    applyData(await invoke('regenerate_cert'), false)
    ElMessage.success(tr('已重新生成自签名 ECDSA P-256 证书', 'Regenerated self-signed ECDSA P-256 certificate'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 Syslog 配置文件', 'Select Syslog Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('syslog-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('syslog:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('收到的日志', 'Received Logs')" name="logs">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px; display: flex; flex-wrap: wrap; align-items: center; gap: 8px; justify-content: space-between">
          <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
            <el-select v-model="filters.maxSeverity" size="small" style="width: 170px">
              <el-option v-for="o in severityOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-input-number v-model="filters.facility" :min="-1" :max="23" size="small" style="width: 108px" :title="tr('Facility (-1=全部)', 'Facility (-1=all)')" />
            <el-select v-model="filters.format" size="small" style="width: 140px">
              <el-option v-for="o in formatOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-input v-model="filters.peer" size="small" class="mono" style="width: 138px" :placeholder="tr('来源 IP 过滤', 'Source IP filter')" clearable />
            <el-input v-model="filters.keyword" size="small" style="width: 170px" :placeholder="tr('关键字/App/MsgID', 'Keyword/App/MsgID')" clearable />
          </div>
          <div class="toolbar-group">
            <el-tag type="info" size="small">{{ tr('纯单向无 ACK', 'Simplex No-ACK') }}</el-tag>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" :icon="Delete" @click="clearLogs">{{ tr('清空', 'Clear') }}</el-button>
          </div>
        </div>

        <div class="table-scroll" style="flex: 1; min-height: 220px">
          <el-table :data="filteredLogs" height="100%" border stripe size="small" :empty-text="tr('暂未收到 Syslog 日志', 'No Syslog messages received yet')" @row-click="openDetail">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
            <el-table-column :label="tr('传输/分帧', 'Transport')" width="132" class-name="mono">
              <template #default="{ row }">{{ String(row.transport || '').toUpperCase() }} / {{ row.framing }}</template>
            </el-table-column>
            <el-table-column prop="remoteAddr" :label="tr('来源地址', 'Source')" width="142" class-name="mono" />
            <el-table-column prop="format" :label="tr('格式', 'Format')" width="90" align="center" class-name="mono" />
            <el-table-column :label="tr('级别 / PRI', 'Sev / PRI')" width="132" align="center">
              <template #default="{ row }">
                <el-tag v-if="row.hasPri" :type="severityTagType(row.severity, row.hasPri)" size="small" class="mono">
                  &lt;{{ row.pri }}&gt; {{ row.severityName }}
                </el-tag>
                <el-tag v-else type="warning" size="small">{{ tr('无/非法 PRI', 'Bad PRI') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('设施 / 主机 / 应用', 'Fac / Host / App')" min-width="180" class-name="mono">
              <template #default="{ row }">
                <span v-if="row.hasPri">{{ row.facilityName }} · </span>{{ row.hostname || '-' }} · {{ row.appName || row.tag || '-' }}
              </template>
            </el-table-column>
            <el-table-column :label="tr('正文 / 标记', 'Message / Flags')" min-width="240">
              <template #default="{ row }">
                <el-tag v-if="row.hasUtf8Bom" size="small" type="success" style="margin-right: 4px">BOM</el-tag>
                <el-tag v-if="row.truncated" size="small" type="warning" style="margin-right: 4px">{{ tr('截断', 'TRUNC') }}</el-tag>
                <el-tag v-if="row.malformed" size="small" type="danger" style="margin-right: 4px">{{ tr('畸形', 'MALFORMED') }}</el-tag>
                <el-tag v-if="row.sdElements && row.sdElements.length" size="small" style="margin-right: 4px">SD:{{ row.sdElements.length }}</el-tag>
                <span>{{ row.msg || tr('(无 MSG)', '(no MSG)') }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="rawLen" :label="tr('字节', 'Bytes')" width="66" align="right" class-name="mono" />
          </el-table>
        </div>
      </div>

      <el-drawer v-model="detailOpen" :title="tr('Syslog 报文逐字段详情', 'Syslog Field Inspector')" size="520px">
        <template v-if="selectedLog">
          <div style="display: flex; flex-direction: column; gap: 10px; font-size: 12px">
            <div v-if="selectedLog.faultNote" class="section-card" style="margin-bottom: 0; border-color: var(--warn)">
              <strong>{{ tr('处理/注入说明：', 'Processing / Fault Note: ') }}</strong>{{ selectedLog.faultNote }}
            </div>
            <div v-if="selectedLog.errors && selectedLog.errors.length" class="section-card" style="margin-bottom: 0; border-color: var(--err)">
              <div class="section-title">{{ tr('语法/分帧错误', 'Syntax / Framing Errors') }}</div>
              <div v-for="(e, i) in selectedLog.errors" :key="i" style="color: var(--err); margin-bottom: 2px">• {{ e }}</div>
            </div>
            <div v-if="(selectedLog.warnings && selectedLog.warnings.length) || (selectedLog.sdWarnings && selectedLog.sdWarnings.length)" class="section-card" style="margin-bottom: 0">
              <div class="section-title">{{ tr('规范告警', 'Spec Warnings') }}</div>
              <div v-for="(w, i) in [...(selectedLog.sdWarnings || []), ...(selectedLog.warnings || [])]" :key="i" style="color: var(--warn); margin-bottom: 2px">• {{ w }}</div>
            </div>
            <el-table :data="selectedLog.fields || []" border stripe size="small" max-height="420">
              <el-table-column prop="name" :label="tr('字段', 'Field')" width="142" class-name="mono" />
              <el-table-column prop="raw" :label="tr('原值', 'Raw')" min-width="130" class-name="mono" />
              <el-table-column prop="value" :label="tr('解析说明', 'Meaning')" min-width="160" />
            </el-table>
          </div>
        </template>
      </el-drawer>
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
        :identity-label="tr('协议/分帧状态', 'Proto / Framing')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('Severity 严重度分布 (0=最高危 .. 7=调试)', 'Severity Distribution (0=Highest .. 7=Debug)') }}</span>
              <span class="muted mono" style="font-weight: 400">
                {{ tr('超长截断/丢弃：', 'Oversize T/D: ') }}{{ stats.oversizeTruncated }} / {{ stats.oversizeDropped }} ·
                {{ tr('注入丢弃/截断/断链：', 'Fault D/T/X: ') }}{{ stats.faultDropped }} / {{ stats.faultTruncated }} / {{ stats.faultDisconnected }}
              </span>
            </div>
            <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr)); gap: 6px">
              <div v-for="s in severityCounts" :key="s.code" class="stat-card" style="padding: 6px 8px">
                <div class="stat-label mono">{{ s.code }} · {{ s.name }}</div>
                <div class="stat-val" :class="s.code <= 2 && s.count > 0 ? 'err' : s.code <= 4 && s.count > 0 ? 'warn' : ''">{{ s.count }}</div>
              </div>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('Facility 设施分布 (0..23)', 'Facility Distribution (0..23)') }}</span>
              <el-switch v-model="showAllFacilities" :active-text="tr('显示全部 24 项', 'Show all 24')" size="small" />
            </div>
            <div v-if="visibleFacilities.length === 0" class="muted" style="font-size: 12px">{{ tr('暂无带 PRI 的统计数据', 'No PRI statistics yet') }}</div>
            <div v-else style="display: flex; flex-wrap: wrap; gap: 6px">
              <el-tag v-for="f in visibleFacilities" :key="f.code" size="small" class="mono" :type="f.count > 0 ? 'primary' : 'info'">
                {{ f.code }}:{{ f.name }} = {{ f.count }}
              </el-tag>
            </div>
          </div>
        </template>
      </ServerConnStatsPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        :mode="config.transport === 'udp' ? 'udp' : 'tcp'"
        :governance="config.governance"
        :op-options="opOptions"
        :target-placeholder="tr('IP/主机/app/msgid/tag 或空=全部', 'IP/host/app/msgid/tag or blank')"
        :show-sim="false"
        @save-governance="saveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0; font-size: 12px">
            <div class="muted">
              {{ tr(
                '说明：Syslog 为纯单向日志流（无应用层 ACK、无波形仿真），Op 支持匹配 udp / tcp / tls / rfc5424 / rfc3164 / raw / sev0..sev7 / fac0..fac23。TLS 触发 disconnect 异常时会跳过 close_notify 直接断链以模拟 RFC 5425 §4.4 不完整关闭。',
                'Note: Syslog is strictly simplex (no application ACK, no waveform simulation). Op matches udp / tcp / tls / rfc5424 / rfc3164 / raw / sev0..sev7 / fac0..fac23. On TLS, disconnect skips close_notify to simulate RFC 5425 §4.4 incomplete close.'
              ) }}
            </div>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/syslog-server.json', 'Defaults to protocolSim/syslog-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听与分帧参数（免权限默认 UDP/TCP 1514、TLS 6514）', 'Listen & Framing (Default UDP/TCP 1514, TLS 6514)') }}</div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')">
            <el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" />
          </el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 185px">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('主端口 (UDP/TCP)', 'Main Port')">
            <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('TLS 端口', 'TLS Port')">
            <el-input-number v-model="config.tlsPort" :min="1" :max="65535" :disabled="running" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('UDP 覆盖端口 (0=同主)', 'UDP Override')">
            <el-input-number v-model="config.udpPort" :min="0" :max="65535" :disabled="running" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('TCP 覆盖端口 (0=同主)', 'TCP Override')">
            <el-input-number v-model="config.tcpPort" :min="0" :max="65535" :disabled="running" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('最大帧字节数', 'Max Frame Bytes')">
            <el-input-number v-model="config.maxFrameBytes" :min="480" :max="65536" :step="256" style="width: 120px" />
          </el-form-item>
          <el-form-item :label="tr('超长处理策略', 'Oversize Policy')">
            <el-select v-model="config.oversizePolicy" style="width: 175px">
              <el-option v-for="o in oversizeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('Non-Trans 分隔符', 'NT Trailers')">
            <el-select v-model="config.acceptedTrailers" style="width: 185px">
              <el-option v-for="o in trailerOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('严格分帧断链', 'Strict Framing')">
            <el-switch v-model="config.strictFraming" />
          </el-form-item>
          <el-form-item :label="tr('环形缓冲条数', 'Ring Buffer')">
            <el-input-number v-model="config.ringBufferSize" :min="50" :max="5000" :step="50" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('空闲超时 (秒,0=关)', 'Idle Timeout (s)')">
            <el-input-number v-model="config.idleTimeoutSec" :min="0" :max="86400" style="width: 110px" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('RFC 5425 TLS 证书与指纹（ECDSA P-256 / TLS 1.2+）', 'RFC 5425 TLS Certificate & Fingerprints (ECDSA P-256 / TLS 1.2+)') }}</span>
          <el-button size="small" :icon="Key" @click="regenCert">{{ tr('重新生成证书', 'Regenerate Cert') }}</el-button>
        </div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('证书目录', 'Certs Directory')">
            <el-input v-model="config.certsDir" :disabled="running" class="mono" style="width: 300px" />
          </el-form-item>
          <el-form-item :label="tr('客户端证书策略', 'Client Auth Mode')">
            <el-select v-model="config.clientAuthMode" :disabled="running" style="width: 220px">
              <el-option v-for="o in clientAuthOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
        </el-form>
        <el-input
          v-if="config.clientAuthMode === 'fingerprint'"
          v-model="config.allowedFingerprintsText"
          type="textarea"
          :rows="2"
          class="mono"
          style="margin-bottom: 8px"
          :placeholder="tr('每行一个指纹，如 sha-256:AA:BB:...', 'One fingerprint per line, e.g. sha-256:AA:BB:...')"
        />
        <div v-if="cert.sha256Fingerprint" class="mono" style="font-size: 11px; line-height: 1.7">
          <div><span class="muted">{{ tr('证书路径：', 'Cert Path: ') }}</span>{{ cert.certPath }}</div>
          <div><span class="muted">SHA-256: </span>{{ cert.sha256Fingerprint }}</div>
          <div><span class="muted">SHA-1: </span>{{ cert.sha1Fingerprint }}</div>
          <div v-if="cert.notAfter"><span class="muted">{{ tr('有效期至：', 'Valid Until: ') }}</span>{{ cert.notAfter }}</div>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
