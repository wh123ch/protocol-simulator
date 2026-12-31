<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Phone, CloseBold } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const rasAddr = ref('')
const h245Addr = ref('')
const conns = ref([])
const registrations = ref([])
const calls = ref([])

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
})

const extraStatsRaw = reactive({
  registrations: 0,
  activeCalls: 0,
  rasRequests: 0,
  setupCount: 0,
  h245Msgs: 0,
  rtpPackets: 0,
  rtcpPackets: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 32,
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
  transport: 'tcp',
  port: 1720,
  enableRas: true,
  rasPort: 1719,
  h245Port: 0,
  gatekeeperId: 'ProtoSim-GK',
  calledAlias: '1002',
  registrationTtl: 300,
  requireArq: false,
  answerMode: 'auto',
  alertingDelayMs: 60,
  preferredCodec: 'PCMU',
  enableRtp: false,
  rtpToneMode: 'echo',
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [{ value: 'tcp', label: 'TCP' }])

const answerModeOptions = computed(() => [
  { value: 'auto', label: tr('自动接听 (Connect)', 'Auto Answer (Connect)') },
  { value: 'alerting', label: tr('保持振铃 (手动接听/拒接)', 'Hold Alerting (Manual)') },
  { value: 'busy', label: tr('用户忙 (Cause=17)', 'User Busy (Cause=17)') },
  { value: 'reject', label: tr('拒绝呼叫 (Cause=21)', 'Call Rejected (Cause=21)') },
])

const codecOptions = computed(() => [
  { value: 'PCMU', label: 'G.711 µ-law (PCMU / PT=0)' },
  { value: 'PCMA', label: 'G.711 A-law (PCMA / PT=8)' },
])

const rtpModeOptions = computed(() => [
  { value: 'echo', label: tr('RTP 回环 (Echo)', 'RTP Loopback (Echo)') },
  { value: 'tone440', label: tr('440Hz 测试音', '440Hz Test Tone') },
])

const opOptions = computed(() => [
  { value: 'SETUP', label: 'Q.931 Setup' },
  { value: 'FACILITY', label: 'Q.931 Facility' },
  { value: 'GRQ', label: 'RAS GRQ' },
  { value: 'RRQ', label: 'RAS RRQ' },
  { value: 'URQ', label: 'RAS URQ' },
  { value: 'ARQ', label: 'RAS ARQ' },
  { value: 'DRQ', label: 'RAS DRQ' },
])

const causeOptions = computed(() => [
  { value: '1', label: tr('1 - 空号/未分配', '1 - Unallocated Number') },
  { value: '3', label: tr('3 - 无路由', '3 - No Route') },
  { value: '16', label: tr('16 - 正常挂机', '16 - Normal Clearing') },
  { value: '17', label: tr('17 - 用户忙', '17 - User Busy') },
  { value: '21', label: tr('21 - 呼叫被拒', '21 - Call Rejected') },
  { value: '34', label: tr('34 - 无可用信道', '34 - No Channel Available') },
  { value: '41', label: tr('41 - 临时故障', '41 - Temporary Failure') },
])

const extraStats = computed(() => [
  { label: tr('RAS 注册终端', 'RAS Registrations'), value: extraStatsRaw.registrations, tone: 'ok' },
  { label: tr('活跃呼叫', 'Active Calls'), value: extraStatsRaw.activeCalls },
  { label: tr('RAS / Setup', 'RAS / Setup'), value: `${extraStatsRaw.rasRequests} / ${extraStatsRaw.setupCount}` },
  { label: tr('H.245 消息', 'H.245 Messages'), value: extraStatsRaw.h245Msgs },
  { label: tr('RTP / RTCP 包', 'RTP / RTCP Pkts'), value: `${extraStatsRaw.rtpPackets} / ${extraStatsRaw.rtcpPackets}` },
])

function callStateLabel(st) {
  switch (st) {
    case 'Proceeding': return tr('处理中', 'Proceeding')
    case 'Alerting': return tr('振铃中', 'Alerting')
    case 'Connected': return tr('已接通', 'Connected')
    case 'H245Ready': return tr('H.245 就绪', 'H.245 Ready')
    case 'Released': return tr('已释放', 'Released')
    default: return mapStatus(st)
  }
}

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

function buildGovernancePayload() {
  const lines = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 32,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: lines,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: String(config.host || '0.0.0.0').trim(),
    transport: 'tcp',
    port: Number(config.port) || 1720,
    enableRas: Boolean(config.enableRas),
    rasPort: Number(config.rasPort),
    h245Port: Number(config.h245Port) || 0,
    gatekeeperId: String(config.gatekeeperId || 'ProtoSim-GK').trim(),
    calledAlias: String(config.calledAlias || '1002').trim(),
    registrationTtl: Number(config.registrationTtl) || 300,
    requireArq: Boolean(config.requireArq),
    answerMode: config.answerMode || 'auto',
    alertingDelayMs: Number(config.alertingDelayMs) || 0,
    preferredCodec: config.preferredCodec === 'PCMA' ? 'PCMA' : 'PCMU',
    enableRtp: Boolean(config.enableRtp),
    rtpToneMode: config.rtpToneMode === 'tone440' ? 'tone440' : 'echo',
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (p.extraStats) Object.assign(extraStatsRaw, p.extraStats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.registrations)) registrations.value = p.registrations
  if (Array.isArray(p.calls)) calls.value = p.calls
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.rasAddr !== undefined) rasAddr.value = p.rasAddr
  if (p.h245Addr !== undefined) h245Addr.value = p.h245Addr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('已保存 h323-server.json', 'Saved h323-server.json'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与故障注入规则已保存', 'Governance & fault rules saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try { applyData(await invoke('reset_stats'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAnswer(row) {
  try {
    applyData(await invoke('answer_call', { crv: row.crv }), false)
    ElMessage.success(tr('已发送 Connect 接听', 'Sent Connect'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onRelease(row, cause = 16) {
  try {
    applyData(await invoke('release_call', { crv: row.crv, cause }), false)
    ElMessage.success(tr(`已发送 Release Complete (Cause=${cause})`, `Sent Release Complete (Cause=${cause})`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
    ElMessage.success(tr('已重新加载配置', 'Config reloaded'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 H.323 配置文件', 'Select H.323 Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('h323-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认', 'Restored default'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('h323:data', (p) => applyData(p, false)))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('Gatekeeper 与呼叫', 'Gatekeeper & Calls')" name="overview">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">{{ tr('RAS 注册终端', 'RAS Endpoints') }}</div><div class="stat-val ok">{{ registrations.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('活跃呼叫', 'Active Calls') }}</div><div class="stat-val">{{ extraStatsRaw.activeCalls }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('RAS / Setup', 'RAS / Setup') }}</div><div class="stat-val">{{ extraStatsRaw.rasRequests }} / {{ extraStatsRaw.setupCount }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('H.245 / RTP', 'H.245 / RTP') }}</div><div class="stat-val">{{ extraStatsRaw.h245Msgs }} / {{ extraStatsRaw.rtpPackets }}</div></div>
      </div>

      <div class="toolbar">
        <span class="muted mono">Q.931: {{ listenAddr || `${config.host}:${config.port}` }} | RAS: {{ rasAddr || tr('已禁用', 'disabled') }} | H.245: {{ h245Addr || 'auto' }}</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>

      <div class="section-title">{{ tr(`RAS 注册终端 (${registrations.length})`, `RAS Registrations (${registrations.length})`) }}</div>
      <el-table :data="registrations" border stripe size="small" max-height="150" :empty-text="tr('暂无已注册终端', 'No registered endpoints')">
        <el-table-column prop="endpointId" :label="tr('终端 ID', 'Endpoint ID')" width="110" class-name="mono" />
        <el-table-column :label="tr('别名 (Alias)', 'Aliases')" min-width="130" class-name="mono">
          <template #default="{ row }">{{ (row.aliases || []).join(', ') }}</template>
        </el-table-column>
        <el-table-column prop="callSignalAddr" label="Q.931" width="150" class-name="mono" />
        <el-table-column prop="rasAddr" label="RAS" width="150" class-name="mono" />
        <el-table-column prop="ttl" label="TTL(s)" width="70" align="right" class-name="mono" />
        <el-table-column prop="expiresAt" :label="tr('到期', 'Expires')" width="84" class-name="mono" />
      </el-table>

      <div class="section-title" style="margin-top: 8px">{{ tr(`呼叫记录 (${calls.length})`, `Calls (${calls.length})`) }}</div>
      <el-table :data="calls" border stripe size="small" max-height="240" :empty-text="tr('暂无呼叫记录', 'No calls yet')">
        <el-table-column prop="crv" label="CRV" width="60" align="right" class-name="mono" />
        <el-table-column :label="tr('状态', 'State')" width="96">
          <template #default="{ row }">
            <el-tag :type="row.state === 'H245Ready' || row.state === 'Connected' ? 'success' : row.state === 'Alerting' ? 'warning' : 'info'" size="small">
              {{ callStateLabel(row.state) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="callingParty" :label="tr('主叫', 'Calling')" width="90" class-name="mono" />
        <el-table-column prop="calledParty" :label="tr('被叫', 'Called')" width="90" class-name="mono" />
        <el-table-column prop="codec" :label="tr('编码', 'Codec')" width="68" class-name="mono" />
        <el-table-column prop="masterSlave" label="MSD" width="68" class-name="mono" />
        <el-table-column prop="logicalChannel" label="LCN" width="52" align="right" class-name="mono" />
        <el-table-column :label="tr('RTP 收/发', 'RTP RX/TX')" width="95" align="right" class-name="mono">
          <template #default="{ row }">{{ row.rtpRxPkts }}/{{ row.rtpTxPkts }}</template>
        </el-table-column>
        <el-table-column :label="tr('Cause', 'Cause')" width="60" align="right" class-name="mono">
          <template #default="{ row }">{{ row.lastCause || '—' }}</template>
        </el-table-column>
        <el-table-column :label="tr('操作', 'Action')" min-width="140" align="center">
          <template #default="{ row }">
            <template v-if="row.state === 'Alerting'">
              <el-button size="small" type="success" link :icon="Phone" @click="onAnswer(row)">{{ tr('接听', 'Answer') }}</el-button>
              <el-button size="small" type="danger" link @click="onRelease(row, 21)">{{ tr('拒接', 'Reject') }}</el-button>
            </template>
            <el-button v-else-if="row.state !== 'Released'" size="small" type="danger" link :icon="CloseBold" @click="onRelease(row, 16)">{{ tr('挂断', 'Release') }}</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('对端别名 / 通道', 'Peer Alias / Channel')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('故障注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="causeOptions"
        :target-placeholder="tr('IP / 端口 (空=全部)', 'IP / port (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 h323-server.json', 'Defaults to h323-server.json') }}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 240px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('监听与协议参数', 'Listen & Protocol Settings') }}</div>
        <el-form inline label-width="136px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 82px">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('Q.931 端口', 'Q.931 Port')"><el-input-number v-model="config.port" :min="0" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('启用 RAS (UDP)', 'Enable RAS (UDP)')"><el-switch v-model="config.enableRas" :disabled="running" /></el-form-item>
          <el-form-item :label="tr('RAS 端口', 'RAS Port')"><el-input-number v-model="config.rasPort" :min="0" :max="65535" :disabled="running || !config.enableRas" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('H.245 端口(0自动)', 'H.245 Port (0=auto)')"><el-input-number v-model="config.h245Port" :min="0" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="Gatekeeper ID"><el-input v-model="config.gatekeeperId" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('本地被叫别名', 'Called Alias')"><el-input v-model="config.calledAlias" style="width: 120px" class="mono" /></el-form-item>
          <el-form-item :label="tr('应答策略', 'Answer Mode')">
            <el-select v-model="config.answerMode" style="width: 195px">
              <el-option v-for="o in answerModeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('振铃延迟(ms)', 'Alert Delay (ms)')"><el-input-number v-model="config.alertingDelayMs" :min="0" :max="10000" :step="20" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('首选音频编码', 'Preferred Codec')">
            <el-select v-model="config.preferredCodec" style="width: 215px">
              <el-option v-for="o in codecOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('启用 RTP/RTCP', 'Enable RTP/RTCP')"><el-switch v-model="config.enableRtp" /></el-form-item>
          <el-form-item :label="tr('媒体模式', 'Media Mode')">
            <el-select v-model="config.rtpToneMode" :disabled="!config.enableRtp" style="width: 165px">
              <el-option v-for="o in rtpModeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
