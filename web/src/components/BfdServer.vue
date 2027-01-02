<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('sessions')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const echoListenAddr = ref('')
const conns = ref([])
const sessions = ref([])
const selectedDiscr = ref(0)

const pollForm = reactive({
  desiredMinTxUs: 250000,
  requiredMinRxUs: 250000,
  detectMult: 3,
})

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  faultHits: 0,
  lastSummary: '',
  sessionCount: 0,
  sessionsUp: 0,
  sessionsInit: 0,
  sessionsDown: 0,
  sessionsAdminDown: 0,
  echoRx: 0,
  echoTx: 0,
  discarded: 0,
  detectTimeouts: 0,
  pollReplies: 0,
  authFailures: 0,
})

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

const config = reactive({
  host: '0.0.0.0',
  port: 3784,
  transport: 'udp',
  sessionMode: 'single-hop',
  echoEnabled: true,
  echoPort: 3785,
  localRole: 'passive',
  myDiscriminator: 0x10000001,
  detectMult: 3,
  desiredMinTxUs: 1000000,
  requiredMinRxUs: 1000000,
  requiredMinEchoRxUs: 500000,
  controlPlaneIndep: false,
  demandMode: false,
  authType: 0,
  authKeyId: 1,
  authPassword: '',
  logEveryN: 1,
  jitterEnabled: true,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: 'CONTROL_DOWN', label: tr('Control Down (Sta=1)', 'Control Down (Sta=1)') },
  { value: 'CONTROL_INIT', label: tr('Control Init (Sta=2)', 'Control Init (Sta=2)') },
  { value: 'CONTROL_UP', label: tr('Control Up (Sta=3)', 'Control Up (Sta=3)') },
  { value: 'CONTROL_ADMIN_DOWN', label: tr('Control AdminDown (Sta=0)', 'Control AdminDown (Sta=0)') },
  { value: 'POLL', label: tr('Poll 请求 (P=1)', 'Poll Request (P=1)') },
  { value: 'ECHO', label: tr('Echo 回环 (UDP 3785)', 'Echo Loopback (UDP 3785)') },
])

const diagOptions = computed(() => [
  { value: '1', label: tr('1 - 控制检测超时', '1 - Control Detection Time Expired') },
  { value: '2', label: tr('2 - Echo 功能失败', '2 - Echo Function Failed') },
  { value: '3', label: tr('3 - 对端通知断开', '3 - Neighbor Signaled Session Down') },
  { value: '4', label: tr('4 - 转发面复位', '4 - Forwarding Plane Reset') },
  { value: '5', label: tr('5 - 路径断开', '5 - Path Down') },
  { value: '6', label: tr('6 - 级联路径断开', '6 - Concatenated Path Down') },
  { value: '7', label: tr('7 - 管理性关闭', '7 - Administratively Down') },
  { value: '8', label: tr('8 - 反向级联路径断开', '8 - Reverse Concatenated Path Down') },
])

const sessionModeOptions = computed(() => [
  { value: 'single-hop', label: tr('单跳 (RFC 5881, UDP 3784)', 'Single-Hop (RFC 5881, UDP 3784)') },
  { value: 'multi-hop', label: tr('多跳 (RFC 5883, UDP 4784)', 'Multi-Hop (RFC 5883, UDP 4784)') },
])

const roleOptions = computed(() => [
  { value: 'passive', label: tr('Passive (被动等待对端发起)', 'Passive (Wait for remote)') },
  { value: 'active', label: tr('Active (主动发送控制包)', 'Active (Transmit proactively)') },
])

const authTypeOptions = computed(() => [
  { value: 0, label: tr('0 - 无认证 (None)', '0 - None') },
  { value: 1, label: tr('1 - 简单密码 (Simple Password)', '1 - Simple Password') },
])

const selectedSession = computed(() => {
  if (!sessions.value.length) return null
  return sessions.value.find((s) => s.localDiscr === selectedDiscr.value) || sessions.value[0]
})

const extraStats = computed(() => [
  { label: tr('会话数', 'Sessions'), value: stats.sessionCount ?? 0, tone: 'ok' },
  { label: 'Up / Init / Down', value: `${stats.sessionsUp ?? 0}/${stats.sessionsInit ?? 0}/${stats.sessionsDown ?? 0}` },
  { label: tr('Echo 收/发', 'Echo RX/TX'), value: `${stats.echoRx ?? 0}/${stats.echoTx ?? 0}` },
  { label: tr('检测超时', 'Detect Timeouts'), value: stats.detectTimeouts ?? 0, tone: (stats.detectTimeouts ?? 0) > 0 ? 'warn' : '' },
  { label: tr('Poll 回复 (F=1)', 'Poll Replies (F=1)'), value: stats.pollReplies ?? 0 },
  { label: tr('认证失败', 'Auth Failures'), value: stats.authFailures ?? 0, tone: (stats.authFailures ?? 0) > 0 ? 'err' : '' },
])

function fmtHex32(v) {
  return `0x${(Number(v || 0) >>> 0).toString(16).toUpperCase().padStart(8, '0')}`
}

function fmtUs(us) {
  const n = Number(us || 0)
  if (n === 0) return '0'
  if (n >= 1000) return `${(n / 1000).toFixed(n % 1000 === 0 ? 0 : 1)} ms`
  return `${n} µs`
}

function stateTagType(state) {
  if (state === 3) return 'success'
  if (state === 2) return 'warning'
  if (state === 0) return 'info'
  return 'danger'
}

function onModeChange(mode) {
  if (mode === 'multi-hop') {
    if (config.port === 3784) config.port = 4784
    config.echoEnabled = false
  } else {
    if (config.port === 4784) config.port = 3784
  }
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || (config.sessionMode === 'multi-hop' ? 4784 : 3784),
    echoPort: Number(config.echoPort) || 3785,
    myDiscriminator: Number(config.myDiscriminator) >>> 0,
    detectMult: Number(config.detectMult) || 3,
    desiredMinTxUs: Number(config.desiredMinTxUs) || 1000000,
    requiredMinRxUs: Number(config.requiredMinRxUs ?? 1000000),
    requiredMinEchoRxUs: config.sessionMode === 'multi-hop' ? 0 : Number(config.requiredMinEchoRxUs ?? 500000),
    authType: Number(config.authType) || 0,
    authKeyId: Number(config.authKeyId) || 1,
    logEveryN: Number(config.logEveryN) || 1,
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
      simRules: [],
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) {
    sessions.value = p.sessions
    if (!selectedDiscr.value && p.sessions.length) {
      selectedDiscr.value = p.sessions[0].localDiscr
    }
  }
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.echoListenAddr !== undefined) echoListenAddr.value = p.echoListenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}

async function toggleAdminDown(row) {
  try {
    const down = row.state !== 0
    applyData(await invoke('set_admin_down', { localDiscr: row.localDiscr, down, diag: down ? 7 : 0 }), false)
    ElMessage.success(down ? tr('已置为 AdminDown', 'Set to AdminDown') : tr('已恢复为 Down 并重启握手', 'Restored to Down, resuming handshake'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetSession(row) {
  try {
    applyData(await invoke('reset_session', { localDiscr: row.localDiscr }), false)
    ElMessage.success(tr('会话已重置', 'Session reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function simulateFlap(row) {
  try {
    applyData(await invoke('simulate_flap', { localDiscr: row.localDiscr, durationMs: 1500 }), false)
    ElMessage.warning(tr('已触发 1.5s 链路抖动模拟', 'Triggered 1.5s link flap simulation'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendPoll(row) {
  try {
    const target = row || selectedSession.value
    if (!target) return
    applyData(await invoke('poll_change', {
      localDiscr: target.localDiscr,
      desiredMinTxUs: Number(pollForm.desiredMinTxUs) || 250000,
      requiredMinRxUs: Number(pollForm.requiredMinRxUs ?? 250000),
      detectMult: Number(pollForm.detectMult) || 3,
    }), false)
    ElMessage.success(tr('已发起 Poll (P=1) 参数协商', 'Sent Poll (P=1) parameter negotiation'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteSession(row) {
  try {
    applyData(await invoke('delete_session', { localDiscr: row.localDiscr }), false)
    if (selectedDiscr.value === row.localDiscr) selectedDiscr.value = 0
    ElMessage.success(tr('已删除会话记录', 'Session deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success(tr('配置已保存并生效', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance, simRules: [] })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('异常注入配置已保存并实时生效', 'Fault injection config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 BFD 配置文件', 'Select BFD Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('bfd-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) }
  catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('bfd:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('会话与状态', 'Sessions & Status')" name="sessions">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card">
            <div class="stat-label">{{ tr('活跃会话', 'Active Sessions') }}</div>
            <div class="stat-val ok">{{ stats.sessionCount }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Up / Init / Down / AdminDown</div>
            <div class="stat-val mono" style="font-size: 14px">
              <span style="color: var(--el-color-success)">{{ stats.sessionsUp }}</span> /
              <span style="color: var(--el-color-warning)">{{ stats.sessionsInit }}</span> /
              <span style="color: var(--el-color-danger)">{{ stats.sessionsDown }}</span> /
              <span>{{ stats.sessionsAdminDown }}</span>
            </div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('检测超时 / 抖动', 'Timeouts / Discarded') }}</div>
            <div class="stat-val" :class="stats.detectTimeouts > 0 ? 'warn' : ''">{{ stats.detectTimeouts }} / {{ stats.discarded }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('Echo 监听 / 收发', 'Echo Listener / RX-TX') }}</div>
            <div class="stat-val mono" style="font-size: 13px">
              {{ echoListenAddr ? `${stats.echoRx}/${stats.echoTx}` : tr('禁用', 'Off') }}
            </div>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`BFD 会话列表（${sessions.length}）`, `BFD Sessions (${sessions.length})`) }}</span>
            <div class="toolbar-group">
              <span v-if="listenAddr" class="muted mono" style="font-size: 11px">{{ listenAddr }}</span>
              <span v-if="echoListenAddr" class="muted mono" style="font-size: 11px">Echo: {{ echoListenAddr }}</span>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <el-table
            :data="sessions"
            border
            stripe
            size="small"
            highlight-current-row
            @row-click="(r) => { selectedDiscr = r.localDiscr }"
            :empty-text="tr('等待客户端发起 BFD 控制报文（Your Discriminator = 0）', 'Waiting for client BFD Control packets (Your Discriminator = 0)')"
          >
            <el-table-column :label="tr('对端地址', 'Peer Addr')" prop="peerAddr" min-width="136" class-name="mono" />
            <el-table-column :label="tr('本地/对端鉴别符', 'Local / Remote Discr')" min-width="176" class-name="mono">
              <template #default="{ row }">{{ fmtHex32(row.localDiscr) }} / {{ fmtHex32(row.remoteDiscr) }}</template>
            </el-table-column>
            <el-table-column :label="tr('状态', 'State')" width="112" align="center">
              <template #default="{ row }">
                <el-tag :type="stateTagType(row.state)" size="small">{{ mapStatus(row.stateName) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('对端状态', 'Remote')" width="96" align="center" class-name="mono">
              <template #default="{ row }">{{ row.remoteStateName }}</template>
            </el-table-column>
            <el-table-column :label="tr('诊断码 (Diag)', 'Diag')" min-width="150">
              <template #default="{ row }"><span style="white-space: normal; word-break: break-word">{{ row.diagName }}</span></template>
            </el-table-column>
            <el-table-column :label="tr('发送/检测时间', 'Eff TX / Detect')" width="140" class-name="mono">
              <template #default="{ row }">{{ fmtUs(row.effectiveTxUs) }} / {{ fmtUs(row.detectionTimeUs) }}</template>
            </el-table-column>
            <el-table-column :label="tr('TX/RX/丢包', 'TX/RX/Drop')" width="106" align="right" class-name="mono">
              <template #default="{ row }">{{ row.txCount }}/{{ row.rxCount }}/{{ row.dropCount }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Actions')" width="268" fixed="right">
              <template #default="{ row }">
                <el-button link type="warning" size="small" @click.stop="toggleAdminDown(row)">
                  {{ row.state === 0 ? tr('恢复', 'Enable') : 'AdminDown' }}
                </el-button>
                <el-button link type="primary" size="small" @click.stop="sendPoll(row)">Poll</el-button>
                <el-button link size="small" @click.stop="resetSession(row)">{{ tr('重置', 'Reset') }}</el-button>
                <el-button link type="danger" size="small" @click.stop="simulateFlap(row)">{{ tr('抖动', 'Flap') }}</el-button>
                <el-button link :icon="Delete" type="danger" size="small" @click.stop="deleteSession(row)" />
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('Poll/Final 参数重协商（针对当前选中会话）', 'Poll/Final Renegotiation (Selected Session)') }}</span>
            <span v-if="selectedSession" class="muted mono" style="font-size: 11px">{{ fmtHex32(selectedSession.localDiscr) }} ({{ selectedSession.stateName }})</span>
          </div>
          <el-form inline label-width="148px">
            <el-form-item :label="tr('Desired Min TX (µs)', 'Desired Min TX (µs)')">
              <el-input-number v-model="pollForm.desiredMinTxUs" :min="10000" :max="10000000" :step="50000" style="width: 140px" />
            </el-form-item>
            <el-form-item :label="tr('Required Min RX (µs)', 'Required Min RX (µs)')">
              <el-input-number v-model="pollForm.requiredMinRxUs" :min="0" :max="10000000" :step="50000" style="width: 140px" />
            </el-form-item>
            <el-form-item :label="tr('Detect Mult', 'Detect Mult')">
              <el-input-number v-model="pollForm.detectMult" :min="1" :max="255" style="width: 96px" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :disabled="!selectedSession" @click="sendPoll(selectedSession)">{{ tr('发送 Poll (P=1)', 'Send Poll (P=1)') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div v-if="selectedSession" class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`状态迁移时间线 — ${fmtHex32(selectedSession.localDiscr)}`, `State Timeline — ${fmtHex32(selectedSession.localDiscr)}`) }}</span>
          </div>
          <el-table :data="selectedSession.timeline || []" border size="small" max-height="220" :empty-text="tr('暂无状态迁移事件', 'No state transitions yet')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="102" class-name="mono" />
            <el-table-column :label="tr('迁移', 'Transition')" width="160" class-name="mono">
              <template #default="{ row }">{{ row.fromStateName }} → {{ row.toStateName }}</template>
            </el-table-column>
            <el-table-column prop="diagName" :label="tr('诊断码', 'Diag')" width="150" class-name="mono" />
            <el-table-column prop="reason" :label="tr('说明', 'Reason')" min-width="200">
              <template #default="{ row }"><span style="white-space: normal">{{ row.reason }}</span></template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('会话状态 / 鉴别符', 'Session State / Discriminators')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="diagOptions"
        :target-placeholder="tr('对端 IP:端口或空=全部', 'Peer IP:port or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (bfd-server.json)', 'Defaults to protocolSim/bfd-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与 BFD 会话参数（RFC 5880 / 5881 / 5883）', 'Listen & BFD Session Settings (RFC 5880 / 5881 / 5883)') }}</div>
        <el-form inline label-width="162px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('控制端口', 'Control Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 108px" /></el-form-item>
          <el-form-item :label="tr('会话模式', 'Session Mode')">
            <el-select v-model="config.sessionMode" :disabled="running" style="width: 248px" @change="onModeChange">
              <el-option v-for="o in sessionModeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('启用 Echo 回环', 'Enable Echo Loopback')">
            <el-switch v-model="config.echoEnabled" :disabled="running || config.sessionMode === 'multi-hop'" active-text="3785" />
          </el-form-item>
          <el-form-item :label="tr('Echo 端口', 'Echo Port')">
            <el-input-number v-model="config.echoPort" :min="1" :max="65535" :disabled="running || !config.echoEnabled || config.sessionMode === 'multi-hop'" style="width: 108px" />
          </el-form-item>
          <el-form-item :label="tr('本地角色', 'Local Role')">
            <el-select v-model="config.localRole" style="width: 228px">
              <el-option v-for="o in roleOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('起始 My Discriminator', 'Base My Discriminator')">
            <el-input-number v-model="config.myDiscriminator" :min="1" :max="4294967295" :controls="false" style="width: 145px" class="mono" />
          </el-form-item>
          <el-form-item label="Detect Mult">
            <el-input-number v-model="config.detectMult" :min="1" :max="255" style="width: 96px" />
          </el-form-item>
          <el-form-item label="Desired Min TX (µs)">
            <el-input-number v-model="config.desiredMinTxUs" :min="10000" :max="10000000" :step="50000" style="width: 145px" />
          </el-form-item>
          <el-form-item label="Required Min RX (µs)">
            <el-input-number v-model="config.requiredMinRxUs" :min="0" :max="10000000" :step="50000" style="width: 145px" />
          </el-form-item>
          <el-form-item label="Required Echo RX (µs)">
            <el-input-number v-model="config.requiredMinEchoRxUs" :min="0" :max="10000000" :step="50000" :disabled="config.sessionMode === 'multi-hop'" style="width: 145px" />
          </el-form-item>
          <el-form-item :label="tr('控制面独立 (C)', 'Ctrl Plane Indep (C)')"><el-switch v-model="config.controlPlaneIndep" /></el-form-item>
          <el-form-item :label="tr('按需模式 (D)', 'Demand Mode (D)')"><el-switch v-model="config.demandMode" /></el-form-item>
          <el-form-item :label="tr('发送抖动 (0-25%)', 'TX Jitter (0-25%)')"><el-switch v-model="config.jitterEnabled" /></el-form-item>
          <el-form-item :label="tr('稳态日志抽样 (每N包)', 'Log Every N (Up)')">
            <el-input-number v-model="config.logEveryN" :min="1" :max="1000" style="width: 96px" />
          </el-form-item>
          <el-form-item :label="tr('认证类型 (A)', 'Auth Type (A)')">
            <el-select v-model="config.authType" style="width: 245px">
              <el-option v-for="o in authTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.authType === 1" label="Auth Key ID">
            <el-input-number v-model="config.authKeyId" :min="1" :max="255" style="width: 96px" />
          </el-form-item>
          <el-form-item v-if="config.authType === 1" :label="tr('认证密码 (1-16B)', 'Auth Password (1-16B)')">
            <el-input v-model="config.authPassword" show-password maxlength="16" style="width: 185px" :placeholder="tr('日志与视图自动脱敏', 'Redacted in logs & views')" />
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('注：多跳模式（RFC 5883）默认使用 UDP 4784 并强制禁用 Echo 功能；异常注入中「损坏校验码」翻转 Vers 位（1→6），「返回错误码」覆写 Diag 诊断码（0..8），「静默丢包」可验证两端控制检测超时（Diag=1）。', 'Note: Multi-hop mode (RFC 5883) defaults to UDP 4784 and disables Echo. In Fault Injection, "Corrupt Checksum" flips Vers bits (1→6), "Error Code" overrides Diag (0..8), and "Drop" triggers detection timeout (Diag=1).') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
