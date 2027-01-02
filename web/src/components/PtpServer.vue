<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Promotion, Timer } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('dataset')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])

const liveClock = reactive({
  serverTimeUtc: '',
  hostTimeUtc: '',
  timeOffsetNs: 0,
  correctionFieldNs: 0,
  clockIdentity: '00:1B:1B:FF:FE:00:00:01',
  domainNumber: 0,
  priority1: 128,
  clockClass: 6,
  clockAccuracy: 0x21,
  priority2: 128,
  timeSource: 0x20,
  twoStep: true,
  utcOffset: 37,
  timestampMode: 'software',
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
  announceSent: 0,
  syncSent: 0,
  followUpSent: 0,
  delayReqRecv: 0,
  delayRespSent: 0,
  pdelayReqRecv: 0,
  pdelayRespSent: 0,
  pdelayFollowUpSent: 0,
  badPackets: 0,
  domainMismatch: 0,
  ignoredMsgs: 0,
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
  transport: 'udp',
  eventPort: 319,
  generalPort: 320,
  domainNumber: 0,
  minorVersionPTP: 0,
  clockIdentity: '00:1B:1B:FF:FE:00:00:01',
  portNumber: 1,
  priority1: 128,
  clockClass: 6,
  clockAccuracy: 0x21,
  offsetScaledLogVariance: 0x4E5D,
  priority2: 128,
  timeSource: 0x20,
  stepsRemoved: 0,
  utcOffset: 37,
  ptpTimescale: true,
  twoStep: true,
  multicastEnabled: false,
  multicastAddr: '224.0.1.129',
  pdelayMulticastAddr: '224.0.0.107',
  multicastInterface: '',
  unicastPeers: [],
  announceIntervalMs: 1000,
  syncIntervalMs: 1000,
  timeOffsetNs: 0,
  correctionFieldNs: 0,
  logEveryN: 1,
  governance: defaultGovernance(),
})

const unicastPeersText = ref('')

const datasetForm = reactive({
  domainNumber: 0,
  clockIdentity: '00:1B:1B:FF:FE:00:00:01',
  priority1: 128,
  clockClass: 6,
  clockAccuracy: 0x21,
  offsetScaledLogVariance: 0x4E5D,
  priority2: 128,
  timeSource: 0x20,
  stepsRemoved: 0,
  utcOffset: 37,
  ptpTimescale: true,
  twoStep: true,
  timeOffsetNs: 0,
  correctionFieldNs: 0,
  announceIntervalMs: 1000,
  syncIntervalMs: 1000,
  logEveryN: 1,
})

const opOptions = computed(() => [
  { value: 'ANNOUNCE', label: 'Announce (0xB)' },
  { value: 'SYNC', label: 'Sync (0x0)' },
  { value: 'FOLLOW_UP', label: 'Follow_Up (0x8)' },
  { value: 'DELAY_RESP', label: 'Delay_Resp (0x9)' },
  { value: 'PDELAY_RESP', label: 'Pdelay_Resp (0x3)' },
  { value: 'PDELAY_RESP_FOLLOW_UP', label: 'Pdelay_Resp_Follow_Up (0xA)' },
])

const faultErrorOptions = computed(() => [
  { value: 'bad_ver', label: tr('bad_ver (破坏 versionPTP=1)', 'bad_ver (corrupt versionPTP=1)') },
  { value: 'bad_len', label: tr('bad_len (破坏 messageLength)', 'bad_len (corrupt messageLength)') },
  { value: 'bad_domain', label: tr('bad_domain (翻转 domainNumber)', 'bad_domain (flip domainNumber)') },
])

const clockAccuracyOptions = computed(() => [
  { value: 0x20, label: '0x20 (≤25 ns)' },
  { value: 0x21, label: '0x21 (≤100 ns)' },
  { value: 0x22, label: '0x22 (≤250 ns)' },
  { value: 0x23, label: '0x23 (≤1 µs)' },
  { value: 0x29, label: '0x29 (≤1 ms)' },
  { value: 0x2B, label: '0x2B (≤10 ms)' },
  { value: 0x2D, label: '0x2D (≤100 ms)' },
  { value: 0xFE, label: tr('0xFE (未知)', '0xFE (Unknown)') },
])

const timeSourceOptions = computed(() => [
  { value: 0x10, label: tr('0x10 原子钟 ATOMIC_CLOCK', '0x10 ATOMIC_CLOCK') },
  { value: 0x20, label: tr('0x20 GPS 卫星', '0x20 GPS') },
  { value: 0x30, label: tr('0x30 地面无线电', '0x30 TERRESTRIAL_RADIO') },
  { value: 0x40, label: '0x40 PTP' },
  { value: 0x50, label: '0x50 NTP' },
  { value: 0x90, label: tr('0x90 其他 OTHER', '0x90 OTHER') },
  { value: 0xA0, label: tr('0xA0 内部晶振 INT_OSC', '0xA0 INTERNAL_OSCILLATOR') },
])

const extraStats = computed(() => [
  { label: 'Announce TX', value: stats.announceSent ?? 0, tone: 'ok' },
  { label: 'Sync / FollowUp TX', value: `${stats.syncSent ?? 0} / ${stats.followUpSent ?? 0}`, tone: 'ok' },
  { label: 'Delay Req/Resp', value: `${stats.delayReqRecv ?? 0} / ${stats.delayRespSent ?? 0}` },
  { label: 'Pdelay Req/Resp/Fup', value: `${stats.pdelayReqRecv ?? 0}/${stats.pdelayRespSent ?? 0}/${stats.pdelayFollowUpSent ?? 0}` },
  { label: tr('域不匹配', 'Domain Mismatch'), value: stats.domainMismatch ?? 0, tone: (stats.domainMismatch ?? 0) > 0 ? 'warn' : '' },
  { label: tr('异常短/坏包', 'Bad Packets'), value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
])

function fmtNs(ns) {
  const v = Number(ns || 0)
  const sign = v >= 0 ? '+' : ''
  return `${sign}${v} ns (${sign}${(v / 1e6).toFixed(3)} ms)`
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

function syncDatasetForm(c) {
  if (!c) return
  Object.assign(datasetForm, {
    domainNumber: Number(c.domainNumber ?? 0),
    clockIdentity: c.clockIdentity || '00:1B:1B:FF:FE:00:00:01',
    priority1: Number(c.priority1 ?? 128),
    clockClass: Number(c.clockClass ?? 6),
    clockAccuracy: Number(c.clockAccuracy ?? 0x21),
    offsetScaledLogVariance: Number(c.offsetScaledLogVariance ?? 0x4E5D),
    priority2: Number(c.priority2 ?? 128),
    timeSource: Number(c.timeSource ?? 0x20),
    stepsRemoved: Number(c.stepsRemoved ?? 0),
    utcOffset: Number(c.utcOffset ?? 37),
    ptpTimescale: Boolean(c.ptpTimescale ?? true),
    twoStep: Boolean(c.twoStep ?? true),
    timeOffsetNs: Number(c.timeOffsetNs ?? 0),
    correctionFieldNs: Number(c.correctionFieldNs ?? 0),
    announceIntervalMs: Number(c.announceIntervalMs ?? 1000),
    syncIntervalMs: Number(c.syncIntervalMs ?? 1000),
    logEveryN: Number(c.logEveryN ?? 1),
  })
}

function parsePeersList(text) {
  return String(text || '')
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function buildConfigPayload() {
  const evPort = Number(config.eventPort) || 319
  const genPort = Number(config.generalPort) > 0 ? Number(config.generalPort) : evPort + 1
  return {
    ...config,
    transport: 'udp',
    eventPort: evPort,
    generalPort: genPort,
    domainNumber: Number(config.domainNumber ?? 0),
    minorVersionPTP: Number(config.minorVersionPTP ?? 0),
    portNumber: Number(config.portNumber) || 1,
    priority1: Number(config.priority1 ?? 128),
    clockClass: Number(config.clockClass ?? 6),
    clockAccuracy: Number(config.clockAccuracy ?? 0x21),
    offsetScaledLogVariance: Number(config.offsetScaledLogVariance ?? 0x4E5D),
    priority2: Number(config.priority2 ?? 128),
    timeSource: Number(config.timeSource ?? 0x20),
    stepsRemoved: Number(config.stepsRemoved ?? 0),
    utcOffset: Number(config.utcOffset ?? 37),
    announceIntervalMs: Number(config.announceIntervalMs ?? 1000),
    syncIntervalMs: Number(config.syncIntervalMs ?? 1000),
    timeOffsetNs: Number(config.timeOffsetNs ?? 0),
    correctionFieldNs: Number(config.correctionFieldNs ?? 0),
    logEveryN: Number(config.logEveryN) || 1,
    unicastPeers: parsePeersList(unicastPeersText.value),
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
  if (p.clock) Object.assign(liveClock, p.clock)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    unicastPeersText.value = Array.isArray(rest.unicastPeers) ? rest.unicastPeers.join('\n') : ''
    syncGov(governance)
    syncDatasetForm(p.config)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function applyDataset() {
  try {
    const payload = {
      domainNumber: Number(datasetForm.domainNumber ?? 0),
      clockIdentity: String(datasetForm.clockIdentity || '').trim(),
      priority1: Number(datasetForm.priority1 ?? 128),
      clockClass: Number(datasetForm.clockClass ?? 6),
      clockAccuracy: Number(datasetForm.clockAccuracy ?? 0x21),
      offsetScaledLogVariance: Number(datasetForm.offsetScaledLogVariance ?? 0x4E5D),
      priority2: Number(datasetForm.priority2 ?? 128),
      timeSource: Number(datasetForm.timeSource ?? 0x20),
      stepsRemoved: Number(datasetForm.stepsRemoved ?? 0),
      utcOffset: Number(datasetForm.utcOffset ?? 37),
      ptpTimescale: Boolean(datasetForm.ptpTimescale),
      twoStep: Boolean(datasetForm.twoStep),
      timeOffsetNs: Number(datasetForm.timeOffsetNs ?? 0),
      correctionFieldNs: Number(datasetForm.correctionFieldNs ?? 0),
      announceIntervalMs: Number(datasetForm.announceIntervalMs ?? 1000),
      syncIntervalMs: Number(datasetForm.syncIntervalMs ?? 1000),
      logEveryN: Number(datasetForm.logEveryN) || 1,
    }
    applyData(await invoke('apply_dataset', payload), true)
    ElMessage.success(tr('主钟数据集与偏差参数已实时应用', 'GM dataset and skew applied live'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function triggerAnnounce() {
  try {
    const r = await invoke('trigger_announce')
    applyData(r, false)
    ElMessage.success(tr(`已发送 Announce（目标数=${r?.sent ?? 0}）`, `Sent Announce (targets=${r?.sent ?? 0})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function triggerSync() {
  try {
    const r = await invoke('trigger_sync')
    applyData(r, false)
    ElMessage.success(tr(`已发送 Sync${liveClock.twoStep ? ' + Follow_Up' : ''}（目标数=${r?.sent ?? 0}）`, `Sent Sync${liveClock.twoStep ? ' + Follow_Up' : ''} (targets=${r?.sent ?? 0})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function setSkewPreset(ns) {
  datasetForm.timeOffsetNs = ns
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance, simRules: [] })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('异常注入配置已保存并实时生效', 'Fault injection config saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Statistics reset'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 PTP 配置文件', 'Select PTP Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('ptp-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认', 'Restored default'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('ptp:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('主时钟与 BMCA 数据集', 'Grandmaster & BMCA')" name="dataset">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card">
          <div class="stat-label">{{ tr('模拟主钟时间 (UTC / 软件时间戳)', 'Simulated GM Time (UTC / SW Timestamp)') }}</div>
          <div class="stat-val mono" style="font-size: 13px">{{ liveClock.serverTimeUtc || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('时钟偏差 (timeOffsetNs)', 'Clock Skew (timeOffsetNs)') }}</div>
          <div class="stat-val mono" style="font-size: 13px" :class="liveClock.timeOffsetNs !== 0 ? 'warn' : 'ok'">
            {{ fmtNs(liveClock.timeOffsetNs) }}
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('BMCA 优先级 / 等级', 'BMCA P1 / Class / P2') }}</div>
          <div class="stat-val mono ok" style="font-size: 13px">
            P1={{ liveClock.priority1 }} · C{{ liveClock.clockClass }} · P2={{ liveClock.priority2 }}
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('模式 / 域号', 'Step Mode / Domain') }}</div>
          <div class="stat-val mono" style="font-size: 13px">
            {{ liveClock.twoStep ? tr('2步 (Sync+FollowUp)', '2-step (Sync+Fup)') : tr('1步 (仅 Sync)', '1-step (Sync only)') }} · D{{ liveClock.domainNumber }}
          </div>
        </div>
      </div>

      <el-alert
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 10px"
        :title="tr('软件时间戳说明：本模拟器基于宿主机 time.Now().UTC() 生成时间戳，存在操作系统调度带来的微秒至毫秒级抖动，并非网卡硬件 PHC 纳秒级授时。currentUtcOffset 仅写入 Announce 报文，不叠加 ±37s 以免单机测试误报偏差。', 'Software Timestamps Notice: Timestamps derive from host time.Now().UTC() with OS scheduling jitter (microseconds to milliseconds), not hardware PHC nanosecond timestamping. currentUtcOffset is placed in Announce messages only and not added to local clock comparisons.')"
      />

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('Grandmaster 时钟数据集与手动触发', 'Grandmaster Dataset & Manual Triggers') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Promotion" :disabled="!running" @click="triggerAnnounce">{{ tr('触发 Announce', 'Send Announce') }}</el-button>
            <el-button size="small" type="success" :icon="Promotion" :disabled="!running" @click="triggerSync">{{ tr('触发 Sync', 'Send Sync') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" type="primary" :icon="Timer" @click="applyDataset">{{ tr('应用数据集', 'Apply Dataset') }}</el-button>
          </div>
        </div>
        <el-form inline label-width="152px">
          <el-form-item label="ClockIdentity">
            <el-input v-model="datasetForm.clockIdentity" class="mono" style="width: 215px" />
          </el-form-item>
          <el-form-item :label="tr('域号 (Domain)', 'Domain Number')">
            <el-input-number v-model="datasetForm.domainNumber" :min="0" :max="255" style="width: 96px" />
          </el-form-item>
          <el-form-item :label="tr('步进模式 (TwoStep)', 'Two-Step Flag')">
            <el-switch v-model="datasetForm.twoStep" :active-text="tr('2步', '2-Step')" :inactive-text="tr('1步', '1-Step')" />
          </el-form-item>
          <el-form-item label="Priority1">
            <el-input-number v-model="datasetForm.priority1" :min="0" :max="255" style="width: 96px" />
          </el-form-item>
          <el-form-item label="ClockClass">
            <el-input-number v-model="datasetForm.clockClass" :min="0" :max="255" style="width: 96px" />
          </el-form-item>
          <el-form-item label="ClockAccuracy">
            <el-select v-model="datasetForm.clockAccuracy" style="width: 175px">
              <el-option v-for="o in clockAccuracyOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="LogVariance">
            <el-input-number v-model="datasetForm.offsetScaledLogVariance" :min="0" :max="65535" style="width: 112px" />
          </el-form-item>
          <el-form-item label="Priority2">
            <el-input-number v-model="datasetForm.priority2" :min="0" :max="255" style="width: 96px" />
          </el-form-item>
          <el-form-item label="TimeSource">
            <el-select v-model="datasetForm.timeSource" style="width: 210px">
              <el-option v-for="o in timeSourceOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="StepsRemoved">
            <el-input-number v-model="datasetForm.stepsRemoved" :min="0" :max="65535" style="width: 96px" />
          </el-form-item>
          <el-form-item label="UTC Offset (s)">
            <el-input-number v-model="datasetForm.utcOffset" :min="-32768" :max="32767" style="width: 100px" />
          </el-form-item>
          <el-form-item :label="tr('模拟偏差 (ns)', 'Simulated Skew (ns)')">
            <el-input-number v-model="datasetForm.timeOffsetNs" :step="1000000" style="width: 165px" />
            <div style="display: inline-flex; gap: 4px; margin-left: 8px">
              <el-button size="small" @click="setSkewPreset(0)">0</el-button>
              <el-button size="small" @click="setSkewPreset(50000000)">+50ms</el-button>
              <el-button size="small" @click="setSkewPreset(-50000000)">-50ms</el-button>
            </div>
          </el-form-item>
          <el-form-item :label="tr('修正域 TC (ns)', 'TC Correction (ns)')">
            <el-input-number v-model="datasetForm.correctionFieldNs" :step="1000" style="width: 145px" />
          </el-form-item>
          <el-form-item :label="tr('Announce 周期(ms)', 'Announce Intv (ms)')">
            <el-input-number v-model="datasetForm.announceIntervalMs" :min="0" :max="60000" :step="250" style="width: 112px" />
          </el-form-item>
          <el-form-item :label="tr('Sync 周期(ms)', 'Sync Intv (ms)')">
            <el-input-number v-model="datasetForm.syncIntervalMs" :min="0" :max="60000" :step="250" style="width: 112px" />
          </el-form-item>
        </el-form>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('对端 PortIdentity', 'Peer PortIdentity')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="faultErrorOptions"
        :target-placeholder="tr('对端 IP:端口或空=全部', 'Peer IP:port or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (ptp-server.json)', 'Defaults to protocolSim/ptp-server.json next to executable') }}</span>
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
        <div class="section-title">{{ tr('监听与传输参数（IEEE 1588-2008 / 2019）', 'Listen & Transport Settings (IEEE 1588-2008 / 2019)') }}</div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('Event 端口 (319)', 'Event Port (319)')"><el-input-number v-model="config.eventPort" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('General 端口 (320)', 'General Port (320)')"><el-input-number v-model="config.generalPort" :min="0" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('协议修订版', 'Minor Version')">
            <el-select v-model="config.minorVersionPTP" style="width: 145px">
              <el-option :value="0" label="1588-2008 (v2.0)" />
              <el-option :value="1" label="1588-2019 (v2.1)" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('IPv4 组播', 'IPv4 Multicast')">
            <el-switch v-model="config.multicastEnabled" :disabled="running" :active-text="tr('启用', 'On')" :inactive-text="tr('单播回环', 'Unicast')" />
          </el-form-item>
          <el-form-item :label="tr('主组播地址', 'Primary Multicast')">
            <el-input v-model="config.multicastAddr" :disabled="running" class="mono" style="width: 145px" />
          </el-form-item>
          <el-form-item :label="tr('Pdelay 组播地址', 'Pdelay Multicast')">
            <el-input v-model="config.pdelayMulticastAddr" :disabled="running" class="mono" style="width: 145px" />
          </el-form-item>
          <el-form-item :label="tr('日志抽样 (logEveryN)', 'Log Every N')">
            <el-input-number v-model="config.logEveryN" :min="1" :max="1000" style="width: 100px" />
          </el-form-item>
        </el-form>
        <div style="margin-bottom: 10px">
          <div class="muted" style="font-size: 12px; margin-bottom: 4px">{{ tr('静态单播对端列表（可选，每行一个 IP:eventPort 或 IP:eventPort:generalPort；留空则自动学习发来请求的从钟）', 'Static Unicast Peers (optional, one IP:eventPort or IP:eventPort:generalPort per line; blanks auto-learn active slaves)') }}</div>
          <el-input v-model="unicastPeersText" type="textarea" :rows="2" class="mono" placeholder="127.0.0.1:1319:1320" />
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
