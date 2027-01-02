<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Lightning } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('stream')
const configPath = ref('')
const listenAddr = ref('')
const conns = ref([])

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
})

const state = reactive({
  running: false, transport: 'l2', listenAddr: '', smpCnt: 0, sampleRateHz: 4000, frameRateHz: 50,
  actualFps: 0, qualityHex: '0x00000000', qualityText: 'Good (0x0000)', smpSynch: 2, simulated: false,
  publishedAsdus: 0, subscriberCount: 0, channels: [],
})

function defaultGovernance() {
  return {
    maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: ['127.0.0.1', '::1'], ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [],
  }
}

const config = reactive({
  host: '127.0.0.1',
  transport: 'l2',
  udpPort: 10289,
  udpTarget: '',
  l2Adapter: '',
  l2Mac: '',
  dstMac: '01:0C:CD:04:00:01',
  useVlan: true,
  vlanPrio: 4,
  vlanId: 0,
  appId: 0x4000,
  svId: 'MU01_SV01',
  datSet: 'MU01_LD0/LLN0$PhsMeas1',
  includeDatSet: false,
  includeRefrTm: false,
  includeSmpRate: false,
  includeSmpMod: false,
  confRev: 1,
  smpSynch: 2,
  smpMod: 0,
  noAsdu: 1,
  frequencyHz: 50,
  samplesPerCycle: 80,
  frameRateHz: 50,
  logSampleEveryN: 10,
  simulatedBit: false,
  forceSmpSynch0: false,
  waveform: {
    iaRms: 100, ibRms: 100, icRms: 100, inRms: 0,
    iaPhaseDeg: 0, ibPhaseDeg: -120, icPhaseDeg: 120, inPhaseDeg: 0,
    vaRms: 57.735, vbRms: 57.735, vcRms: 57.735, vnRms: 0,
    vaPhaseDeg: 0, vbPhaseDeg: -120, vcPhaseDeg: 120, vnPhaseDeg: 0,
  },
  quality: {
    validity: 'good', overflow: false, outOfRange: false, badReference: false, oscillatory: false,
    failure: false, oldData: false, inconsistent: false, inaccurate: false, substituted: false,
    test: false, operatorBlocked: false, derived: false,
  },
  governance: defaultGovernance(),
})

const appIdHex = computed({
  get: () => `0x${Number(config.appId || 0).toString(16).toUpperCase().padStart(4, '0')}`,
  set: (v) => {
    const cleaned = String(v || '').trim().replace(/^0x/i, '')
    const n = parseInt(cleaned, 16)
    if (!Number.isNaN(n) && n >= 0 && n <= 0xFFFF) config.appId = n
  },
})

const validityOptions = computed(() => [
  { value: 'good', label: tr('Good (00 正常)', 'Good (00)') },
  { value: 'invalid_bw', label: tr('Invalid BW (01 兼容无效)', 'Invalid BW (01)') },
  { value: 'invalid', label: tr('Invalid (10 无效)', 'Invalid (10)') },
  { value: 'questionable', label: tr('Questionable (11 可疑)', 'Questionable (11)') },
])

const smpSynchOptions = computed(() => [
  { value: 0, label: tr('0 — 未同步 (none)', '0 — None') },
  { value: 1, label: tr('1 — 本地同步 (local)', '1 — Local') },
  { value: 2, label: tr('2 — 全局同步 (global)', '2 — Global') },
])

const opOptions = computed(() => [
  { value: 'SV_PUBLISH', label: tr('SV_PUBLISH (发布帧)', 'SV_PUBLISH (Publish frame)') },
])

const errorCodeOptions = computed(() => [
  { value: 'invalid', label: tr('Quality Invalid + smpSynch=0', 'Quality Invalid + smpSynch=0') },
  { value: 'smpsynch0', label: tr('smpSynch=0 (失步)', 'smpSynch=0 (Sync loss)') },
  { value: 'smpcnt_jump', label: tr('smpCnt 跳变 (+5)', 'smpCnt jump (+5)') },
])

const extraStats = computed(() => [
  { label: tr('已发 ASDU', 'Published ASDUs'), value: state.publishedAsdus, tone: 'ok' },
  { label: tr('实际帧率 (fps)', 'Actual FPS'), value: state.actualFps },
  { label: tr('当前 smpCnt', 'Current smpCnt'), value: state.smpCnt },
  { label: tr('同步状态', 'smpSynch'), value: state.smpSynch, tone: state.smpSynch === 0 ? 'warn' : 'ok' },
])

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
    udpPort: Number(config.udpPort),
    vlanPrio: Number(config.vlanPrio),
    vlanId: Number(config.vlanId),
    appId: Number(config.appId),
    confRev: Number(config.confRev),
    smpSynch: Number(config.smpSynch),
    smpMod: Number(config.smpMod),
    noAsdu: Number(config.noAsdu),
    frequencyHz: Number(config.frequencyHz),
    samplesPerCycle: Number(config.samplesPerCycle),
    frameRateHz: Number(config.frameRateHz),
    logSampleEveryN: Number(config.logSampleEveryN),
    waveform: {
      iaRms: Number(config.waveform.iaRms), ibRms: Number(config.waveform.ibRms), icRms: Number(config.waveform.icRms), inRms: Number(config.waveform.inRms),
      iaPhaseDeg: Number(config.waveform.iaPhaseDeg), ibPhaseDeg: Number(config.waveform.ibPhaseDeg), icPhaseDeg: Number(config.waveform.icPhaseDeg), inPhaseDeg: Number(config.waveform.inPhaseDeg),
      vaRms: Number(config.waveform.vaRms), vbRms: Number(config.waveform.vbRms), vcRms: Number(config.waveform.vcRms), vnRms: Number(config.waveform.vnRms),
      vaPhaseDeg: Number(config.waveform.vaPhaseDeg), vbPhaseDeg: Number(config.waveform.vbPhaseDeg), vcPhaseDeg: Number(config.waveform.vcPhaseDeg), vnPhaseDeg: Number(config.waveform.vnPhaseDeg),
    },
    quality: { ...config.quality },
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyCfg(c) {
  if (!c) return
  const { governance, waveform, quality, ...rest } = c
  Object.assign(config, rest)
  if (waveform) Object.assign(config.waveform, waveform)
  if (quality) Object.assign(config.quality, quality)
  syncGovFromServer(governance)
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot')
  if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  conns.value = Array.isArray(s.conns) ? s.conns : []
  if (s.state) Object.assign(state, s.state)
  if (s.stats) Object.assign(stats, s.stats)
}

async function applyLive() {
  try {
    const s = await invoke('apply_live_params', {
      quality: { ...config.quality },
      waveform: { ...buildConfigPayload().waveform },
      smpSynch: Number(config.smpSynch),
      simulatedBit: Boolean(config.simulatedBit),
      forceSmpSynch0: Boolean(config.forceSmpSynch0),
    })
    if (s?.state) Object.assign(state, s.state)
    ElMessage.success(tr('已实时生效波形与品质位参数', 'Waveform & quality flags updated live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function injectJump(delta = 5) {
  try {
    const st = await invoke('inject_smpcnt_jump', { delta })
    if (st) Object.assign(state, st)
    ElMessage.warning(tr(`已注入 smpCnt 跳变 (+${delta})`, `Injected smpCnt jump (+${delta})`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    if (s?.stats) Object.assign(stats, s.stats)
    ElMessage.success(tr('治理与故障注入规则已保存并生效', 'Governance & fault rules saved and active'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    const s = await invoke('reset_stats')
    if (s?.stats) Object.assign(stats, s.stats)
    if (s?.state) Object.assign(state, s.state)
    if (Array.isArray(s?.conns)) conns.value = s.conns
    ElMessage.success(tr('统计已清零', 'Stats reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSave() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success(tr('已保存 sv-server.json', 'Saved sv-server.json'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReset() {
  try {
    applyCfg(await invoke('reset_config'))
    ElMessage.success(tr('已恢复默认配置', 'Default config restored'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('sv:server_state', (st) => { if (st) Object.assign(state, st) }))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('合并单元 (MU) 波形与品质', 'MU Waveform & Quality')" name="stream">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('发布帧数 / ASDU', 'Frames / ASDUs') }}</div><div class="stat-val ok">{{ stats.totalTx }} / {{ state.publishedAsdus }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('当前 smpCnt / 采样率', 'smpCnt / Sample Rate') }}</div><div class="stat-val">{{ state.smpCnt }} <span class="muted" style="font-size: 11px">/ {{ state.sampleRateHz }}Hz</span></div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('实际帧率 (fps)', 'Actual FPS') }}</div><div class="stat-val">{{ state.actualFps }} <span class="muted" style="font-size: 11px">({{ tr('目标', 'target') }} {{ config.frameRateHz }})</span></div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('Quality / smpSynch', 'Quality / smpSynch') }}</div><div class="stat-val mono" :class="(state.smpSynch === 0 || state.qualityHex !== '0x00000000') ? 'warn' : 'ok'" style="font-size: 12px">{{ state.qualityHex }} · {{ state.smpSynch }}</div></div>
      </div>

      <div class="toolbar">
        <span class="muted mono">{{ listenAddr || (config.transport === 'l2' ? `l2://0x88BA APPID=${appIdHex}` : `udp-sim://${config.host}:${config.udpPort}`) }}</span>
        <div class="toolbar-group">
          <el-button size="small" type="warning" :icon="Lightning" :disabled="!running" @click="injectJump(5)">{{ tr('注入 smpCnt 跳变 (+5)', 'Jump smpCnt (+5)') }}</el-button>
          <el-button size="small" type="primary" @click="applyLive">{{ tr('实时生效波形与品质', 'Apply Live') }}</el-button>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
      </div>

      <el-alert
        v-if="config.transport === 'udp-sim'"
        type="info"
        :closable="false"
        show-icon
        style="margin-bottom: 8px"
        :title="tr('当前为可选 UDP 回环仿真模式（非 IEC 61850 标准二层 0x88BA，仅用于无 Npcap 的本地/CI 联调）', 'Optional UDP Loopback Simulation active (non-standard; for local/CI testing without Npcap)')"
      />

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title">{{ tr('三相 + 中性线正弦波 (PhsMeas1: 电流 1mA/LSB, 电压 10mV/LSB)', '3-Phase + Neutral Sinusoid (PhsMeas1: 1mA/LSB Current, 10mV/LSB Voltage)') }}</div>
        <div style="display: grid; grid-template-columns: repeat(4, minmax(150px, 1fr)); gap: 6px 12px">
          <div><span class="muted">Ia RMS (A) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.iaRms" :step="10" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.iaPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
          <div><span class="muted">Ib RMS (A) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.ibRms" :step="10" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.ibPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
          <div><span class="muted">Ic RMS (A) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.icRms" :step="10" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.icPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
          <div><span class="muted">In RMS (A) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.inRms" :step="5" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.inPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
          <div><span class="muted">Va RMS (V) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.vaRms" :step="5" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.vaPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
          <div><span class="muted">Vb RMS (V) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.vbRms" :step="5" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.vbPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
          <div><span class="muted">Vc RMS (V) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.vcRms" :step="5" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.vcPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
          <div><span class="muted">Vn RMS (V) / Deg</span><div style="display:flex;gap:4px"><el-input-number v-model="config.waveform.vnRms" :step="5" size="small" :controls="false" style="width:76px" /><el-input-number v-model="config.waveform.vnPhaseDeg" :step="15" size="small" :controls="false" style="width:66px" /></div></div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">{{ tr('Quality 品质位与同步状态注入 (IEC 61850-9-2 Table 21)', 'Quality Bits & Sync Fault Injection (IEC 61850-9-2 Table 21)') }}</div>
        <div class="toolbar-group" style="flex-wrap: wrap; gap: 10px; margin-bottom: 6px">
          <span class="muted">Validity</span>
          <el-select v-model="config.quality.validity" size="small" style="width: 175px">
            <el-option v-for="o in validityOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
          <span class="muted">smpSynch</span>
          <el-select v-model="config.smpSynch" size="small" style="width: 165px">
            <el-option v-for="o in smpSynchOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
          <el-checkbox v-model="config.simulatedBit" size="small">{{ tr('Reserved1 S位 (Simulated)', 'Reserved1 S-bit (Simulated)') }}</el-checkbox>
          <el-checkbox v-model="config.forceSmpSynch0" size="small">{{ tr('强制失步 (smpSynch=0)', 'Force Sync Loss (0)') }}</el-checkbox>
        </div>
        <div style="display: flex; flex-wrap: wrap; gap: 6px 14px">
          <el-checkbox v-model="config.quality.test" size="small">Test (b11)</el-checkbox>
          <el-checkbox v-model="config.quality.derived" size="small">Derived (b13)</el-checkbox>
          <el-checkbox v-model="config.quality.overflow" size="small">Overflow (b2)</el-checkbox>
          <el-checkbox v-model="config.quality.outOfRange" size="small">OutOfRange (b3)</el-checkbox>
          <el-checkbox v-model="config.quality.badReference" size="small">BadRef (b4)</el-checkbox>
          <el-checkbox v-model="config.quality.oscillatory" size="small">Oscillatory (b5)</el-checkbox>
          <el-checkbox v-model="config.quality.failure" size="small">Failure (b6)</el-checkbox>
          <el-checkbox v-model="config.quality.oldData" size="small">OldData (b7)</el-checkbox>
          <el-checkbox v-model="config.quality.inconsistent" size="small">Inconsistent (b8)</el-checkbox>
          <el-checkbox v-model="config.quality.inaccurate" size="small">Inaccurate (b9)</el-checkbox>
          <el-checkbox v-model="config.quality.substituted" size="small">Substituted (b10)</el-checkbox>
          <el-checkbox v-model="config.quality.operatorBlocked" size="small">OpBlocked (b12)</el-checkbox>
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
        :identity-label="tr('订阅端 / 组播目标', 'Subscriber / Target')"
        :extra-stats="extraStats"
        :show-access-control="false"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('svID 或空=全部', 'svID or empty = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'sv-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" @click="onReset">{{ tr('恢复默认', 'Reset Defaults') }}</el-button>
          <el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>

      <div class="section-card">
        <el-form size="small" :inline="true" label-width="118px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 195px">
              <el-option value="l2" :label="tr('L2 (Npcap 0x88BA)', 'L2 (Npcap 0x88BA)')" />
              <el-option value="udp-sim" :label="tr('UDP 回环仿真 (非标准)', 'UDP Loopback Sim')" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.transport === 'udp-sim'" :label="tr('UDP 仿真端口', 'UDP Sim Port')">
            <el-input-number v-model="config.udpPort" :disabled="running" :min="1" :max="65535" />
          </el-form-item>
          <el-form-item v-if="config.transport === 'udp-sim'" :label="tr('固定目标(可选)', 'Fixed Peer (opt.)')">
            <el-input v-model="config.udpTarget" :disabled="running" class="mono" style="width: 160px" placeholder="127.0.0.1:10290" />
          </el-form-item>
        </el-form>
        <L2AdapterBar v-if="config.transport === 'l2'" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" style="margin-top: 6px" />
      </div>

      <div class="section-card" style="margin-top: 8px">
        <div class="section-title">{{ tr('SV 报文头与采样 Profile', 'SV Header & Sampling Profile') }}</div>
        <el-form size="small" :inline="true" label-width="122px">
          <el-form-item label="svID"><el-input v-model="config.svId" class="mono" style="width: 145px" /></el-form-item>
          <el-form-item label="APPID (Hex)"><el-input v-model="appIdHex" class="mono" style="width: 96px" /></el-form-item>
          <el-form-item :label="tr('目的组播 MAC', 'Dst Multicast MAC')"><el-input v-model="config.dstMac" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item label="confRev"><el-input-number v-model="config.confRev" :min="1" :max="4294967295" style="width: 115px" /></el-form-item>
          <el-form-item label="802.1Q VLAN"><el-switch v-model="config.useVlan" /></el-form-item>
          <el-form-item v-if="config.useVlan" label="VLAN Prio"><el-input-number v-model="config.vlanPrio" :min="0" :max="7" style="width: 85px" /></el-form-item>
          <el-form-item v-if="config.useVlan" label="VLAN ID"><el-input-number v-model="config.vlanId" :min="0" :max="4095" style="width: 95px" /></el-form-item>
          <el-form-item label="noASDU">
            <el-select v-model="config.noAsdu" style="width: 95px">
              <el-option :value="1" label="1" />
              <el-option :value="8" label="8" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('工频 (Hz)', 'Grid Freq (Hz)')">
            <el-select v-model="config.frequencyHz" style="width: 95px">
              <el-option :value="50" label="50 Hz" />
              <el-option :value="60" label="60 Hz" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('点/周波', 'Samples/Cycle')">
            <el-select v-model="config.samplesPerCycle" style="width: 115px">
              <el-option :value="80" label="80 (4000/4800)" />
              <el-option :value="256" label="256 (PQ)" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('发帧速率 (fps)', 'Frame Rate (fps)')">
            <el-input-number v-model="config.frameRateHz" :min="1" :max="4000" :step="10" style="width: 110px" />
          </el-form-item>
          <el-form-item :label="tr('日志抽样 (每N帧)', 'Log Every N')">
            <el-input-number v-model="config.logSampleEveryN" :min="1" :max="1000" style="width: 100px" />
          </el-form-item>
          <el-form-item label="datSet"><el-input v-model="config.datSet" class="mono" style="width: 210px" /></el-form-item>
          <el-form-item :label="tr('可选字段', 'Optional Tags')">
            <el-checkbox v-model="config.includeDatSet" size="small">datSet</el-checkbox>
            <el-checkbox v-model="config.includeRefrTm" size="small">refrTm</el-checkbox>
            <el-checkbox v-model="config.includeSmpRate" size="small">smpRate</el-checkbox>
            <el-checkbox v-model="config.includeSmpMod" size="small">smpMod</el-checkbox>
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 11px; margin-top: 4px">
          {{ tr('注：Windows 非实时操作系统定时器存在 ms 级抖动，默认 50 fps 以兼顾 CPU 与日志流畅性（波形角度仍严格按 80/256 点/周波推进）。', 'Note: Windows non-RT OS timers have ms-level jitter; default 50 fps keeps CPU/logs smooth while waveform phase advances coherently per 80/256 spc.') }}
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
