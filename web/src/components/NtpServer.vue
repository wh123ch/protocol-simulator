<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Timer } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('clock')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])

const liveClock = reactive({
  serverTimeUtc: '',
  hostTimeUtc: '',
  timeOffsetMs: 0,
  stratum: 1,
  leapIndicator: 0,
  refId: 'LOCL',
  kodEnabled: false,
  kodCode: 'RATE',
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
  clientReqs: 0,
  symActiveReqs: 0,
  broadcastSent: 0,
  kodSent: 0,
  badPackets: 0,
  ignoredReqs: 0,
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
  port: 123,
  transport: 'udp',
  version: 4,
  stratum: 1,
  leapIndicator: 0,
  poll: 6,
  precision: -20,
  rootDelayMs: 0,
  rootDispersionMs: 1.5,
  refId: 'LOCL',
  timeOffsetMs: 0,
  kodEnabled: false,
  kodCode: 'RATE',
  broadcastEnabled: false,
  broadcastAddr: '224.0.1.1:123',
  broadcastIntervalMs: 5000,
  governance: defaultGovernance(),
})

const clockForm = reactive({
  timeOffsetMs: 0,
  stratum: 1,
  leapIndicator: 0,
  refId: 'LOCL',
  poll: 6,
  precision: -20,
  rootDelayMs: 0,
  rootDispersionMs: 1.5,
  kodEnabled: false,
  kodCode: 'RATE',
})

const opOptions = computed(() => [
  { value: 'CLIENT', label: 'Client (Mode 3)' },
  { value: 'SYM_ACTIVE', label: 'Symmetric Active (Mode 1)' },
  { value: 'BROADCAST', label: tr('Broadcast 发送 (Mode 5)', 'Broadcast TX (Mode 5)') },
])
const kodOptions = computed(() => [
  { value: 'RATE', label: tr('RATE 速率超限 (退避)', 'RATE Too Fast (backoff)') },
  { value: 'DENY', label: tr('DENY 拒绝访问 (停止)', 'DENY Access Denied (stop)') },
  { value: 'RSTR', label: tr('RSTR 策略限制 (停止)', 'RSTR Restricted (stop)') },
  { value: 'INIT', label: tr('INIT 尚未同步', 'INIT Not Synchronized') },
  { value: 'STEP', label: tr('STEP 时钟阶跃', 'STEP Clock Step') },
])
const leapOptions = computed(() => [
  { value: 0, label: tr('0 - 无闰秒警告', '0 - No warning') },
  { value: 1, label: tr('1 - 61 秒 (+1s 闰秒)', '1 - Last minute has 61s (+1s)') },
  { value: 2, label: tr('2 - 59 秒 (-1s 闰秒)', '2 - Last minute has 59s (-1s)') },
  { value: 3, label: tr('3 - 告警/未同步', '3 - Alarm / unsynchronized') },
])
const refIdPresets = ['LOCL', 'GPS', 'ATOM', 'PPS', 'WWVB', 'DCF', '127.0.0.1']

const extraStats = computed(() => [
  { label: tr('Client 请求', 'Client Reqs'), value: stats.clientReqs ?? 0, tone: 'ok' },
  { label: tr('SymActive 请求', 'SymActive Reqs'), value: stats.symActiveReqs ?? 0, tone: 'ok' },
  { label: tr('广播发送', 'Broadcasts Sent'), value: stats.broadcastSent ?? 0 },
  { label: tr('KoD 应答', 'KoD Replies'), value: stats.kodSent ?? 0, tone: (stats.kodSent ?? 0) > 0 ? 'warn' : '' },
  { label: tr('短包/坏包', 'Bad Packets'), value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
  { label: tr('忽略请求', 'Ignored Reqs'), value: stats.ignoredReqs ?? 0 },
])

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

function syncClockForm(c) {
  if (!c) return
  Object.assign(clockForm, {
    timeOffsetMs: Number(c.timeOffsetMs) || 0,
    stratum: Number(c.stratum ?? 1),
    leapIndicator: Number(c.leapIndicator ?? 0),
    refId: c.refId || 'LOCL',
    poll: Number(c.poll ?? 6),
    precision: Number(c.precision ?? -20),
    rootDelayMs: Number(c.rootDelayMs ?? 0),
    rootDispersionMs: Number(c.rootDispersionMs ?? 1.5),
    kodEnabled: Boolean(c.kodEnabled),
    kodCode: c.kodCode || 'RATE',
  })
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 123,
    version: Number(config.version) || 4,
    stratum: Number(config.stratum ?? 1),
    leapIndicator: Number(config.leapIndicator ?? 0),
    poll: Number(config.poll ?? 6),
    precision: Number(config.precision ?? -20),
    rootDelayMs: Number(config.rootDelayMs ?? 0),
    rootDispersionMs: Number(config.rootDispersionMs ?? 0),
    timeOffsetMs: Number(config.timeOffsetMs ?? 0),
    broadcastIntervalMs: Number(config.broadcastIntervalMs) || 5000,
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
    syncGov(governance)
    syncClockForm(p.config)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function applyClock() {
  try {
    const payload = {
      timeOffsetMs: Number(clockForm.timeOffsetMs) || 0,
      stratum: Number(clockForm.stratum ?? 1),
      leapIndicator: Number(clockForm.leapIndicator ?? 0),
      refId: clockForm.refId.trim(),
      poll: Number(clockForm.poll ?? 6),
      precision: Number(clockForm.precision ?? -20),
      rootDelayMs: Number(clockForm.rootDelayMs ?? 0),
      rootDispersionMs: Number(clockForm.rootDispersionMs ?? 0),
      kodEnabled: Boolean(clockForm.kodEnabled),
      kodCode: clockForm.kodCode,
    }
    const s = await invoke('apply_clock', payload)
    applyData(s, true)
    ElMessage.success(tr('时钟与 KoD 参数已实时生效', 'Clock & KoD settings applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
function setOffsetPreset(ms) {
  clockForm.timeOffsetMs = ms
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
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
    const c = await pickOpenFile(tr('选择 NTP 配置文件', 'Select NTP Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('ntp-server.json', '*.json')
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
  unsubs.push(onEvent('ntp:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('时钟与状态', 'Clock & Status')" name="clock">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card">
          <div class="stat-label">{{ tr('模拟服务端时间 (UTC)', 'Simulated Server Time (UTC)') }}</div>
          <div class="stat-val mono" style="font-size: 13px">{{ liveClock.serverTimeUtc || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('当前偏移 (timeOffsetMs)', 'Current Offset (timeOffsetMs)') }}</div>
          <div class="stat-val" :class="liveClock.timeOffsetMs !== 0 ? 'warn' : 'ok'">
            {{ liveClock.timeOffsetMs >= 0 ? `+${liveClock.timeOffsetMs}` : liveClock.timeOffsetMs }} ms
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Stratum / RefID</div>
          <div class="stat-val mono" :class="liveClock.kodEnabled || liveClock.stratum === 0 ? 'err' : 'ok'">
            S{{ liveClock.stratum }} · {{ liveClock.kodEnabled ? `KoD:${liveClock.kodCode}` : liveClock.refId }}
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Client / SymActive</div>
          <div class="stat-val mono">{{ stats.clientReqs }} / {{ stats.symActiveReqs }}</div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('实时时钟偏移与响应参数（仅叠加于 NTP 报文，不修改宿主机时钟）', 'Live Clock Offset & Response Parameters (applied only to NTP packets; host clock unchanged)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新状态', 'Refresh') }}</el-button>
            <el-button size="small" type="primary" :icon="Timer" @click="applyClock">{{ tr('应用时钟参数', 'Apply Clock') }}</el-button>
          </div>
        </div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('模拟偏移(ms)', 'Clock Offset (ms)')">
            <el-input-number v-model="clockForm.timeOffsetMs" :step="500" style="width: 145px" />
            <div style="display: inline-flex; gap: 4px; margin-left: 8px">
              <el-button size="small" @click="setOffsetPreset(0)">0</el-button>
              <el-button size="small" @click="setOffsetPreset(2500)">+2.5s</el-button>
              <el-button size="small" @click="setOffsetPreset(-2500)">-2.5s</el-button>
              <el-button size="small" @click="setOffsetPreset(3600000)">+1h</el-button>
            </div>
          </el-form-item>
          <el-form-item :label="tr('Stratum (层级)', 'Stratum')">
            <el-input-number v-model="clockForm.stratum" :min="0" :max="16" style="width: 96px" />
          </el-form-item>
          <el-form-item :label="tr('LI (闰秒指示)', 'LI (Leap Ind.)')">
            <el-select v-model="clockForm.leapIndicator" style="width: 220px">
              <el-option v-for="o in leapOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="Reference ID">
            <el-select v-model="clockForm.refId" filterable allow-create default-first-option style="width: 145px" class="mono">
              <el-option v-for="r in refIdPresets" :key="r" :value="r" :label="r" />
            </el-select>
          </el-form-item>
          <el-form-item label="Poll (log₂ s)">
            <el-input-number v-model="clockForm.poll" :min="-4" :max="17" style="width: 96px" />
          </el-form-item>
          <el-form-item label="Precision (log₂ s)">
            <el-input-number v-model="clockForm.precision" :min="-30" :max="0" style="width: 96px" />
          </el-form-item>
          <el-form-item label="Root Delay(ms)">
            <el-input-number v-model="clockForm.rootDelayMs" :step="0.5" :precision="2" style="width: 115px" />
          </el-form-item>
          <el-form-item label="Root Disp(ms)">
            <el-input-number v-model="clockForm.rootDispersionMs" :min="0" :step="0.5" :precision="2" style="width: 115px" />
          </el-form-item>
          <el-form-item :label="tr('强制 KoD 应答', 'Force KoD Reply')">
            <el-switch v-model="clockForm.kodEnabled" active-text="Stratum=0" />
          </el-form-item>
          <el-form-item v-if="clockForm.kodEnabled || clockForm.stratum === 0" :label="tr('KoD 吻死码', 'KoD Code')">
            <el-select v-model="clockForm.kodCode" filterable allow-create style="width: 215px">
              <el-option v-for="k in kodOptions" :key="k.value" :value="k.value" :label="k.label" />
            </el-select>
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-top: 4px">
          {{ tr(`Stratum 0 表示 KoD 吻死报文（RFC 5905 §7.4，T2/T3 置 0）；Stratum 1 使用 4 字符 ASCII（如 \`GPS\`、\`LOCL\`）；Stratum ≥2 使用上游 IPv4 地址。宿主机当前 UTC：${liveClock.hostTimeUtc || '—'}。`, `Stratum 0 indicates a Kiss-o'-Death packet (RFC 5905 §7.4, T2/T3 zeroed); Stratum 1 uses 4 ASCII chars (e.g. GPS, LOCL); Stratum >= 2 uses an upstream IPv4 address. Host UTC: ${liveClock.hostTimeUtc || '—'}.`) }}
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
        :identity-label="tr('客户端模式 / 版本', 'Client Mode / Version')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="kodOptions"
        :target-placeholder="tr('对端 IP:端口或空=全部', 'Peer IP:port or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (ntp-server.json)', 'Defaults to protocolSim/ntp-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与协议参数（RFC 5905 / RFC 4330）', 'Listen & Protocol Settings (RFC 5905 / RFC 4330)') }}</div>
        <el-form inline label-width="148px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('默认版本 (VN)', 'Default Version (VN)')">
            <el-select v-model="config.version" style="width: 108px">
              <el-option :value="4" label="NTPv4" />
              <el-option :value="3" label="NTPv3" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('默认 Stratum', 'Default Stratum')"><el-input-number v-model="config.stratum" :min="0" :max="16" style="width: 96px" /></el-form-item>
          <el-form-item label="Reference ID"><el-input v-model="config.refId" class="mono" style="width: 120px" /></el-form-item>
          <el-form-item :label="tr('初始偏移(ms)', 'Initial Offset (ms)')"><el-input-number v-model="config.timeOffsetMs" :step="500" style="width: 135px" /></el-form-item>
          <el-form-item :label="tr('广播发送', 'Broadcast TX')">
            <el-switch v-model="config.broadcastEnabled" active-text="Mode 5" />
          </el-form-item>
          <el-form-item :label="tr('广播目标地址', 'Broadcast Target')">
            <el-input v-model="config.broadcastAddr" class="mono" placeholder="224.0.1.1:123" style="width: 165px" />
          </el-form-item>
          <el-form-item :label="tr('广播周期(ms)', 'Broadcast Intv (ms)')">
            <el-input-number v-model="config.broadcastIntervalMs" :min="200" :max="3600000" :step="500" style="width: 125px" />
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('遵循 RFC 5905/4330：仅使用 UDP（默认 `123`）；对 Client (`Mode 3`) 回复 Server (`Mode 4`)，对 Symmetric Active (`Mode 1`) 回复 Symmetric Passive (`Mode 2`)；异常注入中的「返回错误码」对应 Stratum 0 KoD 报文，「损坏校验码」翻转响应 `Origin Timestamp (T1)` 末字节以验证客户端防伪检测。', 'Per RFC 5905/4330: UDP only (default 123); replies Mode 4 to Client (Mode 3) and Mode 2 to Symmetric Active (Mode 1). In Fault Injection, "Error Code" sends Stratum 0 KoD and "Corrupt Checksum" flips the last byte of Origin Timestamp (T1) to test anti-spoofing checks.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
