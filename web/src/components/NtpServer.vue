<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Timer } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const opOptions = [
  { value: 'CLIENT', label: 'Client (Mode 3)' },
  { value: 'SYM_ACTIVE', label: 'Symmetric Active (Mode 1)' },
  { value: 'BROADCAST', label: 'Broadcast 发送 (Mode 5)' },
]
const kodOptions = [
  { value: 'RATE', label: 'RATE 速率超限 (退避)' },
  { value: 'DENY', label: 'DENY 拒绝访问 (停止)' },
  { value: 'RSTR', label: 'RSTR 策略限制 (停止)' },
  { value: 'INIT', label: 'INIT 尚未同步' },
  { value: 'STEP', label: 'STEP 时钟阶跃' },
]
const leapOptions = [
  { value: 0, label: '0 - 无闰秒警告' },
  { value: 1, label: '1 - 61 秒 (+1s 闰秒)' },
  { value: 2, label: '2 - 59 秒 (-1s 闰秒)' },
  { value: 3, label: '3 - 告警/未同步' },
]
const refIdPresets = ['LOCL', 'GPS', 'ATOM', 'PPS', 'WWVB', 'DCF', '127.0.0.1']

const extraStats = computed(() => [
  { label: 'Client 请求', value: stats.clientReqs ?? 0, tone: 'ok' },
  { label: 'SymActive 请求', value: stats.symActiveReqs ?? 0, tone: 'ok' },
  { label: '广播发送', value: stats.broadcastSent ?? 0 },
  { label: 'KoD 应答', value: stats.kodSent ?? 0, tone: (stats.kodSent ?? 0) > 0 ? 'warn' : '' },
  { label: '短包/坏包', value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
  { label: '忽略请求', value: stats.ignoredReqs ?? 0 },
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
    ElMessage.success('时钟与 KoD 参数已实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
function setOffsetPreset(ms) {
  clockForm.timeOffsetMs = ms
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance, simRules: [] })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('异常注入配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 NTP 配置文件', '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('ntp-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success('已另存为')
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认') }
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
    <el-tab-pane label="时钟与状态" name="clock">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card">
          <div class="stat-label">模拟服务端时间 (UTC)</div>
          <div class="stat-val mono" style="font-size: 13px">{{ liveClock.serverTimeUtc || '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">当前偏移 (timeOffsetMs)</div>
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
          <span>实时时钟偏移与响应参数（仅叠加于 NTP 报文，不修改宿主机时钟）</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新状态</el-button>
            <el-button size="small" type="primary" :icon="Timer" @click="applyClock">应用时钟参数</el-button>
          </div>
        </div>
        <el-form inline label-width="110px">
          <el-form-item label="模拟偏移(ms)">
            <el-input-number v-model="clockForm.timeOffsetMs" :step="500" style="width: 145px" />
            <div style="display: inline-flex; gap: 4px; margin-left: 8px">
              <el-button size="small" @click="setOffsetPreset(0)">0</el-button>
              <el-button size="small" @click="setOffsetPreset(2500)">+2.5s</el-button>
              <el-button size="small" @click="setOffsetPreset(-2500)">-2.5s</el-button>
              <el-button size="small" @click="setOffsetPreset(3600000)">+1h</el-button>
            </div>
          </el-form-item>
          <el-form-item label="Stratum (层级)">
            <el-input-number v-model="clockForm.stratum" :min="0" :max="16" style="width: 96px" />
          </el-form-item>
          <el-form-item label="LI (闰秒指示)">
            <el-select v-model="clockForm.leapIndicator" style="width: 180px">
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
          <el-form-item label="强制 KoD 应答">
            <el-switch v-model="clockForm.kodEnabled" active-text="Stratum=0" />
          </el-form-item>
          <el-form-item v-if="clockForm.kodEnabled || clockForm.stratum === 0" label="KoD 吻死码">
            <el-select v-model="clockForm.kodCode" filterable allow-create style="width: 195px">
              <el-option v-for="k in kodOptions" :key="k.value" :value="k.value" :label="k.label" />
            </el-select>
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-top: 4px">
          Stratum 0 表示 KoD 吻死报文（RFC 5905 §7.4，T2/T3 置 0）；Stratum 1 使用 4 字符 ASCII（如 `GPS`、`LOCL`）；Stratum ≥2 使用上游 IPv4 地址。宿主机当前 UTC：{{ liveClock.hostTimeUtc || '—' }}。
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="客户端模式 / 版本"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="kodOptions"
        target-placeholder="对端 IP:端口或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (ntp-server.json)</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">监听与协议参数（RFC 5905 / RFC 4330）</div>
        <el-form inline label-width="110px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="默认版本 (VN)">
            <el-select v-model="config.version" style="width: 108px">
              <el-option :value="4" label="NTPv4" />
              <el-option :value="3" label="NTPv3" />
            </el-select>
          </el-form-item>
          <el-form-item label="默认 Stratum"><el-input-number v-model="config.stratum" :min="0" :max="16" style="width: 96px" /></el-form-item>
          <el-form-item label="Reference ID"><el-input v-model="config.refId" class="mono" style="width: 120px" /></el-form-item>
          <el-form-item label="初始偏移(ms)"><el-input-number v-model="config.timeOffsetMs" :step="500" style="width: 135px" /></el-form-item>
          <el-form-item label="广播发送">
            <el-switch v-model="config.broadcastEnabled" active-text="Mode 5" />
          </el-form-item>
          <el-form-item label="广播目标地址">
            <el-input v-model="config.broadcastAddr" class="mono" placeholder="224.0.1.1:123" style="width: 165px" />
          </el-form-item>
          <el-form-item label="广播周期(ms)">
            <el-input-number v-model="config.broadcastIntervalMs" :min="200" :max="3600000" :step="500" style="width: 125px" />
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          遵循 RFC 5905/4330：仅使用 UDP（默认 `123`）；对 Client (`Mode 3`) 回复 Server (`Mode 4`)，对 Symmetric Active (`Mode 1`) 回复 Symmetric Passive (`Mode 2`)；异常注入中的「返回错误码」对应 Stratum 0 KoD 报文，「损坏校验码」翻转响应 `Origin Timestamp (T1)` 末字节以验证客户端防伪检测。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
