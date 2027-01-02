<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('services')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const subs = ref([])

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
  sdFindCount: 0,
  activeSubs: 0,
  notifSent: 0,
  errorReplies: 0,
  offersSent: 0,
})

const stateForm = reactive({
  speed: 65.5,
  rpm: 2200,
  driveMode: 1,
  gear: 4,
  tripResetCount: 0,
  cabinTemp: 23.5,
  targetTemp: 22.0,
  acOn: true,
})

const pushForm = reactive({
  serviceId: '0x1234',
  eventgroupId: '0x0001',
  eventId: '0x8001',
  payloadHex: '',
  payloadText: '',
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
  port: 30490,
  transport: 'both',
  sdEnabled: true,
  sdPort: 0,
  sdMulticastEnabled: false,
  sdMulticastGroup: '224.224.224.245',
  offerIntervalMs: 3000,
  offerTtl: 10,
  eventIntervalMs: 2000,
  maxPayloadBytes: 1048576,
  services: [],
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [
  { value: 'both', label: tr('TCP + UDP (双协议)', 'TCP + UDP (Both)') },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
])

const effectiveConnTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

const extraStats = computed(() => [
  { label: tr('SD Find 请求', 'SD Find Reqs'), value: stats.sdFindCount ?? 0 },
  { label: tr('SD Offer 发送', 'SD Offers Sent'), value: stats.offersSent ?? 0 },
  { label: tr('活跃订阅数', 'Active Subs'), value: stats.activeSubs ?? 0, tone: 'ok' },
  { label: tr('推送通知数', 'Notifications'), value: stats.notifSent ?? 0, tone: 'ok' },
  { label: tr('ERROR 应答', 'Error Replies'), value: stats.errorReplies ?? 0, tone: 'warn' },
])

const opOptions = computed(() => [
  { value: 'REQUEST', label: tr('REQUEST (0x00 RPC 请求)', 'REQUEST (0x00 RPC)') },
  { value: 'REQUEST_NO_RETURN', label: tr('REQUEST_NO_RETURN (0x01)', 'REQUEST_NO_RETURN (0x01)') },
  { value: 'SD_FIND', label: tr('SD FindService (0x00)', 'SD FindService (0x00)') },
  { value: 'SD_SUBSCRIBE', label: tr('SD SubscribeEventgroup (0x06)', 'SD SubscribeEventgroup (0x06)') },
  { value: 'NOTIFICATION', label: tr('NOTIFICATION (0x02 事件推送)', 'NOTIFICATION (0x02 Event)') },
])

const errorCodeOptions = computed(() => [
  { value: '0x01', label: '0x01 E_NOT_OK' },
  { value: '0x02', label: '0x02 E_UNKNOWN_SERVICE' },
  { value: '0x03', label: '0x03 E_UNKNOWN_METHOD' },
  { value: '0x04', label: '0x04 E_NOT_READY' },
  { value: '0x05', label: '0x05 E_NOT_REACHABLE' },
  { value: '0x06', label: '0x06 E_TIMEOUT' },
  { value: '0x07', label: '0x07 E_WRONG_PROTOCOL_VERSION' },
  { value: '0x08', label: '0x08 E_WRONG_INTERFACE_VERSION' },
  { value: '0x09', label: '0x09 E_MALFORMED_MESSAGE' },
  { value: '0x0A', label: '0x0A E_WRONG_MESSAGE_TYPE' },
])

const simTargets = computed(() => [
  { value: 'VehicleState.Speed', label: tr('VehicleState.Speed (车速 km/h)', 'VehicleState.Speed (km/h)') },
  { value: 'ClimateControl.Temp', label: tr('ClimateControl.Temp (舱温 °C)', 'ClimateControl.Temp (°C)') },
])

const driveModeOptions = computed(() => [
  { value: 0, label: tr('0 - Eco (经济)', '0 - Eco') },
  { value: 1, label: tr('1 - Comfort (舒适)', '1 - Comfort') },
  { value: 2, label: tr('2 - Sport (运动)', '2 - Sport') },
])

const hex4 = (n) => '0x' + Number(n || 0).toString(16).toUpperCase().padStart(4, '0')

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
    port: Number(config.port) || 30490,
    sdPort: Number(config.sdPort) || 0,
    offerIntervalMs: Number(config.offerIntervalMs) || 0,
    offerTtl: Number(config.offerTtl) || 10,
    eventIntervalMs: Number(config.eventIntervalMs) || 0,
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applySnap(p) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.subs)) subs.value = p.subs
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.state) Object.assign(stateForm, p.state)
  if (Array.isArray(p.config?.services)) config.services = p.config.services
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance, ...rest } = s.config
      Object.assign(config, rest)
      syncGovFromServer(governance)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    applySnap(s)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (r?.configPath) configPath.value = r.configPath
    applySnap(r)
    ElMessage.success(tr('配置已保存并生效', 'Configuration saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const r = await invoke('save_governance', buildGovernancePayload())
    if (r?.config?.governance) syncGovFromServer(r.config.governance)
    applySnap(r)
    ElMessage.success(tr('治理与仿真配置已保存并实时生效', 'Governance & simulation config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { applySnap(await invoke('reset_stats')); ElMessage.success(tr('统计已清零', 'Statistics cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applySnap(await invoke('disconnect_conn', { id })); ElMessage.success(tr('已断开连接', 'Connection closed')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 SOME/IP 配置文件', 'Select SOME/IP Config File'), '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('someip-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存为配置文件', 'Saved configuration file as')) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Restored default configuration')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function updateState() {
  try {
    applySnap(await invoke('update_state', {
      speed: Number(stateForm.speed),
      rpm: Number(stateForm.rpm),
      driveMode: Number(stateForm.driveMode),
      gear: Number(stateForm.gear),
      cabinTemp: Number(stateForm.cabinTemp),
      targetTemp: Number(stateForm.targetTemp),
      acOn: Boolean(stateForm.acOn),
    }))
    ElMessage.success(tr('服务信号状态已更新', 'Service signal state updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendOffer(stop = false) {
  try {
    applySnap(await invoke('send_offer', { serviceId: 0, stop }))
    ElMessage.success(stop ? tr('已发送 StopOfferService (TTL=0)', 'Sent StopOfferService (TTL=0)') : tr('已发送 OfferService', 'Sent OfferService'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function pushEvent() {
  try {
    const r = await invoke('push_event', { ...pushForm })
    applySnap(r)
    ElMessage.success(tr(`已向 ${r?.pushedCount ?? 0} 个订阅端推送 NOTIFICATION`, `Pushed NOTIFICATION to ${r?.pushedCount ?? 0} subscriber(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('someip:data', (p) => applySnap(p)))
  pollTimer = setInterval(() => { if (props.running) loadSnapshot(false) }, 3000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('服务与事件', 'Services & Events')" name="services">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ tr('注册服务', 'Services') }}</div><div class="stat-val ok">{{ config.services.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('活跃订阅', 'Active Subs') }}</div><div class="stat-val ok">{{ stats.activeSubs }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('SD Offer 发送', 'SD Offers') }}</div><div class="stat-val">{{ stats.offersSent }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('已推送通知', 'Notifications') }}</div><div class="stat-val">{{ stats.notifSent }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('里程重置次数', 'Trip Resets') }}</div><div class="stat-val">{{ stateForm.tripResetCount }}</div></div>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('已注册 AUTOSAR 服务目录', 'Registered AUTOSAR Services') }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :disabled="!running" @click="sendOffer(false)">{{ tr('发送 OfferService', 'Send OfferService') }}</el-button>
            <el-button size="small" type="warning" :disabled="!running" @click="sendOffer(true)">{{ tr('发送 StopOffer (TTL=0)', 'Send StopOffer (TTL=0)') }}</el-button>
          </div>
        </div>
        <el-table :data="config.services" border stripe size="small" max-height="175">
          <el-table-column :label="tr('服务 ID / 名称', 'Service ID / Name')" min-width="180">
            <template #default="{ row }"><span class="mono">{{ hex4(row.serviceId) }}</span> {{ row.name }}</template>
          </el-table-column>
          <el-table-column :label="tr('实例 / 版本', 'Inst / Ver')" width="130" class-name="mono">
            <template #default="{ row }">{{ hex4(row.instanceId) }} v{{ row.majorVersion }}.{{ row.minorVersion }}</template>
          </el-table-column>
          <el-table-column :label="tr('方法 (Methods)', 'Methods')" min-width="230">
            <template #default="{ row }">
              <div v-for="m in row.methods" :key="m.methodId" class="mono" style="font-size: 11px">
                {{ hex4(m.methodId) }} {{ m.name }} <span class="muted">[{{ m.kind === 'ff' ? 'NO_RET' : 'R/R' }}]</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('事件组与事件', 'Eventgroups & Events')" min-width="200">
            <template #default="{ row }">
              <div v-for="eg in row.eventgroups" :key="eg.eventgroupId" class="mono" style="font-size: 11px">
                EG {{ hex4(eg.eventgroupId) }}: {{ (eg.events || []).map((e) => `${hex4(e.eventId)}(${e.name})`).join(', ') }}
              </div>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('演示服务信号状态 & 手动推送 NOTIFICATION (0x02)', 'Demo Service State & Manual NOTIFICATION (0x02)') }}</span>
          <el-button size="small" type="primary" @click="updateState">{{ tr('更新状态', 'Update State') }}</el-button>
        </div>
        <el-form inline label-width="96px">
          <el-form-item :label="tr('车速(km/h)', 'Speed(km/h)')"><el-input-number v-model="stateForm.speed" :precision="1" :min="0" :max="400" style="width: 112px" /></el-form-item>
          <el-form-item label="RPM"><el-input-number v-model="stateForm.rpm" :min="0" :max="12000" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('驾驶模式', 'Drive Mode')">
            <el-select v-model="stateForm.driveMode" style="width: 140px">
              <el-option v-for="o in driveModeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('档位', 'Gear')"><el-input-number v-model="stateForm.gear" :min="0" :max="10" style="width: 82px" /></el-form-item>
          <el-form-item :label="tr('舱内温(°C)', 'Cabin(°C)')"><el-input-number v-model="stateForm.cabinTemp" :precision="1" :min="-30" :max="80" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('目标温(°C)', 'Target(°C)')"><el-input-number v-model="stateForm.targetTemp" :precision="1" :min="15" :max="35" style="width: 100px" /></el-form-item>
          <el-form-item label="AC"><el-switch v-model="stateForm.acOn" /></el-form-item>
        </el-form>
        <el-form inline label-width="96px" style="margin-top: 4px">
          <el-form-item label="ServiceID"><el-input v-model="pushForm.serviceId" class="mono" style="width: 96px" /></el-form-item>
          <el-form-item label="Eventgroup"><el-input v-model="pushForm.eventgroupId" class="mono" style="width: 96px" /></el-form-item>
          <el-form-item label="EventID"><el-input v-model="pushForm.eventId" class="mono" style="width: 96px" /></el-form-item>
          <el-form-item :label="tr('载荷(HEX)', 'Hex Payload')"><el-input v-model="pushForm.payloadHex" class="mono" :placeholder="tr('留空则用实时信号', 'Empty = live state')" style="width: 180px" /></el-form-item>
          <el-form-item>
            <el-button type="success" :icon="Promotion" :disabled="!running" @click="pushEvent">{{ tr('推送事件', 'Push Event') }}</el-button>
          </el-form-item>
        </el-form>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr('当前事件组订阅者', 'Active Eventgroup Subscribers') }} ({{ subs.length }})</span></div>
        <el-table :data="subs" border stripe size="small" max-height="160" :empty-text="tr('暂无订阅者', 'No active subscribers')">
          <el-table-column :label="tr('服务 / EG', 'Service / EG')" min-width="170" class-name="mono">
            <template #default="{ row }">{{ hex4(row.serviceId) }}({{ row.serviceName }}) / {{ hex4(row.eventgroupId) }}</template>
          </el-table-column>
          <el-table-column :label="tr('回调端点', 'Endpoint')" min-width="160" class-name="mono">
            <template #default="{ row }">{{ row.endpointIp }}:{{ row.endpointPort }} ({{ row.l4ProtoName }})</template>
          </el-table-column>
          <el-table-column prop="peer" :label="tr('SD 对端', 'SD Peer')" width="145" class-name="mono" />
          <el-table-column prop="ttl" label="TTL(s)" width="70" align="right" class-name="mono" />
          <el-table-column prop="expiresAt" :label="tr('过期时刻', 'Expires')" width="90" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="effectiveConnTransport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('ClientID 标识', 'ClientID')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
        :governance="config.governance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="effectiveConnTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('IP 或 1234:0001', 'IP or 1234:0001')"
        :sim-targets="simTargets"
        :show-auto-push="true"
        :sim-note="tr('注意：SOME/IP 报头不含校验和，corrupt_checksum 动作通过翻转 ProtocolVersion 字节(偏移12)模拟报头损坏；开启 autoPush 后随仿真周期向已订阅端推送 NOTIFICATION。', 'Note: SOME/IP has no CRC field; corrupt_checksum flips ProtocolVersion (offset 12). Enable autoPush to emit NOTIFICATION frames to subscribers each tick.')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/someip-server.json', 'Defaults to protocolSim/someip-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听与 SOME/IP-SD 服务发现参数', 'Listener & SOME/IP-SD Parameters') }}</div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 168px">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('启用 SOME/IP-SD', 'Enable SD')"><el-switch v-model="config.sdEnabled" :disabled="running" /></el-form-item>
          <el-form-item :label="tr('SD 端口 (0=同主端口)', 'SD Port (0=same)')"><el-input-number v-model="config.sdPort" :min="0" :max="65535" :disabled="running" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('SD 组播', 'SD Multicast')"><el-switch v-model="config.sdMulticastEnabled" :disabled="running" /></el-form-item>
          <el-form-item :label="tr('组播地址', 'Multicast Group')"><el-input v-model="config.sdMulticastGroup" class="mono" style="width: 145px" /></el-form-item>
          <el-form-item :label="tr('Offer 周期(ms,0关)', 'Offer Period (ms)')"><el-input-number v-model="config.offerIntervalMs" :min="0" :max="60000" :step="500" style="width: 112px" /></el-form-item>
          <el-form-item label="Offer TTL(s)"><el-input-number v-model="config.offerTtl" :min="1" :max="3600" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('事件推送周期(ms,0关)', 'Event Period (ms)')"><el-input-number v-model="config.eventIntervalMs" :min="0" :max="60000" :step="500" style="width: 112px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
