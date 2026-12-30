<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('piles')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const piles = ref([])
const conns = ref([])
const lastDownlink = ref(null)

const dlForm = reactive({
  pileNo: '',
  connId: '',
  gunNo: 1,
  tradeNo: '',
  logicCard: '1000000000000001',
  physCardHex: '00000000D14B0A54',
  balanceYuan: 100,
})

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  activeConns: 0,
  piles: 0,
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
  port: 8768,
  transport: 'tcp',
  billingMatch: true,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: '0x01', label: tr('0x01 登录认证', '0x01 Login Auth') },
  { value: '0x03', label: tr('0x03 心跳包', '0x03 Heartbeat') },
  { value: '0x05', label: tr('0x05 计费模型验证', '0x05 Billing Model Verify') },
  { value: '0x09', label: tr('0x09 计费模型请求', '0x09 Billing Model Request') },
  { value: '0x13', label: tr('0x13 实时监测上报', '0x13 Real-Time Telemetry') },
  { value: '0x3B', label: tr('0x3B 交易记录上报', '0x3B Transaction Record') },
])

const errorCodeOptions = computed(() => [
  { value: '0x01', label: tr('0x01 失败 / 不一致 / 非法账单', '0x01 Failed / Mismatch / Invalid Bill') },
])

const simTargets = computed(() => [
  { value: 'voltage', label: tr('电压 voltage (V)', 'Voltage (V)') },
  { value: 'current', label: tr('电流 current (A)', 'Current (A)') },
  { value: 'soc', label: tr('荷电状态 soc (%)', 'SOC (%)') },
  { value: 'energy', label: tr('累计电量 energy (kWh)', 'Total Energy (kWh)') },
])

const extraStats = computed(() => [
  { label: tr('充电桩数', 'Chargers'), value: stats.piles ?? 0 },
])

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
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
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
    simRules: (config.governance.simRules || []).map((r) => ({ ...r })),
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 8768,
    transport: 'tcp',
    billingMatch: Boolean(config.billingMatch),
    governance: govPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(s, includeConfig = false) {
  if (!s) return
  if (s.stats) Object.assign(stats, s.stats)
  if (Array.isArray(s.piles)) piles.value = s.piles
  if (Array.isArray(s.conns)) conns.value = s.conns
  if (s.listenAddr) listenAddr.value = s.listenAddr
  if (s.configPath !== undefined) configPath.value = s.configPath
  if (s.defaultConfigPath !== undefined) defaultConfigPath.value = s.defaultConfigPath
  if (includeConfig && s.config) {
    const { governance, ...rest } = s.config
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
    ElMessage.success(tr('配置已保存并生效', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', govPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理 / 异常注入配置已保存并实时生效', 'Governance / fault injection config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Stats reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
    ElMessage.success(tr(`已断开连接 ${id}`, `Disconnected ${id}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 YKC 配置文件', 'Select YKC Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('ykc-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('配置已另存', 'Config saved as'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认配置', 'Reset to default config'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function selectPile(row) {
  if (!row) return
  dlForm.pileNo = row.pileNo || ''
  dlForm.connId = row.connId || ''
  dlForm.gunNo = Number(row.gunNo) || 1
}

async function sendDownlink(method, extra = {}) {
  try {
    const res = await invoke(method, {
      pileNo: dlForm.pileNo.trim(),
      connId: dlForm.connId.trim(),
      gunNo: Number(dlForm.gunNo) || 1,
      ...extra,
    })
    lastDownlink.value = res
    if (res?.snapshot) applyData(res.snapshot, false)
    ElMessage.success(res?.summary || tr('下行指令应答成功', 'Downlink command replied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('ykc:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('接入充电桩与下行控制', 'Chargers & Downlink')" name="piles">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('活跃连接', 'Active Conns') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('充电桩数', 'Chargers') }}</div><div class="stat-val">{{ stats.piles }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('发送报文', 'TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        </div>

        <el-table :data="piles" border stripe size="small" max-height="230" highlight-current-row :empty-text="tr('等待充电桩登录 (TCP 8768)...', 'Waiting for charger login (TCP 8768)...')" @row-click="selectPile">
          <el-table-column prop="pileNo" :label="tr('桩编码', 'Charger ID')" width="160" class-name="mono" />
          <el-table-column prop="gunNo" :label="tr('枪号', 'Gun')" width="58" align="center" />
          <el-table-column :label="tr('在线', 'Online')" width="76" align="center">
            <template #default="{ row }"><el-tag :type="row.online ? 'success' : 'info'" size="small">{{ row.online ? tr('在线', 'Online') : tr('离线', 'Offline') }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="status" :label="tr('状态', 'Status')" width="98">
            <template #default="{ row }">{{ mapStatus(row.status) }}</template>
          </el-table-column>
          <el-table-column prop="voltage" :label="tr('电压(V)', 'Voltage (V)')" width="98" class-name="mono" />
          <el-table-column prop="current" :label="tr('电流(A)', 'Current (A)')" width="98" class-name="mono" />
          <el-table-column prop="soc" label="SOC(%)" width="75" class-name="mono" />
          <el-table-column prop="energy" :label="tr('电量(kWh)', 'Energy (kWh)')" width="114" class-name="mono" />
          <el-table-column prop="trades" :label="tr('交易笔数', 'Trades')" width="84" align="right" class-name="mono" />
          <el-table-column prop="peer" :label="tr('对端地址', 'Peer Address')" min-width="140" class-name="mono" />
          <el-table-column prop="lastSeen" :label="tr('最后活跃', 'Last Seen')" width="98" class-name="mono" />
        </el-table>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('平台主动下行控制（点击上方行可快速填入目标桩）', 'Platform Downlink Control (click a row above to fill target charger)') }}</span>
            <span class="muted" style="font-weight: 400; font-size: 11px">{{ tr('若桩编码留空且仅 1 个在线连接，自动选中该连接', 'If Charger ID is empty and only 1 connection is online, it is selected automatically') }}</span>
          </div>
          <el-form inline label-width="116px">
            <el-form-item :label="tr('目标桩号', 'Target ID')"><el-input v-model="dlForm.pileNo" :placeholder="tr('自动/14位BCD', 'Auto / 14-digit BCD')" class="mono" style="width: 155px" /></el-form-item>
            <el-form-item :label="tr('枪号', 'Gun No')"><el-input-number v-model="dlForm.gunNo" :min="1" :max="99" style="width: 82px" /></el-form-item>
            <el-form-item :label="tr('逻辑卡号', 'Logic Card')"><el-input v-model="dlForm.logicCard" class="mono" style="width: 155px" /></el-form-item>
            <el-form-item :label="tr('物理卡(HEX)', 'Card (HEX)')"><el-input v-model="dlForm.physCardHex" class="mono" style="width: 155px" /></el-form-item>
            <el-form-item :label="tr('余额(元)', 'Balance')"><el-input-number v-model="dlForm.balanceYuan" :min="0" :precision="2" :step="10" style="width: 108px" /></el-form-item>
          </el-form>
          <div class="toolbar-group" style="flex-wrap: wrap">
            <el-button size="small" type="primary" :disabled="!running" :icon="Promotion" @click="sendDownlink('read_realtime')">{{ tr('0x12 读取实时监测', '0x12 Read Real-Time') }}</el-button>
            <el-button size="small" type="success" :disabled="!running" @click="sendDownlink('remote_start', { tradeNo: dlForm.tradeNo, logicCard: dlForm.logicCard, physCardHex: dlForm.physCardHex, balanceYuan: Number(dlForm.balanceYuan) || 100 })">{{ tr('0x34 远程启动充电', '0x34 Remote Start') }}</el-button>
            <el-button size="small" type="warning" :disabled="!running" @click="sendDownlink('remote_stop')">{{ tr('0x36 远程停机', '0x36 Remote Stop') }}</el-button>
            <el-button size="small" :disabled="!running" @click="sendDownlink('time_sync')">{{ tr('0x56 对时设置', '0x56 Time Sync') }}</el-button>
          </div>
          <div v-if="lastDownlink" style="margin-top: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="muted" style="font-size: 12px; margin-bottom: 4px">{{ tr('最新下行应答：', 'Latest downlink reply: ') }}{{ lastDownlink.summary }}</div>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
              <div><div class="muted" style="font-size: 11px">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastDownlink.reqHex }}</div></div>
              <div><div class="muted" style="font-size: 11px">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastDownlink.rspHex }}</div></div>
            </div>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conn">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :extra-stats="extraStats"
        :identity-label="tr('桩编码', 'Charger ID')"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :show-sim="true"
        :sim-targets="simTargets"
        :show-auto-push="false"
        :target-placeholder="tr('桩编码或空=全部', 'Charger ID or empty = all')"
        :sim-note="tr('启用后周期更新在线充电桩表中展示的 voltage / current / soc / energy 数值（不伪造 0x12/0x13 报文）。', 'Periodically updates voltage / current / soc / energy displayed in the online chargers table (does not forge 0x12/0x13 frames).')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (ykc-server.json)', 'Default: protocolSim/ykc-server.json beside app binary') }}</span></div>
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
        <div class="section-title">{{ tr('监听与业务参数', 'Listen & Protocol Parameters') }}</div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('计费模型验证', 'Billing Model Match')">
            <el-switch v-model="config.billingMatch" :active-text="tr('0x00 一致', '0x00 Match')" :inactive-text="tr('0x01 不一致', '0x01 Mismatch')" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
