<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const opOptions = [
  { value: '0x01', label: '0x01 登录认证' },
  { value: '0x03', label: '0x03 心跳包' },
  { value: '0x05', label: '0x05 计费模型验证' },
  { value: '0x09', label: '0x09 计费模型请求' },
  { value: '0x13', label: '0x13 实时监测上报' },
  { value: '0x3B', label: '0x3B 交易记录上报' },
]

const errorCodeOptions = [
  { value: '0x01', label: '0x01 失败 / 不一致 / 非法账单' },
]

const simTargets = [
  { value: 'voltage', label: '电压 voltage (V)' },
  { value: 'current', label: '电流 current (A)' },
  { value: 'soc', label: '荷电状态 soc (%)' },
  { value: 'energy', label: '累计电量 energy (kWh)' },
]

const extraStats = computed(() => [
  { label: '充电桩数', value: stats.piles ?? 0 },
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
    ElMessage.success('配置已保存并生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', govPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('治理 / 异常注入配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success('统计已清零')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
    ElMessage.success(`已断开连接 ${id}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 YKC 配置文件', '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('ykc-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success('配置已另存')
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success('已恢复默认配置')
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
    ElMessage.success(res?.summary || '下行指令应答成功')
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
    <el-tab-pane label="接入充电桩与下行控制" name="piles">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">活跃连接</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
          <div class="stat-card"><div class="stat-label">充电桩数</div><div class="stat-val">{{ stats.piles }}</div></div>
          <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
          <div class="stat-card"><div class="stat-label">发送报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        </div>

        <el-table :data="piles" border stripe size="small" max-height="230" highlight-current-row empty-text="等待充电桩登录 (TCP 8768)..." @row-click="selectPile">
          <el-table-column prop="pileNo" label="桩编码" width="160" class-name="mono" />
          <el-table-column prop="gunNo" label="枪号" width="58" align="center" />
          <el-table-column label="在线" width="70" align="center">
            <template #default="{ row }"><el-tag :type="row.online ? 'success' : 'info'" size="small">{{ row.online ? '在线' : '离线' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="84" />
          <el-table-column prop="voltage" label="电压(V)" width="85" class-name="mono" />
          <el-table-column prop="current" label="电流(A)" width="85" class-name="mono" />
          <el-table-column prop="soc" label="SOC(%)" width="75" class-name="mono" />
          <el-table-column prop="energy" label="电量(kWh)" width="102" class-name="mono" />
          <el-table-column prop="trades" label="交易笔数" width="80" align="right" class-name="mono" />
          <el-table-column prop="peer" label="对端地址" min-width="140" class-name="mono" />
          <el-table-column prop="lastSeen" label="最后活跃" width="90" class-name="mono" />
        </el-table>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>平台主动下行控制（点击上方行可快速填入目标桩）</span>
            <span class="muted" style="font-weight: 400; font-size: 11px">若桩编码留空且仅 1 个在线连接，自动选中该连接</span>
          </div>
          <el-form inline label-width="76px">
            <el-form-item label="目标桩号"><el-input v-model="dlForm.pileNo" placeholder="自动/14位BCD" class="mono" style="width: 150px" /></el-form-item>
            <el-form-item label="枪号"><el-input-number v-model="dlForm.gunNo" :min="1" :max="99" style="width: 82px" /></el-form-item>
            <el-form-item label="逻辑卡号"><el-input v-model="dlForm.logicCard" class="mono" style="width: 155px" /></el-form-item>
            <el-form-item label="物理卡(HEX)"><el-input v-model="dlForm.physCardHex" class="mono" style="width: 155px" /></el-form-item>
            <el-form-item label="余额(元)"><el-input-number v-model="dlForm.balanceYuan" :min="0" :precision="2" :step="10" style="width: 108px" /></el-form-item>
          </el-form>
          <div class="toolbar-group" style="flex-wrap: wrap">
            <el-button size="small" type="primary" :disabled="!running" :icon="Promotion" @click="sendDownlink('read_realtime')">0x12 读取实时监测</el-button>
            <el-button size="small" type="success" :disabled="!running" @click="sendDownlink('remote_start', { tradeNo: dlForm.tradeNo, logicCard: dlForm.logicCard, physCardHex: dlForm.physCardHex, balanceYuan: Number(dlForm.balanceYuan) || 100 })">0x34 远程启动充电</el-button>
            <el-button size="small" type="warning" :disabled="!running" @click="sendDownlink('remote_stop')">0x36 远程停机</el-button>
            <el-button size="small" :disabled="!running" @click="sendDownlink('time_sync')">0x56 对时设置</el-button>
          </div>
          <div v-if="lastDownlink" style="margin-top: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="muted" style="font-size: 12px; margin-bottom: 4px">最新下行应答：{{ lastDownlink.summary }}</div>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
              <div><div class="muted" style="font-size: 11px">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastDownlink.reqHex }}</div></div>
              <div><div class="muted" style="font-size: 11px">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastDownlink.rspHex }}</div></div>
            </div>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conn">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :extra-stats="extraStats"
        identity-label="桩编码"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :show-sim="true"
        :sim-targets="simTargets"
        :show-auto-push="false"
        target-placeholder="桩编码或空=全部"
        sim-note="启用后周期更新在线充电桩表中展示的 voltage / current / soc / energy 数值（不伪造 0x12/0x13 报文）。"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (ykc-server.json)</span></div>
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
        <div class="section-title">监听与业务参数</div>
        <el-form inline label-width="110px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
          <el-form-item label="计费模型验证">
            <el-switch v-model="config.billingMatch" active-text="0x00 一致" inactive-text="0x01 不一致" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
