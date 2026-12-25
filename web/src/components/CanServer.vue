<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

defineProps({ running: Boolean })
const tab = ref('ecu')
const configPath = ref('')
const listenAddr = ref('')

const bitrateOptions = [10000, 20000, 50000, 100000, 125000, 250000, 500000, 800000, 1000000]
const opOptions = [
  { value: 'RTR', label: 'RTR 远程帧' },
  { value: '0x123', label: '0x123' },
  { value: '0x7DF', label: '0x7DF (OBD)' },
]
const errorCodeOptions = [
  { value: '0x01', label: '注入 SLCAN 错误帧 (e1a)' },
]

function defaultGovernance() {
  return {
    maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: [],
    responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [],
  }
}

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
  errFrames: 0, ctrlCount: 0,
})

const config = reactive({
  portName: '', baudRate: 115200, dataBits: 8, parity: 'N', stopBits: '1', timeoutMs: 1000, frameGapMs: 0,
  canBitrate: 500000, listenOnly: false, rules: [], cyclicFrames: [], governance: defaultGovernance(),
})

const injectForm = reactive({ idHex: '300', isExt: false, isRtr: false, isErr: false, errStr: 'a', state: '', rxCnt: 0, txCnt: 0, dlc: 4, dataHex: 'DE AD BE EF' })

const extraStats = computed(() => [
  { label: 'SLCAN 控制帧', value: stats.ctrlCount ?? 0 },
  { label: '错误帧', value: stats.errFrames ?? 0, tone: (stats.errFrames ?? 0) > 0 ? 'err' : '' },
])

function syncGov(g) {
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || 16,
    ipWhitelistEnabled: false,
    ipWhitelist: [],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 115200,
    dataBits: Number(config.dataBits) || 8,
    canBitrate: Number(config.canBitrate) || 500000,
    rules: config.rules.map((r) => ({ ...r, matchId: Number(r.matchId), replyId: Number(r.replyId) })),
    cyclicFrames: config.cyclicFrames.map((c) => ({ ...c, canId: Number(c.canId), intervalMs: Number(c.intervalMs) || 1000 })),
    governance: { ...config.governance, responseDelayMs: Number(config.governance.responseDelayMs) || 0 },
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) {
    const { governance, ...rest } = s.config
    Object.assign(config, rest)
    config.rules = Array.isArray(s.config.rules) ? s.config.rules.map((r) => ({ ...r })) : []
    config.cyclicFrames = Array.isArray(s.config.cyclicFrames) ? s.config.cyclicFrames.map((c) => ({ ...c })) : []
    syncGov(governance)
  }
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (s.stats) Object.assign(stats, s.stats)
}

async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 can-server.json') }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onReset() {
  try { await invoke('reset_config'); await loadSnapshot(true); ElMessage.success('已恢复默认配置') }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try { await invoke('save_governance', config.governance); await loadSnapshot(false); ElMessage.success('治理规则已保存') }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { await invoke('reset_stats'); await loadSnapshot(false); ElMessage.success('统计已清零') }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onInject() {
  try {
    const id = parseInt(String(injectForm.idHex || '0').replace(/^0x/i, ''), 16) || 0
    await invoke('inject_frame', { ...injectForm, id, dlc: Number(injectForm.dlc), rxCnt: Number(injectForm.rxCnt), txCnt: Number(injectForm.txCnt) })
    ElMessage.success('已发送 CAN 帧')
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addRule() { config.rules.push({ id: `r-${Date.now()}`, enabled: true, matchId: 0x100, isExt: false, matchRtr: false, replyId: 0x101, replyExt: false, dataHex: '01 02' }) }
function addCyclic() { config.cyclicFrames.push({ id: `c-${Date.now()}`, enabled: true, canId: 0x201, isExt: false, dataHex: 'AA 55', intervalMs: 1000 }) }

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="ECU 应答与周期帧" name="ecu">
      <div class="section-card">
        <div class="section-title">手动注入 CAN / SLCAN 错误帧（串口: {{ listenAddr || config.portName || '未打开' }}）</div>
        <div class="toolbar-group">
          <span class="muted">ID(Hex)</span><el-input v-model="injectForm.idHex" size="small" style="width: 90px" class="mono" />
          <el-checkbox v-model="injectForm.isExt" size="small">29b 扩展</el-checkbox>
          <el-checkbox v-model="injectForm.isRtr" size="small">RTR</el-checkbox>
          <el-checkbox v-model="injectForm.isErr" size="small">错误/状态帧</el-checkbox>
          <el-input v-if="!injectForm.isErr" v-model="injectForm.dataHex" size="small" style="width: 150px" class="mono" placeholder="Data Hex" />
          <template v-else>
            <el-input v-model="injectForm.errStr" size="small" style="width: 80px" placeholder="错误码如 bcO" />
            <el-select v-model="injectForm.state" size="small" style="width: 105px" placeholder="或状态">
              <el-option value="" label="错误帧 e" />
              <el-option value="a" label="Active (a)" />
              <el-option value="w" label="Warning (w)" />
              <el-option value="p" label="Passive (p)" />
              <el-option value="b" label="BusOff (b)" />
            </el-select>
          </template>
          <el-button size="small" type="primary" :icon="Promotion" @click="onInject">发送</el-button>
        </div>
      </div>
      <div class="toolbar" style="margin-top: 8px">
        <span class="section-title">自动应答规则（ECU Responder）</span>
        <div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addRule">新增规则</el-button><el-button size="small" type="primary" @click="onSave">保存并应用</el-button></div>
      </div>
      <el-table :data="config.rules" border stripe size="small" max-height="155">
        <el-table-column label="启用" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
        <el-table-column label="匹配 ID" width="90"><template #default="{ row }"><el-input-number v-model="row.matchId" :min="0" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
        <el-table-column label="RTR" width="50" align="center"><template #default="{ row }"><el-checkbox v-model="row.matchRtr" /></template></el-table-column>
        <el-table-column label="应答 ID" width="90"><template #default="{ row }"><el-input-number v-model="row.replyId" :min="0" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
        <el-table-column label="应答数据 (Hex)" min-width="150"><template #default="{ row }"><el-input v-model="row.dataHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.rules.splice($index, 1)" /></template></el-table-column>
      </el-table>
      <div class="toolbar" style="margin-top: 8px">
        <span class="section-title">周期发送帧</span>
        <el-button size="small" :icon="Plus" @click="addCyclic">新增周期帧</el-button>
      </div>
      <el-table :data="config.cyclicFrames" border stripe size="small" max-height="140">
        <el-table-column label="启用" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
        <el-table-column label="CAN ID" width="90"><template #default="{ row }"><el-input-number v-model="row.canId" :min="0" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
        <el-table-column label="周期(ms)" width="90"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="50" :step="100" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
        <el-table-column label="数据 (Hex)" min-width="150"><template #default="{ row }"><el-input v-model="row.dataHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.cyclicFrames.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="stats">
      <ServerConnStatsPane mode="serial" :show-access-control="false" :can-disconnect="false" :running="running" :listen-addr="listenAddr" :stats="stats" :extra-stats="extraStats" @reset-stats="resetStats" />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane mode="serial" :governance="config.governance" :op-options="opOptions" :error-code-options="errorCodeOptions" target-placeholder="CAN ID 或空=全部" sim-note="支持按规则丢弃、延时应答或注入 SLCAN 错误帧 (e1a)。" @save-governance="saveGovernance" />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar">
        <span class="muted">配置：<span class="mono">{{ configPath || 'can-server.json' }}</span>（纯串口 SLCAN，无传输层协议）</span>
        <div class="toolbar-group"><el-button size="small" @click="onReset">恢复默认</el-button><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div>
      </div>
      <div class="section-card">
        <div class="section-title">串口参数（Lawicel SLCAN 默认 115200 8N1）</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
        <div class="toolbar-group" style="margin-top: 8px">
          <span class="muted">CAN 总线速率 (bps)</span>
          <el-select v-model="config.canBitrate" :disabled="running" size="small" style="width: 120px">
            <el-option v-for="b in bitrateOptions" :key="b" :value="b" :label="`${b/1000} kbps`" />
          </el-select>
          <el-checkbox v-model="config.listenOnly" :disabled="running" size="small">Listen-Only 只听模式 (L)</el-checkbox>
        </div>
        <div class="muted" style="margin-top: 6px; font-size: 12px">边界说明：Windows 无原生 SocketCAN，本端通过 Lawicel SLCAN ASCII 串口 (\r) 接入真实 USB-CAN 适配器（仅支持 Classic CAN 2.0A/B；CAN FD 扩展命令暂未启用）。</div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
