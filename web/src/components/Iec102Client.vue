<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('totals')

const config = reactive({
  transport: 'tcp',
  host: '127.0.0.1',
  port: 2404,
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  linkAddr: 1,
  commonAddress: 1,
  requestTimeoutMs: 2000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  autoDrainClass1: true,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  linkReady: false,
  acdPending: false,
  dfcActive: false,
  lastError: '',
  peer: '',
  transport: 'tcp',
  systemTime: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const productSpec = ref(null)
const counters = ref([])
const historyRows = ref([])
const soes = ref([])
const events = ref([])
const polls = ref([])
const lastCmdResult = ref(null)

const query = reactive({
  typeId: 122,
  rad: 11,
  firstIoa: 1,
  lastIoa: 8,
  from: '',
  to: '',
  rawHex: '10 49 01 00 4A 16',
})

const totalTypeOptions = computed(() => [
  { value: 122, label: tr('122 C_CI_NT_2 按时间读运行电量', '122 C_CI_NT_2 Op. Time Range') },
  { value: 123, label: tr('123 C_CI_NU_2 按时间读复位运行', '123 C_CI_NU_2 Reset Op. Range') },
  { value: 120, label: tr('120 C_CI_NR_2 按时间读记账计费', '120 C_CI_NR_2 Acc. Time Range') },
  { value: 121, label: tr('121 C_CI_NS_2 按时间读复位记账', '121 C_CI_NS_2 Reset Acc. Range') },
  { value: 104, label: tr('104 C_CI_NA_2 读最早记账时段', '104 C_CI_NA_2 Oldest Acc.') },
  { value: 105, label: tr('105 C_CI_NB_2 读最早记账(范围)', '105 C_CI_NB_2 Oldest Acc. Range') },
  { value: 112, label: tr('112 C_CI_NI_2 读最早运行时段', '112 C_CI_NI_2 Oldest Op.') },
  { value: 113, label: tr('113 C_CI_NK_2 读最早运行(范围)', '113 C_CI_NK_2 Oldest Op. Range') },
])

const radOptions = computed(() => [
  { value: 11, label: tr('11 累计时段1 (运行)', '11 Period 1 (Op)') },
  { value: 1, label: tr('1 记账/计费时段', '1 Accounting/Billing') },
  { value: 0, label: tr('0 默认', '0 Default') },
])

const pollKindOptions = computed(() => [
  { value: 'totals_op', label: tr('运行电量 (122)', 'Op. Totals (122)') },
  { value: 'totals_acc', label: tr('计费电量 (120)', 'Billing Totals (120)') },
  { value: 'class1', label: tr('排空1级 FC10', 'Drain Class 1') },
  { value: 'class2', label: tr('召2级 FC11', 'Poll Class 2') },
  { value: 'time', label: tr('读时间 (103)', 'Read Time (103)') },
  { value: 'product', label: tr('读规范 (100)', 'Read Spec (100)') },
  { value: 'soe', label: tr('读单点 (101)', 'Read SOE (101)') },
  { value: 'link_status', label: tr('链路状态 FC9', 'Link Status') },
])

const stateLabel = computed(() => {
  if (status.state === 'connected') {
    if (status.linkReady) return tr('链路就绪', 'Link Ready')
    return config.transport === 'serial' ? tr('串口已打开', 'Serial Open') : tr('已连接', 'Connected')
  }
  return mapStatus(status.state)
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 2404,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    linkAddr: Number(config.linkAddr) || 1,
    commonAddress: Number(config.commonAddress) || 1,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 2000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.productSpec !== undefined) productSpec.value = s.productSpec
  if (Array.isArray(s.counters)) counters.value = s.counters
  if (Array.isArray(s.historyRows)) historyRows.value = s.historyRows
  if (Array.isArray(s.soes)) soes.value = s.soes
  if (Array.isArray(s.events)) events.value = s.events
  if (s.lastCmdResult !== undefined) lastCmdResult.value = s.lastCmdResult
  if (includeConfig) {
    if (s.config) Object.assign(config, s.config)
    if (Array.isArray(s.polls)) polls.value = s.polls.map((x) => ({ ...x }))
  }
}

async function runCmd(method, params = {}, okMsg) {
  try {
    const res = await invoke(method, params)
    applySnap(res, false)
    if (okMsg) ElMessage.success(okMsg)
    else if (res?.lastCmdResult?.summary) ElMessage.success(res.lastCmdResult.summary)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({
    id: `p-${Date.now().toString(36)}`,
    name: tr('周期读运行电量', 'Periodic Op Totals'),
    enabled: true,
    kind: 'totals_op',
    rad: 11,
    firstIoa: 1,
    lastIoa: 8,
    intervalMs: 5000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
  })
}

async function applyPolls() {
  try {
    await invoke('set_polls', {
      polls: polls.value.map((x) => ({
        ...x,
        rad: Number(x.rad) || 0,
        firstIoa: Number(x.firstIoa) || 1,
        lastIoa: Number(x.lastIoa) || 8,
        intervalMs: Number(x.intervalMs) || 5000,
      })),
    })
    ElMessage.success(tr('周期任务已下发', 'Polling tasks applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('iec102:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('iec102:client_data', (p) => applySnap(p, false)))
  unsubs.push(onEvent('iec102:polls', (list) => {
    if (Array.isArray(list)) mergePollResults(polls.value, list)
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="muted" style="font-size: 11px; margin-bottom: 6px">
        {{ tr('说明：IEC 60870-5-102（DL/T 719-2000）原标准定义串口 FT 1.2（9600 8E1，2B 链路地址）；TCP 模式为 FT 1.2 over TCP 工程扩展（默认 2404，非 IEC 104 APCI）。', 'Note: IEC 60870-5-102 (DL/T 719-2000) uses serial FT 1.2 (9600 8E1, 2B addr); TCP mode is FT 1.2 over TCP (port 2404), NOT IEC 104 APCI.') }}
      </div>
      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
        <span class="muted">{{ tr('服务端地址', 'Server Addr') }}</span>
        <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" size="small" class="mono" style="width: 132px" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 112px">
          <el-option value="tcp" label="TCP" />
          <el-option value="serial" :label="tr('串口 Serial', 'Serial')" />
        </el-select>
        <template v-if="config.transport === 'tcp'">
          <span class="muted">{{ tr('端口', 'Port') }}</span>
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" :controls="false" size="small" style="width: 68px" />
          <el-checkbox v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
          <span class="muted">{{ tr('间隔(ms)', 'Retry(ms)') }}</span>
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" :controls="false" size="small" style="width: 66px" />
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </template>
      </div>
      <SerialConfigBar v-if="config.transport === 'serial'" :model-value="config" :disabled="running" show-timeout style="margin-bottom: 6px" />

      <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px; margin-bottom: 6px">
        <span class="muted">{{ tr('链路地址 A (2B)', 'Link A (2B)') }}</span><el-input-number v-model="config.linkAddr" :min="0" :max="65534" :controls="false" size="small" style="width: 66px" />
        <span class="muted">CA (2B)</span><el-input-number v-model="config.commonAddress" :min="1" :max="65534" :controls="false" size="small" style="width: 66px" />
        <span class="muted">{{ tr('超时(ms)', 'Timeout') }}</span><el-input-number v-model="config.requestTimeoutMs" :min="150" :max="30000" :controls="false" size="small" style="width: 68px" />
        <span v-if="productSpec" class="mono muted" style="font-size: 11px; margin-left: auto">
          P_MP_NA_2: {{ productSpec.standard }} Mfg={{ productSpec.manufacturer }} Prod={{ productSpec.productId }}
        </span>
      </div>

      <div style="display: flex; align-items: center; gap: 8px; min-height: 24px; margin-bottom: 6px; overflow: hidden">
        <span class="status-pill" style="flex-shrink: 0" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ stateLabel }}
        </span>
        <span class="muted mono" style="font-size: 11px; flex-shrink: 0; min-width: 185px; font-variant-numeric: tabular-nums">
          TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}
        </span>
        <div style="display: flex; align-items: center; gap: 6px; min-width: 140px; flex-shrink: 0">
          <el-tag v-if="status.acdPending" size="small" type="warning" style="cursor: pointer" @click="runCmd('drain_class1')">ACD=1 · {{ tr('点击排空1级', 'Drain C1') }}</el-tag>
          <el-tag v-if="status.dfcActive" size="small" type="danger">DFC=1</el-tag>
        </div>
        <div
          class="mono"
          :title="[status.lastError, lastCmdResult?.summary].filter(Boolean).join(' | ')"
          style="flex: 1; min-width: 0; font-size: 11px; line-height: 22px; height: 22px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; text-align: right"
        >
          <span v-if="status.lastError" style="color: var(--el-color-danger); margin-right: 10px">{{ status.lastError }}</span>
          <span v-if="lastCmdResult?.summary" class="muted">{{ lastCmdResult.summary }}</span>
        </div>
      </div>

      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
        <el-button size="small" type="primary" :disabled="!running" @click="runCmd('init_link')">{{ tr('初始化 (FC=9→0)', 'Init (FC=9->0)') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('reset_link')">{{ tr('复位 FC=0', 'Reset FC=0') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('link_status')">{{ tr('链路状态 FC=9', 'Status FC=9') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('poll_class1')">{{ tr('召1级 FC=10', 'Class 1 FC=10') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('poll_class2')">{{ tr('召2级 FC=11', 'Class 2 FC=11') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('drain_class1')">{{ tr('排空1级', 'Drain C1') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('累计量与查询', 'Totals & Queries')" name="totals">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
            <el-button size="small" :disabled="!running" @click="runCmd('read_product')">{{ tr('读产品规范 100', 'Product 100') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('read_time')">{{ tr('读终端时间 103', 'Read Time 103') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('time_sync', { broadcast: false })">{{ tr('对时 128', 'Sync 128') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('time_sync', { broadcast: true })">{{ tr('广播对时 FC=4', 'Broadcast Sync') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('read_single_points', { typeId: 101, rad: 51 })">{{ tr('读单点 101', 'Read SP 101') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('read_single_points', { typeId: 102, rad: 51, from: query.from, to: query.to })">{{ tr('范围读单点 102', 'SP Range 102') }}</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
            <el-select v-model="query.typeId" size="small" style="width: 235px">
              <el-option v-for="o in totalTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-select v-model="query.rad" size="small" style="width: 158px">
              <el-option v-for="o in radOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <span class="muted">IOA</span>
            <el-input-number v-model="query.firstIoa" :min="0" :max="255" :controls="false" size="small" style="width: 48px" />
            <span class="muted">~</span>
            <el-input-number v-model="query.lastIoa" :min="0" :max="255" :controls="false" size="small" style="width: 48px" />
            <el-input v-model="query.from" size="small" class="mono" style="width: 142px" :placeholder="tr('起始时间(空=全部)', 'From YYYY-MM-DD HH:mm')" />
            <el-input v-model="query.to" size="small" class="mono" style="width: 142px" :placeholder="tr('终止时间(空=全部)', 'To YYYY-MM-DD HH:mm')" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('read_totals', { typeId: query.typeId, rad: query.rad, firstIoa: query.firstIoa, lastIoa: query.lastIoa, from: query.from, to: query.to })">{{ tr('查询累计量', 'Read Totals') }}</el-button>
          </div>
        </div>

        <el-table :data="counters" border stripe size="small" max-height="235" style="margin-bottom: 8px" :empty-text="tr('点击查询累计量或召唤 2 级数据显示最新电量', 'Run Read Totals or Class 2 poll')">
          <el-table-column prop="rad" label="RAD" width="58" align="center" class-name="mono" />
          <el-table-column :label="'TypeID'" width="72" align="center" class-name="mono"><template #default="{ row }">T{{ row.typeId }}</template></el-table-column>
          <el-table-column prop="ioa" label="IOA" width="58" align="center" class-name="mono" />
          <el-table-column prop="value" :label="tr('计数值', 'Counter Value')" width="120" align="right" class-name="mono" />
          <el-table-column prop="flags" :label="tr('品质标志', 'Quality Flags')" min-width="180" class-name="mono" />
          <el-table-column prop="timeText" :label="tr('时段时标 (CP40Time2a)', 'Time (CP40Time2a)')" min-width="175" class-name="mono" />
        </el-table>

        <div style="display: flex; gap: 8px">
          <el-input v-model="query.rawHex" size="small" class="mono" :placeholder="tr('自定义 2B 链路地址 FT 1.2 原始帧 HEX', 'Custom 2B-addr FT 1.2 raw frame HEX')" />
          <el-button size="small" :disabled="!running" @click="runCmd('send_raw', { hex: query.rawHex })">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('历史记录与 SOE', 'History & SOE')" name="history">
        <div style="display: grid; grid-template-columns: 1.3fr 1fr; gap: 8px">
          <el-table :data="historyRows" border stripe size="small" max-height="360" :empty-text="tr('暂无历史累计量明细', 'No history readings yet')">
            <el-table-column prop="rad" label="RAD" width="54" align="center" class-name="mono" />
            <el-table-column prop="ioa" label="IOA" width="54" align="center" class-name="mono" />
            <el-table-column prop="value" :label="tr('值', 'Value')" width="100" align="right" class-name="mono" />
            <el-table-column prop="flags" :label="tr('标志', 'Flags')" min-width="150" class-name="mono" />
            <el-table-column prop="timeText" :label="tr('CP40Time2a', 'CP40Time2a')" min-width="150" class-name="mono" />
          </el-table>
          <el-table :data="soes" border stripe size="small" max-height="360" :empty-text="tr('暂无单点 SOE 事件', 'No single-point SOEs yet')">
            <el-table-column prop="spa" label="SPA" width="54" align="center" class-name="mono" />
            <el-table-column :label="tr('状态', 'SPI')" width="78" align="center">
              <template #default="{ row }">{{ row.on ? tr('1(合)', '1(ON)') : tr('0(分)', '0(OFF)') }}</template>
            </el-table-column>
            <el-table-column prop="cot" label="COT" width="52" align="center" class-name="mono" />
            <el-table-column prop="timeText" :label="tr('CP56Time2b', 'CP56Time2b')" min-width="180" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('事件与轮询', 'Events & Polling')" name="polls">
        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title">
            <span>{{ tr('周期轮询任务', 'Periodic Polling Tasks') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
              <el-button size="small" type="primary" @click="applyPolls">{{ tr('应用轮询配置', 'Apply Polls') }}</el-button>
            </div>
          </div>
          <el-table :data="polls" border size="small" max-height="190" :empty-text="tr('暂无周期任务', 'No polling tasks')">
            <el-table-column :label="tr('启用', 'On')" width="54" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template></el-table-column>
            <el-table-column :label="tr('任务类型', 'Type')" width="158">
              <template #default="{ row }">
                <el-select v-model="row.kind" size="small" style="width: 100%">
                  <el-option v-for="o in pollKindOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="RAD" width="66"><template #default="{ row }"><el-input-number v-model="row.rad" :min="0" :max="255" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="102"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column prop="lastValue" :label="tr('最近结果', 'Last Result')" min-width="110" />
            <el-table-column :label="tr('成功/失败/ms', 'OK/Err/ms')" width="112" class-name="mono">
              <template #default="{ row }">{{ row.okCount }}/{{ row.errCount }}/{{ row.lastLatencyMs }}</template>
            </el-table-column>
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
        <div class="section-card" style="margin-bottom: 0; max-height: 165px; overflow: auto">
          <div v-for="(ev, i) in events" :key="i" class="mono" style="font-size: 11px; padding: 2px 0; border-bottom: 1px solid var(--border)">{{ ev }}</div>
          <div v-if="!events.length" class="muted">{{ tr('暂无事件', 'No events') }}</div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
