<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion, Refresh, Plus, Delete, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('cmd')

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
  autoPoll: false,
  pollIntervalMs: 1000,
  autoReadClass1OnAcd: true,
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
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const ident = ref(null)
const signals = ref([])
const measurands = ref([])
const generics = ref([])
const distList = ref([])
const lastDist = ref(null)
const events = ref([])
const polls = ref([])
const lastCmdResult = ref(null)

const cmd = reactive({
  scn: 1,
  fun: 128,
  inf: 16,
  dco: 1,
  rawHex: '10 49 01 4A 16',
})

const gen = reactive({
  inf: 244,
  group: 1,
  entry: 1,
  kod: 1,
  dataType: 'float32',
  value: '12.500',
  confirmOnly: false,
})

const dist = reactive({
  fun: 128,
  fan: 1,
})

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
    pollIntervalMs: Number(config.pollIntervalMs) || 1000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.identification !== undefined) ident.value = s.identification
  if (Array.isArray(s.signals)) signals.value = s.signals
  if (Array.isArray(s.measurands)) measurands.value = s.measurands
  if (Array.isArray(s.generics)) generics.value = s.generics
  if (Array.isArray(s.distList)) distList.value = s.distList
  if (s.lastDist !== undefined) lastDist.value = s.lastDist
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
    name: tr('周期召2级', 'Periodic Class 2'),
    enabled: true,
    kind: 'class2',
    scn: 1,
    intervalMs: 3000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
    okCount: 0,
    errCount: 0,
    latencyMs: 0,
  })
}

async function applyPolls() {
  try {
    await invoke('set_polls', { polls: polls.value.map((x) => ({ ...x, intervalMs: Number(x.intervalMs) || 3000 })) })
    ElMessage.success(tr('周期任务已下发', 'Polling tasks applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function wavePoints(vals, w = 420, h = 58) {
  if (!Array.isArray(vals) || vals.length < 2) return ''
  const mid = h / 2
  const amp = (h - 6) / 2
  return vals.map((v, i) => {
    const x = (i / (vals.length - 1)) * w
    const y = mid - (Number(v) / 32768) * amp
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('iec103:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('iec103:client_data', (p) => applySnap(p, false)))
  unsubs.push(onEvent('iec103:polls', (list) => {
    if (Array.isArray(list)) polls.value = mergePollResults(polls.value, list)
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="muted" style="font-size: 11px; margin-bottom: 6px">
        {{ tr('说明：IEC 60870-5-103 原标准仅定义串口 FT 1.2（9600 8E1）；TCP 模式为 FT 1.2 over TCP 工程扩展（默认端口 2404，非 IEC 104 APCI）。', 'Note: Standard IEC 60870-5-103 uses serial FT 1.2 (9600 8E1); TCP mode is FT 1.2 over TCP (port 2404), NOT IEC 104 APCI.') }}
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
        <span class="muted">{{ tr('链路地址 A', 'Link A') }}</span><el-input-number v-model="config.linkAddr" :min="0" :max="254" :controls="false" size="small" style="width: 58px" />
        <span class="muted">CA</span><el-input-number v-model="config.commonAddress" :min="1" :max="254" :controls="false" size="small" style="width: 58px" />
        <span class="muted">{{ tr('超时(ms)', 'Timeout') }}</span><el-input-number v-model="config.requestTimeoutMs" :min="150" :max="30000" :controls="false" size="small" style="width: 68px" />
        <el-checkbox v-model="config.autoPoll" :disabled="running" size="small">{{ tr('自动轮询 1/2 级', 'Auto Poll C1/C2') }}</el-checkbox>
        <span v-if="config.autoPoll" class="muted">{{ tr('周期(ms)', 'Intv(ms)') }}</span>
        <el-input-number v-if="config.autoPoll" v-model="config.pollIntervalMs" :min="200" :max="60000" :controls="false" size="small" style="width: 66px" />
      </div>

      <div style="display: flex; align-items: center; gap: 8px; min-height: 24px; margin-bottom: 6px; overflow: hidden">
        <span class="status-pill" style="flex-shrink: 0" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ stateLabel }}
        </span>
        <span class="muted mono" style="font-size: 11px; flex-shrink: 0; min-width: 175px; font-variant-numeric: tabular-nums">
          TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}
        </span>
        <div style="display: flex; align-items: center; gap: 6px; min-width: 150px; flex-shrink: 0">
          <el-tag v-if="status.acdPending" size="small" type="warning" style="cursor: pointer" @click="runCmd('drain_class1')">ACD=1 · {{ tr('点击读1级', 'Read Class 1') }}</el-tag>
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
        <el-button size="small" :disabled="!running" @click="runCmd('reset_fcb')">{{ tr('复位 FCB FC=7', 'Reset FCB FC=7') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('link_status')">{{ tr('链路状态 FC=9', 'Status FC=9') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('poll_class1')">{{ tr('召1级 FC=10', 'Class 1 FC=10') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('poll_class2')">{{ tr('召2级 FC=11', 'Class 2 FC=11') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('drain_class1')">{{ tr('排空1级', 'Drain C1') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('命令与数据', 'Commands & Data')" name="cmd">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
            <span class="muted">SCN</span><el-input-number v-model="cmd.scn" :min="1" :max="255" :controls="false" size="small" style="width: 52px" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('general_interrogation', { scn: cmd.scn })">{{ tr('总查询 ASDU 7', 'GI ASDU 7') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('clock_sync', { broadcast: false })">{{ tr('对时 ASDU 6', 'Time Sync ASDU 6') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('clock_sync', { broadcast: true })">{{ tr('广播对时 FC=4', 'Broadcast Sync') }}</el-button>
            <span class="mono muted" style="font-size: 12px; margin-left: 8px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis">
              <template v-if="ident"><strong>ASDU 5:</strong> COL={{ ident.col }} {{ ident.vendor }}/{{ ident.software }} (FUN={{ ident.fun }})</template>
            </span>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
            <span class="muted">FUN</span><el-input-number v-model="cmd.fun" :min="1" :max="255" :controls="false" size="small" style="width: 58px" />
            <span class="muted">INF</span><el-input-number v-model="cmd.inf" :min="1" :max="255" :controls="false" size="small" style="width: 58px" />
            <el-select v-model="cmd.dco" size="small" style="width: 112px">
              <el-option :value="1" :label="tr('1 (分/OFF)', '1 (OFF)')" />
              <el-option :value="2" :label="tr('2 (合/ON)', '2 (ON)')" />
            </el-select>
            <el-button size="small" type="warning" :disabled="!running" @click="runCmd('general_command', { fun: cmd.fun, inf: cmd.inf, dco: cmd.dco })">{{ tr('一般命令 ASDU 20', 'General Cmd ASDU 20') }}</el-button>
          </div>
        </div>

        <div style="display: grid; grid-template-columns: 1.25fr 1fr; gap: 8px; margin-bottom: 8px">
          <el-table :data="signals" border stripe size="small" max-height="220" :empty-text="tr('执行总查询或读取 1 级数据后显示', 'Run GI or read Class 1')">
            <el-table-column prop="fun" label="FUN" width="52" align="center" class-name="mono" />
            <el-table-column prop="inf" label="INF" width="52" align="center" class-name="mono" />
            <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="120" show-overflow-tooltip />
            <el-table-column prop="dpiText" :label="tr('状态', 'DPI')" width="90" class-name="mono" />
            <el-table-column prop="cot" label="COT" width="50" align="center" class-name="mono" />
            <el-table-column prop="timeText" :label="tr('时标', 'Time')" width="110" class-name="mono" />
          </el-table>
          <el-table :data="measurands" border stripe size="small" max-height="220" :empty-text="tr('召唤 2 级数据 (FC=11) 显示遥测', 'Poll Class 2 (FC=11) for measurands')">
            <el-table-column :label="'ASDU'" width="62" align="center" class-name="mono"><template #default="{ row }">T{{ row.typeId }}</template></el-table-column>
            <el-table-column prop="label" :label="tr('标签', 'Label')" width="62" class-name="mono" />
            <el-table-column prop="raw" :label="'Raw'" width="66" align="right" class-name="mono" />
            <el-table-column :label="tr('标幺值', 'Value')" min-width="84" align="right" class-name="mono"><template #default="{ row }">{{ Number(row.value).toFixed(4) }}</template></el-table-column>
            <el-table-column :label="'OV/ER'" width="68" align="center"><template #default="{ row }">{{ row.overflow ? 'OV ' : '' }}{{ row.error ? 'ER' : (row.overflow ? '' : 'OK') }}</template></el-table-column>
          </el-table>
        </div>

        <div style="display: flex; gap: 8px">
          <el-input v-model="cmd.rawHex" size="small" class="mono" :placeholder="tr('自定义 FT 1.2 原始帧 HEX', 'Custom FT 1.2 raw frame HEX')" />
          <el-button size="small" :disabled="!running" @click="runCmd('send_raw', { hex: cmd.rawHex })">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('通用分类 (ASDU 21/10)', 'Generic (ASDU 21/10)')" name="generic">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
            <span class="muted">Group</span><el-input-number v-model="gen.group" :min="0" :max="255" :controls="false" size="small" style="width: 58px" />
            <span class="muted">Entry</span><el-input-number v-model="gen.entry" :min="0" :max="255" :controls="false" size="small" style="width: 58px" />
            <span class="muted">KOD</span><el-input-number v-model="gen.kod" :min="0" :max="23" :controls="false" size="small" style="width: 58px" />
            <el-button size="small" :disabled="!running" @click="runCmd('generic_read', { inf: 240, kod: gen.kod })">{{ tr('读组标题 240', 'Headings 240') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('generic_read', { inf: 241, group: gen.group, entry: 0, kod: gen.kod })">{{ tr('读整组 241', 'Group 241') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('generic_read', { inf: 243, group: gen.group, entry: gen.entry, kod: gen.kod })">{{ tr('读目录 243 (ASDU 11)', 'Dir 243 (ASDU 11)') }}</el-button>
            <el-button size="small" type="primary" :disabled="!running" @click="runCmd('generic_read', { inf: 244, group: gen.group, entry: gen.entry, kod: gen.kod })">{{ tr('读条目 244', 'Entry 244') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('generic_read', { inf: 245 })">{{ tr('通用总召 245', 'Generic GI 245') }}</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
            <el-select v-model="gen.dataType" size="small" style="width: 112px">
              <el-option value="float32" label="float32" />
              <el-option value="uint16" label="uint16" />
              <el-option value="uint8" label="uint8" />
              <el-option value="int32" label="int32" />
              <el-option value="ascii" label="ascii" />
            </el-select>
            <el-input v-model="gen.value" size="small" class="mono" style="width: 140px" />
            <el-checkbox v-model="gen.confirmOnly" size="small">{{ tr('带确认(249)', 'Confirm(249)') }}</el-checkbox>
            <el-button size="small" type="warning" :disabled="!running" @click="runCmd('generic_write', { group: gen.group, entry: gen.entry, dataType: gen.dataType, value: gen.value, confirmOnly: gen.confirmOnly })">{{ tr('写入条目 ASDU 10', 'Write ASDU 10') }}</el-button>
          </div>
        </div>
        <el-table :data="generics" border stripe size="small" max-height="255" :empty-text="tr('点击读组标题或通用总召获取定值', 'Read headings or generic GI')">
          <el-table-column label="GIN" width="76" align="center" class-name="mono">
            <template #default="{ row }">{{ String(row.group).padStart(2, '0') }}{{ String(row.entry).padStart(2, '0') }}H</template>
          </el-table-column>
          <el-table-column prop="kodName" :label="'KOD'" width="110" />
          <el-table-column prop="dataType" :label="tr('类型ID', 'Type')" width="70" align="center" class-name="mono" />
          <el-table-column prop="value" :label="tr('值', 'Value')" min-width="180" class-name="mono" />
          <el-table-column prop="updatedAt" :label="tr('更新', 'Updated')" width="96" class-name="mono" />
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('扰动录波 (ASDU 23..31)', 'Disturbances (ASDU 23..31)')" name="dist">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px">
            <el-button size="small" :icon="Refresh" :disabled="!running" @click="runCmd('dist_list')">{{ tr('查询扰动表 (TOO=24)', 'Fetch List (TOO=24)') }}</el-button>
            <span class="muted">FUN</span><el-input-number v-model="dist.fun" :min="1" :max="255" :controls="false" size="small" style="width: 58px" />
            <span class="muted">FAN</span><el-input-number v-model="dist.fan" :min="1" :max="65535" :controls="false" size="small" style="width: 68px" />
            <el-button size="small" type="primary" :icon="Download" :disabled="!running" @click="runCmd('dist_download', { fun: dist.fun, fan: dist.fan })">{{ tr('下载故障录波 (ASDU 24..31)', 'Download Waveform') }}</el-button>
          </div>
        </div>
        <el-table :data="distList" border stripe size="small" max-height="120" style="margin-bottom: 8px" :empty-text="tr('执行总查询或点击查询扰动表', 'Run GI or Fetch List')">
          <el-table-column prop="fan" label="FAN" width="76" align="center" class-name="mono" />
          <el-table-column prop="sofText" label="SOF" width="140" class-name="mono" />
          <el-table-column prop="time" :label="tr('故障时刻', 'Fault Time')" min-width="200" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="110" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :disabled="!running" @click="runCmd('dist_download', { fun: dist.fun, fan: row.fan })">{{ tr('下载', 'Download') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="lastDist" class="section-card" style="margin-bottom: 0; max-height: 220px; overflow: auto">
          <div class="section-title">
            <span>{{ tr(`录波 FAN=${lastDist.fan} · ${lastDist.noc} 通道 × ${lastDist.noe} 点 · ${lastDist.intervalUs}µs`, `Waveform FAN=${lastDist.fan} · ${lastDist.noc} ch × ${lastDist.noe} pts · ${lastDist.intervalUs}µs`) }}</span>
            <el-tag size="small" :type="lastDist.ok ? 'success' : 'warning'">{{ lastDist.ok ? tr('完整校验通过', 'Complete') : tr('未完成', 'Incomplete') }}</el-tag>
          </div>
          <div v-for="ch in lastDist.channels" :key="ch.acc" style="display: flex; align-items: center; gap: 10px; margin-bottom: 6px">
            <div class="mono" style="width: 118px; font-size: 11px">
              <strong>{{ ch.name }}</strong> (ACC={{ ch.acc }})<br />
              <span class="muted">RPV={{ ch.rpv }}</span>
            </div>
            <svg width="420" height="58" viewBox="0 0 420 58" style="background: var(--el-fill-color-lighter); border-radius: 4px; flex: 1">
              <line x1="0" y1="29" x2="420" y2="29" stroke="var(--el-border-color)" stroke-dasharray="3,3" />
              <polyline fill="none" stroke="var(--el-color-primary)" stroke-width="1.5" :points="wavePoints(ch.values)" />
            </svg>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('事件与轮询', 'Events & Polling')" name="polls">
        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title">
            <span>{{ tr('周期任务', 'Periodic Polling Tasks') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
              <el-button size="small" type="primary" @click="applyPolls">{{ tr('应用轮询配置', 'Apply Polls') }}</el-button>
            </div>
          </div>
          <el-table :data="polls" border size="small" max-height="170" :empty-text="tr('暂无周期任务', 'No polling tasks')">
            <el-table-column :label="tr('启用', 'On')" width="54" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template></el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="142">
              <template #default="{ row }">
                <el-select v-model="row.kind" size="small" style="width: 100%">
                  <el-option value="class1" :label="tr('召1级 FC10', 'Class 1 FC10')" />
                  <el-option value="class2" :label="tr('召2级 FC11', 'Class 2 FC11')" />
                  <el-option value="gi" :label="tr('总查询 ASDU 7', 'GI ASDU 7')" />
                  <el-option value="clock" :label="tr('对时 ASDU 6', 'Sync ASDU 6')" />
                  <el-option value="dist_list" :label="tr('扰动表 ASDU 23', 'Dist List 23')" />
                  <el-option value="link_status" :label="tr('链路状态 FC9', 'Link Status')" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="102"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column prop="lastValue" :label="tr('最近结果', 'Last Result')" min-width="100" />
            <el-table-column :label="tr('成功/失败/ms', 'OK/Err/ms')" width="112" class-name="mono">
              <template #default="{ row }">{{ row.okCount }}/{{ row.errCount }}/{{ row.latencyMs }}</template>
            </el-table-column>
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
        <div class="section-card" style="margin-bottom: 0; max-height: 150px; overflow: auto">
          <div v-for="(ev, i) in events" :key="i" class="mono" style="font-size: 11px; padding: 2px 0; border-bottom: 1px solid var(--border)">{{ ev }}</div>
          <div v-if="!events.length" class="muted">{{ tr('暂无事件', 'No events') }}</div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
