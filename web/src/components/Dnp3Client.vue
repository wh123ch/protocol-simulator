<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Delete, Plus, Upload, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('points')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 20000,
  localAddr: 1,
  remoteAddr: 10,
  connectTimeoutMs: 5000,
  timeoutMs: 5000,
  autoIntegrityOnConn: true,
  autoEnableUnsolicited: false,
  autoClearRestart: true,
  autoTimeSync: false,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  keepAliveSec: 30,
})

const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  localAddr: '',
  iin1: 0,
  iin2: 0,
  iinText: 'NONE',
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalEvents: 0,
  totalUnsol: 0,
  totalErrors: 0,
})

const points = ref([])
const events = ref([])
const polls = ref([])

const cmdForm = reactive({
  group: 30,
  variation: 0,
  start: 0,
  stop: 10,
  crobIndex: 0,
  crobMode: 'sbo',
  crobCode: 0x03,
  crobCount: 1,
  crobOnTime: 500,
  crobOffTime: 500,
  aoIndex: 0,
  aoMode: 'direct',
  aoVar: 3,
  aoVal: 225.5,
  unsolC1: true,
  unsolC2: true,
  unsolC3: true,
  assignGroup: 30,
  assignClass: 1,
  freezeGroup: 20,
  freezeClear: false,
  rawHex: 'C0 01 3C 01 06',
})
const lastRsp = ref(null)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 DNP3 连接', 'Click "Start Connection" at the top right to establish a DNP3 session first'))
    return false
  }
  return true
}

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) Object.assign(config, snap.config)
    if (snap.status) Object.assign(status, snap.status)
    points.value = Array.isArray(snap.points) ? snap.points : []
    events.value = Array.isArray(snap.events) ? snap.events : []
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(tr(`加载 DNP3 客户端状态失败: ${formatError(e)}`, `Failed to load DNP3 client state: ${formatError(e)}`))
  }
}

async function runCmd(name, payload, okMsg) {
  if (!requireConnected()) return
  try {
    const res = await invoke(name, payload)
    lastRsp.value = { cmd: name, res }
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const onIntegrity = () => runCmd('read_integrity', {}, tr('已完成完整性总召 (Class 1/2/3/0)', 'Integrity scan completed (Class 1/2/3/0)'))
const onReadClass = (c) => runCmd('read_class', { class: c }, tr(`已读取 Class ${c}`, `Read Class ${c}`))
const onLinkReset = () => runCmd('link_reset', {}, tr('链路复位 ACK', 'Link Reset ACK'))
const onLinkStatus = () => runCmd('link_status', {}, tr('已查询链路状态', 'Link status queried'))
const onDelay = () => runCmd('delay_measure', {}, tr('已完成延时测量', 'Delay measurement completed'))
const onWriteTime = () => runCmd('write_time', { timeMs: Date.now() }, tr('已完成对时 (G50V1)', 'Time sync completed (G50V1)'))
const onClearRestart = () => runCmd('clear_restart', {}, tr('已清除 DEVICE_RESTART (G80V1)', 'Cleared DEVICE_RESTART (G80V1)'))
const onReadGroup = () => runCmd('read_group', {
  group: Number(cmdForm.group),
  variation: Number(cmdForm.variation),
  qualifier: cmdForm.start === 0 && cmdForm.stop === 0 ? 0x06 : 0x01,
  start: Number(cmdForm.start),
  stop: Number(cmdForm.stop),
}, tr(`已读取 G${cmdForm.group}V${cmdForm.variation}`, `Read G${cmdForm.group}V${cmdForm.variation}`))
const onCROB = () => runCmd('crob', {
  index: Number(cmdForm.crobIndex),
  mode: cmdForm.crobMode,
  code: Number(cmdForm.crobCode),
  count: Number(cmdForm.crobCount),
  onTime: Number(cmdForm.crobOnTime),
  offTime: Number(cmdForm.crobOffTime),
}, tr(`CROB (${cmdForm.crobMode.toUpperCase()}) 执行完成`, `CROB (${cmdForm.crobMode.toUpperCase()}) completed`))
const onAO = () => runCmd('analog_output', {
  index: Number(cmdForm.aoIndex),
  mode: cmdForm.aoMode,
  variation: Number(cmdForm.aoVar),
  intVal: Math.trunc(Number(cmdForm.aoVal)),
  floatVal: Number(cmdForm.aoVal),
}, tr(`AO (${cmdForm.aoMode.toUpperCase()}) 执行完成`, `AO (${cmdForm.aoMode.toUpperCase()}) completed`))
const onSetUnsol = (enable) => runCmd('set_unsolicited', {
  enable, class1: cmdForm.unsolC1, class2: cmdForm.unsolC2, class3: cmdForm.unsolC3,
}, enable ? tr('已启用主动上报 (FC=20)', 'Unsolicited enabled (FC=20)') : tr('已禁用主动上报 (FC=21)', 'Unsolicited disabled (FC=21)'))
const onAssignClass = () => runCmd('assign_class', {
  group: Number(cmdForm.assignGroup),
  class: Number(cmdForm.assignClass),
}, tr(`已分配 G${cmdForm.assignGroup} → Class ${cmdForm.assignClass}`, `Assigned G${cmdForm.assignGroup} → Class ${cmdForm.assignClass}`))
const onFreeze = () => runCmd('freeze', {
  group: Number(cmdForm.freezeGroup),
  clearAfter: Boolean(cmdForm.freezeClear),
}, tr(`已执行冻结 G${cmdForm.freezeGroup}`, `Freeze executed for G${cmdForm.freezeGroup}`))
const onRestart = (cold) => runCmd('restart', { cold }, cold ? tr('已发送冷启动 (FC=13)', 'Cold restart sent (FC=13)') : tr('已发送热启动 (FC=14)', 'Warm restart sent (FC=14)'))
const onSendRaw = () => runCmd('send_raw', { hex: cmdForm.rawHex }, tr('已发送原始 APDU', 'Raw APDU sent'))

async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearStats() { await invoke('clear_stats') }
async function onClearPoints() { await invoke('clear_points'); points.value = [] }
async function onClearEvents() { await invoke('clear_events'); events.value = [] }

function addPollTask() {
  polls.value.push({
    id: `dnp3-poll-${Date.now()}_${Math.random().toString(36).slice(2, 5)}`,
    name: tr(`轮询${polls.value.length + 1}`, `Poll ${polls.value.length + 1}`),
    enabled: true,
    action: 'integrity',
    group: 30,
    variation: 0,
    start: 0,
    stop: 0,
    intervalMs: 3000,
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
    lastValue: '',
    lastError: '',
  })
}

async function savePolls() {
  try {
    polls.value = (await invoke('set_polls', polls.value)) || []
    ElMessage.success(tr('DNP3 轮询任务已保存并生效', 'DNP3 poll tasks saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function setAllPolls(enabled) {
  polls.value.forEach((p) => { p.enabled = enabled })
  await savePolls()
}

async function exportPolls() {
  const p = await saveTextFile('dnp3-polls.json', JSON.stringify(polls.value, null, 2))
  if (p) ElMessage.success(tr(`已导出: ${p}`, `Exported: ${p}`))
}

async function importPolls() {
  try {
    const raw = await openTextFile(tr('导入 DNP3 轮询任务 JSON', 'Import DNP3 Poll Tasks JSON'), '*.json')
    if (!raw) return
    const list = JSON.parse(raw)
    if (!Array.isArray(list)) throw new Error(tr('JSON 必须是数组', 'JSON must be an array'))
    polls.value = (await invoke('set_polls', list)) || []
    ElMessage.success(tr('已导入 DNP3 轮询任务', 'DNP3 poll tasks imported'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('dnp3:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('dnp3:client_points', (list) => { if (Array.isArray(list)) points.value = list }))
  unsubs.push(onEvent('dnp3:client_events', (list) => { if (Array.isArray(list)) events.value = list }))
  unsubs.push(onEvent('dnp3:polls', (list) => mergePollResults(polls.value, list)))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Connection & Live Points -->
    <el-tab-pane :label="tr(`连接与实时点表 (${points.length})`, `Connection & Points (${points.length})`)" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">{{ tr('从站IP', 'Outstation IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
              <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
              <span class="muted">{{ tr('主站址', 'Master Addr') }}</span><el-input-number v-model="config.localAddr" :min="0" :max="65519" :disabled="running" controls-position="right" style="width: 72px" />
              <span class="muted">{{ tr('从站址', 'Outstation Addr') }}</span><el-input-number v-model="config.remoteAddr" :min="0" :max="65519" :disabled="running" controls-position="right" style="width: 72px" />
              <el-checkbox v-model="config.autoIntegrityOnConn" :disabled="running" :label="tr('连后总召', 'Integrity on Conn')" />
              <el-checkbox v-model="config.autoEnableUnsolicited" :disabled="running" :label="tr('自动上报', 'Auto Unsolicited')" />
              <el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? tr('收起参数', 'Hide Advanced') : tr('高级参数', 'Advanced') }}</el-button>
            </div>
          </div>
          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="145px">
              <el-form-item :label="tr('连接超时(ms)', 'Conn Timeout (ms)')"><el-input-number v-model="config.connectTimeoutMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item :label="tr('命令超时(ms)', 'Cmd Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item :label="tr('重连间隔(ms)', 'Reconnect Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item :label="tr('自动清RESTART', 'Auto Clear RESTART')"><el-switch v-model="config.autoClearRestart" :disabled="running" /></el-form-item>
              <el-form-item :label="tr('自动对时', 'Auto Time Sync')"><el-switch v-model="config.autoTimeSync" :disabled="running" /></el-form-item>
            </el-form>
          </div>
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="toolbar-group">
              <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
                <span class="dot"></span>{{ statusLabel }}
              </span>
              <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size: 11px; color: var(--err)">
                {{ status.lastError }}
              </span>
              <span class="muted mono" style="font-size: 11px">IIN: {{ status.iinText }}</span>
              <span class="muted mono">TX:<strong>{{ status.totalTx }}</strong> RX:<strong>{{ status.totalRx }}</strong> {{ tr('上报', 'Unsol') }}:<strong>{{ status.totalUnsol }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button type="primary" :icon="Search" @click="onIntegrity">{{ tr('总召 (C1/2/3/0)', 'Integrity (C1/2/3/0)') }}</el-button>
              <el-button @click="onReadClass(1)">C1</el-button>
              <el-button @click="onReadClass(2)">C2</el-button>
              <el-button @click="onReadClass(3)">C3</el-button>
              <el-button @click="onWriteTime">{{ tr('对时', 'Time Sync') }}</el-button>
              <el-button @click="onClearRestart">{{ tr('清RESTART', 'Clear RESTART') }}</el-button>
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
              <el-button @click="onClearStats">{{ tr('清零', 'Reset Stats') }}</el-button>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 0">
          <span class="muted">{{ tr('汇总来自 Class 0–3 扫描、指定对象读取及主动上报的最新点值', 'Aggregated latest values from Class 0–3 scans, object reads, and unsolicited responses') }}</span>
          <el-button :icon="Delete" @click="onClearPoints">{{ tr('清空点表', 'Clear Points') }}</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="points" height="100%" border stripe size="small" :empty-text="tr('连接并执行总召后显示从站点位', 'Connect and run an integrity scan to populate outstation points')">
            <el-table-column prop="kind" :label="tr('类型', 'Type')" width="84" align="center" class-name="mono" />
            <el-table-column prop="index" label="Index" width="70" align="right" class-name="mono" />
            <el-table-column :label="tr('对象/变体', 'Group/Var')" width="96" align="center" class-name="mono">
              <template #default="{ row }">G{{ row.group }}V{{ row.variation }}</template>
            </el-table-column>
            <el-table-column prop="valueText" :label="tr('最新值', 'Latest Value')" min-width="170" class-name="mono" />
            <el-table-column label="Flags" width="74" align="center" class-name="mono">
              <template #default="{ row }">0x{{ (row.flags || 0).toString(16).toUpperCase().padStart(2, '0') }}</template>
            </el-table-column>
            <el-table-column prop="timeText" :label="tr('对象时标', 'Timestamp')" width="165" class-name="mono" />
            <el-table-column prop="updatedAt" :label="tr('更新', 'Updated')" width="96" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Control / Read / System Commands -->
    <el-tab-pane :label="tr('控制 / 读取 / 系统命令', 'Control / Read / System')" name="ops">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('指定对象读取 (FC=1 READ) & 链路命令', 'Object Read (FC=1 READ) & Link Commands') }}</div>
          <el-form inline>
            <el-form-item label="Group"><el-input-number v-model="cmdForm.group" :min="1" :max="80" style="width: 82px" /></el-form-item>
            <el-form-item label="Var"><el-input-number v-model="cmdForm.variation" :min="0" :max="10" style="width: 76px" /></el-form-item>
            <el-form-item label="Start"><el-input-number v-model="cmdForm.start" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item :label="tr('Stop(0/0=全部)', 'Stop (0/0=All)')"><el-input-number v-model="cmdForm.stop" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Promotion" @click="onReadGroup">{{ tr('读取', 'Read') }}</el-button>
              <el-button @click="onLinkReset">{{ tr('链路复位', 'Link Reset') }}</el-button>
              <el-button @click="onLinkStatus">{{ tr('链路状态', 'Link Status') }}</el-button>
              <el-button @click="onDelay">{{ tr('延时测量 (FC=23)', 'Delay Measure (FC=23)') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('遥控 CROB (G12V1)', 'Control Relay Output Block (CROB, G12V1)') }}</div>
          <el-form inline>
            <el-form-item label="Index"><el-input-number v-model="cmdForm.crobIndex" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item :label="tr('模式', 'Mode')">
              <el-select v-model="cmdForm.crobMode" style="width: 175px">
                <el-option value="sbo" label="SBO (FC=3+4)" />
                <el-option value="direct" :label="tr('直接执行 (FC=5)', 'Direct Operate (FC=5)')" />
                <el-option value="direct_nr" :label="tr('直接无应答 (FC=6)', 'Direct No Ack (FC=6)')" />
              </el-select>
            </el-form-item>
            <el-form-item label="Control Code">
              <el-select v-model="cmdForm.crobCode" style="width: 170px">
                <el-option :value="0x03" label="0x03 LATCH_ON" />
                <el-option :value="0x04" label="0x04 LATCH_OFF" />
                <el-option :value="0x01" label="0x01 PULSE_ON" />
                <el-option :value="0x02" label="0x02 PULSE_OFF" />
                <el-option :value="0x41" label="0x41 CLOSE+PULSE" />
                <el-option :value="0x81" label="0x81 TRIP+PULSE" />
              </el-select>
            </el-form-item>
            <el-form-item label="On/Off(ms)">
              <el-input-number v-model="cmdForm.crobOnTime" :min="0" :step="100" controls-position="right" style="width: 82px" />
              <el-input-number v-model="cmdForm.crobOffTime" :min="0" :step="100" controls-position="right" style="width: 82px; margin-left: 4px" />
            </el-form-item>
            <el-form-item><el-button type="warning" @click="onCROB">{{ tr('执行 CROB', 'Execute CROB') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('模拟量输出设定 (G41V1–V4)', 'Analog Output (G41V1–V4)') }}</div>
          <el-form inline>
            <el-form-item label="Index"><el-input-number v-model="cmdForm.aoIndex" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item :label="tr('模式', 'Mode')">
              <el-select v-model="cmdForm.aoMode" style="width: 175px">
                <el-option value="sbo" label="SBO (FC=3+4)" />
                <el-option value="direct" :label="tr('直接执行 (FC=5)', 'Direct Operate (FC=5)')" />
                <el-option value="direct_nr" :label="tr('无应答 (FC=6)', 'No Ack (FC=6)')" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('变体', 'Variation')">
              <el-select v-model="cmdForm.aoVar" style="width: 135px">
                <el-option :value="1" label="V1 int32" />
                <el-option :value="2" label="V2 int16" />
                <el-option :value="3" label="V3 float32" />
                <el-option :value="4" label="V4 float64" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('目标值', 'Target Value')"><el-input-number v-model="cmdForm.aoVal" :precision="3" style="width: 120px" /></el-form-item>
            <el-form-item><el-button type="warning" @click="onAO">{{ tr('执行 AO', 'Execute AO') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('主动上报 / 分配 Class / 冻结 / 重启 / 原始 APDU', 'Unsolicited / Assign Class / Freeze / Restart / Raw APDU') }}</div>
          <el-form inline>
            <el-form-item :label="tr('主动上报', 'Unsolicited')">
              <el-checkbox v-model="cmdForm.unsolC1" label="C1" />
              <el-checkbox v-model="cmdForm.unsolC2" label="C2" />
              <el-checkbox v-model="cmdForm.unsolC3" label="C3" />
              <el-button style="margin-left: 8px" @click="onSetUnsol(true)">{{ tr('开启 (FC=20)', 'Enable (FC=20)') }}</el-button>
              <el-button @click="onSetUnsol(false)">{{ tr('关闭 (FC=21)', 'Disable (FC=21)') }}</el-button>
            </el-form-item>
            <el-form-item :label="tr('冻结', 'Freeze')">
              <el-select v-model="cmdForm.freezeGroup" style="width: 130px">
                <el-option :value="20" :label="tr('G20 计数', 'G20 Counter')" />
                <el-option :value="30" :label="tr('G30 模拟', 'G30 Analog')" />
              </el-select>
              <el-checkbox v-model="cmdForm.freezeClear" :label="tr('清零', 'Clear')" style="margin: 0 6px" />
              <el-button @click="onFreeze">{{ tr('执行', 'Execute') }}</el-button>
            </el-form-item>
            <el-form-item :label="tr('分配 Class', 'Assign Class')">
              <el-select v-model="cmdForm.assignGroup" style="width: 82px"><el-option :value="1" label="G1" /><el-option :value="3" label="G3" /><el-option :value="20" label="G20" /><el-option :value="30" label="G30" /></el-select>
              <el-select v-model="cmdForm.assignClass" style="width: 76px; margin: 0 6px"><el-option :value="0" label="C0" /><el-option :value="1" label="C1" /><el-option :value="2" label="C2" /><el-option :value="3" label="C3" /></el-select>
              <el-button @click="onAssignClass">FC=22</el-button>
            </el-form-item>
            <el-form-item>
              <el-button @click="onRestart(false)">{{ tr('热启动 (FC=14)', 'Warm Restart (FC=14)') }}</el-button>
              <el-button type="danger" @click="onRestart(true)">{{ tr('冷启动 (FC=13)', 'Cold Restart (FC=13)') }}</el-button>
            </el-form-item>
          </el-form>
          <div style="display: flex; gap: 8px; margin-top: 4px">
            <el-input v-model="cmdForm.rawHex" class="mono" :placeholder="tr('原始 APDU Hex，例如 C0 01 3C 01 06', 'Raw APDU Hex, e.g. C0 01 3C 01 06')" />
            <el-button @click="onSendRaw">{{ tr('发送 Raw', 'Send Raw') }}</el-button>
          </div>
          <pre v-if="lastRsp" class="hex-box" style="margin-top: 8px; max-height: 150px; overflow: auto; white-space: pre-wrap">{{ JSON.stringify(lastRsp, null, 2) }}</pre>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Periodic Polling -->
    <el-tab-pane :label="tr(`周期轮询 (${polls.length})`, `Periodic Polling (${polls.length})`)" name="polls">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button :icon="Plus" @click="addPollTask">{{ tr('新增任务', 'Add Task') }}</el-button>
          <el-button type="primary" @click="savePolls">{{ tr('保存并生效', 'Save & Apply') }}</el-button>
          <el-button @click="setAllPolls(true)">{{ tr('全部启用', 'Enable All') }}</el-button>
          <el-button @click="setAllPolls(false)">{{ tr('全部暂停', 'Pause All') }}</el-button>
        </div>
        <div class="toolbar-group">
          <el-button :icon="Upload" @click="importPolls">{{ tr('导入JSON', 'Import JSON') }}</el-button>
          <el-button :icon="Download" @click="exportPolls">{{ tr('导出JSON', 'Export JSON') }}</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="polls" height="100%" border stripe size="small" :empty-text="tr('暂无轮询任务', 'No poll tasks')">
          <el-table-column :label="tr('启用', 'Enabled')" width="72" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column :label="tr('任务名', 'Name')" width="120"><template #default="{ row }"><el-input v-model="row.name" /></template></el-table-column>
          <el-table-column :label="tr('动作', 'Action')" width="150">
            <template #default="{ row }">
              <el-select v-model="row.action" style="width: 100%">
                <el-option value="integrity" :label="tr('总召 C1/2/3/0', 'Integrity C1/2/3/0')" />
                <el-option value="class1" :label="tr('读 Class 1', 'Read Class 1')" />
                <el-option value="class2" :label="tr('读 Class 2', 'Read Class 2')" />
                <el-option value="class3" :label="tr('读 Class 3', 'Read Class 3')" />
                <el-option value="read_group" :label="tr('读指定对象', 'Read Group')" />
                <el-option value="delay" :label="tr('延时测量', 'Delay Measure')" />
                <el-option value="link_status" :label="tr('链路状态', 'Link Status')" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="tr('G/V/起止', 'G/V/Range')" width="145">
            <template #default="{ row }">
              <div style="display: flex; gap: 2px">
                <el-input-number v-model="row.group" :min="1" :max="80" :controls="false" :disabled="row.action !== 'read_group'" style="width: 36px" />
                <el-input-number v-model="row.variation" :min="0" :max="10" :controls="false" :disabled="row.action !== 'read_group'" style="width: 32px" />
                <el-input-number v-model="row.start" :min="0" :max="65535" :controls="false" :disabled="row.action !== 'read_group'" style="width: 36px" />
                <el-input-number v-model="row.stop" :min="0" :max="65535" :controls="false" :disabled="row.action !== 'read_group'" style="width: 36px" />
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="108"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :max="60000" :step="500" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column :label="tr('成功/错误', 'OK / Err')" width="88" align="center" class-name="mono">
            <template #default="{ row }"><span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span></template>
          </el-table-column>
          <el-table-column :label="tr('延时', 'Latency')" width="76" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="220" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; overflow-wrap: anywhere; line-height: 1.45">
                <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                <span v-else>{{ row.lastValue || '-' }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column width="46" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Events & Unsolicited Responses -->
    <el-tab-pane :label="tr(`事件与主动上报 (${events.length})`, `Events & Unsolicited (${events.length})`)" name="events">
      <div class="toolbar">
        <span class="muted">{{ tr('记录 Unsolicited Response (FC=130)、Class 1–3 事件与控制回显', 'Logs Unsolicited Responses (FC=130), Class 1–3 events, and control echoes') }}</span>
        <el-button :icon="Delete" @click="onClearEvents">{{ tr('清空事件', 'Clear Events') }}</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="events" height="100%" border stripe size="small" :empty-text="tr('暂无事件记录', 'No events recorded')">
          <el-table-column prop="time" :label="tr('接收时间', 'Received At')" width="108" class-name="mono" />
          <el-table-column prop="source" :label="tr('来源', 'Source')" width="110" align="center" class-name="mono" />
          <el-table-column prop="groupVar" :label="tr('对象', 'Object')" width="130" class-name="mono" />
          <el-table-column prop="index" label="Index" width="66" align="right" class-name="mono" />
          <el-table-column prop="value" :label="tr('值 / 状态', 'Value / Status')" min-width="200" class-name="mono" />
          <el-table-column prop="timeTag" :label="tr('对象时标', 'Timestamp')" width="165" class-name="mono" />
          <el-table-column prop="iin" label="IIN" min-width="140" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
