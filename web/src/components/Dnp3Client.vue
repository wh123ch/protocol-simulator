<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Delete, Plus, Upload, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import { mergePollResults } from '../utils/polls'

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
    case 'connected': return '已连接'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先点击右上角“启动连接”建立 DNP3 连接')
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
    ElMessage.error(`加载 DNP3 客户端状态失败: ${formatError(e)}`)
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

const onIntegrity = () => runCmd('read_integrity', {}, '已完成完整性总召 (Class 1/2/3/0)')
const onReadClass = (c) => runCmd('read_class', { class: c }, `已读取 Class ${c}`)
const onLinkReset = () => runCmd('link_reset', {}, '链路复位 ACK')
const onLinkStatus = () => runCmd('link_status', {}, '已查询链路状态')
const onDelay = () => runCmd('delay_measure', {}, '已完成延时测量')
const onWriteTime = () => runCmd('write_time', { timeMs: Date.now() }, '已完成对时 (G50V1)')
const onClearRestart = () => runCmd('clear_restart', {}, '已清除 DEVICE_RESTART (G80V1)')
const onReadGroup = () => runCmd('read_group', {
  group: Number(cmdForm.group),
  variation: Number(cmdForm.variation),
  qualifier: cmdForm.start === 0 && cmdForm.stop === 0 ? 0x06 : 0x01,
  start: Number(cmdForm.start),
  stop: Number(cmdForm.stop),
}, `已读取 G${cmdForm.group}V${cmdForm.variation}`)
const onCROB = () => runCmd('crob', {
  index: Number(cmdForm.crobIndex),
  mode: cmdForm.crobMode,
  code: Number(cmdForm.crobCode),
  count: Number(cmdForm.crobCount),
  onTime: Number(cmdForm.crobOnTime),
  offTime: Number(cmdForm.crobOffTime),
}, `CROB (${cmdForm.crobMode.toUpperCase()}) 执行完成`)
const onAO = () => runCmd('analog_output', {
  index: Number(cmdForm.aoIndex),
  mode: cmdForm.aoMode,
  variation: Number(cmdForm.aoVar),
  intVal: Math.trunc(Number(cmdForm.aoVal)),
  floatVal: Number(cmdForm.aoVal),
}, `AO (${cmdForm.aoMode.toUpperCase()}) 执行完成`)
const onSetUnsol = (enable) => runCmd('set_unsolicited', {
  enable, class1: cmdForm.unsolC1, class2: cmdForm.unsolC2, class3: cmdForm.unsolC3,
}, enable ? '已启用主动上报 (FC=20)' : '已禁用主动上报 (FC=21)')
const onAssignClass = () => runCmd('assign_class', {
  group: Number(cmdForm.assignGroup),
  class: Number(cmdForm.assignClass),
}, `已分配 G${cmdForm.assignGroup} → Class ${cmdForm.assignClass}`)
const onFreeze = () => runCmd('freeze', {
  group: Number(cmdForm.freezeGroup),
  clearAfter: Boolean(cmdForm.freezeClear),
}, `已执行冻结 G${cmdForm.freezeGroup}`)
const onRestart = (cold) => runCmd('restart', { cold }, cold ? '已发送冷启动 (FC=13)' : '已发送热启动 (FC=14)')
const onSendRaw = () => runCmd('send_raw', { hex: cmdForm.rawHex }, '已发送原始 APDU')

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
    name: `轮询${polls.value.length + 1}`,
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
    ElMessage.success('DNP3 轮询任务已保存并生效')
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
  if (p) ElMessage.success(`已导出: ${p}`)
}

async function importPolls() {
  try {
    const raw = await openTextFile('导入 DNP3 轮询任务 JSON', '*.json')
    if (!raw) return
    const list = JSON.parse(raw)
    if (!Array.isArray(list)) throw new Error('JSON 必须是数组')
    polls.value = (await invoke('set_polls', list)) || []
    ElMessage.success('已导入 DNP3 轮询任务')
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
    <el-tab-pane :label="`连接与实时点表 (${points.length})`" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">从站IP</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
              <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
              <span class="muted">主站址</span><el-input-number v-model="config.localAddr" :min="0" :max="65519" :disabled="running" controls-position="right" style="width: 72px" />
              <span class="muted">从站址</span><el-input-number v-model="config.remoteAddr" :min="0" :max="65519" :disabled="running" controls-position="right" style="width: 72px" />
              <el-checkbox v-model="config.autoIntegrityOnConn" :disabled="running" label="连后总召" />
              <el-checkbox v-model="config.autoEnableUnsolicited" :disabled="running" label="自动上报" />
              <el-checkbox v-model="config.autoReconnect" :disabled="running" label="自动重连" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? '收起参数' : '高级参数' }}</el-button>
            </div>
          </div>
          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="102px">
              <el-form-item label="连接超时(ms)"><el-input-number v-model="config.connectTimeoutMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item label="命令超时(ms)"><el-input-number v-model="config.timeoutMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item label="重连间隔(ms)"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item label="自动清RESTART"><el-switch v-model="config.autoClearRestart" :disabled="running" /></el-form-item>
              <el-form-item label="自动对时"><el-switch v-model="config.autoTimeSync" :disabled="running" /></el-form-item>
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
              <span class="muted mono">TX:<strong>{{ status.totalTx }}</strong> RX:<strong>{{ status.totalRx }}</strong> 上报:<strong>{{ status.totalUnsol }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button type="primary" :icon="Search" @click="onIntegrity">总召 (C1/2/3/0)</el-button>
              <el-button @click="onReadClass(1)">C1</el-button>
              <el-button @click="onReadClass(2)">C2</el-button>
              <el-button @click="onReadClass(3)">C3</el-button>
              <el-button @click="onWriteTime">对时</el-button>
              <el-button @click="onClearRestart">清RESTART</el-button>
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
              <el-button @click="onClearStats">清零</el-button>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 0">
          <span class="muted">汇总来自 Class 0–3 扫描、指定对象读取及主动上报的最新点值</span>
          <el-button :icon="Delete" @click="onClearPoints">清空点表</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="points" height="100%" border stripe size="small" empty-text="连接并执行总召后显示从站点位">
            <el-table-column prop="kind" label="类型" width="84" align="center" class-name="mono" />
            <el-table-column prop="index" label="Index" width="70" align="right" class-name="mono" />
            <el-table-column label="对象/变体" width="96" align="center" class-name="mono">
              <template #default="{ row }">G{{ row.group }}V{{ row.variation }}</template>
            </el-table-column>
            <el-table-column prop="valueText" label="最新值" min-width="170" class-name="mono" />
            <el-table-column label="Flags" width="74" align="center" class-name="mono">
              <template #default="{ row }">0x{{ (row.flags || 0).toString(16).toUpperCase().padStart(2, '0') }}</template>
            </el-table-column>
            <el-table-column prop="timeText" label="对象时标" width="165" class-name="mono" />
            <el-table-column prop="updatedAt" label="更新" width="96" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Control / Read / System Commands -->
    <el-tab-pane label="控制 / 读取 / 系统命令" name="ops">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">指定对象读取 (FC=1 READ) &amp; 链路命令</div>
          <el-form inline>
            <el-form-item label="Group"><el-input-number v-model="cmdForm.group" :min="1" :max="80" style="width: 82px" /></el-form-item>
            <el-form-item label="Var"><el-input-number v-model="cmdForm.variation" :min="0" :max="10" style="width: 76px" /></el-form-item>
            <el-form-item label="Start"><el-input-number v-model="cmdForm.start" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item label="Stop(0/0=全部)"><el-input-number v-model="cmdForm.stop" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Promotion" @click="onReadGroup">读取</el-button>
              <el-button @click="onLinkReset">链路复位</el-button>
              <el-button @click="onLinkStatus">链路状态</el-button>
              <el-button @click="onDelay">延时测量 (FC=23)</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">遥控 CROB (G12V1)</div>
          <el-form inline>
            <el-form-item label="Index"><el-input-number v-model="cmdForm.crobIndex" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item label="模式">
              <el-select v-model="cmdForm.crobMode" style="width: 150px">
                <el-option value="sbo" label="SBO (FC=3+4)" />
                <el-option value="direct" label="直接执行 (FC=5)" />
                <el-option value="direct_nr" label="直接无应答 (FC=6)" />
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
            <el-form-item><el-button type="warning" @click="onCROB">执行 CROB</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">模拟量输出设定 (G41V1–V4)</div>
          <el-form inline>
            <el-form-item label="Index"><el-input-number v-model="cmdForm.aoIndex" :min="0" :max="65535" style="width: 82px" /></el-form-item>
            <el-form-item label="模式">
              <el-select v-model="cmdForm.aoMode" style="width: 145px">
                <el-option value="sbo" label="SBO (FC=3+4)" />
                <el-option value="direct" label="直接执行 (FC=5)" />
                <el-option value="direct_nr" label="无应答 (FC=6)" />
              </el-select>
            </el-form-item>
            <el-form-item label="变体">
              <el-select v-model="cmdForm.aoVar" style="width: 135px">
                <el-option :value="1" label="V1 int32" />
                <el-option :value="2" label="V2 int16" />
                <el-option :value="3" label="V3 float32" />
                <el-option :value="4" label="V4 float64" />
              </el-select>
            </el-form-item>
            <el-form-item label="目标值"><el-input-number v-model="cmdForm.aoVal" :precision="3" style="width: 120px" /></el-form-item>
            <el-form-item><el-button type="warning" @click="onAO">执行 AO</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">主动上报 / 分配 Class / 冻结 / 重启 / 原始 APDU</div>
          <el-form inline>
            <el-form-item label="主动上报">
              <el-checkbox v-model="cmdForm.unsolC1" label="C1" />
              <el-checkbox v-model="cmdForm.unsolC2" label="C2" />
              <el-checkbox v-model="cmdForm.unsolC3" label="C3" />
              <el-button style="margin-left: 8px" @click="onSetUnsol(true)">开启 (FC=20)</el-button>
              <el-button @click="onSetUnsol(false)">关闭 (FC=21)</el-button>
            </el-form-item>
            <el-form-item label="冻结">
              <el-select v-model="cmdForm.freezeGroup" style="width: 112px">
                <el-option :value="20" label="G20 计数" />
                <el-option :value="30" label="G30 模拟" />
              </el-select>
              <el-checkbox v-model="cmdForm.freezeClear" label="清零" style="margin: 0 6px" />
              <el-button @click="onFreeze">执行</el-button>
            </el-form-item>
            <el-form-item label="分配 Class">
              <el-select v-model="cmdForm.assignGroup" style="width: 82px"><el-option :value="1" label="G1" /><el-option :value="3" label="G3" /><el-option :value="20" label="G20" /><el-option :value="30" label="G30" /></el-select>
              <el-select v-model="cmdForm.assignClass" style="width: 76px; margin: 0 6px"><el-option :value="0" label="C0" /><el-option :value="1" label="C1" /><el-option :value="2" label="C2" /><el-option :value="3" label="C3" /></el-select>
              <el-button @click="onAssignClass">FC=22</el-button>
            </el-form-item>
            <el-form-item>
              <el-button @click="onRestart(false)">热启动 (FC=14)</el-button>
              <el-button type="danger" @click="onRestart(true)">冷启动 (FC=13)</el-button>
            </el-form-item>
          </el-form>
          <div style="display: flex; gap: 8px; margin-top: 4px">
            <el-input v-model="cmdForm.rawHex" class="mono" placeholder="原始 APDU Hex，例如 C0 01 3C 01 06" />
            <el-button @click="onSendRaw">发送 Raw</el-button>
          </div>
          <pre v-if="lastRsp" class="hex-box" style="margin-top: 8px; max-height: 150px; overflow: auto; white-space: pre-wrap">{{ JSON.stringify(lastRsp, null, 2) }}</pre>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Periodic Polling -->
    <el-tab-pane :label="`周期轮询 (${polls.length})`" name="polls">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button :icon="Plus" @click="addPollTask">新增任务</el-button>
          <el-button type="primary" @click="savePolls">保存并生效</el-button>
          <el-button @click="setAllPolls(true)">全部启用</el-button>
          <el-button @click="setAllPolls(false)">全部暂停</el-button>
        </div>
        <div class="toolbar-group">
          <el-button :icon="Upload" @click="importPolls">导入JSON</el-button>
          <el-button :icon="Download" @click="exportPolls">导出JSON</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="polls" height="100%" border stripe size="small" empty-text="暂无轮询任务">
          <el-table-column label="启用" width="56" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column label="任务名" width="110"><template #default="{ row }"><el-input v-model="row.name" /></template></el-table-column>
          <el-table-column label="动作" width="126">
            <template #default="{ row }">
              <el-select v-model="row.action" style="width: 100%">
                <el-option value="integrity" label="总召 C1/2/3/0" />
                <el-option value="class1" label="读 Class 1" />
                <el-option value="class2" label="读 Class 2" />
                <el-option value="class3" label="读 Class 3" />
                <el-option value="read_group" label="读指定对象" />
                <el-option value="delay" label="延时测量" />
                <el-option value="link_status" label="链路状态" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="G/V/起止" width="145">
            <template #default="{ row }">
              <div style="display: flex; gap: 2px">
                <el-input-number v-model="row.group" :min="1" :max="80" :controls="false" :disabled="row.action !== 'read_group'" style="width: 36px" />
                <el-input-number v-model="row.variation" :min="0" :max="10" :controls="false" :disabled="row.action !== 'read_group'" style="width: 32px" />
                <el-input-number v-model="row.start" :min="0" :max="65535" :controls="false" :disabled="row.action !== 'read_group'" style="width: 36px" />
                <el-input-number v-model="row.stop" :min="0" :max="65535" :controls="false" :disabled="row.action !== 'read_group'" style="width: 36px" />
              </div>
            </template>
          </el-table-column>
          <el-table-column label="周期(ms)" width="90"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :max="60000" :step="500" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column label="成功/错误" width="84" align="center" class-name="mono">
            <template #default="{ row }"><span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span></template>
          </el-table-column>
          <el-table-column label="延时" width="68" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column label="最新值 / 错误" min-width="220" class-name="mono">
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
    <el-tab-pane :label="`事件与主动上报 (${events.length})`" name="events">
      <div class="toolbar">
        <span class="muted">记录 Unsolicited Response (FC=130)、Class 1–3 事件与控制回显</span>
        <el-button :icon="Delete" @click="onClearEvents">清空事件</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="events" height="100%" border stripe size="small" empty-text="暂无事件记录">
          <el-table-column prop="time" label="接收时间" width="98" class-name="mono" />
          <el-table-column prop="source" label="来源" width="110" align="center" class-name="mono" />
          <el-table-column prop="groupVar" label="对象" width="130" class-name="mono" />
          <el-table-column prop="index" label="Index" width="66" align="right" class-name="mono" />
          <el-table-column prop="value" label="值 / 状态" min-width="200" class-name="mono" />
          <el-table-column prop="timeTag" label="对象时标" width="165" class-name="mono" />
          <el-table-column prop="iin" label="IIN" min-width="140" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
