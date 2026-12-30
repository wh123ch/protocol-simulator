<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('rw')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 102,
  rack: 0,
  slot: 2,
  connType: 1,
  pduLength: 480,
  maxAmqCaller: 8,
  maxAmqCallee: 8,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  localAddr: '',
  pduLength: 0,
  maxAmqCaller: 0,
  maxAmqCallee: 0,
  lastError: '',
  requests: 0,
  responses: 0,
  errors: 0,
})

const readAddr = ref('DB1.REAL4')
const readCount = ref(1)
const readType = ref('REAL')
const readResult = ref(null)

const writeAddr = ref('DB1.REAL4')
const writeType = ref('REAL')
const writeValue = ref('26.5')
const writeResult = ref('')

const szlIdHex = ref('0011')
const szlIdxHex = ref('0001')
const szlResult = ref(null)
const clockValue = ref('')
const setClockStr = ref('')
const rawHex = ref('03 00 00 19 02 F0 80 32 01 00 00 00 01 00 08 00 00 F0 00 00 08 00 08 01 E0')

const polls = ref([])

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
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 S7 会话', 'Click "Start Connection" at the top right to establish an S7 session first'))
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
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(tr(`加载 S7 客户端状态失败: ${formatError(e)}`, `Failed to load S7 client state: ${formatError(e)}`))
  }
}

async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReadVar() {
  if (!requireConnected()) return
  try {
    readResult.value = await invoke('read_var', {
      address: readAddr.value,
      count: Number(readCount.value || 1),
      dataType: readType.value,
    })
  } catch (e) {
    readResult.value = { error: formatError(e) }
    ElMessage.error(formatError(e))
  }
}

async function onWriteVar() {
  if (!requireConnected()) return
  try {
    const res = await invoke('write_var', {
      address: writeAddr.value,
      dataType: writeType.value,
      value: writeValue.value,
    })
    writeResult.value = `${res.address} → ${res.status} (${res.retCode})`
    ElMessage.success(writeResult.value)
  } catch (e) {
    writeResult.value = formatError(e)
    ElMessage.error(formatError(e))
  }
}

async function onReadSZL(presetId, presetIdx) {
  if (!requireConnected()) return
  if (presetId) szlIdHex.value = presetId
  if (presetIdx) szlIdxHex.value = presetIdx
  try {
    const id = parseInt(szlIdHex.value, 16)
    const idx = parseInt(szlIdxHex.value, 16)
    szlResult.value = await invoke('read_szl', { id, index: idx })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReadClock() {
  if (!requireConnected()) return
  try {
    const res = await invoke('read_clock')
    clockValue.value = res.time
    setClockStr.value = res.time.slice(0, 19)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSetClock() {
  if (!requireConnected()) return
  try {
    const res = await invoke('set_clock', { timeIso: setClockStr.value })
    ElMessage.success(tr(`校时成功: ${res.time}`, `Clock updated: ${res.time}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPLCStop() {
  if (!requireConnected()) return
  try {
    await invoke('plc_stop')
    ElMessage.success(tr('已发送 PLC Stop (0x29)', 'Sent PLC Stop (0x29)'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPLCStart() {
  if (!requireConnected()) return
  try {
    await invoke('plc_start')
    ElMessage.success(tr('已发送 PI-Service P_PROGRAM 暖启动 (0x28)', 'Sent PI-Service P_PROGRAM warm start (0x28)'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRaw() {
  if (!requireConnected()) return
  try {
    await invoke('send_raw_hex', { hex: rawHex.value })
    ElMessage.success(tr('原始 TPKT 已发送', 'Raw TPKT sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addPoll() {
  polls.value.push({
    id: `poll-${Date.now()}`,
    enabled: true,
    address: 'DB1.REAL4',
    count: 1,
    dataType: 'REAL',
    intervalMs: 1000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
  })
}

function removePoll(i) {
  polls.value.splice(i, 1)
}

async function savePolls() {
  try {
    polls.value = await invoke('set_polls', polls.value)
    ElMessage.success(tr('轮询任务已更新', 'Poll tasks updated'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('s7:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('s7:polls', (list) => mergePollResults(polls.value, list)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 130px" placeholder="PLC IP" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 95px" controls-position="right" />
        <span class="muted">Rack</span>
        <el-input-number v-model="config.rack" :disabled="running" :min="0" :max="7" size="small" style="width: 65px" controls-position="right" />
        <span class="muted">Slot</span>
        <el-input-number v-model="config.slot" :disabled="running" :min="0" :max="31" size="small" style="width: 65px" controls-position="right" />
        <el-checkbox v-model="config.autoReconnect" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? tr('收起参数', 'Hide Advanced') : tr('高级参数', 'Advanced') }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        <span v-if="status.pduLength" class="muted mono">PDU={{ status.pduLength }}</span>
      </div>
    </div>

    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">
      {{ status.lastError }}
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form size="small" :inline="true">
        <el-form-item :label="tr('连接类型', 'Conn Type')">
          <el-select v-model="config.connType" :disabled="running" style="width: 110px">
            <el-option :value="1" label="PG (0x01)" />
            <el-option :value="2" label="OP (0x02)" />
            <el-option :value="3" label="Basic (0x03)" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('请求 PDU', 'Request PDU')"><el-input-number v-model="config.pduLength" :disabled="running" :min="240" :max="960" :step="16" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.requestTimeoutMs" :min="500" :max="30000" :step="500" /></el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Reconnect Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('变量读写 (Read/Write)', 'Read / Write')" name="rw">
        <div class="section-card">
          <div class="section-title">{{ tr('读取变量 (0x04 Read Var)', 'Read Variable (0x04 Read Var)') }}</div>
          <div class="toolbar-group">
            <el-input v-model="readAddr" size="small" style="width: 160px" placeholder="DB1.REAL4 / M0.0 / IW0 / C0" />
            <el-select v-model="readType" size="small" style="width: 100px">
              <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
            </el-select>
            <el-input-number v-model="readCount" :min="1" :max="64" size="small" style="width: 90px" />
            <el-button size="small" type="primary" @click="onReadVar">{{ tr('读取', 'Read') }}</el-button>
          </div>
          <div v-if="readResult" style="margin-top: 8px; font-size: 12px">
            <span v-if="readResult.error" style="color: var(--err)">{{ readResult.error }}</span>
            <span v-else class="mono">{{ tr('值', 'Value') }}: <strong>{{ readResult.value }}</strong> | Raw: {{ readResult.rawHex }} | {{ tr('返回码', 'Return Code') }}: {{ readResult.retCode }}</span>
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('写入变量 (0x05 Write Var)', 'Write Variable (0x05 Write Var)') }}</div>
          <div class="toolbar-group">
            <el-input v-model="writeAddr" size="small" style="width: 160px" placeholder="DB1.DBX0.1 / DB1.REAL4" />
            <el-select v-model="writeType" size="small" style="width: 100px">
              <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
            </el-select>
            <el-input v-model="writeValue" size="small" style="width: 140px" :placeholder="tr('写入值', 'Value')" />
            <el-button size="small" type="warning" @click="onWriteVar">{{ tr('写入', 'Write') }}</el-button>
          </div>
          <div v-if="writeResult" class="muted mono" style="margin-top: 8px">{{ writeResult }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('快捷地址示例', 'Quick Address Examples') }}</div>
          <div class="toolbar-group">
            <el-button v-for="ex in [{a:'DB1.DBX0.0',t:'BOOL'},{a:'DB1.DBW2',t:'WORD'},{a:'DB1.REAL4',t:'REAL'},{a:'DB1.DINT8',t:'DINT'},{a:'M0.0',t:'BOOL'},{a:'MW2',t:'WORD'},{a:'C0',t:'WORD'},{a:'T0',t:'WORD'}]" :key="ex.a" size="small" @click="readAddr = ex.a; readType = ex.t; writeAddr = ex.a; writeType = ex.t">
              {{ ex.a }}
            </el-button>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('SZL 诊断与 PLC 控制', 'SZL Diagnostics & Control')" name="diag">
        <div class="section-card">
          <div class="section-title">{{ tr('SZL 系统状态列表查询 (Userdata 0x07)', 'SZL System Status List Query (Userdata 0x07)') }}</div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <span class="muted">SZL-ID (hex)</span>
            <el-input v-model="szlIdHex" size="small" style="width: 90px" class="mono" />
            <span class="muted">Index (hex)</span>
            <el-input v-model="szlIdxHex" size="small" style="width: 90px" class="mono" />
            <el-button size="small" type="primary" @click="onReadSZL()">{{ tr('查询', 'Query') }}</el-button>
            <el-button size="small" @click="onReadSZL('0011', '0001')">{{ tr('模块标识 (0x0011)', 'Module ID (0x0011)') }}</el-button>
            <el-button size="small" @click="onReadSZL('001C', '0000')">{{ tr('组件标识 (0x001C)', 'Component ID (0x001C)') }}</el-button>
            <el-button size="small" @click="onReadSZL('0424', '0000')">{{ tr('CPU 状态 (0x0424)', 'CPU Status (0x0424)') }}</el-button>
          </div>
          <el-table v-if="szlResult?.records" :data="szlResult.records" border stripe size="small" max-height="180">
            <el-table-column prop="index" label="Index" width="90" class-name="mono" />
            <el-table-column prop="name" :label="tr('字段', 'Field')" width="160" />
            <el-table-column prop="value" :label="tr('值', 'Value')" min-width="240" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('PLC 时钟与启停控制', 'PLC Clock & Run/Stop Control') }}</div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-button size="small" @click="onReadClock">{{ tr('读取时钟', 'Read Clock') }}</el-button>
            <el-input v-model="setClockStr" size="small" style="width: 180px" placeholder="2026-12-20 12:00:00" class="mono" />
            <el-button size="small" @click="onSetClock">{{ tr('设置时钟', 'Set Clock') }}</el-button>
            <span v-if="clockValue" class="muted mono">{{ tr('当前', 'Current') }}: {{ clockValue }}</span>
          </div>
          <div class="toolbar-group">
            <el-button size="small" type="danger" @click="onPLCStop">PLC Stop (0x29)</el-button>
            <el-button size="small" type="success" @click="onPLCStart">PLC Warm Start / RUN (0x28)</el-button>
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 TPKT 报文 (Hex)', 'Send Raw TPKT Frame (Hex)') }}</div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" size="small" class="mono" />
            <el-button size="small" @click="onSendRaw">{{ tr('发送', 'Send') }}</el-button>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar">
          <span class="muted">{{ tr('定期读取 S7 变量并显示完整最新值/错误信息', 'Periodically read S7 variables and display latest values or errors') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
            <el-button size="small" type="primary" @click="savePolls">{{ tr('应用轮询配置', 'Apply Polls') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="polls" border stripe size="small" height="100%">
            <el-table-column :label="tr('启用', 'Enabled')" width="72" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column :label="tr('地址', 'Address')" width="140">
              <template #default="{ row }"><el-input v-model="row.address" size="small" class="mono" /></template>
            </el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="95">
              <template #default="{ row }">
                <el-select v-model="row.dataType" size="small">
                  <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="116">
              <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 90px" /></template>
            </el-table-column>
            <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="260">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-all; line-height: 1.4" class="mono">
                  <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                  <span v-else>{{ row.lastValue || '-' }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="100" class-name="mono" />
            <el-table-column :label="tr('操作', 'Actions')" width="72" fixed="right">
              <template #default="{ $index }">
                <el-button size="small" type="danger" link :icon="Delete" @click="removePoll($index)" />
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
