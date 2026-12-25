<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'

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
    ElMessage.warning('请先点击右上角“启动连接”建立 S7 会话')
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
    ElMessage.error(`加载 S7 客户端状态失败: ${formatError(e)}`)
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
    ElMessage.success(`校时成功: ${res.time}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPLCStop() {
  if (!requireConnected()) return
  try {
    await invoke('plc_stop')
    ElMessage.success('已发送 PLC Stop (0x29)')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPLCStart() {
  if (!requireConnected()) return
  try {
    await invoke('plc_start')
    ElMessage.success('已发送 PI-Service P_PROGRAM 暖启动 (0x28)')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRaw() {
  if (!requireConnected()) return
  try {
    await invoke('send_raw_hex', { hex: rawHex.value })
    ElMessage.success('原始 TPKT 已发送')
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
    ElMessage.success('轮询任务已更新')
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
        <el-checkbox v-model="config.autoReconnect" size="small">自动重连</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? '收起参数' : '高级参数' }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">重连</el-button>
        <span v-if="status.pduLength" class="muted mono">PDU={{ status.pduLength }}</span>
      </div>
    </div>

    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">
      {{ status.lastError }}
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form size="small" :inline="true">
        <el-form-item label="连接类型">
          <el-select v-model="config.connType" :disabled="running" style="width: 110px">
            <el-option :value="1" label="PG (0x01)" />
            <el-option :value="2" label="OP (0x02)" />
            <el-option :value="3" label="Basic (0x03)" />
          </el-select>
        </el-form-item>
        <el-form-item label="请求 PDU"><el-input-number v-model="config.pduLength" :disabled="running" :min="240" :max="960" :step="16" /></el-form-item>
        <el-form-item label="超时(ms)"><el-input-number v-model="config.requestTimeoutMs" :min="500" :max="30000" :step="500" /></el-form-item>
        <el-form-item label="重连间隔(ms)"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="变量读写 (Read/Write)" name="rw">
        <div class="section-card">
          <div class="section-title">读取变量 (0x04 Read Var)</div>
          <div class="toolbar-group">
            <el-input v-model="readAddr" size="small" style="width: 160px" placeholder="DB1.REAL4 / M0.0 / IW0 / C0" />
            <el-select v-model="readType" size="small" style="width: 100px">
              <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
            </el-select>
            <el-input-number v-model="readCount" :min="1" :max="64" size="small" style="width: 90px" />
            <el-button size="small" type="primary" @click="onReadVar">读取</el-button>
          </div>
          <div v-if="readResult" style="margin-top: 8px; font-size: 12px">
            <span v-if="readResult.error" style="color: var(--err)">{{ readResult.error }}</span>
            <span v-else class="mono">值: <strong>{{ readResult.value }}</strong> | Raw: {{ readResult.rawHex }} | 返回码: {{ readResult.retCode }}</span>
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">写入变量 (0x05 Write Var)</div>
          <div class="toolbar-group">
            <el-input v-model="writeAddr" size="small" style="width: 160px" placeholder="DB1.DBX0.1 / DB1.REAL4" />
            <el-select v-model="writeType" size="small" style="width: 100px">
              <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
            </el-select>
            <el-input v-model="writeValue" size="small" style="width: 140px" placeholder="写入值" />
            <el-button size="small" type="warning" @click="onWriteVar">写入</el-button>
          </div>
          <div v-if="writeResult" class="muted mono" style="margin-top: 8px">{{ writeResult }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">快捷地址示例</div>
          <div class="toolbar-group">
            <el-button v-for="ex in [{a:'DB1.DBX0.0',t:'BOOL'},{a:'DB1.DBW2',t:'WORD'},{a:'DB1.REAL4',t:'REAL'},{a:'DB1.DINT8',t:'DINT'},{a:'M0.0',t:'BOOL'},{a:'MW2',t:'WORD'},{a:'C0',t:'WORD'},{a:'T0',t:'WORD'}]" :key="ex.a" size="small" @click="readAddr = ex.a; readType = ex.t; writeAddr = ex.a; writeType = ex.t">
              {{ ex.a }}
            </el-button>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="SZL 诊断与 PLC 控制" name="diag">
        <div class="section-card">
          <div class="section-title">SZL 系统状态列表查询 (Userdata 0x07)</div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <span class="muted">SZL-ID (hex)</span>
            <el-input v-model="szlIdHex" size="small" style="width: 90px" class="mono" />
            <span class="muted">Index (hex)</span>
            <el-input v-model="szlIdxHex" size="small" style="width: 90px" class="mono" />
            <el-button size="small" type="primary" @click="onReadSZL()">查询</el-button>
            <el-button size="small" @click="onReadSZL('0011', '0001')">模块标识 (0x0011)</el-button>
            <el-button size="small" @click="onReadSZL('001C', '0000')">组件标识 (0x001C)</el-button>
            <el-button size="small" @click="onReadSZL('0424', '0000')">CPU 状态 (0x0424)</el-button>
          </div>
          <el-table v-if="szlResult?.records" :data="szlResult.records" border stripe size="small" max-height="180">
            <el-table-column prop="index" label="Index" width="90" class-name="mono" />
            <el-table-column prop="name" label="字段" width="160" />
            <el-table-column prop="value" label="值" min-width="240" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title">PLC 时钟与启停控制</div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-button size="small" @click="onReadClock">读取时钟</el-button>
            <el-input v-model="setClockStr" size="small" style="width: 180px" placeholder="2026-12-20 12:00:00" class="mono" />
            <el-button size="small" @click="onSetClock">设置时钟</el-button>
            <span v-if="clockValue" class="muted mono">当前: {{ clockValue }}</span>
          </div>
          <div class="toolbar-group">
            <el-button size="small" type="danger" @click="onPLCStop">PLC Stop (0x29)</el-button>
            <el-button size="small" type="success" @click="onPLCStart">PLC Warm Start / RUN (0x28)</el-button>
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">发送原始 TPKT 报文 (Hex)</div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" size="small" class="mono" />
            <el-button size="small" @click="onSendRaw">发送</el-button>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar">
          <span class="muted">定期读取 S7 变量并显示完整最新值/错误信息</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">新增任务</el-button>
            <el-button size="small" type="primary" @click="savePolls">应用轮询配置</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="polls" border stripe size="small" height="100%">
            <el-table-column label="启用" width="60" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column label="地址" width="140">
              <template #default="{ row }"><el-input v-model="row.address" size="small" class="mono" /></template>
            </el-table-column>
            <el-table-column label="类型" width="95">
              <template #default="{ row }">
                <el-select v-model="row.dataType" size="small">
                  <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="周期(ms)" width="110">
              <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 90px" /></template>
            </el-table-column>
            <el-table-column label="最新值 / 错误" min-width="260">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-all; line-height: 1.4" class="mono">
                  <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                  <span v-else>{{ row.lastValue || '-' }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" label="更新时间" width="100" class-name="mono" />
            <el-table-column label="操作" width="60" fixed="right">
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
