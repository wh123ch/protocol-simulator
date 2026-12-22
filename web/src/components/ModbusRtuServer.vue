<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Refresh, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('data')

const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  transport: 'serial',
  anySlaveId: false,
  broadcastEnabled: true,
  responseDelayMs: 0,
  exceptionStatus: 0,
  disabledFcs: [],
})

const configPath = ref('')
const specFrameGapMs = ref(4.01)
const slaves = ref([1])
const currentSlave = ref(1)
const newSlaveId = ref(2)
const activeTable = ref('holding_registers')
const startAddr = ref(0)
const rowCount = ref(50)
const minRowCount = ref(1)
const maxRowCount = ref(500)
const rows = ref([])

const stats = reactive({
  busMessages: 0,
  busCommErrors: 0,
  busExceptions: 0,
  slaveMessages: 0,
  slaveNoResponse: 0,
  responses: 0,
  eventCounter: 0,
  portName: '',
  lineSpec: '9600 8E1',
})

const tableOptions = [
  { key: 'holding_registers', label: '保持寄存器 (0x03/06/10)', isBit: false },
  { key: 'input_registers', label: '输入寄存器 (0x04)', isBit: false },
  { key: 'coils', label: '线圈 (0x01/05/0F)', isBit: true },
  { key: 'discrete_inputs', label: '离散输入 (0x02)', isBit: true },
]
const fcChoices = [
  { code: 0x01, label: '0x01 读线圈' },
  { code: 0x02, label: '0x02 读离散输入' },
  { code: 0x03, label: '0x03 读保持寄存器' },
  { code: 0x04, label: '0x04 读输入寄存器' },
  { code: 0x05, label: '0x05 写单个线圈' },
  { code: 0x06, label: '0x06 写单个寄存器' },
  { code: 0x07, label: '0x07 读异常状态' },
  { code: 0x08, label: '0x08 串口诊断' },
  { code: 0x0B, label: '0x0B 事件计数' },
  { code: 0x0F, label: '0x0F 写多个线圈' },
  { code: 0x10, label: '0x10 写多个寄存器' },
  { code: 0x11, label: '0x11 报告从站ID' },
  { code: 0x16, label: '0x16 掩码写寄存器' },
  { code: 0x17, label: '0x17 读写多个寄存器' },
  { code: 0x18, label: '0x18 读FIFO' },
  { code: 0x2B, label: '0x2B 读设备标识' },
]

const isBitTable = computed(() => tableOptions.find((t) => t.key === activeTable.value)?.isBit ?? false)

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    timeoutMs: Number(config.timeoutMs) || 1000,
    frameGapMs: Number(config.frameGapMs) || 0,
    responseDelayMs: Number(config.responseDelayMs) || 0,
    exceptionStatus: Number(config.exceptionStatus) & 0xff,
    disabledFcs: [...config.disabledFcs],
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) {
      Object.assign(config, snap.config)
      config.disabledFcs = Array.isArray(snap.config.disabledFcs) ? snap.config.disabledFcs : []
    }
    configPath.value = snap.configPath || ''
    if (typeof snap.specFrameGapMs === 'number') specFrameGapMs.value = snap.specFrameGapMs
    if (typeof snap.minRowCount === 'number') minRowCount.value = snap.minRowCount
    if (typeof snap.maxRowCount === 'number') maxRowCount.value = snap.maxRowCount
    if (includeConfig && typeof snap.defaultRowCount === 'number') rowCount.value = snap.defaultRowCount
    if (snap.stats) Object.assign(stats, snap.stats)
    if (Array.isArray(snap.slaves) && snap.slaves.length) {
      slaves.value = snap.slaves
      if (!slaves.value.includes(currentSlave.value)) currentSlave.value = slaves.value[0]
    }
    if (includeConfig) await loadTable()
  } catch (e) {
    if (includeConfig) ElMessage.error(`加载 Modbus-RTU 状态失败: ${formatError(e)}`)
  }
}

async function loadTable() {
  try {
    const list = await invoke('read_table', {
      unitId: currentSlave.value,
      table: activeTable.value,
      start: Number(startAddr.value) || 0,
      count: Math.min(maxRowCount.value, Math.max(minRowCount.value, Number(rowCount.value) || 50)),
    })
    rows.value = Array.isArray(list) ? list : []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyRowCount() {
  const n = Math.min(maxRowCount.value, Math.max(minRowCount.value, Number(rowCount.value) || 50))
  rowCount.value = n
  try {
    await invoke('set_default_row_count', { count: n })
    await loadTable()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success('Modbus-RTU 服务端配置已保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function addSlave() {
  try {
    slaves.value = await invoke('add_slave', { unitId: Number(newSlaveId.value) })
    currentSlave.value = Number(newSlaveId.value)
    await loadTable()
    ElMessage.success(`已添加从站 ${newSlaveId.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function removeSlave() {
  try {
    slaves.value = await invoke('remove_slave', { unitId: currentSlave.value })
    currentSlave.value = slaves.value[0] || 1
    await loadTable()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function writeCell(row) {
  try {
    await invoke('write_cell', {
      unitId: currentSlave.value,
      table: activeTable.value,
      addr: row.address,
      value: isBitTable.value ? (row.value ? 1 : 0) : (Number(row.value) & 0xffff),
      label: row.label || '',
    })
    ElMessage.success(`已更新地址 ${row.address}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearStats() {
  try {
    Object.assign(stats, await invoke('clear_stats'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="section-card" style="margin: 8px 12px 6px; padding: 8px 12px">
      <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap">
        <SerialConfigBar
          v-model="config"
          :disabled="running"
          :transport="config.transport"
          show-timeout
          show-frame-gap
          @update:transport="(v) => (config.transport = v)"
        />
        <span class="status-pill" :class="{ running }">
          <span class="dot"></span>{{ running ? `串口已打开 ${config.portName}` : '未打开串口' }}
        </span>
      </div>
      <div class="muted mono" style="margin-top: 4px; font-size: 11px">
        t3.5 规范值: {{ specFrameGapMs.toFixed(2) }} ms | 配置文件: {{ configPath || 'modbus-rtu-server.json' }}
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="寄存器与线圈数据表" name="data">
        <div class="toolbar">
          <div class="toolbar-group">
            <span class="muted">从站</span>
            <el-select v-model="currentSlave" size="small" style="width: 78px" @change="loadTable">
              <el-option v-for="s in slaves" :key="s" :value="s" :label="String(s)" />
            </el-select>
            <el-input-number v-model="newSlaveId" :min="1" :max="247" size="small" style="width: 72px" controls-position="right" />
            <el-button size="small" :icon="Plus" @click="addSlave">添加</el-button>
            <el-button size="small" type="danger" :icon="Delete" :disabled="slaves.length <= 1" @click="removeSlave" />
            <el-select v-model="activeTable" size="small" style="width: 185px" @change="loadTable">
              <el-option v-for="t in tableOptions" :key="t.key" :value="t.key" :label="t.label" />
            </el-select>
            <span class="muted">起始</span>
            <el-input-number v-model="startAddr" :min="0" :max="65535" size="small" style="width: 82px" controls-position="right" @change="loadTable" />
            <span class="muted">行数</span>
            <el-input-number v-model="rowCount" :min="minRowCount" :max="maxRowCount" size="small" style="width: 78px" controls-position="right" @change="applyRowCount" />
            <el-button size="small" :icon="Refresh" @click="loadTable">刷新</el-button>
          </div>
        </div>
        <el-table :data="rows" border stripe size="small" height="100%">
          <el-table-column prop="address" label="地址" width="80" class-name="mono" />
          <el-table-column label="HEX" width="76" class-name="mono">
            <template #default="{ row }">{{ `0x${Number(row.address).toString(16).toUpperCase().padStart(4, '0')}` }}</template>
          </el-table-column>
          <el-table-column label="当前值" width="160">
            <template #default="{ row }">
              <el-switch v-if="isBitTable" v-model="row.value" :active-value="1" :inactive-value="0" @change="writeCell(row)" />
              <el-input-number v-else v-model="row.value" :min="0" :max="65535" size="small" controls-position="right" style="width: 120px" @change="writeCell(row)" />
            </template>
          </el-table-column>
          <el-table-column label="标签 / 备注" min-width="200">
            <template #default="{ row }">
              <el-input v-model="row.label" size="small" placeholder="可备注点位名称" @blur="writeCell(row)" />
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="串口规约配置与诊断计数" name="cfg">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 10px">
            <el-checkbox v-model="config.broadcastEnabled">响应广播地址 0 (写操作不回帧)</el-checkbox>
            <el-checkbox v-model="config.anySlaveId">兼容任意从站地址 (回退到首个从站)</el-checkbox>
            <span class="muted">响应延迟(ms)</span>
            <el-input-number v-model="config.responseDelayMs" :min="0" :max="5000" size="small" style="width: 86px" controls-position="right" />
            <span class="muted">0x07 异常状态字节</span>
            <el-input-number v-model="config.exceptionStatus" :min="0" :max="255" size="small" style="width: 86px" controls-position="right" />
          </div>
          <div style="margin-bottom: 10px">
            <div class="muted" style="margin-bottom: 4px">禁用功能码（返回异常 0x01）：</div>
            <el-checkbox-group v-model="config.disabledFcs" size="small">
              <el-checkbox v-for="fc in fcChoices" :key="fc.code" :label="fc.code">{{ fc.label }}</el-checkbox>
            </el-checkbox-group>
          </div>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="DocumentChecked" @click="saveConfig">保存配置</el-button>
            <el-button size="small" @click="clearStats">清零诊断计数器</el-button>
          </div>
        </div>
        <div class="section-card" style="margin-top: 8px">
          <div class="section-title">Serial Line 诊断计数器 (FC 0x08 / 0x0B)</div>
          <div class="mono" style="display: flex; flex-wrap: wrap; gap: 16px; font-size: 13px">
            <span>总线消息(0x0B): <strong>{{ stats.busMessages }}</strong></span>
            <span>CRC/通信错误(0x0C): <strong>{{ stats.busCommErrors }}</strong></span>
            <span>异常应答(0x0D): <strong>{{ stats.busExceptions }}</strong></span>
            <span>本从站消息(0x0E): <strong>{{ stats.slaveMessages }}</strong></span>
            <span>广播无应答(0x0F): <strong>{{ stats.slaveNoResponse }}</strong></span>
            <span>已发应答: <strong>{{ stats.responses }}</strong></span>
            <span>事件计数(0x0B): <strong>{{ stats.eventCounter }}</strong></span>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
