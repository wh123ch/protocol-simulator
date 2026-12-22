<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, pickOpenFile, pickSaveFile, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import {
  TABLE_OPTIONS,
  RTU_FC_OPTIONS,
  EXCEPTION_OPTIONS,
  BYTE_ORDERS,
  formatReg,
  toHex16,
  toBin16,
  parseRegInput,
  decodePair,
  deviceObjName,
} from '../utils/modbus'

const props = defineProps({
  running: Boolean,
})

const tab = ref('data')
const activeTable = ref('holding_registers')
const slaves = ref([1])
const currentSlave = ref(1)
const startAddr = ref(0)
const rowCount = ref(50)
const minRowCount = ref(1)
const maxRowCount = ref(500)
const configPath = ref('')
const defaultConfigPath = ref('')
const specFrameGapMs = ref(4.01)
const regFormat = ref('UINT16')
const byteOrder = ref('ABCD')
const tableRows = ref([])
const currentRange = ref({ start: 0, end: 65535 })
const rangeEdit = reactive({ start: 0, end: 65535 })
const editValues = reactive({})
const editLabels = reactive({})
const editingValueAddr = ref(null)
const editingLabelAddr = ref(null)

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
  faultRules: [],
  simRules: [],
})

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

const deviceObjects = ref([])

const isBitTable = computed(() => TABLE_OPTIONS.find((t) => t.key === activeTable.value)?.isBit ?? false)
const excStatusHex = computed(() => '0x' + ((Number(config.exceptionStatus) || 0) & 0xff).toString(16).toUpperCase().padStart(2, '0'))

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    timeoutMs: Number(config.timeoutMs) || 1000,
    frameGapMs: Number(config.frameGapMs) || 0,
    responseDelayMs: Number(config.responseDelayMs) || 0,
    exceptionStatus: (Number(config.exceptionStatus) || 0) & 0xff,
    disabledFcs: [...config.disabledFcs],
    faultRules: config.faultRules.map((r) => ({ ...r })),
    simRules: config.simRules.map((r) => ({ ...r })),
  }
}

defineExpose({ buildConfigPayload })

async function applySnapshot(snap) {
  if (!snap) return
  if (snap.config) {
    Object.assign(config, snap.config)
    config.disabledFcs = Array.isArray(snap.config.disabledFcs) ? snap.config.disabledFcs : []
    config.faultRules = Array.isArray(snap.config.faultRules) ? snap.config.faultRules : []
    config.simRules = Array.isArray(snap.config.simRules) ? snap.config.simRules : []
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  if (typeof snap.specFrameGapMs === 'number') specFrameGapMs.value = snap.specFrameGapMs
  if (typeof snap.minRowCount === 'number' && snap.minRowCount >= 1) minRowCount.value = snap.minRowCount
  if (typeof snap.maxRowCount === 'number' && snap.maxRowCount >= minRowCount.value) maxRowCount.value = snap.maxRowCount
  if (typeof snap.defaultRowCount === 'number' && snap.defaultRowCount >= minRowCount.value) {
    rowCount.value = Math.min(maxRowCount.value, snap.defaultRowCount)
  }
  if (snap.stats) Object.assign(stats, snap.stats)
  slaves.value = Array.isArray(snap.slaves) && snap.slaves.length ? snap.slaves : [1]
  if (!slaves.value.includes(currentSlave.value)) {
    currentSlave.value = slaves.value[0]
  }
  await Promise.all([loadTable(), loadDeviceID()])
}

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    await applySnapshot(snap)
  } catch (e) {
    ElMessage.error(`加载服务端快照失败: ${formatError(e)}`)
  }
}

async function onRowCountChange(val) {
  let n = Math.round(Number(val))
  if (!Number.isFinite(n)) n = 50
  if (n < minRowCount.value) {
    n = minRowCount.value
    ElMessage.warning(`行数最小为 ${minRowCount.value}`)
  } else if (n > maxRowCount.value) {
    n = maxRowCount.value
    ElMessage.warning(`行数最大为 ${maxRowCount.value}`)
  }
  rowCount.value = n
  await loadTable()
  try {
    await invoke('set_default_row_count', { rowCount: n })
  } catch (e) {
    ElMessage.error(`保存行数配置失败: ${formatError(e)}`)
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', {
      path: configPath.value.trim(),
      config: buildConfigPayload(),
    })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`配置已保存到 ${configPath.value}`)
  } catch (e) {
    ElMessage.error(`保存配置失败: ${formatError(e)}`)
  }
}

async function onReloadConfigFile() {
  try {
    const snap = await invoke('load_config_file', { path: configPath.value.trim() })
    await applySnapshot(snap)
    ElMessage.success(`已加载配置文件 ${configPath.value}`)
  } catch (e) {
    ElMessage.error(`加载配置失败: ${formatError(e)}`)
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile('选择 Modbus-RTU 服务端配置文件', '*.json')
    if (!chosen) return
    const snap = await invoke('load_config_file', { path: chosen })
    await applySnapshot(snap)
    ElMessage.success(`已切换并加载配置: ${chosen}`)
  } catch (e) {
    ElMessage.error(`打开配置失败: ${formatError(e)}`)
  }
}

async function onSaveAsConfigFile() {
  try {
    const chosen = await pickSaveFile('modbus-rtu-server.json', '*.json')
    if (!chosen) return
    const res = await invoke('save_config_file', {
      path: chosen,
      config: buildConfigPayload(),
    })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`已另存配置到: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(`另存配置失败: ${formatError(e)}`)
  }
}

async function onResetConfigPath() {
  try {
    const snap = await invoke('reset_config_path')
    await applySnapshot(snap)
    ElMessage.success(`已恢复默认配置文件: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(`恢复默认配置失败: ${formatError(e)}`)
  }
}

async function loadTable() {
  try {
    const res = await invoke('read_table', {
      unitId: currentSlave.value,
      table: activeTable.value,
      start: startAddr.value,
      count: rowCount.value,
    })
    tableRows.value = res?.rows || []
    if (res?.range) {
      currentRange.value = res.range
      rangeEdit.start = res.range.start
      rangeEdit.end = res.range.end
    }
    for (const r of tableRows.value) {
      if (editingValueAddr.value !== r.address) {
        editValues[r.address] = formatReg(r.value, regFormat.value)
      }
      if (editingLabelAddr.value !== r.address) {
        editLabels[r.address] = r.label || ''
      }
    }
  } catch (e) {
    ElMessage.error(`读取数据表失败: ${formatError(e)}`)
  }
}

function refreshDisplayFormat() {
  for (const r of tableRows.value) {
    editValues[r.address] = formatReg(r.value, regFormat.value)
  }
}

function pairPreview(idx) {
  const cur = tableRows.value[idx]
  const next = tableRows.value[idx + 1]
  if (!cur || !next) return '-'
  const d = decodePair(cur.value, next.value, byteOrder.value)
  return `F32: ${d.float32}  |  U32: ${d.uint32}`
}

async function toggleBit(row) {
  const nextVal = row.value ? 0 : 1
  try {
    await invoke('write_cells', {
      unitId: currentSlave.value,
      table: activeTable.value,
      cells: [{ address: row.address, value: nextVal }],
    })
    row.value = nextVal
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveRegValue(row) {
  editingValueAddr.value = null
  const parsed = parseRegInput(editValues[row.address])
  if (parsed === null) {
    ElMessage.warning('请输入合法值（十进制 -32768..65535、0x 十六进制或 0b 二进制）')
    editValues[row.address] = formatReg(row.value, regFormat.value)
    return
  }
  if (parsed === row.value) {
    editValues[row.address] = formatReg(row.value, regFormat.value)
    return
  }
  try {
    await invoke('write_cells', {
      unitId: currentSlave.value,
      table: activeTable.value,
      cells: [{ address: row.address, value: parsed }],
    })
    row.value = parsed
    editValues[row.address] = formatReg(parsed, regFormat.value)
    ElMessage.success(`已写入 [${row.address}] = ${parsed} (${toHex16(parsed)})`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveLabel(row) {
  editingLabelAddr.value = null
  const lbl = (editLabels[row.address] || '').trim()
  if (lbl === (row.label || '')) return
  try {
    await invoke('write_cells', {
      unitId: currentSlave.value,
      table: activeTable.value,
      cells: [{ address: row.address, label: lbl }],
    })
    row.label = lbl
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyRange() {
  try {
    const ranges = await invoke('set_range', {
      unitId: currentSlave.value,
      table: activeTable.value,
      start: rangeEdit.start,
      end: rangeEdit.end,
    })
    currentRange.value = ranges[activeTable.value]
    ElMessage.success(`已更新有效地址范围 [${rangeEdit.start}..${rangeEdit.end}]`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onAddSlave() {
  try {
    const { value } = await ElMessageBox.prompt('请输入新从站地址 (1..247，0 为广播，248..255 为保留地址)', '添加从站', {
      inputValue: String(Math.min(247, Math.max(...slaves.value) + 1)),
      inputValidator: (v) => (/^\d+$/.test(v) && +v >= 1 && +v <= 247 ? true : '请输入 1..247 的整数'),
    })
    const id = Number(value)
    slaves.value = await invoke('add_slave', { unitId: id })
    currentSlave.value = id
    await Promise.all([loadTable(), loadDeviceID()])
    ElMessage.success(`已添加从站地址=${id}`)
  } catch {
    // cancelled
  }
}

async function onRemoveSlave() {
  try {
    await ElMessageBox.confirm(`确定移除从站地址=${currentSlave.value} 吗？`, '确认', { type: 'warning' })
    slaves.value = await invoke('remove_slave', { unitId: currentSlave.value })
    currentSlave.value = slaves.value[0]
    await Promise.all([loadTable(), loadDeviceID()])
  } catch (e) {
    if (e !== 'cancel') ElMessage.error(formatError(e))
  }
}

async function onLoadDemo() {
  await invoke('load_demo', { unitId: currentSlave.value })
  await loadTable()
  ElMessage.success(`已为从站=${currentSlave.value} 写入示例点表数据`)
}

async function onClearSlave() {
  try {
    await ElMessageBox.confirm(`清空从站=${currentSlave.value} 的全部数据？`, '确认', { type: 'warning' })
    await invoke('clear_slave', { unitId: currentSlave.value })
    await loadTable()
  } catch {}
}

async function onExportData() {
  try {
    const all = await invoke('export_data')
    const saved = await saveTextFile('modbus-rtu-server-datastore.json', JSON.stringify(all, null, 2))
    if (saved) ElMessage.success(`已导出到 ${saved}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportData() {
  try {
    const text = await openTextFile('导入 Modbus-RTU 服务端数据快照', '*.json')
    if (!text) return
    const parsed = JSON.parse(text)
    slaves.value = await invoke('import_data', parsed)
    currentSlave.value = slaves.value[0]
    await Promise.all([loadTable(), loadDeviceID()])
    ElMessage.success('已成功导入点表数据')
  } catch (e) {
    ElMessage.error(`导入失败: ${formatError(e)}`)
  }
}

async function onApplyConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    const snap = await invoke('get_snapshot')
    if (typeof snap?.specFrameGapMs === 'number') specFrameGapMs.value = snap.specFrameGapMs
    if (snap?.stats) Object.assign(stats, snap.stats)
    ElMessage.success('服务端参数已应用（实时生效）')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearStats() {
  try {
    Object.assign(stats, await invoke('clear_stats'))
    ElMessage.success('诊断计数器已清零')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addFaultRule() {
  config.faultRules.push({
    id: `fault-${Date.now()}`,
    enabled: true,
    unitId: -1,
    fc: 0x03,
    mode: 'exception',
    exceptionCode: 0x06,
  })
}

async function saveFaultRules() {
  try {
    await invoke('set_fault_rules', config.faultRules)
    ElMessage.success('异常注入规则已应用')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addSimRule() {
  config.simRules.push({
    id: `sim-${Date.now()}`,
    enabled: true,
    unitId: currentSlave.value,
    table: 'input_registers',
    address: 0,
    mode: 'sine',
    min: 200,
    max: 300,
    step: 5,
    intervalMs: 1000,
  })
}

async function saveSimRules() {
  try {
    await invoke('set_sim_rules', config.simRules)
    ElMessage.success('自动仿真规则已应用')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function loadDeviceID() {
  try {
    const dev = await invoke('get_device_id', { unitId: currentSlave.value })
    deviceObjects.value = (dev?.objects || []).map((o) => ({ ...o }))
  } catch {}
}

function addDeviceObj() {
  deviceObjects.value.push({ id: 0x06, value: '' })
}

async function saveDeviceID() {
  try {
    await invoke('set_device_id', {
      unitId: currentSlave.value,
      deviceId: { objects: deviceObjects.value.map((o) => ({ id: Number(o.id), value: String(o.value || '') })) },
    })
    ElMessage.success(`已保存从站=${currentSlave.value} 的设备标识`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(
    onEvent('modbusrtu:data', () => {
      if (tab.value === 'data') loadTable()
    }),
  )
  unsubs.push(
    onEvent('modbusrtu:stats', (payload) => {
      if (payload) Object.assign(stats, payload)
    }),
  )
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Data Store -->
    <el-tab-pane label="数据点表 (四表×65536)" name="data">
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">从站地址:</span>
          <el-select v-model="currentSlave" style="width: 92px" @change="loadTable(); loadDeviceID()">
            <el-option v-for="id in slaves" :key="id" :label="`${id} (0x${id.toString(16).toUpperCase().padStart(2, '0')})`" :value="id" />
          </el-select>
          <el-button :icon="Plus" @click="onAddSlave">新增</el-button>
          <el-button :icon="Delete" :disabled="slaves.length <= 1" @click="onRemoveSlave">移除</el-button>
          <el-divider direction="vertical" />
          <el-radio-group v-model="activeTable" @change="loadTable">
            <el-radio-button v-for="t in TABLE_OPTIONS" :key="t.key" :value="t.key">{{ t.short }}</el-radio-button>
          </el-radio-group>
        </div>

        <div class="toolbar-group">
          <el-button :icon="Refresh" @click="loadTable">刷新</el-button>
          <el-button @click="onLoadDemo">加载示例</el-button>
          <el-button @click="onClearSlave">清空</el-button>
          <el-button :icon="Upload" @click="onImportData">导入</el-button>
          <el-button :icon="Download" @click="onExportData">导出</el-button>
        </div>
      </div>

      <div class="toolbar" style="background: var(--bg-subtle); padding: 6px 10px; border-radius: 6px; border: 1px solid var(--border)">
        <div class="toolbar-group">
          <span class="muted">起始地址</span>
          <el-input-number v-model="startAddr" :min="0" :max="65535" controls-position="right" style="width: 105px" @change="loadTable" />
          <span class="muted">行数</span>
          <el-input-number
            v-model="rowCount"
            :min="minRowCount"
            :max="maxRowCount"
            :step="10"
            controls-position="right"
            style="width: 102px"
            @change="onRowCountChange"
          />
          <span class="muted" style="font-size: 11px">({{ minRowCount }}~{{ maxRowCount }})</span>
          <template v-if="!isBitTable">
            <span class="muted">显示格式</span>
            <el-select v-model="regFormat" style="width: 90px" @change="refreshDisplayFormat">
              <el-option value="UINT16" label="UINT16" />
              <el-option value="INT16" label="INT16" />
              <el-option value="HEX" label="HEX" />
              <el-option value="BIN" label="BIN" />
            </el-select>
            <span class="muted">32位字节序</span>
            <el-select v-model="byteOrder" style="width: 112px">
              <el-option v-for="o in BYTE_ORDERS" :key="o.value" :value="o.value" :label="o.value" />
            </el-select>
          </template>
        </div>

        <div class="toolbar-group">
          <span class="muted">有效地址范围(用于测试异常02):</span>
          <el-input-number v-model="rangeEdit.start" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <span>~</span>
          <el-input-number v-model="rangeEdit.end" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <el-button type="primary" plain @click="applyRange">应用范围</el-button>
        </div>
      </div>

      <div class="muted" style="margin-bottom: 6px; font-size: 11px">
        说明：地址采用 Modbus 协议 <strong>0 起始的 PDU 地址</strong>；当前允许访问范围 [{{ currentRange.start }}..{{ currentRange.end }}]，越界返回异常 0x02。
        当前串口：<strong class="mono">{{ config.portName || '未选择' }}</strong> ({{ stats.lineSpec }}, t3.5={{ specFrameGapMs.toFixed(2) }}ms)，客户端写入及仿真变更将实时推送刷新。
      </div>

      <div class="table-scroll">
        <el-table :data="tableRows" height="100%" border stripe style="width: 100%">
          <el-table-column label="PDU地址" width="110" class-name="mono">
            <template #default="{ row }">
              <strong>{{ row.address }}</strong>
              <span class="muted" style="margin-left: 4px">(0x{{ row.address.toString(16).toUpperCase().padStart(4, '0') }})</span>
            </template>
          </el-table-column>

          <el-table-column v-if="isBitTable" label="状态 (点击切换)" width="150" align="center">
            <template #default="{ row }">
              <el-switch
                :model-value="row.value !== 0"
                active-text="ON (1)"
                inactive-text="OFF (0)"
                inline-prompt
                style="--el-switch-on-color: #16a34a"
                @change="toggleBit(row)"
              />
            </template>
          </el-table-column>

          <template v-else>
            <el-table-column :label="`当前值 (${regFormat}) — 回车/失焦保存`" width="200">
              <template #default="{ row }">
                <el-input
                  v-model="editValues[row.address]"
                  class="mono"
                  @focus="editingValueAddr = row.address"
                  @keyup.enter="saveRegValue(row)"
                  @blur="saveRegValue(row)"
                />
              </template>
            </el-table-column>
            <el-table-column label="HEX" width="90" class-name="mono">
              <template #default="{ row }">{{ toHex16(row.value) }}</template>
            </el-table-column>
            <el-table-column label="BIN" width="175" class-name="mono">
              <template #default="{ row }">{{ toBin16(row.value) }}</template>
            </el-table-column>
            <el-table-column :label="`相邻32位预览 (${byteOrder})`" width="215" class-name="mono">
              <template #default="{ $index }">{{ pairPreview($index) }}</template>
            </el-table-column>
          </template>

          <el-table-column label="点位名称 / 备注" min-width="180">
            <template #default="{ row }">
              <el-input
                v-model="editLabels[row.address]"
                placeholder="可输入备注"
                @focus="editingLabelAddr = row.address"
                @keyup.enter="saveLabel(row)"
                @blur="saveLabel(row)"
              />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Serial Line Diagnostics & Stats -->
    <el-tab-pane label="诊断与统计" name="stats">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">总线消息 (0x08/0B)</div><div class="stat-val">{{ stats.busMessages }}</div></div>
        <div class="stat-card"><div class="stat-label">CRC/通信错误 (0x08/0C)</div><div class="stat-val err">{{ stats.busCommErrors }}</div></div>
        <div class="stat-card"><div class="stat-label">异常应答 (0x08/0D)</div><div class="stat-val warn">{{ stats.busExceptions }}</div></div>
        <div class="stat-card"><div class="stat-label">本从站消息 (0x08/0E)</div><div class="stat-val">{{ stats.slaveMessages }}</div></div>
        <div class="stat-card"><div class="stat-label">无应答/广播 (0x08/0F)</div><div class="stat-val warn">{{ stats.slaveNoResponse }}</div></div>
        <div class="stat-card"><div class="stat-label">已发应答</div><div class="stat-val ok">{{ stats.responses }}</div></div>
        <div class="stat-card"><div class="stat-label">通信事件计数 (0x0B)</div><div class="stat-val ok">{{ stats.eventCounter }}</div></div>
      </div>

      <div class="section-card" style="margin-top: 10px">
        <div class="section-title">
          <span>串口状态与诊断维护</span>
          <el-button @click="clearStats">清零诊断计数器</el-button>
        </div>
        <div class="mono" style="display: flex; flex-wrap: wrap; gap: 18px; font-size: 13px">
          <span>状态: <strong>{{ running ? '串口已打开' : '未打开串口' }}</strong></span>
          <span>串口: <strong>{{ stats.portName || config.portName || '未选择' }}</strong></span>
          <span>线路参数: <strong>{{ stats.lineSpec }}</strong></span>
          <span>t3.5 规范值: <strong>{{ specFrameGapMs.toFixed(2) }} ms</strong></span>
          <span>当前从站数: <strong>{{ slaves.length }}</strong></span>
        </div>
        <div class="muted" style="margin-top: 8px; font-size: 12px">
          按 Modbus Serial Line V1.02 规范：CRC16 校验失败帧静默丢弃并计入 0x0C；广播地址 0 仅执行写操作且不回帧，计入 0x0F；保留地址 248~255 静默忽略。
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Server Configuration -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认与服务端程序同级目录，启动时不存在自动生成</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" placeholder="配置文件路径" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">保存</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">重新加载</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">打开其他配置</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">另存为</el-button>
            <el-button @click="onResetConfigPath">恢复默认</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">
            默认路径：{{ defaultConfigPath }}
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">串口参数 <span v-if="running" class="muted">（运行中锁定串口与线路参数，停止后可修改）</span></div>
          <SerialConfigBar
            v-model="config"
            :disabled="running"
            :transport="config.transport"
            show-timeout
            show-frame-gap
            @update:transport="(v) => (config.transport = v)"
          />
          <div class="muted mono" style="margin-top: 6px; font-size: 11px">
            默认按 Serial Line V1.02 §2.5.1 使用 9600 8E1 | t3.5 规范值: {{ specFrameGapMs.toFixed(2) }} ms（帧间隔填 0 时按规范自动计算，Windows 下最小取 15ms）
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">规约参数（Serial Line V1.02）</div>
          <el-form label-width="150px" style="max-width: 820px">
            <el-form-item label="响应广播地址 0">
              <el-switch v-model="config.broadcastEnabled" active-text="启用广播写（更新全部从站且不回帧）" inactive-text="忽略广播帧" />
            </el-form-item>
            <el-form-item label="从站地址路由策略">
              <el-switch v-model="config.anySlaveId" active-text="兼容任意从站地址（回退到首个从站）" inactive-text="严格匹配已创建从站 (1..247)" />
            </el-form-item>
            <el-form-item label="模拟应答延时 (ms)">
              <el-input-number v-model="config.responseDelayMs" :min="0" :max="30000" :step="50" />
              <span class="muted" style="margin-left: 8px">用于测试主站超时与重试逻辑</span>
            </el-form-item>
            <el-form-item label="0x07 异常状态字节">
              <el-input-number v-model="config.exceptionStatus" :min="0" :max="255" />
              <span class="muted mono" style="margin-left: 8px">{{ excStatusHex }}</span>
            </el-form-item>
            <el-form-item label="禁用功能码 (测异常01)">
              <el-checkbox-group v-model="config.disabledFcs">
                <el-checkbox v-for="fc in RTU_FC_OPTIONS" :key="fc.code" :value="fc.code">
                  0x{{ fc.code.toString(16).toUpperCase().padStart(2, '0') }}
                </el-checkbox>
              </el-checkbox-group>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">应用配置（运行中实时生效）</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Simulation, Fault Injection & Device ID -->
    <el-tab-pane label="仿真 / 异常注入 / 设备标识" name="sim">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>自动数据仿真（周期更新点表值并实时推送）</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addSimRule">新增规则</el-button>
              <el-button type="primary" @click="saveSimRules">应用仿真规则</el-button>
            </div>
          </div>
          <el-table :data="config.simRules" border size="small" empty-text="暂无仿真规则，点击“新增规则”添加">
            <el-table-column label="启用" width="58" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column label="从站" width="84">
              <template #default="{ row }"><el-input-number v-model="row.unitId" :min="1" :max="247" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="数据表" width="130">
              <template #default="{ row }">
                <el-select v-model="row.table" style="width: 100%">
                  <el-option v-for="t in TABLE_OPTIONS" :key="t.key" :value="t.key" :label="t.short" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="地址" width="90">
              <template #default="{ row }"><el-input-number v-model="row.address" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="波形/模式" width="110">
              <template #default="{ row }">
                <el-select v-model="row.mode" style="width: 100%">
                  <el-option value="sine" label="正弦波" />
                  <el-option value="ramp" label="斜坡递增" />
                  <el-option value="random" label="随机" />
                  <el-option value="toggle" label="位翻转" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="最小值" width="90">
              <template #default="{ row }"><el-input-number v-model="row.min" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="最大值" width="90">
              <template #default="{ row }"><el-input-number v-model="row.max" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="步长" width="76">
              <template #default="{ row }"><el-input-number v-model="row.step" :min="1" :max="10000" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="周期(ms)" width="96">
              <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :max="60000" :step="100" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column width="54" align="center">
              <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title">
            <span>异常注入规则（强制返回指定异常码或静默丢弃）</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addFaultRule">新增注入</el-button>
              <el-button type="primary" @click="saveFaultRules">应用注入规则</el-button>
            </div>
          </div>
          <el-table :data="config.faultRules" border size="small" empty-text="暂无异常注入规则">
            <el-table-column label="启用" width="58" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column label="从站 (-1=任意)" width="120">
              <template #default="{ row }"><el-input-number v-model="row.unitId" :min="-1" :max="247" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="功能码 (0=任意)" width="220">
              <template #default="{ row }">
                <el-select v-model="row.fc" style="width: 100%">
                  <el-option :value="0" label="0x00 任意功能码" />
                  <el-option v-for="fc in RTU_FC_OPTIONS" :key="fc.code" :value="fc.code" :label="fc.label" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="注入动作" width="140">
              <template #default="{ row }">
                <el-select v-model="row.mode" style="width: 100%">
                  <el-option value="exception" label="返回异常码" />
                  <el-option value="no_response" label="静默丢弃不应答" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="异常码" min-width="220">
              <template #default="{ row }">
                <el-select v-model="row.exceptionCode" :disabled="row.mode !== 'exception'" style="width: 100%">
                  <el-option v-for="e in EXCEPTION_OPTIONS" :key="e.code" :value="e.code" :label="e.label" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column width="54" align="center">
              <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.faultRules.splice($index, 1)" /></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title">
            <span>设备标识对象 (FC 0x2B / MEI 0x0E) — 当前从站={{ currentSlave }}</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addDeviceObj">新增对象</el-button>
              <el-button type="primary" @click="saveDeviceID">保存设备标识</el-button>
            </div>
          </div>
          <el-table :data="deviceObjects" border size="small">
            <el-table-column label="Object ID" width="120">
              <template #default="{ row }"><el-input-number v-model="row.id" :min="0" :max="255" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="标准名称" width="180" class-name="mono">
              <template #default="{ row }">{{ deviceObjName(row.id) }}</template>
            </el-table-column>
            <el-table-column label="ASCII 值" min-width="260">
              <template #default="{ row }"><el-input v-model="row.value" /></template>
            </el-table-column>
            <el-table-column width="54" align="center">
              <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="deviceObjects.splice($index, 1)" /></template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
