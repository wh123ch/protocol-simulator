<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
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

const tableOptions = computed(() => {
  const shortMap = {
    coils: tr('线圈', 'Coils'),
    discrete_inputs: tr('离散输入', 'Discrete Inputs'),
    holding_registers: tr('保持寄存器', 'Holding Regs'),
    input_registers: tr('输入寄存器', 'Input Regs'),
  }
  return TABLE_OPTIONS.map((t) => ({ ...t, short: shortMap[t.key] || t.short }))
})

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
const listenAddr = ref('')
const regFormat = ref('UINT16')
const byteOrder = ref('ABCD')
const tableRows = ref([])
const currentRange = ref({ start: 0, end: 65535 })
const rangeEdit = reactive({ start: 0, end: 65535 })
const editValues = reactive({})
const editLabels = reactive({})
const editingValueAddr = ref(null)
const editingLabelAddr = ref(null)

function defaultGovernance() {
  return {
    maxConnections: 1,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 7,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  transport: 'serial',
  anySlaveId: false,
  broadcastEnabled: true,
  strictUppercaseRx: false,
  interCharTimeoutMs: 1000,
  exceptionStatus: 0,
})

const governance = reactive(defaultGovernance())

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  activeConns: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  rejectedConns: 0,
  faultHits: 0,
  lastSummary: '',
  busMessages: 0,
  busCommErrors: 0,
  busExceptions: 0,
  slaveMessages: 0,
  slaveNoResponse: 0,
  responses: 0,
  eventCounter: 0,
  broadcastCount: 0,
  addrMismatchCount: 0,
  lrcErrCount: 0,
  frameTimeoutCount: 0,
  portName: '',
  lineSpec: '9600 7E1',
  interCharTimeoutMs: 1000,
})

const deviceObjects = ref([])

const opOptions = computed(() => {
  const enMap = {
    0x01: '0x01 Read Coils',
    0x02: '0x02 Read Discrete Inputs',
    0x03: '0x03 Read Holding Regs',
    0x04: '0x04 Read Input Regs',
    0x05: '0x05 Write Single Coil',
    0x06: '0x06 Write Single Reg',
    0x07: '0x07 Read Exception Status (serial)',
    0x08: '0x08 Diagnostics (serial)',
    0x0b: '0x0B Get Comm Event Counter (serial)',
    0x0f: '0x0F Write Multiple Coils',
    0x10: '0x10 Write Multiple Regs',
    0x11: '0x11 Report Server ID (serial)',
    0x16: '0x16 Mask Write Reg',
    0x17: '0x17 Read/Write Multi Regs',
    0x18: '0x18 Read FIFO Queue',
    0x2b: '0x2B/0x0E Read Device ID',
  }
  return RTU_FC_OPTIONS.map((fc) => ({
    value: '0x' + fc.code.toString(16).toUpperCase().padStart(2, '0'),
    label: tr(fc.label, enMap[fc.code] || fc.label),
  }))
})

const errorCodeOptions = computed(() => {
  const enMap = {
    0x01: '0x01 ILLEGAL FUNCTION',
    0x02: '0x02 ILLEGAL DATA ADDRESS',
    0x03: '0x03 ILLEGAL DATA VALUE',
    0x04: '0x04 SERVER DEVICE FAILURE',
    0x05: '0x05 ACKNOWLEDGE',
    0x06: '0x06 SERVER DEVICE BUSY',
    0x0a: '0x0A GATEWAY PATH UNAVAILABLE',
    0x0b: '0x0B GATEWAY TARGET NO RESPONSE',
  }
  return EXCEPTION_OPTIONS.map((e) => ({
    value: '0x' + e.code.toString(16).toUpperCase().padStart(2, '0'),
    label: tr(e.label, enMap[e.code] || e.label),
  }))
})

const simTargets = computed(() => [
  { value: `${currentSlave.value}:input_registers:0`, label: tr(`从站${currentSlave.value} 输入寄存器[0]`, `Slave ${currentSlave.value} Input Reg[0]`) },
  { value: `${currentSlave.value}:input_registers:1`, label: tr(`从站${currentSlave.value} 输入寄存器[1]`, `Slave ${currentSlave.value} Input Reg[1]`) },
  { value: `${currentSlave.value}:holding_registers:0`, label: tr(`从站${currentSlave.value} 保持寄存器[0]`, `Slave ${currentSlave.value} Holding Reg[0]`) },
  { value: `${currentSlave.value}:holding_registers:1`, label: tr(`从站${currentSlave.value} 保持寄存器[1]`, `Slave ${currentSlave.value} Holding Reg[1]`) },
  { value: `${currentSlave.value}:coils:0`, label: tr(`从站${currentSlave.value} 线圈[0]`, `Slave ${currentSlave.value} Coil[0]`) },
  { value: `${currentSlave.value}:discrete_inputs:0`, label: tr(`从站${currentSlave.value} 离散输入[0]`, `Slave ${currentSlave.value} Discrete[0]`) },
])

const extraStats = computed(() => [
  { label: tr('总线消息 (0x08/0B)', 'Bus Messages (0x08/0B)'), value: stats.busMessages ?? 0 },
  { label: tr('LRC/通信错 (0x08/0C)', 'LRC/Comm Err (0x08/0C)'), value: stats.busCommErrors ?? 0, tone: (stats.busCommErrors ?? 0) > 0 ? 'err' : '' },
  { label: tr('LRC 校验错', 'LRC Errors'), value: stats.lrcErrCount ?? 0, tone: (stats.lrcErrCount ?? 0) > 0 ? 'err' : '' },
  { label: tr('字符超时帧', 'Char Timeout Frames'), value: stats.frameTimeoutCount ?? 0, tone: (stats.frameTimeoutCount ?? 0) > 0 ? 'warn' : '' },
  { label: tr('异常应答 (0x08/0D)', 'Exceptions (0x08/0D)'), value: stats.busExceptions ?? 0, tone: (stats.busExceptions ?? 0) > 0 ? 'warn' : '' },
  { label: tr('本从站消息 (0x08/0E)', 'Slave Msgs (0x08/0E)'), value: stats.slaveMessages ?? 0 },
  { label: tr('广播帧', 'Broadcast Frames'), value: stats.broadcastCount ?? 0 },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatchCount ?? 0, tone: (stats.addrMismatchCount ?? 0) > 0 ? 'warn' : '' },
  { label: tr('无应答 (0x08/0F)', 'No Resp (0x08/0F)'), value: stats.slaveNoResponse ?? 0 },
  { label: tr('事件计数 (0x0B)', 'Event Counter (0x0B)'), value: stats.eventCounter ?? 0, tone: 'ok' },
  { label: tr('线路参数', 'Line Spec'), value: stats.lineSpec || '9600 7E1' },
])

const isBitTable = computed(() => TABLE_OPTIONS.find((t) => t.key === activeTable.value)?.isBit ?? false)
const excStatusHex = computed(() => '0x' + ((Number(config.exceptionStatus) || 0) & 0xff).toString(16).toUpperCase().padStart(2, '0'))

function applyGovernanceSnapshot(g) {
  const d = defaultGovernance()
  const src = g || {}
  governance.maxConnections = Number(src.maxConnections) || d.maxConnections
  governance.ipWhitelistEnabled = Boolean(src.ipWhitelistEnabled)
  governance.ipWhitelist = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  governance.responseDelayMs = Number(src.responseDelayMs) || 0
  governance.disabledOps = Array.isArray(src.disabledOps) ? [...src.disabledOps] : []
  governance.faultRules = Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : []
  governance.simRules = Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : []
}

function buildGovernancePayload() {
  return {
    maxConnections: Number(governance.maxConnections) || 1,
    ipWhitelistEnabled: Boolean(governance.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(governance.ipWhitelist) ? [...governance.ipWhitelist] : ['127.0.0.1', '::1'],
    responseDelayMs: Number(governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(governance.disabledOps) ? [...governance.disabledOps] : [],
    faultRules: (governance.faultRules || []).map((r) => ({
      ...r,
      delayMs: Number(r.delayMs) || 0,
      probPct: Number(r.probPct) || 0,
      remaining: Number(r.remaining) || 0,
    })),
    simRules: (governance.simRules || []).map((r) => ({
      ...r,
      min: Number(r.min) || 0,
      max: Number(r.max) || 0,
      step: Number(r.step) || 1,
      intervalMs: Number(r.intervalMs) || 1000,
    })),
  }
}

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 7,
    timeoutMs: Number(config.timeoutMs) || 1000,
    frameGapMs: Number(config.frameGapMs) || 0,
    interCharTimeoutMs: Number(config.interCharTimeoutMs) || 1000,
    exceptionStatus: (Number(config.exceptionStatus) || 0) & 0xff,
    governance: buildGovernancePayload(),
  }
}

defineExpose({ buildConfigPayload })

async function applySnapshot(snap, includeConfig = true) {
  if (!snap) return
  if (includeConfig && snap.config) {
    const { governance: g, ...rest } = snap.config
    Object.assign(config, rest)
    applyGovernanceSnapshot(g)
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  listenAddr.value = snap.listenAddr || ''
  if (typeof snap.minRowCount === 'number' && snap.minRowCount >= 1) minRowCount.value = snap.minRowCount
  if (typeof snap.maxRowCount === 'number' && snap.maxRowCount >= minRowCount.value) maxRowCount.value = snap.maxRowCount
  if (includeConfig && typeof snap.defaultRowCount === 'number' && snap.defaultRowCount >= minRowCount.value) {
    rowCount.value = Math.min(maxRowCount.value, snap.defaultRowCount)
  }
  if (snap.stats) Object.assign(stats, snap.stats)
  slaves.value = Array.isArray(snap.slaves) && snap.slaves.length ? snap.slaves : [1]
  if (!slaves.value.includes(currentSlave.value)) {
    currentSlave.value = slaves.value[0]
  }
  if (includeConfig) {
    await Promise.all([loadTable(), loadDeviceID()])
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    await applySnapshot(snap, includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(tr(`加载服务端快照失败: ${formatError(e)}`, `Failed to load server snapshot: ${formatError(e)}`))
  }
}

async function onRowCountChange(val) {
  let n = Math.round(Number(val))
  if (!Number.isFinite(n)) n = 50
  if (n < minRowCount.value) {
    n = minRowCount.value
    ElMessage.warning(tr(`行数最小为 ${minRowCount.value}`, `Minimum row count is ${minRowCount.value}`))
  } else if (n > maxRowCount.value) {
    n = maxRowCount.value
    ElMessage.warning(tr(`行数最大为 ${maxRowCount.value}`, `Maximum row count is ${maxRowCount.value}`))
  }
  rowCount.value = n
  await loadTable()
  try {
    await invoke('set_default_row_count', { rowCount: n })
  } catch (e) {
    ElMessage.error(tr(`保存行数配置失败: ${formatError(e)}`, `Failed to save row count: ${formatError(e)}`))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', {
      path: configPath.value.trim(),
      config: buildConfigPayload(),
    })
    if (res?.configPath) configPath.value = res.configPath
    if (res?.listenAddr) listenAddr.value = res.listenAddr
    ElMessage.success(tr(`配置已保存到 ${configPath.value}`, `Config saved to ${configPath.value}`))
  } catch (e) {
    ElMessage.error(tr(`保存配置失败: ${formatError(e)}`, `Failed to save config: ${formatError(e)}`))
  }
}

async function onReloadConfigFile() {
  try {
    const snap = await invoke('load_config_file', { path: configPath.value.trim() })
    await applySnapshot(snap, true)
    ElMessage.success(tr(`已加载配置文件 ${configPath.value}`, `Loaded config file ${configPath.value}`))
  } catch (e) {
    ElMessage.error(tr(`加载配置失败: ${formatError(e)}`, `Failed to load config: ${formatError(e)}`))
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile(tr('选择 Modbus-ASCII 服务端配置文件', 'Select Modbus-ASCII Server Config File'), '*.json')
    if (!chosen) return
    const snap = await invoke('load_config_file', { path: chosen })
    await applySnapshot(snap, true)
    ElMessage.success(tr(`已切换并加载配置: ${chosen}`, `Switched and loaded config: ${chosen}`))
  } catch (e) {
    ElMessage.error(tr(`打开配置失败: ${formatError(e)}`, `Failed to open config: ${formatError(e)}`))
  }
}

async function onSaveAsConfigFile() {
  try {
    const chosen = await pickSaveFile('modbus-ascii-server.json', '*.json')
    if (!chosen) return
    const res = await invoke('save_config_file', {
      path: chosen,
      config: buildConfigPayload(),
    })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已另存配置到: ${configPath.value}`, `Config saved as: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(tr(`另存配置失败: ${formatError(e)}`, `Failed to save config as: ${formatError(e)}`))
  }
}

async function onResetConfigPath() {
  try {
    const snap = await invoke('reset_config_path')
    await applySnapshot(snap, true)
    ElMessage.success(tr(`已恢复默认配置文件: ${configPath.value}`, `Restored default config file: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(tr(`恢复默认配置失败: ${formatError(e)}`, `Failed to restore default config: ${formatError(e)}`))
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
    ElMessage.error(tr(`读取数据表失败: ${formatError(e)}`, `Failed to read data table: ${formatError(e)}`))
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
    ElMessage.warning(tr('请输入合法值（十进制 -32768..65535、0x 十六进制或 0b 二进制）', 'Enter a valid value (decimal -32768..65535, 0x hex, or 0b binary)'))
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
    ElMessage.success(tr(`已写入 [${row.address}] = ${parsed} (${toHex16(parsed)})`, `Wrote [${row.address}] = ${parsed} (${toHex16(parsed)})`))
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
    ElMessage.success(tr(`已更新有效地址范围 [${rangeEdit.start}..${rangeEdit.end}]`, `Updated valid address range [${rangeEdit.start}..${rangeEdit.end}]`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onAddSlave() {
  try {
    const { value } = await ElMessageBox.prompt(
      tr('请输入新从站地址 (1..247，0 为广播，248..255 为保留地址)', 'Enter new slave address (1..247; 0=broadcast, 248..255=reserved)'),
      tr('添加从站', 'Add Slave'),
      {
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValue: String(Math.min(247, Math.max(...slaves.value) + 1)),
        inputValidator: (v) => (/^\d+$/.test(v) && +v >= 1 && +v <= 247 ? true : tr('请输入 1..247 的整数', 'Enter an integer between 1 and 247')),
      },
    )
    const id = Number(value)
    slaves.value = await invoke('add_slave', { unitId: id })
    currentSlave.value = id
    await Promise.all([loadTable(), loadDeviceID()])
    ElMessage.success(tr(`已添加从站地址=${id}`, `Added slave address=${id}`))
  } catch {}
}

async function onRemoveSlave() {
  try {
    await ElMessageBox.confirm(
      tr(`确定移除从站地址=${currentSlave.value} 吗？`, `Remove slave address=${currentSlave.value}?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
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
  ElMessage.success(tr(`已为从站=${currentSlave.value} 写入示例点表数据`, `Loaded demo data for slave=${currentSlave.value}`))
}

async function onClearSlave() {
  try {
    await ElMessageBox.confirm(
      tr(`清空从站=${currentSlave.value} 的全部数据？`, `Clear all data for slave=${currentSlave.value}?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
    await invoke('clear_slave', { unitId: currentSlave.value })
    await loadTable()
  } catch {}
}

async function onExportData() {
  try {
    const all = await invoke('export_data')
    const saved = await saveTextFile('modbus-ascii-server-datastore.json', JSON.stringify(all, null, 2))
    if (saved) ElMessage.success(tr(`已导出到 ${saved}`, `Exported to ${saved}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportData() {
  try {
    const text = await openTextFile(tr('导入 Modbus-ASCII 服务端数据快照', 'Import Modbus-ASCII Server Data Snapshot'), '*.json')
    if (!text) return
    const parsed = JSON.parse(text)
    slaves.value = await invoke('import_data', parsed)
    currentSlave.value = slaves.value[0]
    await Promise.all([loadTable(), loadDeviceID()])
    ElMessage.success(tr('已成功导入点表数据', 'Data table imported successfully'))
  } catch (e) {
    ElMessage.error(tr(`导入失败: ${formatError(e)}`, `Import failed: ${formatError(e)}`))
  }
}

async function onApplyConfig() {
  try {
    const snap = await invoke('update_config', buildConfigPayload())
    await applySnapshot(snap, true)
    ElMessage.success(tr('服务端参数已应用（实时生效）', 'Server parameters applied (live)'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const snap = await invoke('save_governance', buildGovernancePayload())
    if (snap?.config?.governance) applyGovernanceSnapshot(snap.config.governance)
    if (snap?.listenAddr) listenAddr.value = snap.listenAddr
    if (snap?.stats) Object.assign(stats, snap.stats)
    ElMessage.success(tr('仿真与异常注入配置已保存并应用', 'Simulation and fault rules saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    const res = await invoke('reset_stats')
    if (res?.stats) Object.assign(stats, res.stats)
    if (res?.listenAddr) listenAddr.value = res.listenAddr
    ElMessage.success(tr('统计与诊断计数器已清零', 'Statistics and diagnostic counters cleared'))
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
    ElMessage.success(tr(`已保存从站=${currentSlave.value} 的设备标识`, `Saved device ID for slave=${currentSlave.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(
    onEvent('modbus-ascii:data', () => {
      if (tab.value === 'data') loadTable()
    }),
  )
  unsubs.push(
    onEvent('modbus-ascii:stats', (payload) => {
      if (payload) Object.assign(stats, payload)
    }),
  )
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Data Store -->
    <el-tab-pane :label="tr('数据点表 (四表×65536)', 'Data Tables (4×65536)')" name="data">
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">{{ tr('从站地址:', 'Slave Addr:') }}</span>
          <el-select v-model="currentSlave" style="width: 96px" @change="loadTable(); loadDeviceID()">
            <el-option v-for="id in slaves" :key="id" :label="`${id} (0x${id.toString(16).toUpperCase().padStart(2, '0')})`" :value="id" />
          </el-select>
          <el-button :icon="Plus" @click="onAddSlave">{{ tr('新增', 'Add') }}</el-button>
          <el-button :icon="Delete" :disabled="slaves.length <= 1" @click="onRemoveSlave">{{ tr('移除', 'Remove') }}</el-button>
          <el-divider direction="vertical" />
          <el-radio-group v-model="activeTable" @change="loadTable">
            <el-radio-button v-for="t in tableOptions" :key="t.key" :value="t.key">{{ t.short }}</el-radio-button>
          </el-radio-group>
        </div>

        <div class="toolbar-group">
          <el-button :icon="Refresh" @click="loadTable">{{ tr('刷新', 'Refresh') }}</el-button>
          <el-button @click="onLoadDemo">{{ tr('加载示例', 'Load Demo') }}</el-button>
          <el-button @click="onClearSlave">{{ tr('清空', 'Clear') }}</el-button>
          <el-button :icon="Upload" @click="onImportData">{{ tr('导入', 'Import') }}</el-button>
          <el-button :icon="Download" @click="onExportData">{{ tr('导出', 'Export') }}</el-button>
        </div>
      </div>

      <div class="toolbar" style="background: var(--bg-subtle); padding: 6px 10px; border-radius: 6px; border: 1px solid var(--border)">
        <div class="toolbar-group">
          <span class="muted">{{ tr('起始地址', 'Start Addr') }}</span>
          <el-input-number v-model="startAddr" :min="0" :max="65535" controls-position="right" style="width: 105px" @change="loadTable" />
          <span class="muted">{{ tr('行数', 'Rows') }}</span>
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
            <span class="muted">{{ tr('显示格式', 'Format') }}</span>
            <el-select v-model="regFormat" style="width: 90px" @change="refreshDisplayFormat">
              <el-option value="UINT16" label="UINT16" />
              <el-option value="INT16" label="INT16" />
              <el-option value="HEX" label="HEX" />
              <el-option value="BIN" label="BIN" />
            </el-select>
            <span class="muted">{{ tr('32位字节序', '32-bit Order') }}</span>
            <el-select v-model="byteOrder" style="width: 112px">
              <el-option v-for="o in BYTE_ORDERS" :key="o.value" :value="o.value" :label="o.value" />
            </el-select>
          </template>
        </div>

        <div class="toolbar-group">
          <span class="muted">{{ tr('有效地址范围(测异常02):', 'Valid range (test exc 02):') }}</span>
          <el-input-number v-model="rangeEdit.start" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <span>~</span>
          <el-input-number v-model="rangeEdit.end" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <el-button type="primary" plain @click="applyRange">{{ tr('应用范围', 'Apply Range') }}</el-button>
        </div>
      </div>

      <div class="muted" style="margin-bottom: 6px; font-size: 11px">
        <template v-if="tr('zh', 'en') === 'en'">
          Note: Uses Modbus <strong>0-based PDU addresses</strong>; allowed range [{{ currentRange.start }}..{{ currentRange.end }}], out-of-range returns exception 0x02.
          Serial port: <strong class="mono">{{ config.portName || 'Not selected' }}</strong> ({{ stats.lineSpec }}, inter-char timeout={{ config.interCharTimeoutMs }}ms). Client writes and simulations refresh live.
        </template>
        <template v-else>
          说明：地址采用 Modbus <strong>0 起始 PDU 地址</strong>；当前允许范围 [{{ currentRange.start }}..{{ currentRange.end }}]，越界返回异常 0x02。
          当前串口：<strong class="mono">{{ config.portName || '未选择' }}</strong> ({{ stats.lineSpec }}, 字符超时={{ config.interCharTimeoutMs }}ms)，客户端写入及仿真变更实时刷新。
        </template>
      </div>

      <div class="table-scroll">
        <el-table :data="tableRows" height="100%" border stripe style="width: 100%">
          <el-table-column :label="tr('PDU地址', 'PDU Addr')" width="115" class-name="mono">
            <template #default="{ row }">
              <strong>{{ row.address }}</strong>
              <span class="muted" style="margin-left: 4px">(0x{{ row.address.toString(16).toUpperCase().padStart(4, '0') }})</span>
            </template>
          </el-table-column>

          <el-table-column v-if="isBitTable" :label="tr('状态 (点击切换)', 'State (click)')" width="150" align="center">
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
            <el-table-column :label="tr(`当前值 (${regFormat}) — 回车/失焦保存`, `Value (${regFormat}) — Enter/Blur`)" width="225">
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
            <el-table-column :label="tr(`相邻32位预览 (${byteOrder})`, `32-bit Pair (${byteOrder})`)" width="215" class-name="mono">
              <template #default="{ $index }">{{ pairPreview($index) }}</template>
            </el-table-column>
          </template>

          <el-table-column :label="tr('点位名称 / 备注', 'Point Name / Note')" min-width="180">
            <template #default="{ row }">
              <el-input
                v-model="editLabels[row.address]"
                :placeholder="tr('可输入备注', 'Optional note')"
                @focus="editingLabelAddr = row.address"
                @keyup.enter="saveLabel(row)"
                @blur="saveLabel(row)"
              />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Serial Connection & Diagnostic Stats -->
    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="stats">
      <ServerConnStatsPane
        mode="serial"
        :show-access-control="false"
        :can-disconnect="false"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <!-- Tab 3: Simulation & Fault Injection -->
    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="sim">
      <ServerFaultSimPane
        mode="serial"
        :governance="governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :sim-targets="simTargets"
        :target-placeholder="tr('故障:从站号 | 仿真:从站:表:地址', 'Fault: slave | Sim: slave:table:addr')"
        :sim-note="tr('仿真对象格式：1:input_registers:0 / 1:holding_registers:0 / 1:coils:0 / 1:discrete_inputs:0（简写 hr/ir/coil/di 或仅填地址默认从站1输入寄存器）。corrupt_checksum 将保持 \':\' 与 CRLF 并破坏 LRC 字符。', 'Sim target format: 1:input_registers:0 / 1:holding_registers:0 / 1:coils:0 / 1:discrete_inputs:0 (aliases hr/ir/coil/di, or bare address defaults to slave 1 input_registers). corrupt_checksum keeps \':\' and CRLF while corrupting LRC chars.')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <!-- Tab 4: Server Configuration (pure serial, NO transport dropdown) -->
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (modbus-ascii-server.json)', 'Defaults to protocolSim next to the binary (modbus-ascii-server.json)') }}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" :placeholder="tr('配置文件路径', 'Config file path')" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">{{ tr('打开其他配置', 'Open Other') }}</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="onResetConfigPath">{{ tr('恢复默认', 'Restore Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">
            {{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('串口参数（纯串口 RS-232/RS-485，无 TCP 透传）', 'Serial Parameters (Pure RS-232/RS-485, no TCP tunneling)') }}</div>
          <SerialConfigBar
            v-model="config"
            :disabled="running"
            show-timeout
          />
          <div class="muted mono" style="margin-top: 6px; font-size: 11px">
            {{ tr("默认按 Serial Line V1.02 §2.5.2 使用 9600 7E1（无校验推荐 7N2，同时兼容 7O1 / 8E1 / 8N1 等）。帧格式：':' + 大写HEX(Slave+PDU+LRC) + CRLF，最长 513 字符。", "Defaults to 9600 7E1 per Serial Line V1.02 §2.5.2 (7N2 recommended for no parity; also supports 7O1 / 8E1 / 8N1). Frame: ':' + UPPER_HEX(Slave+PDU+LRC) + CRLF, max 513 chars.") }}
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('ASCII 规约参数（Serial Line V1.02 §2.5.2）', 'ASCII Protocol Parameters (Serial Line V1.02 §2.5.2)') }}</div>
          <el-form label-width="210px" style="max-width: 840px">
            <el-form-item :label="tr('帧内字符间超时 (ms)', 'Inter-Char Timeout (ms)')">
              <el-input-number v-model="config.interCharTimeoutMs" :min="100" :max="10000" :step="100" />
              <span class="muted" style="margin-left: 8px">{{ tr('规范默认 1000ms（广域网场景可设 4000~5000ms）', 'Spec default 1000ms (4000–5000ms recommended on WAN)') }}</span>
            </el-form-item>
            <el-form-item :label="tr('接收严格大写 HEX', 'Strict Uppercase RX HEX')">
              <el-switch
                v-model="config.strictUppercaseRx"
                :active-text="tr('严格拒绝小写 a-f', 'Reject lowercase a-f')"
                :inactive-text="tr('宽容接受小写 a-f（日志标记警告，TX 始终大写）', 'Accept lowercase a-f (warn in log; TX always uppercase)')"
              />
            </el-form-item>
            <el-form-item :label="tr('响应广播地址 0', 'Handle Broadcast 0')">
              <el-switch v-model="config.broadcastEnabled" :active-text="tr('启用广播写（更新全部从站且不回帧）', 'Enable broadcast writes (all slaves, no reply)')" :inactive-text="tr('忽略广播帧', 'Ignore broadcasts')" />
            </el-form-item>
            <el-form-item :label="tr('从站地址路由策略', 'Slave ID Routing')">
              <el-switch v-model="config.anySlaveId" :active-text="tr('兼容任意从站地址（回退到首个从站）', 'Match any slave address (fallback to first)')" :inactive-text="tr('严格匹配已创建从站 (1..247)', 'Strictly match created slaves (1..247)')" />
            </el-form-item>
            <el-form-item :label="tr('0x07 异常状态字节', '0x07 Exception Byte')">
              <el-input-number v-model="config.exceptionStatus" :min="0" :max="255" />
              <span class="muted mono" style="margin-left: 8px">{{ excStatusHex }}</span>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">{{ tr('应用配置（实时生效）', 'Apply Config (Live)') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 5: Device ID -->
    <el-tab-pane :label="tr('设备标识', 'Device ID')" name="devid">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr(`设备标识对象 (FC 0x2B / MEI 0x0E) — 当前从站=${currentSlave}`, `Device ID Objects (FC 0x2B / MEI 0x0E) — Slave=${currentSlave}`) }}</span>
          <div class="toolbar-group">
            <el-button :icon="Plus" @click="addDeviceObj">{{ tr('新增对象', 'Add Object') }}</el-button>
            <el-button type="primary" @click="saveDeviceID">{{ tr('保存设备标识', 'Save Device ID') }}</el-button>
          </div>
        </div>
        <el-table :data="deviceObjects" border size="small">
          <el-table-column label="Object ID" width="120">
            <template #default="{ row }"><el-input-number v-model="row.id" :min="0" :max="255" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('标准名称', 'Standard Name')" width="180" class-name="mono">
            <template #default="{ row }">{{ deviceObjName(row.id) }}</template>
          </el-table-column>
          <el-table-column :label="tr('ASCII 值', 'ASCII Value')" min-width="260">
            <template #default="{ row }"><el-input v-model="row.value" /></template>
          </el-table-column>
          <el-table-column width="54" align="center">
            <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="deviceObjects.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
