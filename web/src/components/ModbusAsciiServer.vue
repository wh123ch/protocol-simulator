<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const opOptions = RTU_FC_OPTIONS.map((fc) => ({
  value: '0x' + fc.code.toString(16).toUpperCase().padStart(2, '0'),
  label: fc.label,
}))

const errorCodeOptions = EXCEPTION_OPTIONS.map((e) => ({
  value: '0x' + e.code.toString(16).toUpperCase().padStart(2, '0'),
  label: e.label,
}))

const simTargets = computed(() => [
  { value: `${currentSlave.value}:input_registers:0`, label: `从站${currentSlave.value} 输入寄存器[0]` },
  { value: `${currentSlave.value}:input_registers:1`, label: `从站${currentSlave.value} 输入寄存器[1]` },
  { value: `${currentSlave.value}:holding_registers:0`, label: `从站${currentSlave.value} 保持寄存器[0]` },
  { value: `${currentSlave.value}:holding_registers:1`, label: `从站${currentSlave.value} 保持寄存器[1]` },
  { value: `${currentSlave.value}:coils:0`, label: `从站${currentSlave.value} 线圈[0]` },
  { value: `${currentSlave.value}:discrete_inputs:0`, label: `从站${currentSlave.value} 离散输入[0]` },
])

const extraStats = computed(() => [
  { label: '总线消息 (0x08/0B)', value: stats.busMessages ?? 0 },
  { label: 'LRC/通信错 (0x08/0C)', value: stats.busCommErrors ?? 0, tone: (stats.busCommErrors ?? 0) > 0 ? 'err' : '' },
  { label: 'LRC 校验错', value: stats.lrcErrCount ?? 0, tone: (stats.lrcErrCount ?? 0) > 0 ? 'err' : '' },
  { label: '字符超时帧', value: stats.frameTimeoutCount ?? 0, tone: (stats.frameTimeoutCount ?? 0) > 0 ? 'warn' : '' },
  { label: '异常应答 (0x08/0D)', value: stats.busExceptions ?? 0, tone: (stats.busExceptions ?? 0) > 0 ? 'warn' : '' },
  { label: '本从站消息 (0x08/0E)', value: stats.slaveMessages ?? 0 },
  { label: '广播帧', value: stats.broadcastCount ?? 0 },
  { label: '地址不匹配', value: stats.addrMismatchCount ?? 0, tone: (stats.addrMismatchCount ?? 0) > 0 ? 'warn' : '' },
  { label: '无应答 (0x08/0F)', value: stats.slaveNoResponse ?? 0 },
  { label: '事件计数 (0x0B)', value: stats.eventCounter ?? 0, tone: 'ok' },
  { label: '线路参数', value: stats.lineSpec || '9600 7E1' },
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
    if (includeConfig) ElMessage.error(`加载服务端快照失败: ${formatError(e)}`)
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
    if (res?.listenAddr) listenAddr.value = res.listenAddr
    ElMessage.success(`配置已保存到 ${configPath.value}`)
  } catch (e) {
    ElMessage.error(`保存配置失败: ${formatError(e)}`)
  }
}

async function onReloadConfigFile() {
  try {
    const snap = await invoke('load_config_file', { path: configPath.value.trim() })
    await applySnapshot(snap, true)
    ElMessage.success(`已加载配置文件 ${configPath.value}`)
  } catch (e) {
    ElMessage.error(`加载配置失败: ${formatError(e)}`)
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile('选择 Modbus-ASCII 服务端配置文件', '*.json')
    if (!chosen) return
    const snap = await invoke('load_config_file', { path: chosen })
    await applySnapshot(snap, true)
    ElMessage.success(`已切换并加载配置: ${chosen}`)
  } catch (e) {
    ElMessage.error(`打开配置失败: ${formatError(e)}`)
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
    ElMessage.success(`已另存配置到: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(`另存配置失败: ${formatError(e)}`)
  }
}

async function onResetConfigPath() {
  try {
    const snap = await invoke('reset_config_path')
    await applySnapshot(snap, true)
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
  } catch {}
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
    const saved = await saveTextFile('modbus-ascii-server-datastore.json', JSON.stringify(all, null, 2))
    if (saved) ElMessage.success(`已导出到 ${saved}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportData() {
  try {
    const text = await openTextFile('导入 Modbus-ASCII 服务端数据快照', '*.json')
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
    const snap = await invoke('update_config', buildConfigPayload())
    await applySnapshot(snap, true)
    ElMessage.success('服务端参数已应用（实时生效）')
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
    ElMessage.success('仿真与异常注入配置已保存并应用')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    const res = await invoke('reset_stats')
    if (res?.stats) Object.assign(stats, res.stats)
    if (res?.listenAddr) listenAddr.value = res.listenAddr
    ElMessage.success('统计与诊断计数器已清零')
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
    <el-tab-pane label="数据点表 (四表×65536)" name="data">
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">从站地址:</span>
          <el-select v-model="currentSlave" style="width: 96px" @change="loadTable(); loadDeviceID()">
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
          <span class="muted">有效地址范围(测异常02):</span>
          <el-input-number v-model="rangeEdit.start" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <span>~</span>
          <el-input-number v-model="rangeEdit.end" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <el-button type="primary" plain @click="applyRange">应用范围</el-button>
        </div>
      </div>

      <div class="muted" style="margin-bottom: 6px; font-size: 11px">
        说明：地址采用 Modbus <strong>0 起始 PDU 地址</strong>；当前允许范围 [{{ currentRange.start }}..{{ currentRange.end }}]，越界返回异常 0x02。
        当前串口：<strong class="mono">{{ config.portName || '未选择' }}</strong> ({{ stats.lineSpec }}, 字符超时={{ config.interCharTimeoutMs }}ms)，客户端写入及仿真变更实时刷新。
      </div>

      <div class="table-scroll">
        <el-table :data="tableRows" height="100%" border stripe style="width: 100%">
          <el-table-column label="PDU地址" width="115" class-name="mono">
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

    <!-- Tab 2: Serial Connection & Diagnostic Stats -->
    <el-tab-pane label="连接与统计" name="stats">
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
    <el-tab-pane label="仿真 / 异常注入" name="sim">
      <ServerFaultSimPane
        mode="serial"
        :governance="governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :sim-targets="simTargets"
        target-placeholder="故障:从站号 | 仿真:从站:表:地址"
        sim-note="仿真对象格式：1:input_registers:0 / 1:holding_registers:0 / 1:coils:0 / 1:discrete_inputs:0（简写 hr/ir/coil/di 或仅填地址默认从站1输入寄存器）。corrupt_checksum 将保持 ':' 与 CRLF 并破坏 LRC 字符。"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <!-- Tab 4: Server Configuration (pure serial, NO transport dropdown) -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (modbus-ascii-server.json)</span>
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
          <div class="section-title">串口参数（纯串口 RS-232/RS-485，无 TCP 透传）</div>
          <SerialConfigBar
            v-model="config"
            :disabled="running"
            show-timeout
          />
          <div class="muted mono" style="margin-top: 6px; font-size: 11px">
            默认按 Serial Line V1.02 §2.5.2 使用 9600 7E1（无校验推荐 7N2，同时兼容 7O1 / 8E1 / 8N1 等）。帧格式：':' + 大写HEX(Slave+PDU+LRC) + CRLF，最长 513 字符。
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">ASCII 规约参数（Serial Line V1.02 §2.5.2）</div>
          <el-form label-width="170px" style="max-width: 820px">
            <el-form-item label="帧内字符间超时 (ms)">
              <el-input-number v-model="config.interCharTimeoutMs" :min="100" :max="10000" :step="100" />
              <span class="muted" style="margin-left: 8px">规范默认 1000ms（广域网场景可设 4000~5000ms）</span>
            </el-form-item>
            <el-form-item label="接收严格大写 HEX">
              <el-switch
                v-model="config.strictUppercaseRx"
                active-text="严格拒绝小写 a-f"
                inactive-text="宽容接受小写 a-f（日志标记警告，TX 始终大写）"
              />
            </el-form-item>
            <el-form-item label="响应广播地址 0">
              <el-switch v-model="config.broadcastEnabled" active-text="启用广播写（更新全部从站且不回帧）" inactive-text="忽略广播帧" />
            </el-form-item>
            <el-form-item label="从站地址路由策略">
              <el-switch v-model="config.anySlaveId" active-text="兼容任意从站地址（回退到首个从站）" inactive-text="严格匹配已创建从站 (1..247)" />
            </el-form-item>
            <el-form-item label="0x07 异常状态字节">
              <el-input-number v-model="config.exceptionStatus" :min="0" :max="255" />
              <span class="muted mono" style="margin-left: 8px">{{ excStatusHex }}</span>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">应用配置（实时生效）</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 5: Device ID -->
    <el-tab-pane label="设备标识" name="devid">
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
    </el-tab-pane>
  </el-tabs>
</template>
