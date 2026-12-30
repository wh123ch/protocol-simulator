<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import {
  TABLE_OPTIONS,
  FC_OPTIONS,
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

const fcOptions = computed(() => {
  const enMap = {
    0x01: '0x01 Read Coils',
    0x02: '0x02 Read Discrete Inputs',
    0x03: '0x03 Read Holding Regs',
    0x04: '0x04 Read Input Regs',
    0x05: '0x05 Write Single Coil',
    0x06: '0x06 Write Single Reg',
    0x0f: '0x0F Write Multiple Coils',
    0x10: '0x10 Write Multiple Regs',
    0x16: '0x16 Mask Write Reg',
    0x17: '0x17 Read/Write Multi Regs',
    0x18: '0x18 Read FIFO Queue',
    0x2b: '0x2B/0x0E Read Device ID',
  }
  return FC_OPTIONS.map((fc) => ({ ...fc, label: tr(fc.label, enMap[fc.code] || fc.label) }))
})

const exceptionOptions = computed(() => {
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
  return EXCEPTION_OPTIONS.map((e) => ({ ...e, label: tr(e.label, enMap[e.code] || e.label) }))
})

const props = defineProps({
  running: Boolean,
})
const emit = defineEmits(['get-config'])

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
const regFormat = ref('UINT16')
const byteOrder = ref('ABCD')
const tableRows = ref([])
const currentRange = ref({ start: 0, end: 65535 })
const rangeEdit = reactive({ start: 0, end: 65535 })
const editValues = reactive({})
const editLabels = reactive({})

const config = reactive({
  host: '0.0.0.0',
  port: 502,
  anyUnitId: true,
  unknownUnitPolicy: 'exception_0b',
  maxConnections: 16,
  maxTransactions: 16,
  ipWhitelistEnabled: false,
  ipWhitelist: ['127.0.0.1', '::1'],
  responseDelayMs: 0,
  disabledFcs: [],
  keepAliveSec: 30,
  faultRules: [],
  simRules: [],
})
const whitelistText = ref('127.0.0.1\n::1')
const conns = ref([])
const stats = reactive({
  activeConns: 0,
  totalRequests: 0,
  totalResponses: 0,
  totalExceptions: 0,
  droppedFrames: 0,
  rejectedConns: 0,
})
const listenAddr = ref('')
const deviceObjects = ref([])

const isBitTable = computed(() => TABLE_OPTIONS.find((t) => t.key === activeTable.value)?.isBit ?? false)

function buildConfigPayload() {
  return {
    ...config,
    ipWhitelist: whitelistText.value
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean),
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
    whitelistText.value = (snap.config.ipWhitelist || []).join('\n')
    config.disabledFcs = Array.isArray(snap.config.disabledFcs) ? snap.config.disabledFcs : []
    config.faultRules = Array.isArray(snap.config.faultRules) ? snap.config.faultRules : []
    config.simRules = Array.isArray(snap.config.simRules) ? snap.config.simRules : []
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  if (typeof snap.minRowCount === 'number' && snap.minRowCount >= 1) {
    minRowCount.value = snap.minRowCount
  }
  if (typeof snap.maxRowCount === 'number' && snap.maxRowCount >= minRowCount.value) {
    maxRowCount.value = snap.maxRowCount
  }
  if (typeof snap.defaultRowCount === 'number' && snap.defaultRowCount >= minRowCount.value) {
    rowCount.value = Math.min(maxRowCount.value, snap.defaultRowCount)
  }
  listenAddr.value = snap.listenAddr || ''
  conns.value = Array.isArray(snap.conns) ? snap.conns : []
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
    ElMessage.error(tr(`加载服务端快照失败: ${formatError(e)}`, `Failed to load server snapshot: ${formatError(e)}`))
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
    ElMessage.success(tr(`配置已保存到 ${configPath.value}`, `Config saved to ${configPath.value}`))
  } catch (e) {
    ElMessage.error(tr(`保存配置失败: ${formatError(e)}`, `Failed to save config: ${formatError(e)}`))
  }
}

async function onReloadConfigFile() {
  try {
    const snap = await invoke('load_config_file', { path: configPath.value.trim() })
    await applySnapshot(snap)
    ElMessage.success(tr(`已加载配置文件 ${configPath.value}`, `Loaded config file ${configPath.value}`))
  } catch (e) {
    ElMessage.error(tr(`加载配置失败: ${formatError(e)}`, `Failed to load config: ${formatError(e)}`))
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile(tr('选择 Modbus-TCP 服务端配置文件', 'Select Modbus-TCP Server Config File'), '*.json')
    if (!chosen) return
    const snap = await invoke('load_config_file', { path: chosen })
    await applySnapshot(snap)
    ElMessage.success(tr(`已切换并加载配置: ${chosen}`, `Switched and loaded config: ${chosen}`))
  } catch (e) {
    ElMessage.error(tr(`打开配置失败: ${formatError(e)}`, `Failed to open config: ${formatError(e)}`))
  }
}

async function onSaveAsConfigFile() {
  try {
    const chosen = await pickSaveFile('modbus-tcp-server.json', '*.json')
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
    await applySnapshot(snap)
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
    tableRows.value = res.rows || []
    if (res.range) {
      currentRange.value = res.range
      rangeEdit.start = res.range.start
      rangeEdit.end = res.range.end
    }
    for (const r of tableRows.value) {
      editValues[r.address] = formatReg(r.value, regFormat.value)
      editLabels[r.address] = r.label || ''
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
      tr('请输入新从站 Unit ID (0..255)', 'Enter new slave Unit ID (0..255)'),
      tr('添加从站', 'Add Slave'),
      {
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValue: String(Math.min(247, Math.max(...slaves.value) + 1)),
        inputValidator: (v) => (/^\d+$/.test(v) && +v >= 0 && +v <= 255 ? true : tr('请输入 0..255 的整数', 'Enter an integer between 0 and 255')),
      },
    )
    const id = Number(value)
    slaves.value = await invoke('add_slave', { unitId: id })
    currentSlave.value = id
    await Promise.all([loadTable(), loadDeviceID()])
    ElMessage.success(tr(`已添加从站 Unit ID=${id}`, `Added slave Unit ID=${id}`))
  } catch {
    // cancelled
  }
}

async function onRemoveSlave() {
  try {
    await ElMessageBox.confirm(
      tr(`确定移除从站 Unit ID=${currentSlave.value} 吗？`, `Remove slave Unit ID=${currentSlave.value}?`),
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
  ElMessage.success(tr(`已为 Unit ID=${currentSlave.value} 写入示例点表数据`, `Loaded demo data for Unit ID=${currentSlave.value}`))
}

async function onClearSlave() {
  try {
    await ElMessageBox.confirm(
      tr(`清空 Unit ID=${currentSlave.value} 的全部数据？`, `Clear all data for Unit ID=${currentSlave.value}?`),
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
    const saved = await saveTextFile('modbus-server-datastore.json', JSON.stringify(all, null, 2))
    if (saved) ElMessage.success(tr(`已导出到 ${saved}`, `Exported to ${saved}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportData() {
  try {
    const text = await openTextFile(tr('导入 Modbus 服务端数据快照', 'Import Modbus Server Data Snapshot'), '*.json')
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
    await invoke('update_config', buildConfigPayload())
    ElMessage.success(tr('服务端参数已应用（实时生效）', 'Server parameters applied (live)'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDisconnectConn(id) {
  await invoke('disconnect_conn', { id })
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
    ElMessage.success(tr('异常注入规则已应用', 'Fault injection rules applied'))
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
    ElMessage.success(tr('自动仿真规则已应用', 'Auto simulation rules applied'))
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
    ElMessage.success(tr(`已保存 Unit ID=${currentSlave.value} 的设备标识`, `Saved device ID for Unit ID=${currentSlave.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(
    onEvent('modbus:data', () => {
      if (tab.value === 'data') loadTable()
    }),
  )
  unsubs.push(
    onEvent('modbus:conns', (payload) => {
      if (!payload) return
      conns.value = payload.conns || []
      if (payload.stats) Object.assign(stats, payload.stats)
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
          <span class="muted">{{ tr('从站 Unit ID:', 'Slave Unit ID:') }}</span>
          <el-select v-model="currentSlave" style="width: 86px" @change="loadTable(); loadDeviceID()">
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
          <span class="muted">{{ tr('有效地址范围(用于测试异常02):', 'Valid range (test exc 02):') }}</span>
          <el-input-number v-model="rangeEdit.start" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <span>~</span>
          <el-input-number v-model="rangeEdit.end" :min="0" :max="65535" controls-position="right" style="width: 98px" />
          <el-button type="primary" plain @click="applyRange">{{ tr('应用范围', 'Apply Range') }}</el-button>
        </div>
      </div>

      <div class="muted" style="margin-bottom: 6px; font-size: 11px">
        <template v-if="tr('zh', 'en') === 'en'">
          Note: Addresses use Modbus <strong>0-based PDU addresses</strong> (data model number X maps to PDU address X-1); current allowed range [{{ currentRange.start }}..{{ currentRange.end }}], out-of-range returns exception 0x02.
        </template>
        <template v-else>
          说明：地址采用 Modbus 协议 <strong>0 起始的 PDU 地址</strong>（数据模型编号 X 对应 PDU 地址 X-1）；服务端当前允许访问范围 [{{ currentRange.start }}..{{ currentRange.end }}]，越界请求返回异常 0x02。
        </template>
      </div>

      <div class="table-scroll">
        <el-table :data="tableRows" height="100%" border stripe style="width: 100%">
          <el-table-column :label="tr('PDU地址', 'PDU Addr')" width="110" class-name="mono">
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
                @keyup.enter="saveLabel(row)"
                @blur="saveLabel(row)"
              />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃连接', 'Active Conns') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('请求总数', 'Total Requests') }}</div><div class="stat-val">{{ stats.totalRequests }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('应答总数', 'Total Responses') }}</div><div class="stat-val ok">{{ stats.totalResponses }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('异常应答', 'Exceptions') }}</div><div class="stat-val warn">{{ stats.totalExceptions }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('丢弃帧 (PID≠0 / 注入)', 'Dropped (PID≠0 / Fault)') }}</div><div class="stat-val err">{{ stats.droppedFrames }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('拒绝连接 (白名单)', 'Rejected (Whitelist)') }}</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>

      <div class="section-title">
        <span>{{ tr(`已连接的客户端 (${conns.length})`, `Connected Clients (${conns.length})`) }}</span>
        <span v-if="listenAddr" class="muted mono">{{ tr('当前监听:', 'Listening:') }} {{ listenAddr }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe :empty-text="tr('暂无客户端连接', 'No connected clients')">
          <el-table-column prop="id" label="ID" width="60" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('客户端地址', 'Client Address')" min-width="180" class-name="mono" />
          <el-table-column prop="localAddr" :label="tr('本地地址', 'Local Address')" min-width="160" class-name="mono" />
          <el-table-column prop="connectedAt" :label="tr('连接时间', 'Connected')" width="105" class-name="mono" />
          <el-table-column prop="lastActive" :label="tr('最后活动', 'Last Active')" width="105" class-name="mono" />
          <el-table-column prop="requests" :label="tr('请求数', 'Requests')" width="90" align="right" class-name="mono" />
          <el-table-column prop="exceptions" :label="tr('异常数', 'Exceptions')" width="100" align="right" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="100" align="center">
            <template #default="{ row }">
              <el-button type="danger" link @click="onDisconnectConn(row.id)">{{ tr('断开', 'Disconnect') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Server Configuration -->
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录，启动时不存在自动生成', 'Defaults to protocolSim next to the binary; auto-created on startup') }}</span>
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
          <div class="section-title">{{ tr('监听参数', 'Listen Parameters') }} <span v-if="running" class="muted">{{ tr('（运行中锁定监听地址与端口，停止后可修改）', '(host and port are locked while running; stop to edit)') }}</span></div>
          <el-form inline label-width="124px">
            <el-form-item :label="tr('监听地址', 'Listen Host')">
              <el-input v-model="config.host" :disabled="running" style="width: 160px" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select model-value="TCP" :disabled="running" style="width: 90px">
                <el-option value="TCP" label="TCP" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('监听端口', 'Listen Port')">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 120px" />
            </el-form-item>
            <el-form-item :label="tr('Keep-Alive(秒)', 'Keep-Alive (s)')">
              <el-input-number v-model="config.keepAliveSec" :min="5" :max="7200" style="width: 110px" />
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('协议与连接管理（规范 V1.0b §4.2 / §4.4）', 'Protocol & Connection Management (Spec V1.0b §4.2 / §4.4)') }}</div>
          <el-form label-width="185px" style="max-width: 820px">
            <el-form-item :label="tr('Unit ID 路由策略', 'Unit ID Routing')">
              <el-switch v-model="config.anyUnitId" :active-text="tr('响应任意 Unit ID（直连兼容 0xFF / 0x00）', 'Match any Unit ID (allows 0xFF / 0x00)')" :inactive-text="tr('严格匹配已创建从站', 'Strictly match created slaves')" />
            </el-form-item>
            <el-form-item v-if="!config.anyUnitId" :label="tr('未知 Unit ID 处理', 'Unknown Unit ID')">
              <el-radio-group v-model="config.unknownUnitPolicy">
                <el-radio value="exception_0b">{{ tr('返回异常 0x0B（网关目标无响应）', 'Return exception 0x0B (Gateway target no response)') }}</el-radio>
                <el-radio value="ignore">{{ tr('静默丢弃不应答', 'Drop silently (no response)') }}</el-radio>
              </el-radio-group>
            </el-form-item>
            <el-form-item :label="tr('最大并发连接数', 'Max Connections')">
              <el-input-number v-model="config.maxConnections" :min="1" :max="256" />
              <span class="muted" style="margin-left: 8px">{{ tr('超限时按规范关闭最久未活动连接', 'Closes the oldest idle connection when exceeded') }}</span>
            </el-form-item>
            <el-form-item :label="tr('最大并发事务数', 'Max Transactions')">
              <el-input-number v-model="config.maxTransactions" :min="1" :max="64" />
              <span class="muted" style="margin-left: 8px">{{ tr('超限时返回异常 0x06 (SERVER DEVICE BUSY)', 'Returns exception 0x06 (SERVER DEVICE BUSY) when exceeded') }}</span>
            </el-form-item>
            <el-form-item :label="tr('模拟应答延时 (ms)', 'Response Delay (ms)')">
              <el-input-number v-model="config.responseDelayMs" :min="0" :max="30000" :step="50" />
              <span class="muted" style="margin-left: 8px">{{ tr('用于测试客户端超时与重试逻辑', 'For testing client timeout and retry logic') }}</span>
            </el-form-item>
            <el-form-item :label="tr('IP 访问控制白名单', 'IP Whitelist')">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" :active-text="tr('启用白名单（未列出的 IP 直接拒绝）', 'Enable whitelist (reject unlisted IPs)')" />
                <el-input
                  v-if="config.ipWhitelistEnabled"
                  v-model="whitelistText"
                  type="textarea"
                  :rows="3"
                  :placeholder="tr('每行一个 IP 或 CIDR，例如 127.0.0.1 或 192.168.1.0/24', 'One IP or CIDR per line, e.g. 127.0.0.1 or 192.168.1.0/24')"
                  class="mono"
                />
              </div>
            </el-form-item>
            <el-form-item :label="tr('禁用功能码 (测异常01)', 'Disable FCs (exc 01)')">
              <el-checkbox-group v-model="config.disabledFcs">
                <el-checkbox v-for="fc in fcOptions" :key="fc.code" :value="fc.code">
                  0x{{ fc.code.toString(16).toUpperCase().padStart(2, '0') }}
                </el-checkbox>
              </el-checkbox-group>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">{{ tr('应用配置（运行中实时生效）', 'Apply Config (Live)') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Simulation, Fault Injection & Device ID -->
    <el-tab-pane :label="tr('仿真 / 异常注入 / 设备标识', 'Simulation / Faults / Device ID')" name="sim">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('自动数据仿真（周期更新点表值）', 'Auto Data Simulation (periodic point updates)') }}</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addSimRule">{{ tr('新增规则', 'Add Rule') }}</el-button>
              <el-button type="primary" @click="saveSimRules">{{ tr('应用仿真规则', 'Apply Sim Rules') }}</el-button>
            </div>
          </div>
          <el-table :data="config.simRules" border size="small" :empty-text="tr('暂无仿真规则，点击“新增规则”添加', 'No simulation rules yet. Click Add Rule.')">
            <el-table-column :label="tr('启用', 'On')" width="58" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column label="UnitID" width="84">
              <template #default="{ row }"><el-input-number v-model="row.unitId" :min="0" :max="255" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('数据表', 'Table')" width="135">
              <template #default="{ row }">
                <el-select v-model="row.table" style="width: 100%">
                  <el-option v-for="t in tableOptions" :key="t.key" :value="t.key" :label="t.short" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('地址', 'Address')" width="90">
              <template #default="{ row }"><el-input-number v-model="row.address" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('波形/模式', 'Mode')" width="115">
              <template #default="{ row }">
                <el-select v-model="row.mode" style="width: 100%">
                  <el-option value="sine" :label="tr('正弦波', 'Sine')" />
                  <el-option value="ramp" :label="tr('斜坡递增', 'Ramp')" />
                  <el-option value="random" :label="tr('随机', 'Random')" />
                  <el-option value="toggle" :label="tr('位翻转', 'Toggle')" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('最小值', 'Min')" width="90">
              <template #default="{ row }"><el-input-number v-model="row.min" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('最大值', 'Max')" width="90">
              <template #default="{ row }"><el-input-number v-model="row.max" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('步长', 'Step')" width="76">
              <template #default="{ row }"><el-input-number v-model="row.step" :min="1" :max="10000" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="104">
              <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :max="60000" :step="100" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column width="54" align="center">
              <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('异常注入规则（强制返回指定异常码或静默丢弃）', 'Fault Injection Rules (force exception code or drop silently)') }}</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addFaultRule">{{ tr('新增注入', 'Add Fault') }}</el-button>
              <el-button type="primary" @click="saveFaultRules">{{ tr('应用注入规则', 'Apply Faults') }}</el-button>
            </div>
          </div>
          <el-table :data="config.faultRules" border size="small" :empty-text="tr('暂无异常注入规则', 'No fault injection rules')">
            <el-table-column :label="tr('启用', 'On')" width="58" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column :label="tr('UnitID (-1=任意)', 'UnitID (-1=Any)')" width="128">
              <template #default="{ row }"><el-input-number v-model="row.unitId" :min="-1" :max="255" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('功能码 (0=任意)', 'FC (0=Any)')" width="215">
              <template #default="{ row }">
                <el-select v-model="row.fc" style="width: 100%">
                  <el-option :value="0" :label="tr('0x00 任意功能码', '0x00 Any Function Code')" />
                  <el-option v-for="fc in fcOptions" :key="fc.code" :value="fc.code" :label="fc.label" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('注入动作', 'Action')" width="145">
              <template #default="{ row }">
                <el-select v-model="row.mode" style="width: 100%">
                  <el-option value="exception" :label="tr('返回异常码', 'Return Exception')" />
                  <el-option value="no_response" :label="tr('静默丢弃不应答', 'Drop Silently')" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('异常码', 'Exception Code')" min-width="230">
              <template #default="{ row }">
                <el-select v-model="row.exceptionCode" :disabled="row.mode !== 'exception'" style="width: 100%">
                  <el-option v-for="e in exceptionOptions" :key="e.code" :value="e.code" :label="e.label" />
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
            <span>{{ tr(`设备标识对象 (FC 0x2B / MEI 0x0E) — 当前从站 Unit ID=${currentSlave}`, `Device ID Objects (FC 0x2B / MEI 0x0E) — Slave Unit ID=${currentSlave}`) }}</span>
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
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
