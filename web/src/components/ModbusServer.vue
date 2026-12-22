<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, pickOpenFile, pickSaveFile, formatError } from '../api'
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
    const chosen = await pickOpenFile('选择 Modbus-TCP 服务端配置文件', '*.json')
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
    const chosen = await pickSaveFile('modbus-tcp-server.json', '*.json')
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
    const { value } = await ElMessageBox.prompt('请输入新从站 Unit ID (0..255)', '添加从站', {
      inputValue: String(Math.min(247, Math.max(...slaves.value) + 1)),
      inputValidator: (v) => (/^\d+$/.test(v) && +v >= 0 && +v <= 255 ? true : '请输入 0..255 的整数'),
    })
    const id = Number(value)
    slaves.value = await invoke('add_slave', { unitId: id })
    currentSlave.value = id
    await Promise.all([loadTable(), loadDeviceID()])
    ElMessage.success(`已添加从站 Unit ID=${id}`)
  } catch {
    // cancelled
  }
}

async function onRemoveSlave() {
  try {
    await ElMessageBox.confirm(`确定移除从站 Unit ID=${currentSlave.value} 吗？`, '确认', { type: 'warning' })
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
  ElMessage.success(`已为 Unit ID=${currentSlave.value} 写入示例点表数据`)
}

async function onClearSlave() {
  try {
    await ElMessageBox.confirm(`清空 Unit ID=${currentSlave.value} 的全部数据？`, '确认', { type: 'warning' })
    await invoke('clear_slave', { unitId: currentSlave.value })
    await loadTable()
  } catch {}
}

async function onExportData() {
  try {
    const all = await invoke('export_data')
    const saved = await saveTextFile('modbus-server-datastore.json', JSON.stringify(all, null, 2))
    if (saved) ElMessage.success(`已导出到 ${saved}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportData() {
  try {
    const text = await openTextFile('导入 Modbus 服务端数据快照', '*.json')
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
    ElMessage.success('服务端参数已应用（实时生效）')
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
    ElMessage.success(`已保存 Unit ID=${currentSlave.value} 的设备标识`)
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
    <el-tab-pane label="数据点表 (四表×65536)" name="data">
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">从站 Unit ID:</span>
          <el-select v-model="currentSlave" style="width: 86px" @change="loadTable(); loadDeviceID()">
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
        说明：地址采用 Modbus 协议 <strong>0 起始的 PDU 地址</strong>（数据模型编号 X 对应 PDU 地址 X-1）；服务端当前允许访问范围 [{{ currentRange.start }}..{{ currentRange.end }}]，越界请求返回异常 0x02。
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
                @keyup.enter="saveLabel(row)"
                @blur="saveLabel(row)"
              />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane label="连接与统计" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">活跃连接</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">请求总数</div><div class="stat-val">{{ stats.totalRequests }}</div></div>
        <div class="stat-card"><div class="stat-label">应答总数</div><div class="stat-val ok">{{ stats.totalResponses }}</div></div>
        <div class="stat-card"><div class="stat-label">异常应答</div><div class="stat-val warn">{{ stats.totalExceptions }}</div></div>
        <div class="stat-card"><div class="stat-label">丢弃帧 (PID≠0 / 注入)</div><div class="stat-val err">{{ stats.droppedFrames }}</div></div>
        <div class="stat-card"><div class="stat-label">拒绝连接 (白名单)</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>

      <div class="section-title">
        <span>已连接的客户端 ({{ conns.length }})</span>
        <span v-if="listenAddr" class="muted mono">当前监听: {{ listenAddr }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe empty-text="暂无客户端连接">
          <el-table-column prop="id" label="ID" width="60" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" label="客户端地址" min-width="180" class-name="mono" />
          <el-table-column prop="localAddr" label="本地地址" min-width="160" class-name="mono" />
          <el-table-column prop="connectedAt" label="连接时间" width="100" class-name="mono" />
          <el-table-column prop="lastActive" label="最后活动" width="100" class-name="mono" />
          <el-table-column prop="requests" label="请求数" width="90" align="right" class-name="mono" />
          <el-table-column prop="exceptions" label="异常数" width="90" align="right" class-name="mono" />
          <el-table-column label="操作" width="90" align="center">
            <template #default="{ row }">
              <el-button type="danger" link @click="onDisconnectConn(row.id)">断开</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Server Configuration -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录，启动时不存在自动生成</span>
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
          <div class="section-title">监听参数 <span v-if="running" class="muted">（运行中锁定监听地址与端口，停止后可修改）</span></div>
          <el-form inline label-width="100px">
            <el-form-item label="监听地址">
              <el-input v-model="config.host" :disabled="running" style="width: 160px" class="mono" />
            </el-form-item>
            <el-form-item label="传输层协议">
              <el-select model-value="TCP" :disabled="running" style="width: 90px">
                <el-option value="TCP" label="TCP" />
              </el-select>
            </el-form-item>
            <el-form-item label="监听端口">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 120px" />
            </el-form-item>
            <el-form-item label="Keep-Alive(秒)">
              <el-input-number v-model="config.keepAliveSec" :min="5" :max="7200" style="width: 110px" />
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card">
          <div class="section-title">协议与连接管理（规范 V1.0b §4.2 / §4.4）</div>
          <el-form label-width="140px" style="max-width: 780px">
            <el-form-item label="Unit ID 路由策略">
              <el-switch v-model="config.anyUnitId" active-text="响应任意 Unit ID（直连兼容 0xFF / 0x00）" inactive-text="严格匹配已创建从站" />
            </el-form-item>
            <el-form-item v-if="!config.anyUnitId" label="未知 Unit ID 处理">
              <el-radio-group v-model="config.unknownUnitPolicy">
                <el-radio value="exception_0b">返回异常 0x0B（网关目标无响应）</el-radio>
                <el-radio value="ignore">静默丢弃不应答</el-radio>
              </el-radio-group>
            </el-form-item>
            <el-form-item label="最大并发连接数">
              <el-input-number v-model="config.maxConnections" :min="1" :max="256" />
              <span class="muted" style="margin-left: 8px">超限时按规范关闭最久未活动连接</span>
            </el-form-item>
            <el-form-item label="最大并发事务数">
              <el-input-number v-model="config.maxTransactions" :min="1" :max="64" />
              <span class="muted" style="margin-left: 8px">超限时返回异常 0x06 (SERVER DEVICE BUSY)</span>
            </el-form-item>
            <el-form-item label="模拟应答延时 (ms)">
              <el-input-number v-model="config.responseDelayMs" :min="0" :max="30000" :step="50" />
              <span class="muted" style="margin-left: 8px">用于测试客户端超时与重试逻辑</span>
            </el-form-item>
            <el-form-item label="IP 访问控制白名单">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" active-text="启用白名单（未列出的 IP 直接拒绝）" />
                <el-input
                  v-if="config.ipWhitelistEnabled"
                  v-model="whitelistText"
                  type="textarea"
                  :rows="3"
                  placeholder="每行一个 IP 或 CIDR，例如 127.0.0.1 或 192.168.1.0/24"
                  class="mono"
                />
              </div>
            </el-form-item>
            <el-form-item label="禁用功能码 (测异常01)">
              <el-checkbox-group v-model="config.disabledFcs">
                <el-checkbox v-for="fc in FC_OPTIONS" :key="fc.code" :value="fc.code">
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
            <span>自动数据仿真（周期更新点表值）</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addSimRule">新增规则</el-button>
              <el-button type="primary" @click="saveSimRules">应用仿真规则</el-button>
            </div>
          </div>
          <el-table :data="config.simRules" border size="small" empty-text="暂无仿真规则，点击“新增规则”添加">
            <el-table-column label="启用" width="58" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column label="UnitID" width="84">
              <template #default="{ row }"><el-input-number v-model="row.unitId" :min="0" :max="255" controls-position="right" style="width: 100%" /></template>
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
            <el-table-column label="UnitID (-1=任意)" width="120">
              <template #default="{ row }"><el-input-number v-model="row.unitId" :min="-1" :max="255" controls-position="right" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="功能码 (0=任意)" width="210">
              <template #default="{ row }">
                <el-select v-model="row.fc" style="width: 100%">
                  <el-option :value="0" label="0x00 任意功能码" />
                  <el-option v-for="fc in FC_OPTIONS" :key="fc.code" :value="fc.code" :label="fc.label" />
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
            <span>设备标识对象 (FC 0x2B / MEI 0x0E) — 当前从站 Unit ID={{ currentSlave }}</span>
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
