<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('symbols')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const symbols = ref([])
const subscriptions = ref([])
const editValues = reactive({})
let pollTimer = null

const memQuery = reactive({
  indexGroupHex: '0x4020',
  offset: 0,
  length: 64,
  hex: '',
  writeHex: '01 02 03 04',
})

const newSym = reactive({
  name: 'MAIN.nExtra',
  dataType: 'DINT',
  indexGroupHex: '0x4020',
  indexOffset: 64,
  size: 4,
  initValue: '0',
  readOnly: false,
  comment: '',
})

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
  adsState: 'RUN',
  adsStateCode: 5,
  deviceState: 0,
  symbolCount: 0,
  activeHandles: 0,
  activeSubs: 0,
  notificationsSent: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 48898,
  transport: 'tcp',
  localNetId: '127.0.0.1.1.1',
  localPort: 851,
  strictNetId: false,
  deviceName: 'Plc30 App',
  majorVersion: 3,
  minorVersion: 1,
  build: 4024,
  adsState: 'RUN',
  deviceState: 0,
  inputsSize: 256,
  outputsSize: 256,
  merkersSize: 1024,
  allowWrite: true,
  allowStateControl: true,
  symbols: [],
  governance: defaultGovernance(),
})

const stateOptions = computed(() => [
  { value: 'RUN', label: `RUN (5) · ${mapStatus('运行中')}` },
  { value: 'STOP', label: `STOP (6) · ${mapStatus('已停止')}` },
  { value: 'CONFIG', label: `CONFIG (15) · ${tr('配置模式', 'Config Mode')}` },
])

const areaOptions = computed(() => [
  { value: '0x4020', label: tr('0x4020 · %M 标志字节区', '0x4020 · %M Marker Bytes') },
  { value: '0x4040', label: tr('0x4040 · %MX 标志位区', '0x4040 · %MX Marker Bits') },
  { value: '0x4021', label: tr('0x4021 · %MX 标准位别名', '0x4021 · %MX Standard Bit Alias') },
  { value: '0xF020', label: tr('0xF020 · %I 输入映像区', '0xF020 · %I Input Image') },
  { value: '0xF030', label: tr('0xF030 · %Q 输出映像区', '0xF030 · %Q Output Image') },
])

const dataTypeOptions = computed(() => [
  { value: 'BOOL', label: 'BOOL (1B)' },
  { value: 'BYTE', label: 'BYTE (1B)' },
  { value: 'INT', label: 'INT (2B)' },
  { value: 'UINT', label: 'UINT / WORD (2B)' },
  { value: 'DINT', label: 'DINT (4B)' },
  { value: 'UDINT', label: 'UDINT / DWORD (4B)' },
  { value: 'REAL', label: 'REAL (float32, 4B)' },
  { value: 'LREAL', label: 'LREAL (float64, 8B)' },
  { value: 'STRING', label: 'STRING (32B)' },
])

const opOptions = computed(() => [
  { value: 'READ_DEVICE_INFO', label: tr('Cmd 1 · READ_DEVICE_INFO', 'Cmd 1 · READ_DEVICE_INFO') },
  { value: 'READ', label: tr('Cmd 2 · READ', 'Cmd 2 · READ') },
  { value: 'WRITE', label: tr('Cmd 3 · WRITE', 'Cmd 3 · WRITE') },
  { value: 'READ_STATE', label: tr('Cmd 4 · READ_STATE', 'Cmd 4 · READ_STATE') },
  { value: 'WRITE_CONTROL', label: tr('Cmd 5 · WRITE_CONTROL', 'Cmd 5 · WRITE_CONTROL') },
  { value: 'ADD_NOTIFICATION', label: tr('Cmd 6 · ADD_NOTIFICATION', 'Cmd 6 · ADD_NOTIFICATION') },
  { value: 'DEL_NOTIFICATION', label: tr('Cmd 7 · DEL_NOTIFICATION', 'Cmd 7 · DEL_NOTIFICATION') },
  { value: 'READ_WRITE', label: tr('Cmd 9 · READ_WRITE', 'Cmd 9 · READ_WRITE') },
])

const errorCodeOptions = computed(() => [
  { value: '0x0701', label: '0x0701 ADSERR_DEVICE_SRVNOTSUPP' },
  { value: '0x0702', label: '0x0702 ADSERR_DEVICE_INVALIDGRP' },
  { value: '0x0703', label: '0x0703 ADSERR_DEVICE_INVALIDOFFSET' },
  { value: '0x0704', label: '0x0704 ADSERR_DEVICE_INVALIDACCESS' },
  { value: '0x0708', label: '0x0708 ADSERR_DEVICE_BUSY' },
  { value: '0x0710', label: '0x0710 ADSERR_DEVICE_SYMBOLNOTFOUND' },
  { value: '0x0712', label: '0x0712 ADSERR_DEVICE_INVALIDSTATE' },
])

const simTargets = computed(() => {
  const fromSyms = symbols.value.map((s) => ({
    value: s.name,
    label: `${s.name} (${s.dataType})`,
  }))
  return [
    ...fromSyms,
    { value: 'M:8:REAL', label: '0x4020:8 (REAL)' },
    { value: 'M:4:DINT', label: '0x4020:4 (DINT)' },
    { value: 'MX:0:BOOL', label: '0x4040:0 (BOOL)' },
  ]
})

const extraStats = computed(() => [
  { label: tr('ADS 状态', 'ADS State'), value: `${stats.adsState} (${stats.adsStateCode})`, tone: stats.adsState === 'RUN' ? 'ok' : 'warn' },
  { label: tr('符号 / 句柄', 'Symbols / Handles'), value: `${stats.symbolCount} / ${stats.activeHandles}` },
  { label: tr('活跃订阅', 'Active Subs'), value: stats.activeSubs, tone: stats.activeSubs > 0 ? 'ok' : '' },
  { label: tr('已推送通知', 'Notifications Sent'), value: stats.notificationsSent, tone: 'ok' },
])

function parseHexOrDec(v, fallback = 0x4020) {
  const n = Number.parseInt(String(v).trim(), 0)
  return Number.isFinite(n) ? n : fallback
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildGovernancePayload() {
  const lines = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: lines,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(config.governance.simRules) ? config.governance.simRules.map((r) => ({ ...r })) : [],
  }
}

function buildConfigPayload() {
  return {
    host: String(config.host || '0.0.0.0').trim(),
    port: Number(config.port) || 48898,
    transport: 'tcp',
    localNetId: String(config.localNetId || '127.0.0.1.1.1').trim(),
    localPort: Number(config.localPort) || 851,
    strictNetId: Boolean(config.strictNetId),
    deviceName: String(config.deviceName || 'Plc30 App').trim(),
    majorVersion: Number(config.majorVersion) || 3,
    minorVersion: Number(config.minorVersion) || 1,
    build: Number(config.build) || 4024,
    adsState: config.adsState || 'RUN',
    deviceState: Number(config.deviceState) || 0,
    inputsSize: Number(config.inputsSize) || 256,
    outputsSize: Number(config.outputsSize) || 256,
    merkersSize: Number(config.merkersSize) || 1024,
    allowWrite: Boolean(config.allowWrite),
    allowStateControl: Boolean(config.allowStateControl),
    symbols: Array.isArray(config.symbols) ? [...config.symbols] : [],
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.subscriptions)) subscriptions.value = p.subscriptions
  if (Array.isArray(p.symbols)) {
    symbols.value = p.symbols
    for (const sym of p.symbols) {
      if (editValues[sym.name] === undefined) editValues[sym.name] = sym.value
    }
  }
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function switchState(state) {
  try {
    applyData(await invoke('set_state', { state, deviceState: Number(stats.deviceState) || 0 }), false)
    config.adsState = state
    ElMessage.success(tr(`ADS 状态已切换为 ${state}`, `ADS state switched to ${state}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applySymValue(sym) {
  try {
    const val = String(editValues[sym.name] ?? '')
    applyData(await invoke('set_symbol_value', { name: sym.name, value: val }), false)
    ElMessage.success(tr(`已更新 ${sym.name} = ${val}`, `Updated ${sym.name} = ${val}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function addSymbol() {
  try {
    const payload = {
      name: String(newSym.name || '').trim(),
      dataType: newSym.dataType,
      indexGroup: parseHexOrDec(newSym.indexGroupHex, 0x4020),
      indexOffset: Number(newSym.indexOffset) || 0,
      size: Number(newSym.size) || 0,
      initValue: String(newSym.initValue ?? ''),
      readOnly: Boolean(newSym.readOnly),
      comment: String(newSym.comment || ''),
    }
    const snap = await invoke('add_symbol', payload)
    applyData(snap, true)
    editValues[payload.name] = payload.initValue
    ElMessage.success(tr(`符号 ${payload.name} 已保存`, `Symbol ${payload.name} saved`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteSymbol(name) {
  try {
    const snap = await invoke('delete_symbol', { name })
    applyData(snap, true)
    delete editValues[name]
    ElMessage.success(tr(`已删除符号 ${name}`, `Deleted symbol ${name}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function readMemory() {
  try {
    const res = await invoke('read_memory', {
      indexGroup: parseHexOrDec(memQuery.indexGroupHex, 0x4020),
      indexOffset: Number(memQuery.offset) || 0,
      length: Number(memQuery.length) || 64,
    })
    memQuery.hex = res?.hex || ''
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function writeMemory() {
  try {
    const res = await invoke('write_memory', {
      indexGroup: parseHexOrDec(memQuery.indexGroupHex, 0x4020),
      indexOffset: Number(memQuery.offset) || 0,
      hex: memQuery.writeHex,
    })
    memQuery.hex = res?.hex || ''
    await loadSnapshot(false)
    ElMessage.success(tr('内存写入成功', 'Memory updated'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与仿真配置已保存并生效', 'Governance & simulation config saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Statistics reset'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
    ElMessage.success(tr('已断开客户端连接', 'Client disconnected'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存', 'Config saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
    ElMessage.success(tr('配置已重新加载', 'Config reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const p = await pickOpenFile(tr('选择 Beckhoff ADS 配置文件', 'Select Beckhoff ADS Config File'), '*.json')
    if (p) applyData(await invoke('load_config_file', { path: p }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const p = await pickSaveFile('beckhoff-ads-server.json', '*.json')
    if (p) {
      applyData(await invoke('save_config_file', { path: p, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认配置', 'Restored default config'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  await readMemory()
  unsubs.push(onEvent('beckhoff-ads:server_data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('符号表与状态', 'Symbols & State')" name="symbols">
      <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div class="toolbar-group">
          <span class="muted" style="font-size: 12px">NetId / Port:</span>
          <span class="mono" style="font-weight: 600">{{ config.localNetId }}:{{ config.localPort }}</span>
          <el-tag :type="stats.adsState === 'RUN' ? 'success' : stats.adsState === 'STOP' ? 'danger' : 'warning'" size="small">
            {{ stats.adsState }} ({{ stats.adsStateCode }})
          </el-tag>
          <span class="muted mono" style="font-size: 12px">Sub={{ stats.activeSubs }} · Push={{ stats.notificationsSent }}</span>
        </div>
        <div class="toolbar-group">
          <el-button-group size="small">
            <el-button v-for="o in stateOptions" :key="o.value" :type="stats.adsState === o.value ? 'primary' : 'default'" @click="switchState(o.value)">
              {{ o.value }}
            </el-button>
          </el-button-group>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title">
          <span>{{ tr(`PLC 符号表 (${symbols.length})`, `PLC Symbol Table (${symbols.length})`) }}</span>
        </div>
        <el-table :data="symbols" border stripe size="small" max-height="290" :empty-text="tr('暂无符号', 'No symbols')">
          <el-table-column prop="name" :label="tr('符号名', 'Symbol')" min-width="160" class-name="mono" />
          <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="80" class-name="mono" />
          <el-table-column :label="tr('地址 (IGrp:IOffs)', 'Address (IGrp:IOffs)')" width="136" class-name="mono">
            <template #default="{ row }">{{ row.indexGroupHex }}:{{ row.indexOffset }}</template>
          </el-table-column>
          <el-table-column prop="size" :label="tr('字节', 'Size')" width="58" align="right" class-name="mono" />
          <el-table-column prop="value" :label="tr('当前值', 'Value')" min-width="110" class-name="mono" />
          <el-table-column prop="handleCount" :label="tr('句柄', 'Hdl')" width="56" align="right" class-name="mono" />
          <el-table-column :label="tr('修改数值', 'Set Value')" width="210">
            <template #default="{ row }">
              <div style="display: flex; gap: 4px">
                <el-input v-model="editValues[row.name]" size="small" class="mono" />
                <el-button size="small" type="primary" plain @click="applySymValue(row)">{{ tr('写入', 'Set') }}</el-button>
              </div>
            </template>
          </el-table-column>
          <el-table-column width="46" align="center">
            <template #default="{ row }">
              <el-button link type="danger" :icon="Delete" @click="deleteSymbol(row.name)" />
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title"><span>{{ tr('新增 / 更新符号', 'Add / Update Symbol') }}</span></div>
        <el-form inline label-width="74px">
          <el-form-item :label="tr('符号名', 'Name')"><el-input v-model="newSym.name" class="mono" style="width: 170px" /></el-form-item>
          <el-form-item :label="tr('类型', 'Type')">
            <el-select v-model="newSym.dataType" style="width: 140px">
              <el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="IGrp">
            <el-select v-model="newSym.indexGroupHex" style="width: 190px">
              <el-option v-for="a in areaOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="Offset"><el-input-number v-model="newSym.indexOffset" :min="0" style="width: 96px" /></el-form-item>
          <el-form-item :label="tr('初值', 'Init')"><el-input v-model="newSym.initValue" class="mono" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('备注', 'Note')"><el-input v-model="newSym.comment" style="width: 160px" /></el-form-item>
          <el-form-item><el-button type="primary" :icon="Plus" @click="addSymbol">{{ tr('保存符号', 'Save Symbol') }}</el-button></el-form-item>
        </el-form>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr(`活跃通知订阅 (${subscriptions.length})`, `Active Notification Subscriptions (${subscriptions.length})`) }}</span></div>
        <el-table :data="subscriptions" border stripe size="small" max-height="160" :empty-text="tr('暂无客户端订阅', 'No active subscriptions')">
          <el-table-column prop="handle" :label="tr('句柄', 'Handle')" width="78" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('客户端', 'Client')" min-width="130" class-name="mono" />
          <el-table-column :label="tr('区域:偏移', 'IGrp:IOffs')" width="130" class-name="mono">
            <template #default="{ row }">{{ row.indexGroupHex }}:{{ row.indexOffset }}</template>
          </el-table-column>
          <el-table-column prop="length" :label="tr('字节', 'Len')" width="60" align="right" class-name="mono" />
          <el-table-column prop="transMode" :label="tr('模式', 'Mode')" width="120" class-name="mono" />
          <el-table-column prop="cycleMs" :label="tr('周期(ms)', 'Cycle(ms)')" width="84" align="right" class-name="mono" />
          <el-table-column prop="sentCount" :label="tr('推送次数', 'Pushes')" width="80" align="right" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('映像内存', 'Memory Image')" name="memory">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('读写 %I / %Q / %M / %MX 映像区', 'Inspect & Write %I / %Q / %M / %MX') }}</span></div>
        <el-form inline label-width="88px">
          <el-form-item label="IndexGroup">
            <el-select v-model="memQuery.indexGroupHex" style="width: 220px">
              <el-option v-for="a in areaOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="Offset"><el-input-number v-model="memQuery.offset" :min="0" :max="65535" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('长度', 'Length')"><el-input-number v-model="memQuery.length" :min="1" :max="512" style="width: 96px" /></el-form-item>
          <el-form-item><el-button type="primary" @click="readMemory">{{ tr('读取映像', 'Read') }}</el-button></el-form-item>
        </el-form>
        <el-input v-model="memQuery.hex" type="textarea" :rows="6" readonly class="mono" style="margin-bottom: 10px" />
        <div style="display: flex; gap: 8px">
          <el-input v-model="memQuery.writeHex" class="mono" :placeholder="tr('输入 HEX 字节，例如 01 02 03 04', 'HEX bytes, e.g. 01 02 03 04')" />
          <el-button type="warning" @click="writeMemory">{{ tr('写入偏移处', 'Write at Offset') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('来源 NetId:Port', 'Source NetId:Port')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('0x4020:8 或 NetId (空=全部)', '0x4020:8 or NetId (blank=all)')"
        :show-sim="true"
        :sim-targets="simTargets"
        :show-auto-push="true"
        :sim-note="tr('支持符号名（如 MAIN.fTemp、MAIN.nCounter、MAIN.bMotorRun）或区域:偏移:类型（如 M:8:REAL、MX:0:BOOL）。开启“自动推送”后将立即触发 SERVERONCHA 通知。', 'Supports symbol names (e.g. MAIN.fTemp, MAIN.nCounter, MAIN.bMotorRun) or area:offset:type (e.g. M:8:REAL, MX:0:BOOL). Enabling Auto Push triggers SERVERONCHA notifications immediately.')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/beckhoff-ads-server.json', 'Defaults to protocolSim/beckhoff-ads-server.json') }}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('监听与 TwinCAT ADS 参数', 'Listen & TwinCAT ADS Parameters') }}</div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 100px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item label="Local NetId"><el-input v-model="config.localNetId" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item label="Local AMS Port"><el-input-number v-model="config.localPort" :min="1" :max="65535" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('严格校验 NetId/Port', 'Strict NetId/Port')"><el-switch v-model="config.strictNetId" /></el-form-item>
          <el-form-item :label="tr('设备名称', 'Device Name')"><el-input v-model="config.deviceName" maxlength="15" style="width: 160px" /></el-form-item>
          <el-form-item :label="tr('版本号', 'Version')">
            <el-input-number v-model="config.majorVersion" :min="0" :max="255" style="width: 72px" :controls="false" />
            <span class="muted" style="margin: 0 4px">.</span>
            <el-input-number v-model="config.minorVersion" :min="0" :max="255" style="width: 72px" :controls="false" />
            <span class="muted" style="margin: 0 4px">.</span>
            <el-input-number v-model="config.build" :min="0" :max="65535" style="width: 82px" :controls="false" />
          </el-form-item>
          <el-form-item :label="tr('默认 ADS 状态', 'Initial ADS State')">
            <el-select v-model="config.adsState" style="width: 180px">
              <el-option v-for="o in stateOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('允许写入变量', 'Allow Write')"><el-switch v-model="config.allowWrite" /></el-form-item>
          <el-form-item :label="tr('允许远程切换状态', 'Allow WriteControl')"><el-switch v-model="config.allowStateControl" /></el-form-item>
          <el-form-item :label="tr('%I 大小(B)', '%I Size (B)')"><el-input-number v-model="config.inputsSize" :min="16" :max="65536" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('%Q 大小(B)', '%Q Size (B)')"><el-input-number v-model="config.outputsSize" :min="16" :max="65536" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('%M 大小(B)', '%M Size (B)')"><el-input-number v-model="config.merkersSize" :min="64" :max="65536" style="width: 105px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
