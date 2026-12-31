<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Bell } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('tags')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const cpuState = ref('RUN')
const conns = ref([])
const tags = ref([])
const subscriptions = ref([])
const editValues = reactive({})
let pollTimer = null

const newTag = reactive({
  name: 'DB1.CustomVal',
  area: 'DB',
  dbNumber: 1,
  lid: 0,
  offset: '60.0',
  dataType: 'Real',
  value: '12.5',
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
  cpuState: 'RUN',
  protocolVer: 'V2',
  tagCount: 0,
  activeSubs: 0,
  notifSent: 0,
  v3Rejected: 0,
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
  port: 102,
  transport: 'tcp',
  protocolVersion: 'V2',
  localTsap: 'SIMATIC-ROOT-HMI',
  strictTsap: false,
  idleTimeoutSec: 120,
  cpuModel: 'CPU 1511-1 PN',
  orderCode: '6ES7 511-1AK00-0AB0',
  firmware: 'V1.2',
  serialNumber: 'S C-PS2026123101',
  cpuState: 'RUN',
  allowWrite: true,
  autoNotifyIntervalMs: 0,
  tags: [],
  governance: defaultGovernance(),
})

const versionOptions = computed(() => [
  { value: 'V2', label: tr('V2 (0x02 · 明文 OMS+ 默认)', 'V2 (0x02 · Plaintext OMS+ Default)') },
  { value: 'V1', label: tr('V1 (0x01 · 旧版明文兼容)', 'V1 (0x01 · Legacy Plaintext)') },
])

const areaOptions = computed(() => [
  { value: 'DB', label: 'DB' },
  { value: 'M', label: tr('M (标志区)', 'M (Merkers)') },
  { value: 'I', label: tr('I (输入区)', 'I (Inputs)') },
  { value: 'Q', label: tr('Q (输出区)', 'Q (Outputs)') },
  { value: 'C', label: tr('C (计数器)', 'C (Counters)') },
  { value: 'T', label: tr('T (定时器)', 'T (Timers)') },
])

const dataTypeOptions = computed(() => [
  { value: 'Bool', label: 'Bool' },
  { value: 'Byte', label: 'Byte' },
  { value: 'Word', label: 'Word' },
  { value: 'DWord', label: 'DWord' },
  { value: 'Int', label: 'Int' },
  { value: 'UInt', label: 'UInt' },
  { value: 'DInt', label: 'DInt' },
  { value: 'UDInt', label: 'UDInt' },
  { value: 'LInt', label: 'LInt' },
  { value: 'ULInt', label: 'ULInt' },
  { value: 'Real', label: 'Real' },
  { value: 'LReal', label: 'LReal' },
  { value: 'WString', label: 'WString' },
  { value: 'Blob', label: 'Blob (Hex)' },
])

const cpuOptions = computed(() => [
  { value: 'RUN', label: `RUN · ${mapStatus('运行中')}` },
  { value: 'STOP', label: `STOP · ${mapStatus('已停止')}` },
])

const opOptions = computed(() => [
  { value: 'CreateObject', label: '0x04CA · CreateObject' },
  { value: 'DeleteObject', label: '0x04D4 · DeleteObject' },
  { value: 'Explore', label: '0x04BB · Explore' },
  { value: 'GetMultiVariables', label: '0x054C · GetMultiVariables' },
  { value: 'SetMultiVariables', label: '0x0542 · SetMultiVariables' },
  { value: 'SetVariable', label: '0x04F2 · SetVariable' },
  { value: 'GetLink', label: '0x0524 · GetLink' },
  { value: 'BeginSequence', label: '0x0556 · BeginSequence' },
  { value: 'EndSequence', label: '0x0560 · EndSequence' },
])

const errorCodeOptions = computed(() => [
  { value: '-12', label: '-12 Object not found' },
  { value: '-17', label: '-17 Invalid CRC' },
  { value: '-255', label: '-255 Invalid LID' },
  { value: '19', label: '19 Partial Error' },
  { value: '22', label: '22 Session Delegitimated' },
  { value: '-134', label: '-134 Multi-ES Not Supported' },
])

const simTargets = computed(() =>
  tags.value
    .filter((t) => t.dataType !== 'WString' && t.dataType !== 'Blob')
    .map((t) => ({ value: t.name, label: `${t.name} (${t.dataType})` }))
)

const extraStats = computed(() => [
  { label: tr('CPU 状态', 'CPU State'), value: cpuState.value, tone: cpuState.value === 'RUN' ? 'ok' : 'warn' },
  { label: tr('协议版本', 'Protocol Ver'), value: stats.protocolVer || config.protocolVersion },
  { label: tr('符号 / 订阅', 'Tags / Subs'), value: `${stats.tagCount} / ${stats.activeSubs}` },
  { label: tr('Notification 推送', 'Notifications'), value: stats.notifSent, tone: 'ok' },
  { label: tr('V3 边界拒绝', 'V3 Rejected'), value: stats.v3Rejected, tone: stats.v3Rejected > 0 ? 'warn' : '' },
])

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
    port: Number(config.port) || 102,
    transport: 'tcp',
    protocolVersion: config.protocolVersion || 'V2',
    localTsap: String(config.localTsap || 'SIMATIC-ROOT-HMI').trim(),
    strictTsap: Boolean(config.strictTsap),
    idleTimeoutSec: Number(config.idleTimeoutSec) || 0,
    cpuModel: String(config.cpuModel || 'CPU 1511-1 PN').trim(),
    orderCode: String(config.orderCode || '6ES7 511-1AK00-0AB0').trim(),
    firmware: String(config.firmware || 'V1.2').trim(),
    serialNumber: String(config.serialNumber || 'S C-PS2026123101').trim(),
    cpuState: config.cpuState || 'RUN',
    allowWrite: Boolean(config.allowWrite),
    autoNotifyIntervalMs: Number(config.autoNotifyIntervalMs) || 0,
    tags: Array.isArray(config.tags) ? config.tags.map((x) => ({ ...x })) : [],
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (p.cpuState) cpuState.value = p.cpuState
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.subscriptions)) subscriptions.value = p.subscriptions
  if (Array.isArray(p.tags)) {
    tags.value = p.tags
    for (const row of p.tags) {
      if (editValues[row.name] === undefined) editValues[row.name] = row.value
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

async function switchCPU(state) {
  try {
    applyData(await invoke('set_cpu_state', { state }), false)
    config.cpuState = state
    ElMessage.success(tr(`CPU 状态已切换为 ${state}`, `CPU state switched to ${state}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyTagValue(row) {
  try {
    const val = String(editValues[row.name] ?? '')
    applyData(await invoke('set_tag_value', { name: row.name, value: val }), false)
    ElMessage.success(tr(`已更新 ${row.name} = ${val}`, `Updated ${row.name} = ${val}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function upsertTag() {
  try {
    const snap = await invoke('upsert_tag', {
      name: String(newTag.name || '').trim(),
      area: newTag.area,
      dbNumber: Number(newTag.dbNumber) || 1,
      lid: Number(newTag.lid) || 0,
      offset: String(newTag.offset || ''),
      dataType: newTag.dataType,
      value: String(newTag.value ?? ''),
      readOnly: Boolean(newTag.readOnly),
      comment: String(newTag.comment || ''),
    })
    applyData(snap, true)
    editValues[newTag.name] = newTag.value
    ElMessage.success(tr(`符号 ${newTag.name} 已保存`, `Symbol ${newTag.name} saved`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteTag(name) {
  try {
    const snap = await invoke('delete_tag', { name })
    applyData(snap, true)
    delete editValues[name]
    ElMessage.success(tr(`已删除符号 ${name}`, `Deleted symbol ${name}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function pushAllNotifications() {
  try {
    const res = await invoke('push_notification', { subId: 0 })
    if (res?.snapshot) applyData(res.snapshot, false)
    ElMessage.success(tr(`已向 ${res.sent} 个订阅推送 Notification (0x33)`, `Pushed Notification (0x33) to ${res.sent} subscription(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与仿真配置已保存', 'Governance & simulation config saved'))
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
    ElMessage.success(tr('配置已保存至 s7-plus-server.json', 'Config saved to s7-plus-server.json'))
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
    const p = await pickOpenFile(tr('选择 S7-PLUS 配置文件', 'Select S7-PLUS Config File'), '*.json')
    if (p) applyData(await invoke('load_config_file', { path: p }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const p = await pickSaveFile('s7-plus-server.json', '*.json')
    if (p) {
      applyData(await invoke('save_config_file', { path: p, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为新配置', 'Saved as new file'))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认配置', 'Default config restored'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('s7-plus:server_data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('符号对象树与订阅', 'Symbol Tree & Subs')" name="tags">
      <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div class="toolbar-group">
          <span class="muted mono">{{ config.cpuModel }} · {{ config.orderCode }}</span>
          <el-tag size="small" :type="cpuState === 'RUN' ? 'success' : 'warning'">{{ cpuState }}</el-tag>
          <el-tag size="small" type="info">{{ config.protocolVersion }} (0x72)</el-tag>
          <span class="muted mono" style="font-size: 12px">TSAP={{ config.localTsap }}</span>
        </div>
        <div class="toolbar-group">
          <el-button-group size="small">
            <el-button v-for="o in cpuOptions" :key="o.value" :type="cpuState === o.value ? 'primary' : 'default'" @click="switchCPU(o.value)">
              {{ o.value }}
            </el-button>
          </el-button-group>
          <el-button size="small" type="warning" plain :icon="Bell" @click="pushAllNotifications">{{ tr('推送 Notification (0x33)', 'Push Notification (0x33)') }}</el-button>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
      </div>

      <el-alert
        type="info"
        :closable="false"
        style="margin-bottom: 8px"
        :title="tr('协议边界提示：完整支持 S7commPlus V1 (0x01) + V2 (0x02) 明文 OMS+ 帧；遇到 V3 (0x03 / DataFW1_5) 加密完整性帧仅识别帧头并显式拒绝，不伪造密钥。', 'Protocol Boundary: Full V1 (0x01) + V2 (0x02) plaintext OMS+ support; V3 (0x03 / DataFW1_5) protected frames are header-inspected and explicitly rejected without fake keys.')"
      />

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title"><span>{{ tr(`符号化 DB/M/I/Q 变量表 (${tags.length})`, `Symbolic DB/M/I/Q Tags (${tags.length})`) }}</span></div>
        <el-table :data="tags" border stripe size="small" max-height="270" :empty-text="tr('暂无符号', 'No symbols')">
          <el-table-column prop="name" :label="tr('符号名', 'Symbol')" min-width="150" class-name="mono" />
          <el-table-column :label="tr('区域 / LID', 'Area / LID')" width="115" class-name="mono">
            <template #default="{ row }">{{ row.area === 'DB' ? `DB${row.dbNumber}` : row.area }} : {{ row.lid }}</template>
          </el-table-column>
          <el-table-column prop="crcHex" label="CRC" width="106" class-name="mono" />
          <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="84" class-name="mono" />
          <el-table-column prop="value" :label="tr('当前值', 'Value')" min-width="120" class-name="mono" />
          <el-table-column :label="tr('只读', 'RO')" width="52" align="center">
            <template #default="{ row }">{{ row.readOnly ? mapStatus('是') : mapStatus('否') }}</template>
          </el-table-column>
          <el-table-column :label="tr('修改数值 (触发通知)', 'Set Value (Notify)')" width="210">
            <template #default="{ row }">
              <div style="display: flex; gap: 4px">
                <el-input v-model="editValues[row.name]" size="small" class="mono" />
                <el-button size="small" type="primary" plain @click="applyTagValue(row)">{{ tr('写入', 'Set') }}</el-button>
              </div>
            </template>
          </el-table-column>
          <el-table-column width="46" align="center">
            <template #default="{ row }">
              <el-button link type="danger" :icon="Delete" @click="deleteTag(row.name)" />
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 8px">
        <div class="section-title"><span>{{ tr('新增 / 更新符号对象', 'Add / Update Symbol') }}</span></div>
        <el-form inline label-width="72px">
          <el-form-item :label="tr('符号名', 'Name')"><el-input v-model="newTag.name" class="mono" style="width: 155px" /></el-form-item>
          <el-form-item :label="tr('区域', 'Area')">
            <el-select v-model="newTag.area" style="width: 112px">
              <el-option v-for="a in areaOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="newTag.area === 'DB'" label="DB#"><el-input-number v-model="newTag.dbNumber" :min="1" :max="65535" style="width: 86px" /></el-form-item>
          <el-form-item label="LID"><el-input-number v-model="newTag.lid" :min="0" :max="65535" style="width: 86px" /></el-form-item>
          <el-form-item :label="tr('类型', 'Type')">
            <el-select v-model="newTag.dataType" style="width: 116px">
              <el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('初值', 'Value')"><el-input v-model="newTag.value" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item><el-checkbox v-model="newTag.readOnly">{{ tr('只读', 'RO') }}</el-checkbox></el-form-item>
          <el-form-item><el-button type="primary" :icon="Plus" @click="upsertTag">{{ tr('保存符号', 'Save Symbol') }}</el-button></el-form-item>
        </el-form>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr(`活跃订阅对象 (${subscriptions.length})`, `Active Subscriptions (${subscriptions.length})`) }}</span></div>
        <el-table :data="subscriptions" border stripe size="small" max-height="150" :empty-text="tr('暂无客户端订阅', 'No active subscriptions')">
          <el-table-column prop="idHex" label="ObjID" width="112" class-name="mono" />
          <el-table-column prop="name" :label="tr('订阅名', 'Name')" min-width="150" class-name="mono" />
          <el-table-column prop="sessionId" :label="tr('会话', 'Session')" width="96" class-name="mono" />
          <el-table-column prop="updateRateMs" :label="tr('周期(ms)', 'Rate(ms)')" width="92" align="right" class-name="mono" />
          <el-table-column prop="itemCount" :label="tr('监控项', 'Items')" width="72" align="right" class-name="mono" />
          <el-table-column prop="sentCount" :label="tr('推送次数', 'Pushes')" width="84" align="right" class-name="mono" />
          <el-table-column prop="lastPushAt" :label="tr('最近推送', 'Last Push')" width="96" class-name="mono" />
        </el-table>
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
        :identity-label="tr('Session / TSAP', 'Session / TSAP')"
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
        :target-placeholder="tr('客户端 IP 或空=全部', 'Client IP or blank=all')"
        :show-sim="true"
        :sim-targets="simTargets"
        :show-auto-push="true"
        :sim-note="tr('支持符号名（如 DB1.Temp、DB1.Pressure、DB1.Counter、DB1.MotorRun）。开启“自动推送”将在仿真更新时主动推送 0x33 Notification。', 'Supports symbolic tag names (e.g. DB1.Temp, DB1.Pressure, DB1.Counter, DB1.MotorRun). Auto Push emits 0x33 Notifications immediately on updates.')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/s7-plus-server.json', 'Defaults to protocolSim/s7-plus-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听与 S7commPlus 参数', 'Listen & S7commPlus Parameters') }}</div>
        <el-form inline label-width="148px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('协议版本', 'Protocol Version')">
            <el-select v-model="config.protocolVersion" style="width: 235px">
              <el-option v-for="v in versionOptions" :key="v.value" :value="v.value" :label="v.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('本地 TSAP', 'Local TSAP')"><el-input v-model="config.localTsap" class="mono" style="width: 185px" /></el-form-item>
          <el-form-item :label="tr('严格校验 TSAP', 'Strict TSAP Check')"><el-switch v-model="config.strictTsap" /></el-form-item>
          <el-form-item :label="tr('空闲超时(s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="3600" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('定时推送周期(ms)', 'Auto Notify (ms)')"><el-input-number v-model="config.autoNotifyIntervalMs" :min="0" :max="60000" :step="200" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('允许写入变量', 'Allow Write')"><el-switch v-model="config.allowWrite" /></el-form-item>
          <el-form-item :label="tr('CPU 型号', 'CPU Model')"><el-input v-model="config.cpuModel" style="width: 175px" /></el-form-item>
          <el-form-item :label="tr('订货号 MLFB', 'Order Code')"><el-input v-model="config.orderCode" class="mono" style="width: 185px" /></el-form-item>
          <el-form-item :label="tr('固件版本', 'Firmware')"><el-input v-model="config.firmware" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('序列号', 'Serial Number')"><el-input v-model="config.serialNumber" class="mono" style="width: 185px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
