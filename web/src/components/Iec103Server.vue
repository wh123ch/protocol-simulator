<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('signals')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const signals = ref([])
const measGroups = ref([])
const generics = ref([])
const disturbances = ref([])

const opOptions = computed(() => [
  { value: 'FC0', label: tr('FC=0 复位通信单元', 'FC=0 Reset CU') },
  { value: 'FC3', label: tr('FC=3 发送/确认数据', 'FC=3 User Data Confirm') },
  { value: 'FC4', label: tr('FC=4 广播无回答', 'FC=4 Broadcast No Reply') },
  { value: 'FC7', label: tr('FC=7 复位 FCB', 'FC=7 Reset FCB') },
  { value: 'FC9', label: tr('FC=9 召唤链路状态', 'FC=9 Request Link Status') },
  { value: 'FC10', label: tr('FC=10 召唤1级数据', 'FC=10 Request Class 1') },
  { value: 'FC11', label: tr('FC=11 召唤2级数据', 'FC=11 Request Class 2') },
  { value: 'T6', label: tr('ASDU 6 时间同步', 'ASDU 6 Time Sync') },
  { value: 'T7', label: tr('ASDU 7 总查询', 'ASDU 7 General Interrogation') },
  { value: 'T10', label: tr('ASDU 10 通用分类写', 'ASDU 10 Generic Write') },
  { value: 'T20', label: tr('ASDU 20 一般命令', 'ASDU 20 General Command') },
  { value: 'T21', label: tr('ASDU 21 通用分类读', 'ASDU 21 Generic Read') },
  { value: 'T24', label: tr('ASDU 24 扰动命令', 'ASDU 24 Disturbance Order') },
  { value: 'T25', label: tr('ASDU 25 扰动认可', 'ASDU 25 Disturbance Ack') },
])

const errorCodeOptions = computed(() => [
  { value: '21', label: tr('COT=21 一般命令否定确认', 'COT=21 Command NACK') },
  { value: '41', label: tr('COT=41 通用写否定确认', 'COT=41 Generic Write NACK') },
  { value: '43', label: tr('COT=43 通用读无效响应', 'COT=43 Generic Read Invalid') },
])

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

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
  broadcastCount: 0,
  addrMismatchCnt: 0,
  csErrCount: 0,
  spontCount: 0,
  class1Queue: 0,
  class2Queue: 0,
  linkUp: false,
  lastClockSync: '',
})

const config = reactive({
  transport: 'tcp',
  host: '0.0.0.0',
  port: 2404,
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  linkAddr: 1,
  commonAddress: 1,
  mainFun: 128,
  vendor: 'PROTOSIM',
  software: 'V103',
  col: 3,
  useSingleCharAck: true,
  sendDistListOnGi: true,
  governance: defaultGovernance(),
})

const simTargets = computed(() => {
  const out = []
  for (const mg of measGroups.value || []) {
    ;(mg.labels || []).forEach((lbl, idx) => {
      out.push({ value: lbl, label: `ASDU${mg.typeId} ${lbl} (#${idx})` })
    })
  }
  return out
})

const extraStats = computed(() => [
  { label: tr('链路状态', 'Link State'), value: stats.linkUp ? tr('已复位', 'Reset') : tr('未初始化', 'Idle'), tone: stats.linkUp ? 'ok' : '' },
  { label: tr('1级 / 2级队列', 'Class 1 / 2'), value: `${stats.class1Queue} / ${stats.class2Queue}` },
  { label: tr('广播帧', 'Broadcast'), value: stats.broadcastCount ?? 0 },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatchCnt ?? 0, tone: (stats.addrMismatchCnt ?? 0) > 0 ? 'warn' : '' },
  { label: tr('CS/帧错', 'CS/Frame Err'), value: stats.csErrCount ?? 0, tone: (stats.csErrCount ?? 0) > 0 ? 'err' : '' },
  { label: tr('SOE 突发', 'SOE Events'), value: stats.spontCount ?? 0, tone: 'ok' },
])

const sigDialogVisible = ref(false)
const editSig = reactive({ fun: 128, inf: 16, name: '', nameEn: '', typeId: 1, dpi: 2, inGi: true, writable: false, ret: 0, fan: 0 })

const genDialogVisible = ref(false)
const editGen = reactive({ group: 1, entry: 5, name: '', dataType: 'float32', value: '1.000', unit: '', writable: true, min: 0, max: 100 })

const soeDialogVisible = ref(false)
const soeForm = reactive({ fun: 128, inf: 68, dpi: 2, ret: 45, fan: 1, useRelTime: true })

function openAddSignal() {
  Object.assign(editSig, { fun: config.mainFun || 128, inf: 27, name: tr('新保护信号', 'New Signal'), nameEn: 'New Signal', typeId: 1, dpi: 1, inGi: true, writable: false, ret: 0, fan: 0 })
  sigDialogVisible.value = true
}
function openEditSignal(row) {
  Object.assign(editSig, { ...row })
  sigDialogVisible.value = true
}
async function commitSignal() {
  try {
    applyData(await invoke('upsert_signal', { ...editSig }), false)
    sigDialogVisible.value = false
    ElMessage.success(tr('信号已保存', 'Signal saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteSignal(row) {
  try {
    applyData(await invoke('delete_signal', { fun: row.fun, inf: row.inf }), false)
    ElMessage.success(tr('信号已删除', 'Signal deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function quickTriggerSOE(row) {
  const nextDpi = row.dpi === 2 ? 1 : 2
  try {
    applyData(await invoke('trigger_event', {
      fun: row.fun,
      inf: row.inf,
      dpi: nextDpi,
      ret: Number(row.ret) || 0,
      fan: Number(row.fan) || 1,
      useRelTime: row.typeId === 2,
    }), false)
    ElMessage.success(tr(`已触发 SOE (ACD=1): FUN=${row.fun} INF=${row.inf} DPI=${nextDpi}`, `Triggered SOE (ACD=1): FUN=${row.fun} INF=${row.inf} DPI=${nextDpi}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function submitCustomSOE() {
  try {
    applyData(await invoke('trigger_event', { ...soeForm }), false)
    soeDialogVisible.value = false
    ElMessage.success(tr('保护动作 SOE 已入队 1 级数据 (ACD=1)', 'Protection SOE queued in Class 1 (ACD=1)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveMeasGroup(mg) {
  try {
    applyData(await invoke('update_meas_group', {
      ...mg,
      values: (mg.values || []).map((v) => Number(v) || 0),
    }), false)
    ElMessage.success(tr(`遥测组 ASDU ${mg.typeId} 已更新`, `Measurand group ASDU ${mg.typeId} updated`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function openAddGeneric() {
  Object.assign(editGen, { group: 1, entry: 5, name: tr('新定值', 'New Setting'), dataType: 'float32', value: '5.000', unit: 'Ω', writable: true, min: 0, max: 100 })
  genDialogVisible.value = true
}
function openEditGeneric(row) {
  Object.assign(editGen, { ...row })
  genDialogVisible.value = true
}
async function commitGeneric() {
  try {
    applyData(await invoke('upsert_generic', { ...editGen }), false)
    genDialogVisible.value = false
    ElMessage.success(tr('通用分类条目已更新', 'Generic entry updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteGeneric(row) {
  try {
    applyData(await invoke('delete_generic', { group: row.group, entry: row.entry }), false)
    ElMessage.success(tr('通用分类条目已删除', 'Generic entry deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 2404,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    linkAddr: Number(config.linkAddr) || 1,
    commonAddress: Number(config.commonAddress) || 1,
    mainFun: Number(config.mainFun) || 128,
    col: Number(config.col) || 3,
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.signals)) signals.value = p.signals
  if (Array.isArray(p.measGroups)) measGroups.value = p.measGroups
  if (Array.isArray(p.generics)) generics.value = p.generics
  if (Array.isArray(p.disturbances)) disturbances.value = p.disturbances
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', {
      path: configPath.value.trim(),
      config: buildConfigPayload(),
      signals: signals.value,
      measGroups: measGroups.value,
      generics: generics.value,
    }), false)
    ElMessage.success(tr('配置已保存并生效', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理/故障注入/仿真规则已生效', 'Governance/fault/sim rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats cleared')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 IEC103 配置文件', 'Select IEC 103 Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('iec103-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload(), signals: signals.value, measGroups: measGroups.value, generics: generics.value }), false); ElMessage.success(tr('已另存为', 'Saved as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('iec103:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 6px">
    <div class="muted" style="font-size: 11px; padding: 0 4px">
      {{ tr('IEC 60870-5-103（DL/T 667-1999）：原标准仅定义串口 FT 1.2（9600 8E1）；本模拟器同时提供 FT 1.2 over TCP（默认端口 2404）工程扩展，非 IEC 104 APCI 协议。', 'IEC 60870-5-103 (DL/T 667-1999): The original standard defines serial FT 1.2 (9600 8E1) only. TCP mode uses FT 1.2 over TCP (default port 2404), NOT IEC 104 APCI.') }}
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('保护信号与 SOE', 'Signals & SOE')" name="signals">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`微机保护信号表 (${signals.length} 点，FUN=${config.mainFun}，触发 SOE 后置 ACD=1 等待召1级)`, `Protection Signals (${signals.length}, FUN=${config.mainFun}; SOE sets ACD=1)`) }}</span>
            <div class="toolbar-group">
              <el-button size="small" type="warning" :icon="Promotion" :disabled="!running" @click="soeDialogVisible = true">{{ tr('触发故障 SOE', 'Trigger Fault SOE') }}</el-button>
              <el-button size="small" type="primary" :icon="Plus" @click="openAddSignal">{{ tr('新增信号', 'Add Signal') }}</el-button>
              <el-button size="small" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存配置', 'Save') }}</el-button>
            </div>
          </div>
          <el-table :data="signals" border stripe size="small" max-height="390">
            <el-table-column prop="fun" label="FUN" width="60" align="center" class-name="mono" />
            <el-table-column prop="inf" label="INF" width="60" align="center" class-name="mono" />
            <el-table-column :label="tr('类型', 'Type')" width="80" align="center" class-name="mono">
              <template #default="{ row }">ASDU {{ row.typeId }}</template>
            </el-table-column>
            <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="180" show-overflow-tooltip />
            <el-table-column :label="tr('当前状态', 'State')" width="108" align="center" class-name="mono">
              <template #default="{ row }">
                <el-tag size="small" :type="row.dpi === 2 ? 'success' : 'info'">{{ row.dpi === 2 ? tr('2 (合/ON)', '2 (ON)') : tr('1 (分/OFF)', '1 (OFF)') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('总召', 'GI')" width="56" align="center"><template #default="{ row }">{{ row.inGi ? tr('是', 'Y') : tr('否', 'N') }}</template></el-table-column>
            <el-table-column :label="tr('可控', 'Cmd')" width="56" align="center"><template #default="{ row }">{{ row.writable ? tr('是', 'Y') : tr('否', 'N') }}</template></el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="175" align="center">
              <template #default="{ row }">
                <el-button link type="warning" size="small" :disabled="!running" @click="quickTriggerSOE(row)">{{ tr('变位SOE', 'Toggle SOE') }}</el-button>
                <el-button link type="primary" size="small" @click="openEditSignal(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" size="small" @click="deleteSignal(row)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('遥测组 (ASDU 3/9)', 'Measurands (ASDU 3/9)')" name="meas">
        <div v-for="mg in measGroups" :key="`${mg.typeId}-${mg.fun}-${mg.inf}`" class="section-card">
          <div class="section-title">
            <span>{{ mg.name }} (FUN={{ mg.fun }}, INF={{ mg.inf }})</span>
            <el-button size="small" type="primary" @click="saveMeasGroup(mg)">{{ tr('应用遥测值', 'Apply') }}</el-button>
          </div>
          <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 8px">
            <div v-for="(lbl, idx) in mg.labels" :key="idx" style="display: flex; align-items: center; gap: 6px">
              <span class="mono muted" style="width: 44px; font-size: 12px">{{ lbl }}</span>
              <el-input-number v-model="mg.values[idx]" :min="-1" :max="1" :step="0.01" :precision="3" size="small" style="flex: 1" />
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('通用分类 (FUN=254)', 'Generic (FUN=254)')" name="generic">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('通用分类组标题与定值参数 (ASDU 10/11/21)', 'Generic Headings & Settings (ASDU 10/11/21)') }}</span>
            <el-button size="small" type="primary" :icon="Plus" @click="openAddGeneric">{{ tr('新增条目', 'Add Entry') }}</el-button>
          </div>
          <el-table :data="generics" border stripe size="small" max-height="390">
            <el-table-column :label="'GIN'" width="78" align="center" class-name="mono">
              <template #default="{ row }">{{ String(row.group).padStart(2, '0') }}{{ String(row.entry).padStart(2, '0') }}H</template>
            </el-table-column>
            <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="150" />
            <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="84" class-name="mono" />
            <el-table-column prop="value" :label="tr('值', 'Value')" min-width="140" class-name="mono" />
            <el-table-column prop="unit" :label="tr('单位', 'Unit')" width="60" align="center" />
            <el-table-column :label="tr('可写', 'RW')" width="58" align="center"><template #default="{ row }">{{ row.writable ? tr('是', 'Y') : tr('只读', 'RO') }}</template></el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="110" align="center">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="openEditGeneric(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" size="small" @click="deleteGeneric(row)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('扰动录波 (ASDU 23..31)', 'Disturbances (ASDU 23..31)')" name="dist">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('已记录故障扰动表 (主站通过 ASDU 24/25 流程下载)', 'Recorded Disturbances (Downloaded via ASDU 24/25)') }}</span>
          </div>
          <el-table :data="disturbances" border stripe size="small" :empty-text="tr('暂无扰动记录', 'No disturbance records')">
            <el-table-column prop="fan" label="FAN" width="70" align="center" class-name="mono" />
            <el-table-column prop="nof" label="NOF" width="70" align="center" class-name="mono" />
            <el-table-column prop="sofText" label="SOF" width="120" class-name="mono" />
            <el-table-column prop="channels" :label="tr('通道数', 'Channels')" width="84" align="center" />
            <el-table-column prop="samples" :label="tr('采样点数', 'Samples')" width="84" align="center" />
            <el-table-column prop="intervalUs" :label="tr('间隔(µs)', 'Interval(µs)')" width="96" align="center" class-name="mono" />
            <el-table-column prop="tags" :label="tr('标志数', 'Tags')" width="72" align="center" />
            <el-table-column prop="startTime" :label="tr('故障时刻', 'Start Time')" min-width="190" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
        <ServerConnStatsPane
          mode="dual"
          :transport="config.transport"
          :running="running"
          :listen-addr="listenAddr"
          :stats="stats"
          :conns="conns"
          :extra-stats="extraStats"
          :governance="config.governance"
          @reset-stats="resetStats"
          @disconnect-conn="disconnectConn"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
        <ServerFaultSimPane
          mode="dual"
          :transport="config.transport"
          :governance="config.governance"
          :op-options="opOptions"
          :error-code-options="errorCodeOptions"
          :sim-targets="simTargets"
          :show-sim="true"
          :target-placeholder="tr('链路地址或空=全部', 'Link addr or blank=all')"
          :sim-note="tr('目标填遥测标签（如 I、V、IL1、f），周期更新 13-bit MEA 标幺值 (-1.0..1.0)。', 'Target is a measurand label (e.g. I, V, IL1, f), stepping normalized 13-bit MEA values (-1.0..1.0).')"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认 protocolSim/iec103-server.json', 'Default: protocolSim/iec103-server.json') }}</span>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
            <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
            <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="resetCfg">{{ tr('恢复默认', 'Restore Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('传输通道（FT 1.2 over TCP 默认 2404 / 标准串口 9600 8E1）', 'Transport (FT 1.2 over TCP port 2404 / Serial 9600 8E1)') }}</div>
          <el-form inline label-width="105px" style="margin-bottom: 6px">
            <el-form-item :label="tr('监听地址', 'Listen Addr')">
              <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" style="width: 145px" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('传输层', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 118px">
                <el-option value="tcp" label="TCP" />
                <el-option value="serial" :label="tr('串口 Serial', 'Serial')" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="config.transport === 'tcp'" :label="tr('端口', 'Port')">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 112px" />
            </el-form-item>
          </el-form>
          <SerialConfigBar v-if="config.transport === 'serial'" :model-value="config" :disabled="running" show-timeout style="margin-bottom: 10px" />

          <el-form inline label-width="132px">
            <el-form-item :label="tr('链路地址 A', 'Link Addr A')"><el-input-number v-model="config.linkAddr" :min="0" :max="254" style="width: 96px" /></el-form-item>
            <el-form-item :label="tr('公共地址 CA', 'Common Addr CA')"><el-input-number v-model="config.commonAddress" :min="1" :max="254" style="width: 96px" /></el-form-item>
            <el-form-item :label="tr('主功能类型 FUN', 'Main FUN')">
              <el-select v-model="config.mainFun" style="width: 165px">
                <el-option :value="128" :label="tr('128 距离保护 t(z)', '128 Distance t(z)')" />
                <el-option :value="160" :label="tr('160 过流保护 I>>', '160 Overcurrent I>>')" />
                <el-option :value="176" :label="tr('176 变压器差动', '176 Transformer Diff')" />
                <el-option :value="192" :label="tr('192 线路差动', '192 Line Diff')" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('兼容级别 COL', 'Compat Level COL')">
              <el-select v-model="config.col" style="width: 165px">
                <el-option :value="3" :label="tr('3 (含通用分类)', '3 (With Generic)')" />
                <el-option :value="2" :label="tr('2 (无通用分类)', '2 (No Generic)')" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('制造厂名 (8B)', 'Vendor (8B)')"><el-input v-model="config.vendor" maxlength="8" class="mono" style="width: 120px" /></el-form-item>
            <el-form-item :label="tr('软件标识 (4B)', 'Software (4B)')"><el-input v-model="config.software" maxlength="4" class="mono" style="width: 90px" /></el-form-item>
            <el-form-item :label="tr('单字符确认 0xE5', 'Single-char 0xE5')"><el-switch v-model="config.useSingleCharAck" /></el-form-item>
            <el-form-item :label="tr('总召后报扰动表', 'Send ASDU23 on GI')"><el-switch v-model="config.sendDistListOnGi" /></el-form-item>
          </el-form>
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>

  <el-dialog v-model="sigDialogVisible" :title="tr('编辑保护信号', 'Edit Protection Signal')" width="460px" destroy-on-close>
    <el-form :model="editSig" label-width="110px" size="small">
      <el-form-item label="FUN / INF">
        <el-input-number v-model="editSig.fun" :min="1" :max="255" style="width: 100px; margin-right: 8px" />
        <el-input-number v-model="editSig.inf" :min="0" :max="255" style="width: 100px" />
      </el-form-item>
      <el-form-item :label="tr('ASDU 类型', 'ASDU Type')">
        <el-select v-model="editSig.typeId" style="width: 100%">
          <el-option :value="1" :label="tr('ASDU 1 带时标报文 (CP32)', 'ASDU 1 Time-tagged (CP32)')" />
          <el-option :value="2" :label="tr('ASDU 2 带相对时间 (RET+FAN)', 'ASDU 2 Rel-time (RET+FAN)')" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="editSig.name" /></el-form-item>
      <el-form-item :label="tr('状态 DPI', 'State DPI')">
        <el-radio-group v-model="editSig.dpi">
          <el-radio :value="1">{{ tr('1 (分/OFF)', '1 (OFF)') }}</el-radio>
          <el-radio :value="2">{{ tr('2 (合/ON)', '2 (ON)') }}</el-radio>
        </el-radio-group>
      </el-form-item>
      <el-form-item :label="tr('选项', 'Flags')">
        <el-checkbox v-model="editSig.inGi">{{ tr('参与总查询', 'Include in GI') }}</el-checkbox>
        <el-checkbox v-model="editSig.writable">{{ tr('接受 ASDU 20 命令', 'Accept ASDU 20') }}</el-checkbox>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="sigDialogVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitSignal">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="soeDialogVisible" :title="tr('手动触发保护动作 SOE (置 ACD=1)', 'Trigger Protection SOE (Sets ACD=1)')" width="440px" destroy-on-close>
    <el-form :model="soeForm" label-width="115px" size="small">
      <el-form-item label="FUN / INF">
        <el-input-number v-model="soeForm.fun" :min="1" :max="255" style="width: 100px; margin-right: 8px" />
        <el-input-number v-model="soeForm.inf" :min="0" :max="255" style="width: 100px" />
      </el-form-item>
      <el-form-item :label="tr('状态 DPI', 'State DPI')">
        <el-radio-group v-model="soeForm.dpi">
          <el-radio :value="2">{{ tr('2 (动作/ON)', '2 (Trip/ON)') }}</el-radio>
          <el-radio :value="1">{{ tr('1 (复归/OFF)', '1 (Reset/OFF)') }}</el-radio>
        </el-radio-group>
      </el-form-item>
      <el-form-item :label="tr('报文类型', 'ASDU Type')">
        <el-switch v-model="soeForm.useRelTime" active-text="ASDU 2" inactive-text="ASDU 1" />
      </el-form-item>
      <el-form-item v-if="soeForm.useRelTime" :label="tr('相对时间 / FAN', 'RET(ms) / FAN')">
        <el-input-number v-model="soeForm.ret" :min="0" :max="65535" style="width: 100px; margin-right: 8px" />
        <el-input-number v-model="soeForm.fan" :min="0" :max="65535" style="width: 100px" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="soeDialogVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="warning" @click="submitCustomSOE">{{ tr('立即触发', 'Trigger Now') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="genDialogVisible" :title="tr('编辑通用分类条目', 'Edit Generic Entry')" width="460px" destroy-on-close>
    <el-form :model="editGen" label-width="105px" size="small">
      <el-form-item :label="'Group / Entry'">
        <el-input-number v-model="editGen.group" :min="0" :max="255" style="width: 96px; margin-right: 8px" />
        <el-input-number v-model="editGen.entry" :min="0" :max="255" style="width: 96px" />
      </el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="editGen.name" /></el-form-item>
      <el-form-item :label="tr('数据类型', 'Data Type')">
        <el-select v-model="editGen.dataType" style="width: 100%">
          <el-option value="float32" label="float32 (R32.23)" />
          <el-option value="uint16" label="uint16 (UI16)" />
          <el-option value="uint8" label="uint8 (UI8)" />
          <el-option value="int32" label="int32 (I32)" />
          <el-option value="ascii" label="ascii (OS8ASCII)" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('值 / 单位', 'Value / Unit')">
        <el-input v-model="editGen.value" class="mono" style="width: 165px; margin-right: 8px" />
        <el-input v-model="editGen.unit" style="width: 85px" />
      </el-form-item>
      <el-form-item :label="tr('权限', 'Access')"><el-checkbox v-model="editGen.writable">{{ tr('允许主站写入', 'Writable') }}</el-checkbox></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="genDialogVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitGeneric">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
