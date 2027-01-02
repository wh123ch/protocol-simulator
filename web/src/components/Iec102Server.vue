<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Promotion, Timer } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('counters')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const channels = ref([])
const history = ref([])
const soes = ref([])

const opOptions = computed(() => [
  { value: 'FC0', label: tr('FC=0 复位远方链路', 'FC=0 Reset Remote Link') },
  { value: 'FC3', label: tr('FC=3 发送/确认数据', 'FC=3 User Data Confirm') },
  { value: 'FC4', label: tr('FC=4 广播无回答', 'FC=4 Broadcast No Reply') },
  { value: 'FC9', label: tr('FC=9 召唤链路状态', 'FC=9 Request Link Status') },
  { value: 'FC10', label: tr('FC=10 召唤1级数据', 'FC=10 Request Class 1') },
  { value: 'FC11', label: tr('FC=11 召唤2级数据', 'FC=11 Request Class 2') },
  { value: 'T100', label: tr('ASDU 100 读产品规范', 'ASDU 100 Read Product') },
  { value: 'T101', label: tr('ASDU 101 读单点记录', 'ASDU 101 Read Single Pts') },
  { value: 'T102', label: tr('ASDU 102 按时间读单点', 'ASDU 102 Read SP Range') },
  { value: 'T103', label: tr('ASDU 103 读系统时间', 'ASDU 103 Read Time') },
  { value: 'T104', label: tr('ASDU 104 读最早记账', 'ASDU 104 Oldest Acc.') },
  { value: 'T120', label: tr('ASDU 120 按时间读记账', 'ASDU 120 Acc. Range') },
  { value: 'T121', label: tr('ASDU 121 按时间读复位记账', 'ASDU 121 Reset Acc. Range') },
  { value: 'T122', label: tr('ASDU 122 按时间读运行电量', 'ASDU 122 Op. Range') },
  { value: 'T123', label: tr('ASDU 123 按时间读复位运行', 'ASDU 123 Reset Op. Range') },
  { value: 'T128', label: tr('ASDU 128 时间同步(扩展)', 'ASDU 128 Time Sync') },
])

const errorCodeOptions = computed(() => [
  { value: '13', label: tr('COT=13 无所请求记录', 'COT=13 Record Not Available') },
  { value: '14', label: tr('COT=14 未知 ASDU 类型', 'COT=14 Unknown Type') },
  { value: '16', label: tr('COT=16 未知记录/公共地址', 'COT=16 Unknown RAD/CA') },
  { value: '17', label: tr('COT=17 无所请求信息体', 'COT=17 Object Not Available') },
  { value: '18', label: tr('COT=18 无所请求累计时段', 'COT=18 Period Not Available') },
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
  soePushCount: 0,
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
  stdYear: 0,
  stdMonth: 10,
  manufacturer: 1,
  productId: 10201,
  counterWidth: 4,
  useSingleCharAck: true,
  sendEndOfInit: true,
  governance: defaultGovernance(),
})

const simTargets = computed(() =>
  (channels.value || []).map((ch) => ({
    value: String(ch.ioa),
    label: `IOA ${ch.ioa} · ${ch.name}`,
  }))
)

const extraStats = computed(() => [
  { label: tr('链路状态', 'Link State'), value: stats.linkUp ? tr('已复位', 'Reset') : tr('未初始化', 'Idle'), tone: stats.linkUp ? 'ok' : '' },
  { label: tr('1级 / 2级队列', 'Class 1 / 2'), value: `${stats.class1Queue} / ${stats.class2Queue}` },
  { label: tr('广播帧', 'Broadcast'), value: stats.broadcastCount ?? 0 },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatchCnt ?? 0, tone: (stats.addrMismatchCnt ?? 0) > 0 ? 'warn' : '' },
  { label: tr('CS/帧错', 'CS/Frame Err'), value: stats.csErrCount ?? 0, tone: (stats.csErrCount ?? 0) > 0 ? 'err' : '' },
  { label: tr('SOE 推送', 'SOE Pushes'), value: stats.soePushCount ?? 0, tone: 'ok' },
])

const chDialogVisible = ref(false)
const editCh = reactive({ ioa: 9, name: '', nameEn: '', unit: 'kWh', value: 0, stepPerTick: 10, scale: 0.01, quality: 0 })

const soeDialogVisible = ref(false)
const soeForm = reactive({ spa: 1, name: '', on: true, qualifier: 0 })

function openAddChannel() {
  Object.assign(editCh, { ioa: (channels.value.length || 0) + 1, name: tr('新电量通道', 'New Channel'), nameEn: 'New Channel', unit: 'kWh', value: 1000, stepPerTick: 15, scale: 0.01, quality: 0 })
  chDialogVisible.value = true
}
function openEditChannel(row) {
  Object.assign(editCh, { ...row })
  chDialogVisible.value = true
}
async function commitChannel() {
  try {
    applyData(await invoke('upsert_channel', {
      ...editCh,
      ioa: Number(editCh.ioa) || 1,
      value: Math.max(0, Math.round(Number(editCh.value) || 0)),
      stepPerTick: Math.max(0, Math.round(Number(editCh.stepPerTick) || 0)),
      scale: Number(editCh.scale) || 0.01,
      quality: Number(editCh.quality) || 0,
    }), false)
    chDialogVisible.value = false
    ElMessage.success(tr('电量通道已保存', 'Counter channel saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteChannel(row) {
  try {
    applyData(await invoke('delete_channel', { ioa: row.ioa }), false)
    ElMessage.success(tr('通道已删除', 'Channel deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function freezePeriod() {
  try {
    applyData(await invoke('freeze_period'), false)
    ElMessage.success(tr('已冻结当前时刻电量至历史记录 (RAD=11 & RAD=1)', 'Snapshot frozen to history (RAD=11 & RAD=1)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function submitSOE() {
  try {
    applyData(await invoke('trigger_soe', {
      spa: Number(soeForm.spa) || 1,
      name: soeForm.name,
      on: Boolean(soeForm.on),
      qualifier: Number(soeForm.qualifier) || 0,
    }), false)
    soeDialogVisible.value = false
    ElMessage.success(tr('SOE 已入队 1 级数据 (ACD=1)', 'SOE queued in Class 1 (ACD=1)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function fmtEng(ch) {
  const v = Number(ch.value || 0) * Number(ch.scale || 1)
  return `${v.toFixed(2)} ${ch.unit || ''}`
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
    stdYear: Number(config.stdYear) || 0,
    stdMonth: Number(config.stdMonth) || 10,
    manufacturer: Number(config.manufacturer) || 1,
    productId: Number(config.productId) || 10201,
    counterWidth: Number(config.counterWidth) || 4,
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
  if (Array.isArray(p.channels)) channels.value = p.channels
  if (Array.isArray(p.history)) history.value = p.history
  if (Array.isArray(p.soes)) soes.value = p.soes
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
      channels: channels.value,
      history: history.value,
      soes: soes.value,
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
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 IEC102 配置文件', 'Select IEC 102 Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('iec102-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload(), channels: channels.value, history: history.value, soes: soes.value }), false); ElMessage.success(tr('已另存为', 'Saved as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('iec102:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 6px">
    <div class="muted" style="font-size: 11px; padding: 0 4px">
      {{ tr('IEC 60870-5-102（DL/T 719-2000）电能量采集终端：标准串口 FT 1.2（9600 8E1，2B 链路地址）+ 工程扩展 FT 1.2 over TCP（默认端口 2404，非 IEC 104 APCI）。', 'IEC 60870-5-102 (DL/T 719-2000) Energy RTU: Serial FT 1.2 (9600 8E1, 2B link addr) + FT 1.2 over TCP (port 2404, NOT IEC 104 APCI).') }}
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('电能量通道', 'Counters')" name="counters">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`累计量通道 (${channels.length} 路，2B 链路/公共地址，支持 4/3/2B 计数器)`, `Integrated Total Channels (${channels.length}, 2B addr, 4/3/2B counters)`) }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Timer" @click="freezePeriod">{{ tr('冻结当前15分钟记录', 'Freeze Interval') }}</el-button>
              <el-button size="small" type="primary" :icon="Plus" @click="openAddChannel">{{ tr('新增通道', 'Add Channel') }}</el-button>
              <el-button size="small" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存配置', 'Save') }}</el-button>
            </div>
          </div>
          <el-table :data="channels" border stripe size="small" max-height="390">
            <el-table-column prop="ioa" label="IOA" width="60" align="center" class-name="mono" />
            <el-table-column prop="name" :label="tr('通道名称', 'Name')" min-width="150" show-overflow-tooltip />
            <el-table-column prop="value" :label="tr('原始计数值', 'Raw Counter')" width="120" align="right" class-name="mono" />
            <el-table-column :label="tr('工程值', 'Engineering')" width="130" align="right" class-name="mono">
              <template #default="{ row }">{{ fmtEng(row) }}</template>
            </el-table-column>
            <el-table-column prop="stepPerTick" :label="tr('每时段增量', 'Step/15m')" width="96" align="right" class-name="mono" />
            <el-table-column :label="tr('质量字节', 'Quality')" width="84" align="center" class-name="mono">
              <template #default="{ row }">0x{{ Number(row.quality || 0).toString(16).toUpperCase().padStart(2, '0') }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="110" align="center">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="openEditChannel(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" size="small" @click="deleteChannel(row)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('历史曲线记录', 'History')" name="history">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`15 分钟历史累计量记录 (${history.length} 条；RAD=11 运行电量 / RAD=1 记账计费)`, `15-min Historical Records (${history.length}; RAD=11 Operational / RAD=1 Billing)`) }}</span>
            <el-button size="small" :icon="Timer" @click="freezePeriod">{{ tr('新增当前快照', 'Freeze Now') }}</el-button>
          </div>
          <el-table :data="history" border stripe size="small" max-height="390" :empty-text="tr('暂无历史记录', 'No historical records')">
            <el-table-column prop="rad" label="RAD" width="66" align="center" class-name="mono" />
            <el-table-column prop="family" :label="tr('类别', 'Family')" width="108" class-name="mono" />
            <el-table-column prop="timestamp" :label="tr('时段结束时间 (CP40)', 'Period End (CP40)')" width="210" class-name="mono" />
            <el-table-column :label="tr('通道读数摘要', 'Readings Summary')" min-width="240" class-name="mono">
              <template #default="{ row }">
                {{ (row.points || []).map((pt) => `#${pt.ioa}=${pt.value}`).join('  ') }}
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('单点 SOE 队列', 'SOE Events')" name="soe">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`带时标单点事件 (${soes.length} 条；新触发 SOE 置 ACD=1 等待 FC=10)`, `Single-Point SOE Archive (${soes.length}; new events set ACD=1)`) }}</span>
            <el-button size="small" type="warning" :icon="Promotion" @click="soeDialogVisible = true">{{ tr('触发 SOE 事件', 'Trigger SOE') }}</el-button>
          </div>
          <el-table :data="soes" border stripe size="small" max-height="390" :empty-text="tr('暂无单点事件', 'No SOE records')">
            <el-table-column prop="spa" label="SPA" width="66" align="center" class-name="mono" />
            <el-table-column prop="name" :label="tr('事件说明', 'Description')" min-width="180" />
            <el-table-column :label="tr('状态 SPI', 'State')" width="96" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.on ? 'warning' : 'info'">{{ row.on ? tr('1 (合/ON)', '1 (ON)') : tr('0 (分/OFF)', '0 (OFF)') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="qualifier" label="SPQ" width="64" align="center" class-name="mono" />
            <el-table-column prop="timestamp" :label="tr('发生时间 (CP56Time2b)', 'Timestamp (CP56Time2b)')" min-width="200" class-name="mono" />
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
          :sim-note="tr('目标选择通道 IOA（如 1、2），按规则更新实时累计量计数值。', 'Select channel IOA (e.g. 1, 2) to step live counter values.')"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认 protocolSim/iec102-server.json', 'Default: protocolSim/iec102-server.json') }}</span>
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

          <el-form inline label-width="136px">
            <el-form-item :label="tr('链路地址 A (2B)', 'Link Addr A (2B)')"><el-input-number v-model="config.linkAddr" :min="0" :max="65534" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('公共地址 CA (2B)', 'Common Addr (2B)')"><el-input-number v-model="config.commonAddress" :min="1" :max="65534" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('计数器字节宽度', 'Counter Width')">
              <el-select v-model="config.counterWidth" style="width: 132px">
                <el-option :value="4" :label="tr('4 字节 (默认)', '4 Bytes (Def)')" />
                <el-option :value="3" :label="tr('3 字节', '3 Bytes')" />
                <el-option :value="2" :label="tr('2 字节', '2 Bytes')" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('制造厂代码 (1B)', 'Manufacturer')"><el-input-number v-model="config.manufacturer" :min="0" :max="255" style="width: 96px" /></el-form-item>
            <el-form-item :label="tr('产品代码 (4B)', 'Product ID')"><el-input-number v-model="config.productId" :min="0" :max="4294967295" :controls="false" style="width: 120px" /></el-form-item>
            <el-form-item :label="tr('标准年份(+2000)', 'Std Year (+2000)')"><el-input-number v-model="config.stdYear" :min="0" :max="15" style="width: 90px" /></el-form-item>
            <el-form-item :label="tr('标准月份', 'Std Month')"><el-input-number v-model="config.stdMonth" :min="1" :max="12" style="width: 90px" /></el-form-item>
            <el-form-item :label="tr('单字符确认 0xE5', 'Single-char 0xE5')"><el-switch v-model="config.useSingleCharAck" /></el-form-item>
            <el-form-item :label="tr('复位发 M_EI_NA_2', 'Send M_EI_NA_2')"><el-switch v-model="config.sendEndOfInit" /></el-form-item>
          </el-form>
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>

  <el-dialog v-model="chDialogVisible" :title="tr('编辑电能量通道', 'Edit Counter Channel')" width="450px" destroy-on-close>
    <el-form :model="editCh" label-width="110px" size="small">
      <el-form-item label="IOA"><el-input-number v-model="editCh.ioa" :min="1" :max="255" style="width: 120px" /></el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="editCh.name" /></el-form-item>
      <el-form-item :label="tr('英文名', 'English Name')"><el-input v-model="editCh.nameEn" /></el-form-item>
      <el-form-item :label="tr('原始计数值', 'Raw Counter')"><el-input-number v-model="editCh.value" :min="0" :controls="false" style="width: 150px" /></el-form-item>
      <el-form-item :label="tr('单位 / 倍率', 'Unit / Scale')">
        <el-input v-model="editCh.unit" style="width: 90px; margin-right: 8px" />
        <el-input-number v-model="editCh.scale" :min="0.0001" :step="0.01" :precision="4" style="width: 120px" />
      </el-form-item>
      <el-form-item :label="tr('质量字节', 'Quality (0..255)')"><el-input-number v-model="editCh.quality" :min="0" :max="255" style="width: 120px" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="chDialogVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitChannel">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="soeDialogVisible" :title="tr('手动触发单点 SOE (置 ACD=1)', 'Trigger Single-Point SOE (Sets ACD=1)')" width="430px" destroy-on-close>
    <el-form :model="soeForm" label-width="105px" size="small">
      <el-form-item label="SPA"><el-input-number v-model="soeForm.spa" :min="1" :max="255" style="width: 120px" /></el-form-item>
      <el-form-item :label="tr('事件名称', 'Event Name')"><el-input v-model="soeForm.name" :placeholder="tr('如：表计箱门开启告警', 'e.g. Meter cabinet door open')" /></el-form-item>
      <el-form-item :label="tr('状态 SPI', 'State SPI')">
        <el-radio-group v-model="soeForm.on">
          <el-radio :value="true">{{ tr('1 (合/动作)', '1 (ON)') }}</el-radio>
          <el-radio :value="false">{{ tr('0 (分/复归)', '0 (OFF)') }}</el-radio>
        </el-radio-group>
      </el-form-item>
      <el-form-item label="SPQ (0..127)"><el-input-number v-model="soeForm.qualifier" :min="0" :max="127" style="width: 120px" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="soeDialogVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="warning" @click="submitSOE">{{ tr('立即触发', 'Trigger Now') }}</el-button>
    </template>
  </el-dialog>
</template>
