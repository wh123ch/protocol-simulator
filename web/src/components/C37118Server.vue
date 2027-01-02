<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('pmus')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const liveData = ref([])
const cfgView = ref(null)

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP (4712)' },
  { value: 'udp', label: 'UDP (4713)' },
  { value: 'both', label: tr('TCP + UDP 双模', 'TCP + UDP (Both)') },
])

const dataFormatOptions = computed(() => [
  { value: 'float32_polar', label: tr('Float32 极坐标 (Mag, Angle)', 'Float32 Polar (Mag, Angle)') },
  { value: 'float32_rect', label: tr('Float32 直角坐标 (Real, Imag)', 'Float32 Rect (Real, Imag)') },
  { value: 'int16_polar', label: tr('Int16 极坐标 (定点缩放)', 'Int16 Polar (Scaled)') },
  { value: 'int16_rect', label: tr('Int16 直角坐标 (定点缩放)', 'Int16 Rect (Scaled)') },
])

const opOptions = computed(() => [
  { value: 'CMD-OFF', label: tr('CMD 1 关闭数据流', 'CMD 1 Data OFF') },
  { value: 'CMD-ON', label: tr('CMD 2 开启数据流', 'CMD 2 Data ON') },
  { value: 'CMD-HDR', label: tr('CMD 3 请求 HDR', 'CMD 3 Send HDR') },
  { value: 'CMD-CFG1', label: tr('CMD 4 请求 CFG-1', 'CMD 4 Send CFG-1') },
  { value: 'CMD-CFG2', label: tr('CMD 5 请求 CFG-2', 'CMD 5 Send CFG-2') },
  { value: 'CMD-CFG3', label: tr('CMD 6 请求 CFG-3', 'CMD 6 Send CFG-3') },
  { value: 'DATA', label: tr('DATA 数据帧推送', 'DATA Frame Push') },
])

const errorCodeOptions = computed(() => [
  { value: '0x4000', label: tr('0x4000 PMU 错误 (无详情)', '0x4000 PMU Error (No Info)') },
  { value: '0x8000', label: tr('0x8000 测试模式 / 缺失数据', '0x8000 Test Mode / Absent') },
  { value: '0xC000', label: tr('0xC000 PMU 错误 (数据无效)', '0xC000 PMU Error (Invalid)') },
  { value: '0x2000', label: tr('0x2000 时钟失锁 (Not Synced)', '0x2000 Sync Lost') },
  { value: '0x0400', label: tr('0x0400 配置即将变更', '0x0400 Cfg Change Pending') },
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
  dataFrames: 0,
  cmdFrames: 0,
  badCrcCount: 0,
  streamingCnt: 0,
})

const config = reactive({
  transport: 'tcp',
  host: '0.0.0.0',
  port: 4712,
  udpPort: 4713,
  idCode: 1,
  headerText: 'ProtoSim IEEE C37.118.2-2011 PMU/PDC Simulator',
  timeBase: 1000000,
  dataRate: 10,
  dataFormat: 'float32_polar',
  autoStreamOnConnect: false,
  logDataEveryN: 10,
  pmus: [],
  governance: defaultGovernance(),
})

const effectivePaneTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

const extraStats = computed(() => [
  { label: tr('推流订阅数', 'Streaming'), value: stats.streamingCnt ?? 0, tone: (stats.streamingCnt ?? 0) > 0 ? 'ok' : '' },
  { label: tr('已发 Data 帧', 'Data Sent'), value: stats.dataFrames ?? 0, tone: 'ok' },
  { label: tr('收到 CMD 帧', 'CMD Recv'), value: stats.cmdFrames ?? 0 },
  { label: tr('坏 CRC/长度错', 'Bad CRC'), value: stats.badCrcCount ?? 0, tone: (stats.badCrcCount ?? 0) > 0 ? 'err' : '' },
])

const simTargets = computed(() => {
  const out = []
  for (const p of config.pmus || []) {
    out.push({ value: `${p.idCode}:FREQ`, label: `${p.stationName} FREQ (Hz)` })
    for (const ph of p.phasors || []) {
      out.push({ value: `${p.idCode}:${ph.name}`, label: `${p.stationName} ${ph.name} (${ph.isCurrent ? 'A' : 'V'})` })
    }
    for (const an of p.analogs || []) {
      out.push({ value: `${p.idCode}:${an.name}`, label: `${p.stationName} ${an.name}` })
    }
  }
  return out
})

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
    port: Number(config.port) || 4712,
    udpPort: Number(config.udpPort) || 4713,
    idCode: Number(config.idCode) || 1,
    timeBase: Number(config.timeBase) || 1000000,
    dataRate: Number(config.dataRate) || 10,
    logDataEveryN: Number(config.logDataEveryN) || 1,
    pmus: (config.pmus || []).map((p) => ({
      ...p,
      idCode: Number(p.idCode) || 1,
      fNomHz: Number(p.fNomHz) || 50,
      cfgCount: Number(p.cfgCount) || 1,
      freqDriftHz: Number(p.freqDriftHz) || 0,
      phasors: (p.phasors || []).map((ph) => ({
        ...ph,
        magnitude: Number(ph.magnitude) || 0,
        angleDeg: Number(ph.angleDeg) || 0,
        scaleFactor: Number(ph.scaleFactor) || (ph.isCurrent ? 100 : 1000),
      })),
      analogs: (p.analogs || []).map((an) => ({
        ...an,
        typeCode: Number(an.typeCode) || 0,
        value: Number(an.value) || 0,
      })),
      digitals: Array.isArray(p.digitals) ? p.digitals.map((d) => Number(d) || 0) : [],
    })),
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
  if (Array.isArray(p.liveData)) liveData.value = p.liveData
  if (p.cfgView !== undefined) cfgView.value = p.cfgView
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, pmus, ...rest } = p.config
    Object.assign(config, rest)
    config.pmus = Array.isArray(pmus) ? pmus.map((x) => JSON.parse(JSON.stringify(x))) : []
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
    }), true)
    ElMessage.success(tr('配置已保存并应用', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function addSecondPMU() {
  try {
    applyData(await invoke('add_second_pmu'), true)
    ElMessage.success(tr('已添加 PMU_SUB2', 'Added PMU_SUB2'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function removeSecondPMU() {
  try {
    applyData(await invoke('remove_second_pmu'), true)
    ElMessage.success(tr('已移除第二台 PMU', 'Removed second PMU'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理 / 故障注入 / 仿真规则已生效', 'Governance / fault / sim rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats cleared')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 IEEE C37.118 配置文件', 'Select IEEE C37.118 Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('c37118-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('c37118:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 6px">
    <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding: 0 4px">
      <span class="muted" style="font-size: 11px">
        {{ tr('IEEE C37.118.2-2011 PMU/PDC：TCP 4712 / UDP 4713 双模，支持 CFG-1/CFG-2/CFG-3/HDR/CMD 与实时正弦同步相量推流。', 'IEEE C37.118.2-2011 PMU/PDC: TCP 4712 / UDP 4713 dual-mode, CFG-1/CFG-2/CFG-3/HDR/CMD & live sinusoidal synchrophasor streaming.') }}
      </span>
      <div class="toolbar-group" style="gap: 6px">
        <el-tag size="small" :type="stats.streamingCnt > 0 ? 'success' : 'info'">
          {{ tr(`推流中: ${stats.streamingCnt}`, `Streaming: ${stats.streamingCnt}`) }}
        </el-tag>
        <el-tag size="small" type="info" class="mono">{{ config.dataRate }} fps · {{ config.dataFormat }}</el-tag>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr(`PMU 与实时相量 (${config.pmus.length})`, `PMUs & Phasors (${config.pmus.length})`)" name="pmus">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('模拟 PMU 列表（支持 1–2 台，变更后点击保存应用）', 'Simulated PMUs (1–2 stations; click Save & Apply after edits)') }}</span>
              <div class="toolbar-group">
                <el-button v-if="config.pmus.length < 2" size="small" :icon="Plus" @click="addSecondPMU">{{ tr('添加 PMU_SUB2', 'Add PMU_SUB2') }}</el-button>
                <el-button v-else size="small" type="danger" :icon="Delete" @click="removeSecondPMU">{{ tr('移除 PMU_SUB2', 'Remove PMU_SUB2') }}</el-button>
                <el-button size="small" type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
              </div>
            </div>

            <div v-for="(pmu, idx) in config.pmus" :key="idx" style="border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; margin-bottom: 8px">
              <div class="toolbar-group" style="flex-wrap: wrap; gap: 10px; margin-bottom: 8px">
                <span class="muted">{{ tr('站名 STN', 'Station') }}</span>
                <el-input v-model="pmu.stationName" size="small" class="mono" style="width: 135px" />
                <span class="muted">IDCODE</span>
                <el-input-number v-model="pmu.idCode" :min="1" :max="65534" :controls="false" size="small" style="width: 68px" />
                <span class="muted">{{ tr('工频', 'FNom') }}</span>
                <el-select v-model="pmu.fNomHz" size="small" style="width: 82px">
                  <el-option :value="50" label="50 Hz" />
                  <el-option :value="60" label="60 Hz" />
                </el-select>
                <span class="muted">{{ tr('频偏幅值(Hz)', 'Freq Drift(Hz)') }}</span>
                <el-input-number v-model="pmu.freqDriftHz" :min="0" :max="5" :step="0.005" :precision="3" size="small" style="width: 96px" />
                <el-tag v-if="liveData[idx]" size="small" type="success" class="mono">
                  {{ liveData[idx].freqHz.toFixed(3) }} Hz · {{ liveData[idx].dfreqHzS.toFixed(3) }} Hz/s
                </el-tag>
              </div>

              <el-table :data="pmu.phasors" border size="small" style="margin-bottom: 6px">
                <el-table-column :label="tr('相量名', 'Phasor')" width="108">
                  <template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template>
                </el-table-column>
                <el-table-column :label="tr('类型', 'Unit')" width="96">
                  <template #default="{ row }">
                    <el-select v-model="row.isCurrent" size="small" style="width: 100%">
                      <el-option :value="false" :label="tr('电压 V', 'Volt V')" />
                      <el-option :value="true" :label="tr('电流 A', 'Curr A')" />
                    </el-select>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('基准幅值', 'Nom Mag')" width="110">
                  <template #default="{ row }"><el-input-number v-model="row.magnitude" :controls="false" size="small" style="width: 100%" /></template>
                </el-table-column>
                <el-table-column :label="tr('基准相角(°)', 'Angle(°)')" width="106">
                  <template #default="{ row }"><el-input-number v-model="row.angleDeg" :controls="false" size="small" style="width: 100%" /></template>
                </el-table-column>
                <el-table-column :label="tr('PHUNIT 因子(10⁻⁵)', 'PHUNIT (10⁻⁵)')" width="136">
                  <template #default="{ row }"><el-input-number v-model="row.scaleFactor" :min="1" :max="16777215" :controls="false" size="small" style="width: 100%" /></template>
                </el-table-column>
                <el-table-column :label="tr('实时推送值', 'Live Value')" min-width="175" class-name="mono">
                  <template #default="{ $index }">
                    <span v-if="liveData[idx]?.phasors?.[$index]">
                      {{ liveData[idx].phasors[$index].mag.toFixed(2) }} {{ liveData[idx].phasors[$index].unit }} ∠ {{ liveData[idx].phasors[$index].angleDeg.toFixed(2) }}°
                    </span>
                    <span v-else class="muted">—</span>
                  </template>
                </el-table-column>
              </el-table>

              <div class="toolbar-group" style="flex-wrap: wrap; gap: 12px; font-size: 12px">
                <span class="muted">{{ tr('模拟量:', 'Analogs:') }}</span>
                <span v-for="(an, ai) in pmu.analogs" :key="ai" class="mono">
                  {{ an.name }}={{ liveData[idx]?.analogs?.[ai] ? liveData[idx].analogs[ai].value.toFixed(1) : an.value }}
                </span>
                <span class="muted" style="margin-left: 8px">{{ tr('数字量字:', 'Digitals:') }}</span>
                <span v-for="(dw, di) in pmu.digitals" :key="di" class="mono">
                  DIG[{{ di }}]=0x{{ Number(dw || 0).toString(16).toUpperCase().padStart(4, '0') }}
                </span>
              </div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
        <ServerConnStatsPane
          mode="dual"
          :transport="effectivePaneTransport"
          :running="running"
          :listen-addr="listenAddr"
          :stats="stats"
          :conns="conns"
          :extra-stats="extraStats"
          :identity-label="tr('PDC 状态', 'PDC State')"
          :governance="config.governance"
          @reset-stats="resetStats"
          @disconnect-conn="disconnectConn"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
        <ServerFaultSimPane
          mode="dual"
          :transport="effectivePaneTransport"
          :governance="config.governance"
          :op-options="opOptions"
          :error-code-options="errorCodeOptions"
          :sim-targets="simTargets"
          :show-sim="true"
          :target-placeholder="tr('IDCODE 或空=全部', 'IDCODE or blank=all')"
          :sim-note="tr('目标格式为 <IDCODE>:<通道名>（如 1:Va、1:Ia、1:FREQ、1:P_ACTIVE）；异常注入“返回错误码”会置位 Data 帧 STAT 状态字。', 'Target format: <IDCODE>:<channel> (e.g. 1:Va, 1:FREQ). Fault error_code sets Data frame STAT bits.')"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
        <div style="overflow: auto; padding-right: 4px">
          <div class="section-card">
            <div class="section-title">
              <span>{{ tr('配置文件', 'Config File') }}</span>
              <span class="muted" style="font-weight: 400">{{ tr('默认 protocolSim/c37118-server.json', 'Default: protocolSim/c37118-server.json') }}</span>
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
            <div class="section-title">{{ tr('监听与帧格式参数', 'Listener & Frame Format') }}</div>
            <el-form label-width="175px" style="max-width: 900px">
              <el-row :gutter="16">
                <el-col :span="12">
                  <el-form-item :label="tr('监听地址', 'Bind Address')">
                    <el-input v-model="config.host" :disabled="running" class="mono" />
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="tr('传输层协议', 'Transport')">
                    <el-select v-model="config.transport" :disabled="running" style="width: 100%">
                      <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
                    </el-select>
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="config.transport === 'udp' ? tr('UDP 端口', 'UDP Port') : tr('TCP 端口', 'TCP Port')">
                    <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" />
                  </el-form-item>
                </el-col>
                <el-col :span="12" v-if="config.transport === 'both'">
                  <el-form-item :label="tr('双模 UDP 端口', 'Dual-mode UDP Port')">
                    <el-input-number v-model="config.udpPort" :min="1" :max="65535" :disabled="running" />
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="tr('数据流 IDCODE', 'Stream IDCODE')">
                    <el-input-number v-model="config.idCode" :min="1" :max="65534" />
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="tr('数据帧率 (DATA_RATE)', 'DATA_RATE (fps)')">
                    <el-input-number v-model="config.dataRate" :min="-60" :max="120" />
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="tr('编码格式 (FORMAT)', 'Data Format')">
                    <el-select v-model="config.dataFormat" style="width: 100%">
                      <el-option v-for="o in dataFormatOptions" :key="o.value" :value="o.value" :label="o.label" />
                    </el-select>
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="tr('TIME_BASE 分辨率', 'TIME_BASE')">
                    <el-input-number v-model="config.timeBase" :min="1" :max="16777215" />
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="tr('Data 日志采样 (每N帧)', 'Log Every N Data')">
                    <el-input-number v-model="config.logDataEveryN" :min="1" :max="1000" />
                  </el-form-item>
                </el-col>
                <el-col :span="12">
                  <el-form-item :label="tr('建链自动推流', 'Auto Stream on Connect')">
                    <el-switch v-model="config.autoStreamOnConnect" />
                  </el-form-item>
                </el-col>
                <el-col :span="24">
                  <el-form-item :label="tr('HDR 头信息文本', 'Header Frame Text')">
                    <el-input v-model="config.headerText" />
                  </el-form-item>
                </el-col>
              </el-row>
            </el-form>
            <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
