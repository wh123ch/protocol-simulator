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
const tab = ref('gps')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const vessels = ref([])
const rawInput = ref('$GPGGA,123519,4807.038,N,01131.324,E,1,08,0.9,545.4,M,46.9,M,,')
const autoChecksum = ref(true)

const opOptions = computed(() => [
  { value: 'GGA', label: tr('GGA 定位数据', 'GGA Fix Data') },
  { value: 'RMC', label: tr('RMC 推荐最小定位', 'RMC Recommended Min') },
  { value: 'GSA', label: tr('GSA DOP 与有效星', 'GSA DOP & Active Sats') },
  { value: 'GSV', label: tr('GSV 可见卫星', 'GSV Sats in View') },
  { value: 'VTG', label: tr('VTG 航迹与对地速', 'VTG Track & Speed') },
  { value: 'GLL', label: tr('GLL 地理经纬度', 'GLL Lat/Lon') },
  { value: 'ZDA', label: tr('ZDA UTC 日期时间', 'ZDA Date & Time') },
  { value: 'HDT', label: tr('HDT 真航向', 'HDT True Heading') },
  { value: 'VDM', label: tr('!AIVDM 他船封装', '!AIVDM Encapsulation') },
  { value: 'VDO', label: tr('!AIVDO 本船封装', '!AIVDO Own-ship') },
  { value: 'AIS1', label: tr('AIS Type 1 Class A 位置', 'AIS Type 1 Class A Pos') },
  { value: 'AIS5', label: tr('AIS Type 5 静态航次(双片)', 'AIS Type 5 Static (2-part)') },
  { value: 'AIS18', label: tr('AIS Type 18 Class B 位置', 'AIS Type 18 Class B Pos') },
  { value: 'AIS24', label: tr('AIS Type 24 Class B 静态', 'AIS Type 24 Class B Static') },
])

const shipTypeOptions = computed(() => [
  { value: 0, label: tr('0 未知', '0 Unknown') },
  { value: 30, label: tr('30 渔船', '30 Fishing') },
  { value: 37, label: tr('37 游艇', '37 Pleasure craft') },
  { value: 50, label: tr('50 引航船', '50 Pilot vessel') },
  { value: 52, label: tr('52 拖轮', '52 Tug') },
  { value: 60, label: tr('60 客船', '60 Passenger') },
  { value: 70, label: tr('70 货船', '70 Cargo') },
  { value: 80, label: tr('80 油轮/化学品船', '80 Tanker') },
  { value: 90, label: tr('90 其他', '90 Other') },
])

const navStatusOptions = computed(() => [
  { value: 0, label: tr('0 机动航行', '0 Under way using engine') },
  { value: 1, label: tr('1 锚泊', '1 At anchor') },
  { value: 2, label: tr('2 失控', '2 Not under command') },
  { value: 5, label: tr('5 系泊', '5 Moored') },
  { value: 7, label: tr('7 捕捞作业', '7 Fishing') },
  { value: 8, label: tr('8 帆航', '8 Under way sailing') },
  { value: 15, label: tr('15 未定义', '15 Undefined') },
])

const fixQualityOptions = computed(() => [
  { value: 0, label: tr('0 无效', '0 Invalid') },
  { value: 1, label: tr('1 GPS 单点', '1 GPS (SPS)') },
  { value: 2, label: tr('2 DGPS 差分', '2 DGPS') },
  { value: 4, label: tr('4 RTK 固定解', '4 RTK Fixed') },
  { value: 5, label: tr('5 RTK 浮点解', '5 RTK Float') },
  { value: 8, label: tr('8 模拟模式', '8 Simulation') },
])

const sentenceButtons = ['GGA', 'RMC', 'GSA', 'GSV', 'VTG', 'GLL', 'ZDA', 'HDT']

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
  checksumErr: 0,
  txSentences: 0,
  aisSentences: 0,
})

const config = reactive({
  transport: 'tcp',
  host: '0.0.0.0',
  port: 10110,
  udpTargetAddr: '',
  portName: '',
  baudRate: 4800,
  dataBits: 8,
  parity: 'N',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  autoBroadcast: true,
  intervalMs: 1000,
  staticEveryTicks: 3,
  emitAis: true,
  governance: defaultGovernance(),
})

const gps = reactive({
  talker: 'GP',
  headingTalker: 'HE',
  lat: 31.230416,
  lon: 121.673701,
  sog: 12.4,
  cog: 85.5,
  hdt: 86.0,
  magVar: -5.2,
  altitude: 12.5,
  geoidSep: 11.3,
  fixQuality: 1,
  fixType: 3,
  satsUsed: 8,
  pdop: 1.7,
  hdop: 0.9,
  vdop: 1.4,
  simulateMotion: true,
  emitGga: true,
  emitRmc: true,
  emitGsa: true,
  emitGsv: true,
  emitVtg: true,
  emitGll: true,
  emitZda: true,
  emitHdt: true,
})

const extraStats = computed(() => [
  { label: tr('已发语句', 'TX Sentences'), value: stats.txSentences ?? 0, tone: 'ok' },
  { label: tr('AIS 语句', 'AIS Sentences'), value: stats.aisSentences ?? 0 },
  { label: tr('校验错误', 'Checksum Err'), value: stats.checksumErr ?? 0, tone: (stats.checksumErr ?? 0) > 0 ? 'err' : '' },
  { label: tr('虚拟船舶数', 'AIS Vessels'), value: vessels.value.length },
])

const vesselDialog = ref(false)
const editVessel = reactive({
  mmsi: 412000111,
  class: 'A',
  ownShip: false,
  channel: 'A',
  name: 'NEW VESSEL',
  callsign: 'BNV001',
  imo: 9000001,
  shipType: 70,
  navStatus: 0,
  rot: 0,
  lat: 31.235,
  lon: 121.685,
  sog: 10.0,
  cog: 90.0,
  heading: 90,
  accuracy: true,
  toBow: 80,
  toStern: 20,
  toPort: 10,
  toStarboard: 10,
  draught: 6.5,
  dest: 'CNSHA',
  vendorId: 'PSI',
  model: 1,
  serial: 1,
  enabled: true,
  simulateMotion: true,
})

function openAddVessel() {
  Object.assign(editVessel, {
    mmsi: 412000111, class: 'A', ownShip: false, channel: 'A', name: 'NEW VESSEL', callsign: 'BNV001',
    imo: 9000001, shipType: 70, navStatus: 0, rot: 0, lat: 31.235, lon: 121.685, sog: 10.0, cog: 90.0,
    heading: 90, accuracy: true, toBow: 80, toStern: 20, toPort: 10, toStarboard: 10, draught: 6.5,
    dest: 'CNSHA', vendorId: 'PSI', model: 1, serial: 1, enabled: true, simulateMotion: true,
  })
  vesselDialog.value = true
}

function openEditVessel(row) {
  Object.assign(editVessel, { ...row })
  vesselDialog.value = true
}

async function commitVessel() {
  try {
    applyData(await invoke('upsert_vessel', { ...editVessel }), false)
    vesselDialog.value = false
    ElMessage.success(tr('虚拟船舶已保存', 'AIS vessel saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteVessel(mmsi) {
  try {
    applyData(await invoke('delete_vessel', { mmsi }), false)
    ElMessage.success(tr('虚拟船舶已删除', 'AIS vessel deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGPS() {
  try {
    applyData(await invoke('update_gps', { ...gps }), false)
    ElMessage.success(tr('GPS 航迹参数已生效', 'GPS parameters applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function triggerBurst() {
  try {
    applyData(await invoke('send_gps_burst'), false)
    ElMessage.success(tr('已发射完整 GPS 语句组', 'GPS sentence burst transmitted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function triggerSentence(kind) {
  try {
    applyData(await invoke('send_sentence', { kind }), false)
    ElMessage.success(tr(`已发射 ${kind} 语句`, `Transmitted ${kind} sentence`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function triggerAIS(mmsi, mode) {
  try {
    applyData(await invoke('send_ais', { mmsi, mode }), false)
    ElMessage.success(tr('AIS 语句已发射', 'AIS message(s) transmitted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    applyData(await invoke('send_raw', { raw: rawInput.value, autoChecksum: autoChecksum.value }), false)
    ElMessage.success(tr('自定义语句已发射', 'Raw sentence transmitted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function setSerialPreset(baud) {
  config.baudRate = baud
  config.dataBits = 8
  config.parity = 'N'
  config.stopBits = '1'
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
    port: Number(config.port) || 10110,
    baudRate: Number(config.baudRate) || 4800,
    dataBits: Number(config.dataBits) || 8,
    intervalMs: Number(config.intervalMs) || 1000,
    staticEveryTicks: Number(config.staticEveryTicks) || 3,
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
  if (Array.isArray(p.vessels)) vessels.value = p.vessels
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.gps) Object.assign(gps, p.gps)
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
      gps: { ...gps },
      vessels: vessels.value,
    }), false)
    ElMessage.success(tr('配置已保存并生效', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与异常注入规则已生效', 'Governance/fault rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats cleared')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 NMEA/AIS 配置文件', 'Select NMEA/AIS Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('nmea-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload(), gps: { ...gps }, vessels: vessels.value }), false); ElMessage.success(tr('已另存为', 'Saved as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('nmea:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 6px">
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('GPS 航迹与触发', 'GPS Track & Trigger')" name="gps">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('本船 GNSS 发射参数', 'Own-ship GNSS Parameters') }}</span>
            <div class="toolbar-group">
              <el-button size="small" type="primary" :icon="DocumentChecked" @click="saveGPS">{{ tr('应用参数', 'Apply GPS') }}</el-button>
              <el-button size="small" type="success" :icon="Promotion" :disabled="!running" @click="triggerBurst">{{ tr('发射全组 GPS', 'Send GPS Burst') }}</el-button>
            </div>
          </div>
          <el-form inline label-width="102px" size="small">
            <el-form-item :label="tr('Talker ID', 'Talker ID')">
              <el-select v-model="gps.talker" style="width: 90px">
                <el-option value="GP" label="GP (GPS)" />
                <el-option value="GN" label="GN (GNSS)" />
                <el-option value="GB" label="GB (BDS)" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('纬度 (deg)', 'Lat (deg)')"><el-input-number v-model="gps.lat" :min="-90" :max="90" :precision="6" :step="0.001" style="width: 132px" /></el-form-item>
            <el-form-item :label="tr('经度 (deg)', 'Lon (deg)')"><el-input-number v-model="gps.lon" :min="-180" :max="180" :precision="6" :step="0.001" style="width: 136px" /></el-form-item>
            <el-form-item :label="tr('对地速 SOG(kt)', 'SOG (kt)')"><el-input-number v-model="gps.sog" :min="0" :max="102.2" :precision="1" :step="0.5" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('航迹向 COG(°)', 'COG (°T)')"><el-input-number v-model="gps.cog" :min="0" :max="359.9" :precision="1" :step="1" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('真航向 HDT(°)', 'HDT (°T)')"><el-input-number v-model="gps.hdt" :min="0" :max="359.9" :precision="1" :step="1" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('磁偏角 MagVar', 'MagVar (°)')"><el-input-number v-model="gps.magVar" :min="-180" :max="180" :precision="1" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('海拔 Alt(m)', 'Alt (m)')"><el-input-number v-model="gps.altitude" :precision="1" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('定位质量', 'Fix Quality')">
              <el-select v-model="gps.fixQuality" style="width: 132px">
                <el-option v-for="o in fixQualityOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('定位维数', 'Fix Type')">
              <el-select v-model="gps.fixType" style="width: 96px">
                <el-option :value="1" :label="tr('无定位', 'No fix')" />
                <el-option :value="2" label="2D" />
                <el-option :value="3" label="3D" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('参与卫星数', 'Sats Used')"><el-input-number v-model="gps.satsUsed" :min="0" :max="12" style="width: 96px" /></el-form-item>
            <el-form-item label="PDOP / HDOP / VDOP">
              <el-input-number v-model="gps.pdop" :min="0" :precision="1" :controls="false" style="width: 58px; margin-right: 4px" />
              <el-input-number v-model="gps.hdop" :min="0" :precision="1" :controls="false" style="width: 58px; margin-right: 4px" />
              <el-input-number v-model="gps.vdop" :min="0" :precision="1" :controls="false" style="width: 58px" />
            </el-form-item>
            <el-form-item :label="tr('动态航迹推进', 'Simulate Motion')"><el-switch v-model="gps.simulateMotion" /></el-form-item>
          </el-form>
          <div style="display: flex; flex-wrap: wrap; gap: 10px; padding-top: 6px; border-top: 1px solid var(--el-border-color-lighter)">
            <span class="muted" style="font-size: 12px">{{ tr('周期启用语句：', 'Broadcast sentences:') }}</span>
            <el-checkbox v-model="gps.emitGga" size="small">GGA</el-checkbox>
            <el-checkbox v-model="gps.emitRmc" size="small">RMC</el-checkbox>
            <el-checkbox v-model="gps.emitGsa" size="small">GSA</el-checkbox>
            <el-checkbox v-model="gps.emitGsv" size="small">GSV</el-checkbox>
            <el-checkbox v-model="gps.emitVtg" size="small">VTG</el-checkbox>
            <el-checkbox v-model="gps.emitGll" size="small">GLL</el-checkbox>
            <el-checkbox v-model="gps.emitZda" size="small">ZDA</el-checkbox>
            <el-checkbox v-model="gps.emitHdt" size="small">HDT</el-checkbox>
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('单条触发与原始语句注入', 'One-shot Trigger & Raw Sentence Inject') }}</div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 10px">
            <el-button v-for="k in sentenceButtons" :key="k" size="small" :disabled="!running" @click="triggerSentence(k)">{{ tr(`发送 ${k}`, `Send ${k}`) }}</el-button>
            <el-button size="small" type="warning" :disabled="!running" @click="triggerAIS(0, 'both')">{{ tr('发射全部 AIS (动+静)', 'Send All AIS (Pos+Static)') }}</el-button>
          </div>
          <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap">
            <el-input v-model="rawInput" class="mono" size="small" style="flex: 1; min-width: 280px" :placeholder="tr('输入 $... 或 !... 语句（不含 *XX 时可自动计算）', 'Enter $... or !... sentence')" />
            <el-checkbox v-model="autoChecksum" size="small">{{ tr('自动补全 *XX', 'Auto *XX') }}</el-checkbox>
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendRaw">{{ tr('注入发射', 'Inject') }}</el-button>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('AIS 虚拟船舶', 'AIS Vessels')" name="vessels">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`虚拟 AIS 目标船舶 (${vessels.length} 艘 · Class A 发射 T1+双片T5 / Class B 发射 T18+T24A/B)`, `Virtual AIS Vessels (${vessels.length} · Class A: T1+2-part T5 / Class B: T18+T24A/B)`) }}</span>
            <div class="toolbar-group">
              <el-button size="small" type="success" :disabled="!running" @click="triggerAIS(0, 'pos')">{{ tr('全部发位置', 'All Pos') }}</el-button>
              <el-button size="small" type="warning" :disabled="!running" @click="triggerAIS(0, 'static')">{{ tr('全部发静态', 'All Static') }}</el-button>
              <el-button size="small" type="primary" :icon="Plus" @click="openAddVessel">{{ tr('新增船舶', 'Add Vessel') }}</el-button>
            </div>
          </div>
          <el-table :data="vessels" border stripe size="small" max-height="420">
            <el-table-column prop="mmsi" label="MMSI" width="102" class-name="mono" />
            <el-table-column :label="tr('类别', 'Class')" width="84" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.class === 'A' ? 'primary' : 'success'">{{ row.class }}/{{ row.ownShip ? 'VDO' : 'VDM' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="channel" label="Ch" width="44" align="center" class-name="mono" />
            <el-table-column prop="name" :label="tr('船名', 'Name')" min-width="136" class-name="mono" />
            <el-table-column prop="callsign" :label="tr('呼号', 'Callsign')" width="84" class-name="mono" />
            <el-table-column prop="shipType" :label="tr('船型', 'Type')" width="60" align="center" class-name="mono" />
            <el-table-column :label="tr('经纬度', 'Lat / Lon')" min-width="165" class-name="mono">
              <template #default="{ row }">{{ Number(row.lat).toFixed(4) }}, {{ Number(row.lon).toFixed(4) }}</template>
            </el-table-column>
            <el-table-column :label="'SOG / COG / HDG'" width="132" class-name="mono">
              <template #default="{ row }">{{ Number(row.sog).toFixed(1) }} / {{ Number(row.cog).toFixed(0) }}° / {{ row.heading }}°</template>
            </el-table-column>
            <el-table-column prop="dest" :label="tr('目的地', 'Dest')" width="96" class-name="mono" />
            <el-table-column :label="tr('启用', 'On')" width="56" align="center">
              <template #default="{ row }">{{ row.enabled ? tr('是', 'Y') : tr('否', 'N') }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="210" align="center">
              <template #default="{ row }">
                <el-button link type="success" size="small" :disabled="!running" @click="triggerAIS(row.mmsi, 'pos')">{{ tr('发位置', 'Pos') }}</el-button>
                <el-button link type="warning" size="small" :disabled="!running" @click="triggerAIS(row.mmsi, 'static')">{{ tr('发静态', 'Static') }}</el-button>
                <el-button link type="primary" size="small" @click="openEditVessel(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" size="small" @click="deleteVessel(row.mmsi)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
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
          :show-sim="false"
          :target-placeholder="tr('MMSI 或空=全部', 'MMSI or blank=all')"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认 protocolSim/nmea-server.json', 'Default: protocolSim/nmea-server.json') }}</span>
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
          <div class="section-title">{{ tr('传输通道（TCP/UDP 默认 10110 · 串口 4800 / 38400 8N1）', 'Transport (TCP/UDP port 10110 · Serial 4800 / 38400 8N1)') }}</div>
          <el-form inline label-width="108px" style="margin-bottom: 6px">
            <el-form-item :label="tr('监听地址', 'Listen Addr')">
              <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" style="width: 145px" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 122px">
                <el-option value="tcp" label="TCP" />
                <el-option value="udp" label="UDP" />
                <el-option value="serial" :label="tr('串口 Serial', 'Serial')" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="config.transport !== 'serial'" :label="tr('端口', 'Port')">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 112px" />
            </el-form-item>
            <el-form-item v-if="config.transport === 'udp'" :label="tr('固定UDP目标', 'UDP Target')">
              <el-input v-model="config.udpTargetAddr" class="mono" style="width: 175px" placeholder="127.0.0.1:10111" />
            </el-form-item>
          </el-form>
          <template v-if="config.transport === 'serial'">
            <SerialConfigBar :model-value="config" :disabled="running" show-timeout style="margin-bottom: 6px" />
            <div class="toolbar-group" style="margin-bottom: 10px">
              <span class="muted" style="font-size: 12px">{{ tr('速率预设：', 'Presets:') }}</span>
              <el-button size="small" :disabled="running" @click="setSerialPreset(4800)">4800 8N1 (NMEA 0183)</el-button>
              <el-button size="small" :disabled="running" @click="setSerialPreset(38400)">38400 8N1 (AIS)</el-button>
            </div>
          </template>

          <el-form inline label-width="140px">
            <el-form-item :label="tr('周期自动广播', 'Auto Broadcast')"><el-switch v-model="config.autoBroadcast" /></el-form-item>
            <el-form-item :label="tr('广播间隔 (ms)', 'Interval (ms)')"><el-input-number v-model="config.intervalMs" :min="200" :max="60000" :step="200" style="width: 116px" /></el-form-item>
            <el-form-item :label="tr('包含 AIS 广播', 'Emit AIS')"><el-switch v-model="config.emitAis" /></el-form-item>
            <el-form-item :label="tr('静态报文周期 (ticks)', 'Static Every (ticks)')"><el-input-number v-model="config.staticEveryTicks" :min="1" :max="100" style="width: 96px" /></el-form-item>
          </el-form>
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>

  <el-dialog v-model="vesselDialog" :title="tr('编辑虚拟 AIS 船舶', 'Edit Virtual AIS Vessel')" width="560px" destroy-on-close>
    <el-form :model="editVessel" label-width="118px" size="small">
      <el-form-item label="MMSI / Class">
        <el-input-number v-model="editVessel.mmsi" :min="1" :max="999999999" :controls="false" style="width: 150px; margin-right: 8px" />
        <el-radio-group v-model="editVessel.class">
          <el-radio value="A">Class A (T1+T5)</el-radio>
          <el-radio value="B">Class B (T18+T24)</el-radio>
        </el-radio-group>
      </el-form-item>
      <el-form-item :label="tr('船名 / 呼号', 'Name / Callsign')">
        <el-input v-model="editVessel.name" maxlength="20" class="mono" style="width: 210px; margin-right: 8px" />
        <el-input v-model="editVessel.callsign" maxlength="7" class="mono" style="width: 110px" />
      </el-form-item>
      <el-form-item :label="tr('封装 / 信道', 'Msg / Channel')">
        <el-checkbox v-model="editVessel.ownShip" style="margin-right: 12px">{{ tr('本船 !AIVDO', 'Own !AIVDO') }}</el-checkbox>
        <el-select v-model="editVessel.channel" style="width: 90px">
          <el-option value="A" label="Ch A" />
          <el-option value="B" label="Ch B" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('船型 / 状态', 'Type / NavStatus')">
        <el-select v-model="editVessel.shipType" style="width: 165px; margin-right: 8px">
          <el-option v-for="o in shipTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <el-select v-model="editVessel.navStatus" style="width: 165px">
          <el-option v-for="o in navStatusOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('纬度 / 经度', 'Lat / Lon')">
        <el-input-number v-model="editVessel.lat" :min="-90" :max="90" :precision="5" :controls="false" style="width: 130px; margin-right: 8px" />
        <el-input-number v-model="editVessel.lon" :min="-180" :max="180" :precision="5" :controls="false" style="width: 130px" />
      </el-form-item>
      <el-form-item label="SOG / COG / HDG">
        <el-input-number v-model="editVessel.sog" :min="0" :max="102.2" :precision="1" :controls="false" style="width: 82px; margin-right: 8px" />
        <el-input-number v-model="editVessel.cog" :min="0" :max="359.9" :precision="1" :controls="false" style="width: 82px; margin-right: 8px" />
        <el-input-number v-model="editVessel.heading" :min="0" :max="511" :controls="false" style="width: 82px" />
      </el-form-item>
      <el-form-item v-if="editVessel.class === 'A'" :label="tr('IMO / 目的地 / 吃水', 'IMO / Dest / Draught')">
        <el-input-number v-model="editVessel.imo" :min="0" :controls="false" style="width: 110px; margin-right: 6px" />
        <el-input v-model="editVessel.dest" maxlength="20" class="mono" style="width: 120px; margin-right: 6px" />
        <el-input-number v-model="editVessel.draught" :min="0" :max="25.5" :precision="1" :controls="false" style="width: 72px" />
      </el-form-item>
      <el-form-item v-else :label="tr('厂商 / 型号 / 序列号', 'Vendor / Model / SN')">
        <el-input v-model="editVessel.vendorId" maxlength="3" class="mono" style="width: 76px; margin-right: 6px" />
        <el-input-number v-model="editVessel.model" :min="0" :max="15" :controls="false" style="width: 72px; margin-right: 6px" />
        <el-input-number v-model="editVessel.serial" :min="0" :max="1048575" :controls="false" style="width: 110px" />
      </el-form-item>
      <el-form-item :label="tr('尺寸 Bow/Stern/P/S', 'Dim B/S/P/Stbd')">
        <el-input-number v-model="editVessel.toBow" :min="0" :max="511" :controls="false" style="width: 68px; margin-right: 6px" />
        <el-input-number v-model="editVessel.toStern" :min="0" :max="511" :controls="false" style="width: 68px; margin-right: 6px" />
        <el-input-number v-model="editVessel.toPort" :min="0" :max="63" :controls="false" style="width: 68px; margin-right: 6px" />
        <el-input-number v-model="editVessel.toStarboard" :min="0" :max="63" :controls="false" style="width: 68px" />
      </el-form-item>
      <el-form-item :label="tr('选项', 'Flags')">
        <el-checkbox v-model="editVessel.enabled">{{ tr('启用广播', 'Enabled') }}</el-checkbox>
        <el-checkbox v-model="editVessel.simulateMotion">{{ tr('航迹推进', 'Simulate motion') }}</el-checkbox>
        <el-checkbox v-model="editVessel.accuracy">{{ tr('DGPS 高精度', 'DGPS Accuracy') }}</el-checkbox>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="vesselDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitVessel">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
