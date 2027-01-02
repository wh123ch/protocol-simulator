<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('vehicles')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const vehicles = ref([])
const locations = ref([])
const warnings = ref([])
const downlinks = ref([])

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
  loginOk: 0,
  loginErr: 0,
  locCount: 0,
  warnCount: 0,
  downCount: 0,
  vehicleCount: 0,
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
  port: 8090,
  transport: 'tcp',
  version: '2011',
  userId: 10001,
  password: '12345678',
  centerId: 20240001,
  validateIp: false,
  allowedLoginIp: '',
  encryptEnabled: false,
  encryptM1: 10000000,
  encryptIa1: 20000000,
  encryptIc1: 30000000,
  encryptKey: 123456,
  enableSubLink: false,
  autoDownConnect: false,
  downLinkTimeoutMs: 3000,
  governance: defaultGovernance(),
})

const postQueryForm = reactive({
  connId: '',
  objectType: 1,
  objectId: '10001',
  answerTime: 60,
  infoId: 0,
  content: '请值班人员回复在岗状态',
})

const warnForm = reactive({
  connId: '',
  plate: '京A12345',
  color: 2,
  warnSrc: 3,
  warnType: 1,
  supervisionId: 0,
  level: 0,
  supervisor: '监管员',
  tel: '13800000000',
  email: 'ops@example.com',
  content: '请注意控制车速',
})

const versionOptions = computed(() => [
  { value: '2011', label: 'JT/T 809-2011' },
  { value: '2019', label: 'JT/T 809-2019' },
])

const objTypeOptions = computed(() => [
  { value: 1, label: tr('0x01 当前下级平台', '0x01 Current Platform') },
  { value: 2, label: tr('0x02 单一业户', '0x02 Single Operator') },
  { value: 3, label: tr('0x03 所有业户', '0x03 All Operators') },
])

const colorOptions = computed(() => [
  { value: 1, label: tr('1 - 蓝色', '1 - Blue') },
  { value: 2, label: tr('2 - 黄色', '2 - Yellow') },
  { value: 3, label: tr('3 - 黑色', '3 - Black') },
  { value: 4, label: tr('4 - 白色', '4 - White') },
  { value: 9, label: tr('9 - 其他', '9 - Other') },
])

const warnTypeOptions = computed(() => [
  { value: 1, label: tr('0x0001 超速报警', '0x0001 Overspeed') },
  { value: 2, label: tr('0x0002 疲劳驾驶', '0x0002 Fatigue') },
  { value: 3, label: tr('0x0003 紧急报警', '0x0003 Emergency') },
  { value: 11, label: tr('0x000B 偏离路线', '0x000B Route Dev') },
  { value: 14, label: tr('0x000E 其他报警', '0x000E Other') },
])

const levelOptions = computed(() => [
  { value: 0, label: tr('0 - 紧急', '0 - Urgent') },
  { value: 1, label: tr('1 - 一般', '1 - Normal') },
])

const extraStats = computed(() => [
  { label: tr('登录成功/失败', 'Login OK/Err'), value: `${stats.loginOk ?? 0}/${stats.loginErr ?? 0}`, tone: 'ok' },
  { label: tr('车辆数', 'Vehicles'), value: stats.vehicleCount ?? 0 },
  { label: tr('定位上报数', 'Locations'), value: stats.locCount ?? 0, tone: 'ok' },
  { label: tr('报警上报数', 'Warnings'), value: stats.warnCount ?? 0, tone: 'warn' },
  { label: tr('下行下发数', 'Downlinks'), value: stats.downCount ?? 0 },
])

const opOptions = computed(() => [
  { value: '0x1001', label: tr('0x1001 主链路登录请求', '0x1001 UP_CONNECT_REQ') },
  { value: '0x1003', label: tr('0x1003 主链路注销请求', '0x1003 UP_DISCONNECT_REQ') },
  { value: '0x1005', label: tr('0x1005 主链路心跳请求', '0x1005 UP_LINKTEST_REQ') },
  { value: '0x1200', label: tr('0x1200 动态信息交换', '0x1200 UP_EXG_MSG') },
  { value: '0x1300', label: tr('0x1300 平台间信息交互', '0x1300 UP_PLATFORM_MSG') },
  { value: '0x1400', label: tr('0x1400 报警信息交互', '0x1400 UP_WARN_MSG') },
])

const errorCodeOptions = computed(() => [
  { value: '0x01', label: tr('0x01 IP 地址不正确', '0x01 Invalid IP') },
  { value: '0x02', label: tr('0x02 接入码不正确', '0x02 Invalid CenterID') },
  { value: '0x03', label: tr('0x03 用户未注册', '0x03 User Not Registered') },
  { value: '0x04', label: tr('0x04 密码错误', '0x04 Bad Password') },
  { value: '0x05', label: tr('0x05 资源紧张/已占用', '0x05 Resource Busy') },
  { value: '0x06', label: tr('0x06 其他错误', '0x06 Other Error') },
])

function syncGovFromServer(gov) {
  const g = gov || {}
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  Object.assign(config.governance, {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: [...wl],
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildGovernancePayload() {
  const g = config.governance
  const wl = String(g.ipWhitelistText ?? '').split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Math.max(0, Number(g.responseDelayMs) || 0),
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  }
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 8090,
    transport: 'tcp',
    userId: Number(config.userId) || 0,
    centerId: Number(config.centerId) || 0,
    encryptM1: Number(config.encryptM1) || 10000000,
    encryptIa1: Number(config.encryptIa1) || 20000000,
    encryptIc1: Number(config.encryptIc1) || 30000000,
    encryptKey: Number(config.encryptKey) || 123456,
    downLinkTimeoutMs: Number(config.downLinkTimeoutMs) || 3000,
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applySnap(p) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.vehicles)) vehicles.value = p.vehicles
  if (Array.isArray(p.locations)) locations.value = p.locations
  if (Array.isArray(p.warnings)) warnings.value = p.warnings
  if (Array.isArray(p.downlinks)) downlinks.value = p.downlinks
  if (p.listenAddr) listenAddr.value = p.listenAddr
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance, ...rest } = s.config
      Object.assign(config, rest)
      syncGovFromServer(governance)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    applySnap(s)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (r?.configPath) configPath.value = r.configPath
    applySnap(r)
    ElMessage.success(tr('配置已保存并生效', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const r = await invoke('save_governance', buildGovernancePayload())
    if (r?.config?.governance) syncGovFromServer(r.config.governance)
    applySnap(r)
    ElMessage.success(tr('治理与异常规则已生效', 'Governance & fault rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { applySnap(await invoke('reset_stats')); ElMessage.success(tr('统计已清零', 'Stats cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function clearRecords() {
  try { applySnap(await invoke('clear_records')); ElMessage.success(tr('业务记录已清空', 'Records cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applySnap(await invoke('disconnect_conn', { id })); ElMessage.success(tr('已断开连接', 'Connection closed')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 JT/T 809 配置文件', 'Select JT/T 809 Config File'), '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('jtt809-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存配置文件', 'Config saved as')) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Default config restored')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendDownCmd(method, payload, msg) {
  try {
    applySnap(await invoke(method, payload))
    ElMessage.success(msg)
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('jtt809:data', (p) => applySnap(p)))
  pollTimer = setInterval(() => { if (props.running) loadSnapshot(false) }, 3000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('车辆与定位', 'Vehicles & Locations')" name="vehicles">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃连接', 'Active Conns') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('在线车辆', 'Vehicles') }}</div><div class="stat-val">{{ stats.vehicleCount }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('定位记录', 'Locations') }}</div><div class="stat-val ok">{{ stats.locCount }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('报警记录', 'Warnings') }}</div><div class="stat-val warn">{{ stats.warnCount }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('下行下发', 'Downlinks') }}</div><div class="stat-val">{{ stats.downCount }}</div></div>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('已登记车辆 (0x1201 / 0x1202)', 'Registered Vehicles (0x1201 / 0x1202)') }}</span>
          <el-button size="small" :icon="Delete" @click="clearRecords">{{ tr('清空业务记录', 'Clear Records') }}</el-button>
        </div>
        <el-table :data="vehicles" border stripe size="small" max-height="190" :empty-text="tr('等待下级平台上传车辆注册或定位...', 'Waiting for subordinate vehicle registration/locations...')">
          <el-table-column prop="plate" :label="tr('车牌号', 'Plate')" width="106" class-name="mono" />
          <el-table-column prop="colorName" :label="tr('颜色', 'Color')" width="70" align="center" />
          <el-table-column :label="tr('注册', 'Reg')" width="70" align="center">
            <template #default="{ row }"><el-tag :type="row.registered ? 'success' : 'info'" size="small">{{ row.registered ? tr('是', 'Yes') : tr('否', 'No') }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="lon" :label="tr('经度', 'Lon')" width="102" class-name="mono" />
          <el-table-column prop="lat" :label="tr('纬度', 'Lat')" width="102" class-name="mono" />
          <el-table-column prop="speed1" :label="tr('速度(km/h)', 'Speed')" width="96" class-name="mono" />
          <el-table-column prop="mileage" :label="tr('里程(km)', 'Odo')" width="88" class-name="mono" />
          <el-table-column prop="locTime" :label="tr('定位时间', 'Fix Time')" width="150" class-name="mono" />
          <el-table-column prop="locCount" :label="tr('定位数', 'Fixes')" width="68" align="right" class-name="mono" />
          <el-table-column prop="warnCount" :label="tr('报警数', 'Warns')" width="68" align="right" class-name="mono" />
          <el-table-column prop="terminalId" :label="tr('终端编号', 'Terminal ID')" min-width="110" class-name="mono" />
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr('最近定位上报轨迹', 'Recent Location Reports') }} ({{ locations.length }})</span></div>
        <el-table :data="locations" border stripe size="small" max-height="185" :empty-text="tr('暂无定位上报', 'No location reports yet')">
          <el-table-column prop="time" :label="tr('接收时间', 'RX Time')" width="90" class-name="mono" />
          <el-table-column prop="plate" :label="tr('车牌号', 'Plate')" width="102" class-name="mono" />
          <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="78" align="center" class-name="mono" />
          <el-table-column prop="lon" :label="tr('经度', 'Lon')" width="102" class-name="mono" />
          <el-table-column prop="lat" :label="tr('纬度', 'Lat')" width="102" class-name="mono" />
          <el-table-column prop="speed1" :label="tr('速度', 'Spd')" width="68" class-name="mono" />
          <el-table-column prop="direction" :label="tr('方向', 'Dir')" width="62" class-name="mono" />
          <el-table-column prop="altitude" :label="tr('高程', 'Alt')" width="62" class-name="mono" />
          <el-table-column prop="locTime" :label="tr('定位时间', 'Fix Time')" min-width="148" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('报警与下行下发', 'Warnings & Downlink')" name="downlink">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('平台间下行交互 (0x9301 查岗 / 0x9302 报文 / 0x9005 心跳)', 'Platform Downlink (0x9301 PostQuery / 0x9302 Info / 0x9005 Ping)') }}</span>
          <el-button size="small" :disabled="!running" @click="sendDownCmd('send_down_linktest', { connId: postQueryForm.connId }, tr('已发送 0x9005 从链路心跳', 'Sent 0x9005 keepalive'))">{{ tr('0x9005 心跳探测', '0x9005 LinkTest') }}</el-button>
        </div>
        <el-form inline label-width="96px">
          <el-form-item :label="tr('目标连接', 'Target Conn')">
            <el-select v-model="postQueryForm.connId" clearable :placeholder="tr('自动选择已登录连接', 'Auto logged-in')" style="width: 175px">
              <el-option v-for="c in conns" :key="c.id" :value="c.id" :label="`${c.id} ${c.remoteAddr}`" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('查岗对象', 'Object Type')">
            <el-select v-model="postQueryForm.objectType" style="width: 170px">
              <el-option v-for="o in objTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('对象ID', 'Object ID')"><el-input v-model="postQueryForm.objectId" class="mono" style="width: 120px" /></el-form-item>
          <el-form-item label="InfoID"><el-input-number v-model="postQueryForm.infoId" :min="0" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('查岗/报文内容', 'Content')"><el-input v-model="postQueryForm.content" style="width: 240px" /></el-form-item>
          <el-form-item>
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendDownCmd('send_post_query', { ...postQueryForm }, tr('已下发 0x9301 查岗请求', 'Sent 0x9301 post query'))">{{ tr('下发 0x9301 查岗', 'Send 0x9301 Query') }}</el-button>
            <el-button :disabled="!running" @click="sendDownCmd('send_platform_info', { ...postQueryForm }, tr('已下发 0x9302 平台报文', 'Sent 0x9302 info'))">{{ tr('下发 0x9302 报文', 'Send 0x9302 Info') }}</el-button>
          </el-form-item>
        </el-form>
      </div>

      <div class="section-card">
        <div class="section-title"><span>{{ tr('报警下行下发 (0x9401 报警督办 / 0x9402 报警预警)', 'Warning Downlink (0x9401 Urge / 0x9402 Tips)') }}</span></div>
        <el-form inline label-width="92px">
          <el-form-item :label="tr('车牌号', 'Plate')"><el-input v-model="warnForm.plate" class="mono" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('颜色', 'Color')">
            <el-select v-model="warnForm.color" style="width: 110px">
              <el-option v-for="o in colorOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('报警类型', 'Warn Type')">
            <el-select v-model="warnForm.warnType" style="width: 155px">
              <el-option v-for="o in warnTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('督办级别', 'Level')">
            <el-select v-model="warnForm.level" style="width: 112px">
              <el-option v-for="o in levelOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('督办人', 'Supervisor')"><el-input v-model="warnForm.supervisor" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('电话', 'Tel')"><el-input v-model="warnForm.tel" class="mono" style="width: 126px" /></el-form-item>
          <el-form-item :label="tr('预警内容', 'Tip Content')"><el-input v-model="warnForm.content" style="width: 210px" /></el-form-item>
          <el-form-item>
            <el-button type="warning" :disabled="!running" @click="sendDownCmd('send_warn_urge', { ...warnForm, connId: postQueryForm.connId }, tr('已下发 0x9401 报警督办', 'Sent 0x9401 warn urge'))">{{ tr('下发 0x9401 督办', 'Send 0x9401 Urge') }}</el-button>
            <el-button type="danger" :disabled="!running" @click="sendDownCmd('send_warn_tips', { ...warnForm, connId: postQueryForm.connId }, tr('已下发 0x9402 报警预警', 'Sent 0x9402 warn tips'))">{{ tr('下发 0x9402 预警', 'Send 0x9402 Tips') }}</el-button>
          </el-form-item>
        </el-form>
      </div>

      <div class="section-card">
        <div class="section-title"><span>{{ tr('下行下发与应答记录', 'Downlink Dispatch & Ack Log') }} ({{ downlinks.length }})</span></div>
        <el-table :data="downlinks" border stripe size="small" max-height="150" :empty-text="tr('暂无下行记录', 'No downlink records')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="84" class-name="mono" />
          <el-table-column prop="subType" :label="tr('子业务', 'Sub')" width="78" class-name="mono" />
          <el-table-column prop="target" :label="tr('目标', 'Target')" min-width="140" />
          <el-table-column prop="content" :label="tr('下发内容', 'Content')" min-width="160" />
          <el-table-column prop="status" :label="tr('状态', 'Status')" width="76" align="center" class-name="mono" />
          <el-table-column prop="ackContent" :label="tr('应答内容', 'Ack Content')" min-width="140" />
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr('已上报报警信息 (0x1402)', 'Reported Warnings (0x1402)') }} ({{ warnings.length }})</span></div>
        <el-table :data="warnings" border stripe size="small" max-height="150" :empty-text="tr('暂无报警上报', 'No warnings reported')">
          <el-table-column prop="time" :label="tr('接收时间', 'RX Time')" width="86" class-name="mono" />
          <el-table-column prop="plate" :label="tr('车牌号', 'Plate')" width="102" class-name="mono" />
          <el-table-column prop="warnSrcName" :label="tr('来源', 'Source')" width="110" />
          <el-table-column prop="warnTypeName" :label="tr('类型', 'Type')" width="118" />
          <el-table-column prop="content" :label="tr('报警内容', 'Content')" min-width="180" />
          <el-table-column prop="warnTime" :label="tr('报警时间', 'Warn Time')" width="148" class-name="mono" />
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
        :identity-label="tr('下级平台身份 (UID/CID/VC)', 'Subordinate Identity (UID/CID/VC)')"
        :extra-stats="extraStats"
        :governance="config.governance"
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
        :target-placeholder="tr('IP 或车牌号', 'IP or plate')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/jtt809-server.json', 'Defaults to protocolSim/jtt809-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听与鉴权参数（上级平台）', 'Listener & Auth Parameters (Superior Platform)') }}</div>
        <el-form inline label-width="136px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 92px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 112px" /></el-form-item>
          <el-form-item :label="tr('协议版本', 'Version')">
            <el-select v-model="config.version" :disabled="running" style="width: 148px">
              <el-option v-for="o in versionOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item label="USERID"><el-input-number v-model="config.userId" :min="0" style="width: 132px" /></el-form-item>
          <el-form-item :label="tr('登录密码(8B)', 'Password (8B)')"><el-input v-model="config.password" type="password" show-password maxlength="8" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="CENTER_ID"><el-input-number v-model="config.centerId" :min="0" style="width: 148px" /></el-form-item>
          <el-form-item :label="tr('校验来源IP', 'Validate IP')"><el-switch v-model="config.validateIp" /></el-form-item>
          <el-form-item v-if="config.validateIp" :label="tr('允许IP', 'Allowed IP')"><el-input v-model="config.allowedLoginIp" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('独立从链路', 'Separate SubLink')"><el-switch v-model="config.enableSubLink" /></el-form-item>
          <el-form-item :label="tr('登录后发0x9001', 'Auto 0x9001')"><el-switch v-model="config.autoDownConnect" /></el-form-item>
        </el-form>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('数据体加密参数 (LCG/XOR: key = IA1*(key%M1)+IC1)', 'Body Cipher (LCG/XOR: key = IA1*(key%M1)+IC1)') }}</span>
          <el-switch v-model="config.encryptEnabled" :active-text="tr('启用加密', 'Encrypt On')" />
        </div>
        <el-form inline label-width="108px">
          <el-form-item label="M1"><el-input-number v-model="config.encryptM1" :min="1" :controls="false" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="IA1"><el-input-number v-model="config.encryptIa1" :min="1" :controls="false" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="IC1"><el-input-number v-model="config.encryptIc1" :min="0" :controls="false" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="ENCRYPT_KEY"><el-input-number v-model="config.encryptKey" :min="1" :controls="false" class="mono" style="width: 140px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
