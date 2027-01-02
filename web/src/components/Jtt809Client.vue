<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('link')

const config = reactive({
  host: '127.0.0.1',
  port: 8090,
  transport: 'tcp',
  version: '2011',
  userId: 10001,
  password: '12345678',
  centerId: 20240001,
  downLinkIp: '127.0.0.1',
  downLinkPort: 0,
  enableSubLink: false,
  encryptEnabled: false,
  encryptM1: 10000000,
  encryptIa1: 20000000,
  encryptIc1: 30000000,
  encryptKey: 123456,
  autoLogin: false,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  timeoutMs: 3000,
})

const status = reactive({
  state: 'stopped',
  lastError: '',
  connected: false,
  loggedIn: false,
  verifyCode: 0,
  peer: '',
  subLinkAddr: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const inbox = ref([])
const lastResult = ref(null)
const rawHex = ref('')

const vehicleForm = reactive({
  plate: '京A12345',
  color: 2,
  platformId: 'PROTOSIM01',
  producerId: 'PROTOSIMCO',
  model: 'PS-JT809',
  imei: '123456789012345',
  terminalId: 'TERM001',
  sim: '013800138000',
})

const locForm = reactive({
  lon: 116.407412,
  lat: 39.904215,
  speed1: 60,
  speed2: 59,
  mileage: 1200,
  direction: 90,
  altitude: 50,
  state: 3,
  alarm: 0,
  historyCount: 2,
})

const autoPushLoc = ref(false)
const autoPushIntervalSec = ref(5)
let autoPushTimer = null

const warnForm = reactive({
  warnSrc: 1,
  warnType: 1,
  infoId: 1001,
  content: '超速报警示例',
})

const replyForm = reactive({
  objectType: 1,
  objectId: '10001',
  infoId: 0,
  responder: '值班员',
  tel: '13800000000',
  content: '在岗正常',
  supervisionId: 0,
  result: 1,
})

const versionOptions = computed(() => [
  { value: '2011', label: 'JT/T 809-2011' },
  { value: '2019', label: 'JT/T 809-2019' },
])

const colorOptions = computed(() => [
  { value: 1, label: tr('1 - 蓝色', '1 - Blue') },
  { value: 2, label: tr('2 - 黄色', '2 - Yellow') },
  { value: 3, label: tr('3 - 黑色', '3 - Black') },
  { value: 4, label: tr('4 - 白色', '4 - White') },
  { value: 9, label: tr('9 - 其他', '9 - Other') },
])

const warnSrcOptions = computed(() => [
  { value: 1, label: tr('1 - 车载终端', '1 - Terminal') },
  { value: 2, label: tr('2 - 企业平台', '2 - Enterprise') },
  { value: 3, label: tr('3 - 监管平台', '3 - Regulator') },
])

const warnTypeOptions = computed(() => [
  { value: 1, label: tr('0x0001 超速报警', '0x0001 Overspeed') },
  { value: 2, label: tr('0x0002 疲劳驾驶', '0x0002 Fatigue') },
  { value: 3, label: tr('0x0003 紧急报警', '0x0003 Emergency') },
  { value: 14, label: tr('0x000E 其他报警', '0x000E Other') },
])

const urgeResultOptions = computed(() => [
  { value: 0, label: tr('0 - 处理中', '0 - Processing') },
  { value: 1, label: tr('1 - 已处理完毕', '1 - Resolved') },
  { value: 2, label: tr('2 - 不做处理', '2 - Ignored') },
  { value: 3, label: tr('3 - 将来处理', '3 - Deferred') },
])

const stateLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('已停止')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 8090,
    transport: 'tcp',
    userId: Number(config.userId) || 0,
    centerId: Number(config.centerId) || 0,
    downLinkPort: Number(config.downLinkPort) || 0,
    encryptM1: Number(config.encryptM1) || 10000000,
    encryptIa1: Number(config.encryptIa1) || 20000000,
    encryptIc1: Number(config.encryptIc1) || 30000000,
    encryptKey: Number(config.encryptKey) || 123456,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    timeoutMs: Number(config.timeoutMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.inbox)) inbox.value = s.inbox
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) Object.assign(config, s.config)
    applySnap(s)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function call(method, params = {}) {
  try {
    const res = await invoke(method, params)
    lastResult.value = res
    await loadSnapshot(false)
    if (res?.summary) ElMessage.success(res.summary)
    return res
  } catch (e) {
    ElMessage.error(formatError(e))
    return null
  }
}

async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function toggleAutoPush(val) {
  if (autoPushTimer) {
    clearInterval(autoPushTimer)
    autoPushTimer = null
  }
  if (val) {
    const ms = Math.max(1, Number(autoPushIntervalSec.value) || 5) * 1000
    autoPushTimer = setInterval(() => {
      if (props.running && status.connected) {
        locForm.lon = Number((Number(locForm.lon) + 0.0002).toFixed(6))
        locForm.lat = Number((Number(locForm.lat) + 0.0001).toFixed(6))
        locForm.mileage = Number(locForm.mileage) + 1
        invoke('report_location', { plate: vehicleForm.plate, color: vehicleForm.color, ...locForm }).catch(() => {})
      }
    }, ms)
  }
}

function pickInboxItem(row) {
  if (row.subType === '0x9301') {
    replyForm.objectType = row.objectType || 1
    replyForm.objectId = row.objectId || String(config.userId)
    replyForm.infoId = row.infoId || 0
  } else if (row.subType === '0x9401') {
    replyForm.supervisionId = row.supervisionId || 0
    if (row.plate) vehicleForm.plate = row.plate
    if (row.color) vehicleForm.color = row.color
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('jtt809:client_status', (st) => applySnap(st)))
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (autoPushTimer) clearInterval(autoPushTimer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: auto; padding: 0 4px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px">
        <span class="muted">{{ tr('上级IP', 'Server IP') }}</span><el-input v-model="config.host" :disabled="running" class="mono" style="width: 124px" />
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">{{ tr('版本', 'Ver') }}</span>
        <el-select v-model="config.version" :disabled="running" style="width: 126px">
          <el-option v-for="o in versionOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <span class="muted">USERID</span><el-input-number v-model="config.userId" :min="0" :disabled="running" controls-position="right" style="width: 96px" />
        <span class="muted">{{ tr('密码', 'PW') }}</span><el-input v-model="config.password" type="password" show-password maxlength="8" :disabled="running" class="mono" style="width: 104px" />
        <span class="muted">CENTER_ID</span><el-input-number v-model="config.centerId" :min="0" :disabled="running" controls-position="right" style="width: 112px" />
        <el-checkbox v-model="config.encryptEnabled" :disabled="running">{{ tr('启用加密', 'Encrypt') }}</el-checkbox>
        <el-checkbox v-model="config.autoLogin" :disabled="running">{{ tr('自动登录', 'Auto Login') }}</el-checkbox>
        <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <span class="muted">{{ tr('重连间隔(ms)', 'Retry(ms)') }}</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 92px" />
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
        <div class="toolbar-group" style="flex-wrap: wrap">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ stateLabel }}</span>
          <el-tag :type="status.loggedIn ? 'success' : 'info'" size="small">{{ status.loggedIn ? tr('已登录', 'Logged In') : tr('未登录', 'Not Logged In') }}</el-tag>
          <span v-if="status.verifyCode" class="muted mono">VC={{ status.verifyCode }}</span>
          <span class="muted mono">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
          <span v-if="status.subLinkAddr" class="muted mono">SUB={{ status.subLinkAddr }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('链路与动态上报', 'Link & Dynamic Exg')" name="link">
        <div class="section-card">
          <div class="section-title">{{ tr('主链路控制 (0x1001..0x1006)', 'Main Link Control (0x1001..0x1006)') }}</div>
          <div class="toolbar-group" style="flex-wrap: wrap">
            <el-button type="primary" :disabled="!running" @click="call('login')">{{ tr('0x1001 主链路登录', '0x1001 Login') }}</el-button>
            <el-button :disabled="!running" @click="call('linktest')">{{ tr('0x1005 心跳探测', '0x1005 LinkTest') }}</el-button>
            <el-button type="warning" :disabled="!running" @click="call('logout')">{{ tr('0x1003 主链路注销', '0x1003 Logout') }}</el-button>
            <el-button :disabled="!running" @click="call('exg_ack', { plate: vehicleForm.plate, color: vehicleForm.color, startup: true })">{{ tr('0x1205 启动应答', '0x1205 Startup Ack') }}</el-button>
            <el-button :disabled="!running" @click="call('exg_ack', { plate: vehicleForm.plate, color: vehicleForm.color, startup: false })">{{ tr('0x1206 结束应答', '0x1206 End Ack') }}</el-button>
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('车辆注册 (0x1200 / 0x1201)', 'Vehicle Register (0x1200 / 0x1201)') }}</div>
          <el-form inline label-width="88px">
            <el-form-item :label="tr('车牌号', 'Plate')"><el-input v-model="vehicleForm.plate" class="mono" style="width: 112px" /></el-form-item>
            <el-form-item :label="tr('颜色', 'Color')">
              <el-select v-model="vehicleForm.color" style="width: 110px">
                <el-option v-for="o in colorOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('平台编码', 'Plat ID')"><el-input v-model="vehicleForm.platformId" class="mono" style="width: 116px" /></el-form-item>
            <el-form-item :label="tr('厂商编码', 'Prod ID')"><el-input v-model="vehicleForm.producerId" class="mono" style="width: 116px" /></el-form-item>
            <el-form-item :label="tr('型号', 'Model')"><el-input v-model="vehicleForm.model" class="mono" style="width: 108px" /></el-form-item>
            <el-form-item :label="tr('终端ID', 'Term ID')"><el-input v-model="vehicleForm.terminalId" class="mono" style="width: 108px" /></el-form-item>
            <el-form-item label="SIM"><el-input v-model="vehicleForm.sim" class="mono" style="width: 124px" /></el-form-item>
            <el-form-item>
              <el-button type="success" :disabled="!running" @click="call('register_vehicle', vehicleForm)">{{ tr('发送 0x1201 注册', 'Send 0x1201 Register') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('定位上报与周期推送 (0x1202 / 0x1203)', 'Location Upload & Periodic Push (0x1202 / 0x1203)') }}</span>
            <div class="toolbar-group">
              <el-switch v-model="autoPushLoc" :active-text="tr('周期上报', 'Auto Push')" @change="toggleAutoPush" />
              <span class="muted">{{ tr('间隔(s)', 'Every(s)') }}</span>
              <el-input-number v-model="autoPushIntervalSec" :min="1" :max="300" style="width: 82px" @change="autoPushLoc && toggleAutoPush(true)" />
            </div>
          </div>
          <el-form inline label-width="88px">
            <el-form-item :label="tr('经度', 'Lon')"><el-input-number v-model="locForm.lon" :precision="6" :step="0.001" style="width: 132px" /></el-form-item>
            <el-form-item :label="tr('纬度', 'Lat')"><el-input-number v-model="locForm.lat" :precision="6" :step="0.001" style="width: 132px" /></el-form-item>
            <el-form-item :label="tr('速度', 'Speed')"><el-input-number v-model="locForm.speed1" :min="0" :max="300" style="width: 96px" /></el-form-item>
            <el-form-item :label="tr('里程(km)', 'Odo')"><el-input-number v-model="locForm.mileage" :min="0" style="width: 106px" /></el-form-item>
            <el-form-item :label="tr('方向', 'Dir')"><el-input-number v-model="locForm.direction" :min="0" :max="359" style="width: 88px" /></el-form-item>
            <el-form-item :label="tr('补报条数', 'Hist Cnt')"><el-input-number v-model="locForm.historyCount" :min="1" :max="5" style="width: 82px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="call('report_location', { plate: vehicleForm.plate, color: vehicleForm.color, ...locForm })">{{ tr('0x1202 实时定位', '0x1202 Real Loc') }}</el-button>
              <el-button :disabled="!running" @click="call('report_history', { plate: vehicleForm.plate, color: vehicleForm.color, ...locForm, count: locForm.historyCount })">{{ tr('0x1203 补报定位', '0x1203 History') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('报警上报 (0x1400 / 0x1402)', 'Warning Report (0x1400 / 0x1402)') }}</div>
          <el-form inline label-width="88px">
            <el-form-item :label="tr('来源', 'Source')">
              <el-select v-model="warnForm.warnSrc" style="width: 126px">
                <el-option v-for="o in warnSrcOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('类型', 'Type')">
              <el-select v-model="warnForm.warnType" style="width: 150px">
                <el-option v-for="o in warnTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('报警内容', 'Content')"><el-input v-model="warnForm.content" style="width: 220px" /></el-form-item>
            <el-form-item>
              <el-button type="danger" :disabled="!running" @click="call('report_warn', { plate: vehicleForm.plate, color: vehicleForm.color, ...warnForm })">{{ tr('发送 0x1402 报警', 'Send 0x1402 Warn') }}</el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('下行收件箱', 'Downlink Inbox') + ` (${inbox.length})`" name="inbox">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('收到的查岗 / 报文 / 报警督办 / 预警', 'Received Post Queries / Info / Urges / Tips') }}</span>
            <el-button size="small" :icon="Delete" @click="call('clear_inbox')">{{ tr('清空', 'Clear') }}</el-button>
          </div>
          <el-table :data="inbox" border stripe size="small" max-height="190" :empty-text="tr('等待上级平台下发 0x9301/0x9302/0x9401/0x9402...', 'Waiting for superior downlink messages...')" @row-click="pickInboxItem">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="84" class-name="mono" />
            <el-table-column prop="subType" :label="tr('子业务', 'Sub')" width="78" class-name="mono" />
            <el-table-column prop="infoId" label="InfoID" width="76" class-name="mono" />
            <el-table-column prop="supervisionId" label="SupID" width="76" class-name="mono" />
            <el-table-column prop="plate" :label="tr('车牌', 'Plate')" width="96" class-name="mono" />
            <el-table-column prop="content" :label="tr('内容', 'Content')" min-width="180" />
            <el-table-column :label="tr('已回执', 'Replied')" width="76" align="center">
              <template #default="{ row }"><el-tag :type="row.replied ? 'success' : 'warning'" size="small">{{ row.replied ? tr('是', 'Yes') : tr('否', 'No') }}</el-tag></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('快捷应答 (点击上方记录自动填充)', 'Quick Reply (click row above to fill)') }}</div>
          <el-form inline label-width="88px">
            <el-form-item label="InfoID"><el-input-number v-model="replyForm.infoId" :min="0" style="width: 100px" /></el-form-item>
            <el-form-item :label="tr('查岗答复', 'Query Reply')"><el-input v-model="replyForm.content" style="width: 190px" /></el-form-item>
            <el-form-item :label="tr('应答人', 'Responder')"><el-input v-model="replyForm.responder" style="width: 96px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :disabled="!running" @click="call('reply_post_query', replyForm)">{{ tr('0x1301 查岗应答', '0x1301 Reply Query') }}</el-button>
            </el-form-item>
          </el-form>
          <el-form inline label-width="88px" style="margin-top: 6px">
            <el-form-item label="SupID"><el-input-number v-model="replyForm.supervisionId" :min="0" style="width: 100px" /></el-form-item>
            <el-form-item :label="tr('处理结果', 'Result')">
              <el-select v-model="replyForm.result" style="width: 145px">
                <el-option v-for="o in urgeResultOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="warning" :disabled="!running" @click="call('reply_warn_urge', { plate: vehicleForm.plate, color: vehicleForm.color, supervisionId: replyForm.supervisionId, result: replyForm.result })">{{ tr('0x1401 督办应答', '0x1401 Reply Urge') }}</el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('加密与从链路', 'Cipher & SubLink')" name="cipher">
        <div class="section-card">
          <div class="section-title">{{ tr('LCG/XOR 数据体加密参数', 'LCG/XOR Body Cipher Options') }}</div>
          <el-form inline label-width="112px">
            <el-form-item label="M1"><el-input-number v-model="config.encryptM1" :min="1" :controls="false" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item label="IA1"><el-input-number v-model="config.encryptIa1" :min="1" :controls="false" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item label="IC1"><el-input-number v-model="config.encryptIc1" :min="0" :controls="false" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item label="ENCRYPT_KEY"><el-input-number v-model="config.encryptKey" :min="1" :controls="false" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
          </el-form>
        </div>
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('可选独立从链路监听', 'Optional Separate SubLink Listener') }}</div>
          <el-form inline label-width="126px">
            <el-form-item :label="tr('启用独立从链路', 'Enable SubLink')"><el-switch v-model="config.enableSubLink" :disabled="running" /></el-form-item>
            <el-form-item :label="tr('从链路IP', 'DownLink IP')"><el-input v-model="config.downLinkIp" :disabled="running" class="mono" style="width: 136px" /></el-form-item>
            <el-form-item :label="tr('从链路端口', 'DownLink Port')"><el-input-number v-model="config.downLinkPort" :min="0" :max="65535" :disabled="running" style="width: 112px" /></el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX', 'Raw HEX')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('发送自定义完整 JT/T 809 帧 (5B ... 5D)', 'Send Custom JT/T 809 Frame (5B ... 5D)') }}</div>
          <el-input v-model="rawHex" type="textarea" :rows="4" class="mono" placeholder="5B ... 5D" />
          <div style="margin-top: 8px">
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="call('send_raw', { hex: rawHex })">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
          </div>
          <div v-if="lastResult?.reqHex" style="margin-top: 10px">
            <div class="muted">{{ tr('最近发送 HEX (已脱敏):', 'Last TX HEX (redacted):') }}</div>
            <div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
