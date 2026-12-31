<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Connection, Camera, Bell, Position } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('overview')

const config = reactive({
  host: '127.0.0.1',
  port: 8080,
  transport: 'http',
  insecureSkipVerify: true,
  userName: 'admin',
  password: 'onvif123',
  useWsse: false,
  profileToken: 'Profile_1',
  discoveryHost: '239.255.255.250',
  discoveryPort: 3702,
  discoveryTimeoutMs: 1500,
  discoveryMulticast: true,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  lastError: '',
  systemTime: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  reconnectCount: 0,
})

const deviceInfo = reactive({
  manufacturer: '',
  model: '',
  firmwareVersion: '',
  serialNumber: '',
  hardwareId: '',
})

const capabilities = reactive({
  deviceXAddr: '',
  mediaXAddr: '',
  ptzXAddr: '',
  eventsXAddr: '',
})

const ptz = reactive({ pan: 0, tilt: 0, zoom: 0, moveStatus: 'IDLE', utcTime: '' })
const profiles = ref([])
const presets = ref([])
const events = ref([])
const discovered = ref([])
const history = ref([])
const lastStreamUri = ref('')
const lastSnapshotUri = ref('')
const lastSnapshotUrl = ref('')
const subscriptionRef = ref('')
const presetName = ref('Preset_Custom')
const rawReq = reactive({
  servicePath: '/onvif/device_service',
  action: 'http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation',
  bodyXml: '<tds:GetDeviceInformation/>',
  useWsse: false,
})
const rawResp = ref('')

const transportOptions = computed(() => [
  { value: 'http', label: 'HTTP' },
  { value: 'https', label: 'HTTPS' },
])

const servicePathOptions = computed(() => [
  { value: '/onvif/device_service', label: '/onvif/device_service' },
  { value: '/onvif/media_service', label: '/onvif/media_service' },
  { value: '/onvif/ptz_service', label: '/onvif/ptz_service' },
  { value: '/onvif/event_service', label: '/onvif/event_service' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function onTransportChange(val) {
  if (val === 'https' && config.port === 8080) {
    config.port = 8443
  } else if (val === 'http' && config.port === 8443) {
    config.port = 8080
  }
}

function buildConfigPayload() {
  return {
    ...config,
    transport: config.transport === 'https' ? 'https' : 'http',
    port: Number(config.port) || (config.transport === 'https' ? 8443 : 8080),
    discoveryPort: Number(config.discoveryPort) || 3702,
    discoveryTimeoutMs: Number(config.discoveryTimeoutMs) || 1500,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.deviceInfo) Object.assign(deviceInfo, s.deviceInfo)
  if (s.capabilities) Object.assign(capabilities, s.capabilities)
  if (s.ptz) Object.assign(ptz, s.ptz)
  if (Array.isArray(s.profiles)) profiles.value = s.profiles
  if (Array.isArray(s.presets)) presets.value = s.presets
  if (Array.isArray(s.events)) events.value = s.events
  if (Array.isArray(s.discovered)) discovered.value = s.discovered
  if (Array.isArray(s.history)) history.value = s.history
  if (s.lastStreamUri !== undefined) lastStreamUri.value = s.lastStreamUri
  if (s.lastSnapshotUri !== undefined) lastSnapshotUri.value = s.lastSnapshotUri
  if (s.lastSnapshotUrl !== undefined) lastSnapshotUrl.value = s.lastSnapshotUrl
  if (s.subscriptionRef !== undefined) subscriptionRef.value = s.subscriptionRef
  if (s.lastRawXml !== undefined && !rawResp.value) rawResp.value = s.lastRawXml
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function loadSnapshot(includeConfig = false) {
  try {
    applySnap(await invoke('get_snapshot'), includeConfig)
  } catch {}
}

async function onProbe() {
  try {
    const r = await invoke('probe_discovery', {
      host: config.discoveryHost,
      port: Number(config.discoveryPort) || 3702,
      timeoutMs: Number(config.discoveryTimeoutMs) || 1500,
      types: 'dn:NetworkVideoTransmitter',
    })
    discovered.value = r?.devices || []
    ElMessage.success(tr(`发现 ${discovered.value.length} 台设备`, `Found ${discovered.value.length} device(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function useDiscovered(row) {
  if (props.running) return
  if (row.host) config.host = row.host
  if (row.port) config.port = row.port
  if (row.scheme === 'https' || row.scheme === 'http') config.transport = row.scheme
  ElMessage.info(`${config.transport}://${config.host}:${config.port}`)
}

async function onDiscoverConnect() {
  try {
    applySnap(await invoke('discover_connect'), false)
    ElMessage.success(tr('已完成设备探测与 Profiles 拉取', 'Discovery & profile fetch completed'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发重连', 'Reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onFetchSnapshot() {
  try {
    const r = await invoke('fetch_snapshot', { profileToken: config.profileToken })
    if (r?.dataUrl) lastSnapshotUrl.value = r.dataUrl
    ElMessage.success(tr(`抓拍成功 (${r.size} B)`, `Snapshot fetched (${r.size} B)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function ptzRel(dx, dy, dz = 0) {
  try {
    applySnap(await invoke('ptz_relative_move', { profileToken: config.profileToken, dx, dy, dz }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function ptzStop() {
  try {
    applySnap(await invoke('ptz_stop', { profileToken: config.profileToken }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function ptzRefreshPresets() {
  try {
    const list = await invoke('ptz_get_presets', { profileToken: config.profileToken })
    if (Array.isArray(list)) presets.value = list
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function ptzSavePreset() {
  try {
    const r = await invoke('ptz_set_preset', { profileToken: config.profileToken, presetName: presetName.value })
    ElMessage.success(tr(`已保存预置点 ${r.presetToken}`, `Saved preset ${r.presetToken}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function ptzGoto(token) {
  try {
    applySnap(await invoke('ptz_goto_preset', { profileToken: config.profileToken, presetToken: token }), false)
    ElMessage.success(tr(`已调用预置点 ${token}`, `Moved to ${token}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSubscribe() {
  try {
    const r = await invoke('create_pull_point')
    if (r?.subscriptionRef) subscriptionRef.value = r.subscriptionRef
    ElMessage.success(tr('PullPoint 订阅已创建', 'PullPoint subscription created'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPullEvents() {
  try {
    const r = await invoke('pull_messages', { timeout: 'PT1S', limit: 20 })
    const n = (r?.events || []).length
    await loadSnapshot(false)
    ElMessage.success(tr(`拉取到 ${n} 条事件`, `Pulled ${n} event(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRaw() {
  try {
    const r = await invoke('raw_soap', { ...rawReq })
    rawResp.value = r?.response || ''
    ElMessage.success(`HTTP ${r?.statusCode}`)
  } catch (e) {
    ElMessage.error(formatError(e))
    await loadSnapshot(false)
  }
}

const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('onvif:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(() => { if (props.running) loadSnapshot(false) }, 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: auto">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span
            class="status-pill"
            :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"
          >
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span class="muted mono" style="font-size: 11px">
            TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }} RECONN={{ status.reconnectCount }}
          </span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" type="primary" :icon="Connection" :disabled="!status.connected" @click="onDiscoverConnect">{{ tr('一键发现并拉取', 'Discover & Fetch') }}</el-button>
          <el-button size="small" :icon="Camera" :disabled="!status.connected" @click="onFetchSnapshot">{{ tr('抓拍快照', 'Snapshot') }}</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="88px" size="small">
        <el-form-item :label="tr('设备地址', 'Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 88px" @change="onTransportChange">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 98px" /></el-form-item>
        <el-form-item v-if="config.transport === 'https'" :label="tr('跳过证书校验', 'Skip TLS')"><el-checkbox v-model="config.insecureSkipVerify" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('WSSE 鉴权', 'WSSE Auth')"><el-checkbox v-model="config.useWsse" /></el-form-item>
        <el-form-item :label="tr('用户名', 'User')"><el-input v-model="config.userName" class="mono" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Pass')"><el-input v-model="config.password" show-password style="width: 115px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 260px">
      <el-tab-pane :label="tr('设备与媒体', 'Device & Media')" name="overview">
        <div style="display: grid; grid-template-columns: 1fr 240px; gap: 8px; margin-bottom: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('设备信息与能力地址', 'Device Info & Capabilities') }}</div>
            <div class="mono" style="font-size: 12px; display: grid; grid-template-columns: 1fr 1fr; gap: 4px 14px">
              <span>{{ tr('厂商', 'Vendor') }}: {{ deviceInfo.manufacturer || '—' }}</span>
              <span>{{ tr('型号', 'Model') }}: {{ deviceInfo.model || '—' }}</span>
              <span>{{ tr('固件', 'Firmware') }}: {{ deviceInfo.firmwareVersion || '—' }}</span>
              <span>{{ tr('序列号', 'Serial') }}: {{ deviceInfo.serialNumber || '—' }}</span>
              <span>{{ tr('UTC 时间', 'UTC Time') }}: {{ status.systemTime || '—' }}</span>
              <span>{{ tr('RTSP 流', 'RTSP URI') }}: {{ lastStreamUri || '—' }}</span>
            </div>
          </div>
          <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 6px">
            <img v-if="lastSnapshotUrl" :src="lastSnapshotUrl" alt="Snapshot" style="width: 220px; height: 150px; object-fit: contain; border-radius: 4px; background: #111" />
            <div v-else class="muted" style="font-size: 12px">{{ tr('暂无抓拍图像', 'No snapshot yet') }}</div>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title">{{ tr(`Media Profiles (${profiles.length})`, `Media Profiles (${profiles.length})`) }}</div>
          <el-table :data="profiles" border stripe size="small" max-height="150" :empty-text="tr('点击「一键发现并拉取」获取 Profiles', 'Click Discover & Fetch')">
            <el-table-column prop="token" label="Token" width="100" class-name="mono" />
            <el-table-column prop="name" :label="tr('名称', 'Name')" width="110" />
            <el-table-column prop="encoding" :label="tr('编码', 'Codec')" width="70" class-name="mono" />
            <el-table-column :label="tr('分辨率', 'Res')" width="105" class-name="mono">
              <template #default="{ row }">{{ row.width }}×{{ row.height }}</template>
            </el-table-column>
            <el-table-column prop="streamUri" :label="tr('RTSP 流地址', 'RTSP URI')" min-width="190" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('WS-Discovery 局域网探测', 'WS-Discovery Probe') }}</span>
            <div class="toolbar-group">
              <el-input v-model="config.discoveryHost" size="small" class="mono" style="width: 130px" />
              <el-input-number v-model="config.discoveryPort" size="small" :min="1" :max="65535" style="width: 90px" />
              <el-button size="small" type="primary" :icon="Search" @click="onProbe">{{ tr('探测', 'Probe') }}</el-button>
            </div>
          </div>
          <el-table :data="discovered" border stripe size="small" max-height="130" :empty-text="tr('暂未探测到设备', 'No devices discovered')">
            <el-table-column prop="uuid" label="UUID" min-width="180" class-name="mono" />
            <el-table-column prop="xaddrs" label="XAddrs" min-width="200" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="84" align="center">
              <template #default="{ row }"><el-button link type="primary" @click="useDiscovered(row)">{{ tr('填入', 'Use') }}</el-button></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('云台 PTZ', 'PTZ')" name="ptz">
        <div style="display: grid; grid-template-columns: 280px 1fr; gap: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('云台控制', 'PTZ Controls') }}</div>
            <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin-bottom: 8px">
              <el-button :disabled="!status.connected" @click="ptzRel(-0.1, 0.1)">↖</el-button>
              <el-button :disabled="!status.connected" @click="ptzRel(0, 0.1)">↑</el-button>
              <el-button :disabled="!status.connected" @click="ptzRel(0.1, 0.1)">↗</el-button>
              <el-button :disabled="!status.connected" @click="ptzRel(-0.1, 0)">←</el-button>
              <el-button type="danger" :disabled="!status.connected" @click="ptzStop">STOP</el-button>
              <el-button :disabled="!status.connected" @click="ptzRel(0.1, 0)">→</el-button>
              <el-button :disabled="!status.connected" @click="ptzRel(-0.1, -0.1)">↙</el-button>
              <el-button :disabled="!status.connected" @click="ptzRel(0, -0.1)">↓</el-button>
              <el-button :disabled="!status.connected" @click="ptzRel(0.1, -0.1)">↘</el-button>
            </div>
            <div style="display: flex; gap: 6px; margin-bottom: 8px">
              <el-button style="flex: 1" :disabled="!status.connected" @click="ptzRel(0, 0, 0.1)">Zoom +</el-button>
              <el-button style="flex: 1" :disabled="!status.connected" @click="ptzRel(0, 0, -0.1)">Zoom -</el-button>
            </div>
            <div class="mono muted" style="font-size: 12px">
              P={{ Number(ptz.pan).toFixed(2) }} T={{ Number(ptz.tilt).toFixed(2) }} Z={{ Number(ptz.zoom).toFixed(2) }} · {{ ptz.moveStatus }}
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('预置点管理', 'Presets') }}</span>
              <div class="toolbar-group">
                <el-input v-model="presetName" size="small" style="width: 130px" :placeholder="tr('预置点名称', 'Preset Name')" />
                <el-button size="small" type="primary" :disabled="!status.connected" @click="ptzSavePreset">{{ tr('保存当前位置', 'Set Preset') }}</el-button>
                <el-button size="small" :icon="Refresh" :disabled="!status.connected" @click="ptzRefreshPresets">{{ tr('刷新', 'Refresh') }}</el-button>
              </div>
            </div>
            <el-table :data="presets" border stripe size="small" max-height="220" :empty-text="tr('点击刷新获取预置点', 'Click Refresh')">
              <el-table-column prop="token" label="Token" width="95" class-name="mono" />
              <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="100" />
              <el-table-column label="P / T / Z" width="145" class-name="mono">
                <template #default="{ row }">{{ Number(row.pan).toFixed(2) }} / {{ Number(row.tilt).toFixed(2) }} / {{ Number(row.zoom).toFixed(2) }}</template>
              </el-table-column>
              <el-table-column :label="tr('操作', 'Action')" width="84" align="center">
                <template #default="{ row }"><el-button link type="primary" :icon="Position" :disabled="!status.connected" @click="ptzGoto(row.token)">{{ tr('调用', 'Goto') }}</el-button></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('事件 PullPoint', 'Events')" name="events">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span class="mono" style="font-size: 12px">{{ tr('订阅引用: ', 'Sub Ref: ') }}{{ subscriptionRef || '—' }}</span>
            <div class="toolbar-group">
              <el-button size="small" type="primary" :icon="Bell" :disabled="!status.connected" @click="onSubscribe">{{ tr('创建订阅', 'Subscribe') }}</el-button>
              <el-button size="small" :icon="Refresh" :disabled="!status.connected" @click="onPullEvents">{{ tr('拉取消息', 'PullMessages') }}</el-button>
            </div>
          </div>
          <el-table :data="events" border stripe size="small" max-height="250" :empty-text="tr('暂无事件消息', 'No events')">
            <el-table-column prop="utcTime" :label="tr('时间', 'UTC')" width="165" class-name="mono" />
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" min-width="200" class-name="mono" />
            <el-table-column prop="source" :label="tr('源', 'Source')" width="120" class-name="mono" />
            <el-table-column :label="tr('状态', 'State')" width="70" align="center">
              <template #default="{ row }"><el-tag size="small" :type="row.state ? 'warning' : 'success'">{{ mapStatus(row.state ? '是' : '否') }}</el-tag></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('SOAP 调试', 'Raw SOAP')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <el-form inline size="small">
            <el-form-item :label="tr('端点', 'Endpoint')">
              <el-select v-model="rawReq.servicePath" filterable allow-create style="width: 195px">
                <el-option v-for="o in servicePathOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="Action"><el-input v-model="rawReq.action" class="mono" style="width: 310px" /></el-form-item>
            <el-form-item label="WSSE"><el-checkbox v-model="rawReq.useWsse" /></el-form-item>
            <el-form-item><el-button type="primary" :disabled="!status.connected" @click="onSendRaw">{{ tr('发送', 'Send') }}</el-button></el-form-item>
          </el-form>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
            <el-input v-model="rawReq.bodyXml" type="textarea" :rows="9" class="mono" :placeholder="tr('SOAP Body XML', 'SOAP Body XML')" />
            <el-input v-model="rawResp" type="textarea" :rows="9" readonly class="mono" :placeholder="tr('脱敏后的 SOAP 响应 XML', 'Redacted SOAP Response XML')" />
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
