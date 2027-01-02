<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, FolderOpened, Plus, Delete, Bell } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 5060,
  transport: 'udp',
  serverId: '34020000002000000001',
  realm: '3402000000',
  deviceId: '34020000001320000001',
  deviceName: 'ProtoSim-IPC',
  password: '',
  manufacturer: 'ProtoSim',
  model: 'PS-IPC-28181',
  firmware: 'V1.0.0',
  expires: 3600,
  keepaliveIntervalSec: 30,
  catalogPartSize: 2,
  autoRegister: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  requestTimeoutMs: 5000,
  h264FilePath: '',
  synthWidth: 128,
  synthHeight: 96,
  synthFps: 10,
  synthGop: 10,
  rtpPayloadMax: 1400,
  logMediaEveryN: 15,
  channels: [],
})

const status = reactive({
  state: 'stopped',
  connected: false,
  registered: false,
  remoteAddr: '',
  transport: 'UDP',
  deviceId: '',
  lastRegisterAt: '',
  lastKeepalive: '',
  lastPtz: '',
  lastError: '',
  h264Source: 'synth',
  keepalivesSent: 0,
  alarmsSent: 0,
  ptzReceived: 0,
  rtpPacketsSent: 0,
  psPacksSent: 0,
  activeStreams: [],
})

const alarmForm = reactive({
  channelId: '34020000001310000001',
  priority: '2',
  method: '5',
  description: 'Motion detected',
})

const rawSip = ref(
  'MESSAGE sip:34020000002000000001@3402000000 SIP/2.0\r\n' +
  'Via: SIP/2.0/UDP 127.0.0.1:5061;rport;branch=z9hG4bKdemo01\r\n' +
  'From: <sip:34020000001320000001@3402000000>;tag=abc123\r\n' +
  'To: <sip:34020000002000000001@3402000000>\r\n' +
  'Call-ID: raw-demo-1@34020000001320000001\r\n' +
  'CSeq: 1 MESSAGE\r\n' +
  'Max-Forwards: 70\r\n' +
  'Content-Type: Application/MANSCDP+xml\r\n\r\n' +
  '<?xml version="1.0" encoding="UTF-8"?>\r\n<Notify><CmdType>Keepalive</CmdType><SN>1</SN><DeviceID>34020000001320000001</DeviceID><Status>OK</Status></Notify>'
)

const transportOptions = computed(() => [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP' },
])

const alarmPriorityOptions = computed(() => [
  { value: '1', label: tr('1 - 一级警情', '1 - Critical') },
  { value: '2', label: tr('2 - 二级警情', '2 - High') },
  { value: '3', label: tr('3 - 三级警情', '3 - Medium') },
  { value: '4', label: tr('4 - 四级警情', '4 - Low') },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return status.registered ? tr('已注册', 'Registered') : tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 5060,
    expires: Number(config.expires) || 3600,
    keepaliveIntervalSec: Number(config.keepaliveIntervalSec) || 0,
    catalogPartSize: Number(config.catalogPartSize) || 0,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    synthWidth: Number(config.synthWidth) || 128,
    synthHeight: Number(config.synthHeight) || 96,
    synthFps: Number(config.synthFps) || 10,
    synthGop: Number(config.synthGop) || 10,
    rtpPayloadMax: Number(config.rtpPayloadMax) || 1400,
    logMediaEveryN: Number(config.logMediaEveryN) || 15,
    channels: Array.isArray(config.channels) ? config.channels.map((c) => ({ ...c })) : [],
  }
}
defineExpose({ buildConfigPayload })

function applySnap(snap, includeConfig = false) {
  if (!snap) return
  if (snap.status) Object.assign(status, snap.status)
  if (includeConfig && snap.config) {
    Object.assign(config, {
      ...snap.config,
      channels: Array.isArray(snap.config.channels) ? snap.config.channels.map((c) => ({ ...c })) : [],
    })
    if (config.channels.length > 0 && !alarmForm.channelId) {
      alarmForm.channelId = config.channels[0].deviceId
    }
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applySnap(await invoke('get_snapshot'), includeConfig)
  } catch {}
}

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发重连', 'Reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onRegister(expires) {
  try {
    const res = await invoke('register', { expires })
    applySnap(res, false)
    ElMessage.success(expires === 0 ? tr('已发送注销', 'Unregistered') : tr('已发送注册', 'Register completed'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onKeepalive() {
  try {
    applySnap(await invoke('send_keepalive'), false)
    ElMessage.success(tr('心跳已发送', 'Keepalive sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendAlarm() {
  try {
    applySnap(await invoke('send_alarm', { ...alarmForm }), false)
    ElMessage.success(tr('报警通知已发送', 'Alarm sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onStopStream(callId = '') {
  try {
    applySnap(await invoke('stop_stream', { callId }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRawSip() {
  try {
    applySnap(await invoke('send_raw_sip', { raw: rawSip.value }), false)
    ElMessage.success(tr('原始 SIP 已发送', 'Raw SIP sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addChannel() {
  const idx = config.channels.length + 1
  config.channels.push({
    deviceId: `${config.realm || '3402000000'}131000${String(idx).padStart(4, '0')}`,
    parentId: config.deviceId,
    name: `Camera ${idx}`,
    manufacturer: config.manufacturer || 'ProtoSim',
    model: config.model || 'PS-IPC-28181',
    owner: 'ProtoSim',
    civilCode: config.realm || '3402000000',
    address: `Gate-${String(idx).padStart(2, '0')}`,
    parental: 0,
    safetyWay: 0,
    registerWay: 1,
    secrecy: 0,
    status: 'ON',
  })
}

async function applyChannels() {
  try {
    applySnap(await invoke('update_channels', { channels: config.channels }), false)
    ElMessage.success(tr('通道列表已更新', 'Channels updated'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function pickH264() {
  try {
    const chosen = await pickOpenFile(tr('选择 H.264 Annex-B 文件', 'Select H.264 Annex-B File'), '*.h264')
    if (chosen) config.h264FilePath = chosen
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('gbt28181:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr('设备连接与 SIP 注册', 'Device Connection & SIP Register') }}</span>
        <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
          <span class="status-pill" :class="status.state === 'connected' ? 'ok' : status.state === 'reconnecting' ? 'warn' : ''">
            {{ statusLabel }}
          </span>
          <el-button size="small" type="primary" :disabled="!running" @click="onRegister(config.expires)">{{ tr('注册 REGISTER', 'REGISTER') }}</el-button>
          <el-button size="small" :disabled="!running" @click="onRegister(0)">{{ tr('注销 (0)', 'Unregister') }}</el-button>
          <el-button v-if="config.transport === 'tcp'" size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="116px">
        <el-form-item :label="tr('平台地址', 'Server Host')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 136px" />
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 100px" />
        </el-form-item>
        <el-form-item :label="tr('传输协议', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 88px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="config.transport === 'tcp'" :label="tr('自动重连', 'Auto Reconnect')">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" />
        </el-form-item>
        <el-form-item v-if="config.transport === 'tcp'" :label="tr('重连间隔(ms)', 'Interval(ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 108px" />
        </el-form-item>
        <el-form-item :label="tr('平台国标 ID', 'Server ID')">
          <el-input v-model="config.serverId" :disabled="running" class="mono" style="width: 196px" />
        </el-form-item>
        <el-form-item :label="tr('设备国标 ID', 'Device ID')">
          <el-input v-model="config.deviceId" :disabled="running" class="mono" style="width: 196px" />
        </el-form-item>
        <el-form-item :label="tr('域 (Realm)', 'Realm')">
          <el-input v-model="config.realm" :disabled="running" class="mono" style="width: 132px" />
        </el-form-item>
        <el-form-item :label="tr('认证密码', 'Password')">
          <el-input v-model="config.password" show-password :disabled="running" style="width: 132px" />
        </el-form-item>
        <el-form-item :label="tr('心跳周期(s)', 'Keepalive(s)')">
          <el-input-number v-model="config.keepaliveIntervalSec" :min="0" :max="3600" :disabled="running" style="width: 96px" />
        </el-form-item>
        <el-form-item :label="tr('启动自动注册', 'Auto Register')">
          <el-switch v-model="config.autoRegister" :disabled="running" />
        </el-form-item>
        <el-form-item :label="tr('H.264 码流文件', 'H.264 File')">
          <el-input v-model="config.h264FilePath" :disabled="running" class="mono" :placeholder="tr('留空使用合成 I_PCM/P_Skip 彩条', 'Empty = synth I_PCM/P_Skip')" style="width: 240px" />
          <el-button size="small" :icon="FolderOpened" :disabled="running" style="margin-left: 6px" @click="pickH264">{{ tr('选择', 'Browse') }}</el-button>
        </el-form-item>
      </el-form>
      <div v-if="status.lastError" class="err mono" style="font-size: 12px">{{ status.lastError }}</div>
    </div>

    <div class="stat-grid">
      <div class="stat-card"><div class="stat-label">{{ tr('视频源', 'H.264 Source') }}</div><div class="stat-val ok">{{ status.h264Source }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('心跳 / 报警', 'KA / Alarm') }}</div><div class="stat-val">{{ status.keepalivesSent }} / {{ status.alarmsSent }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('收到 PTZ', 'PTZ Recv') }}</div><div class="stat-val">{{ status.ptzReceived }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('发送 RTP / PS', 'RTP / PS Sent') }}</div><div class="stat-val ok">{{ status.rtpPacketsSent }} / {{ status.psPacksSent }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('最近心跳', 'Last KA') }}</div><div class="stat-val mono" style="font-size: 13px">{{ status.lastKeepalive || '—' }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('最近 PTZ', 'Last PTZ') }}</div><div class="stat-val mono" style="font-size: 12px">{{ status.lastPtz || '—' }}</div></div>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr('模拟通道列表 (Catalog 应答)', 'Simulated Channels (Catalog)') }}</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addChannel">{{ tr('添加通道', 'Add Channel') }}</el-button>
          <el-button size="small" type="primary" @click="applyChannels">{{ tr('应用通道', 'Apply') }}</el-button>
        </div>
      </div>
      <el-table :data="config.channels" border size="small">
        <el-table-column :label="tr('通道国标 ID', 'Channel ID')" min-width="190">
          <template #default="{ row }"><el-input v-model="row.deviceId" size="small" class="mono" /></template>
        </el-table-column>
        <el-table-column :label="tr('名称', 'Name')" width="130">
          <template #default="{ row }"><el-input v-model="row.name" size="small" /></template>
        </el-table-column>
        <el-table-column :label="tr('状态', 'Status')" width="84">
          <template #default="{ row }">
            <el-select v-model="row.status" size="small">
              <el-option value="ON" label="ON" />
              <el-option value="OFF" label="OFF" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column :label="tr('位置', 'Location')" width="120">
          <template #default="{ row }"><el-input v-model="row.address" size="small" /></template>
        </el-table-column>
        <el-table-column width="50" align="center">
          <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="config.channels.splice($index, 1)" /></template>
        </el-table-column>
      </el-table>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr('主动上报 (心跳 / 报警)', 'Keepalive & Alarm Notify') }}</span>
        <el-button size="small" :disabled="!running" @click="onKeepalive">{{ tr('发送心跳 Keepalive', 'Send Keepalive') }}</el-button>
      </div>
      <el-form inline label-width="90px">
        <el-form-item :label="tr('通道 ID', 'Channel')">
          <el-input v-model="alarmForm.channelId" class="mono" size="small" style="width: 192px" />
        </el-form-item>
        <el-form-item :label="tr('警情级别', 'Priority')">
          <el-select v-model="alarmForm.priority" size="small" style="width: 140px">
            <el-option v-for="o in alarmPriorityOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('报警描述', 'Description')">
          <el-input v-model="alarmForm.description" size="small" style="width: 180px" />
        </el-form-item>
        <el-form-item>
          <el-button size="small" type="warning" :icon="Bell" :disabled="!running" @click="onSendAlarm">{{ tr('上报报警', 'Send Alarm') }}</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr('推流状态 (由平台 INVITE 触发)', 'Active PS/RTP Outgoing Streams') }}</span>
        <el-button size="small" :disabled="!status.activeStreams.length" @click="onStopStream('')">{{ tr('全部停止', 'Stop All') }}</el-button>
      </div>
      <el-table :data="status.activeStreams" border size="small" :empty-text="tr('当前无推流任务', 'No active outgoing streams')">
        <el-table-column prop="channelId" :label="tr('通道 ID', 'Channel')" min-width="175" class-name="mono" />
        <el-table-column prop="ssrc" label="SSRC" width="110" class-name="mono" />
        <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="100" class-name="mono" />
        <el-table-column prop="targetAddr" :label="tr('目标地址', 'Target')" min-width="135" class-name="mono" />
        <el-table-column prop="source" :label="tr('码流源', 'Source')" width="72" align="center" />
        <el-table-column prop="rtpPackets" label="RTP" width="66" align="right" class-name="mono" />
        <el-table-column prop="psPacks" label="PS" width="58" align="right" class-name="mono" />
        <el-table-column :label="tr('操作', 'Action')" width="74" align="center">
          <template #default="{ row }"><el-button link type="danger" @click="onStopStream(row.callId)">{{ tr('停止', 'Stop') }}</el-button></template>
        </el-table-column>
      </el-table>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr('原始 SIP 报文发送', 'Raw SIP Sender') }}</span>
        <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="onSendRawSip">{{ tr('发送', 'Send') }}</el-button>
      </div>
      <el-input v-model="rawSip" type="textarea" :rows="6" class="mono" />
    </div>
  </div>
</template>
