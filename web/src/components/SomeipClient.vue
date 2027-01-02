<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Search, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('sd')

const config = reactive({
  host: '127.0.0.1',
  port: 30490,
  transport: 'tcp',
  sdEnabled: true,
  sdPort: 0,
  sdMulticastEnabled: false,
  sdMulticastGroup: '224.224.224.245',
  clientId: 1,
  localPort: 0,
  requestTimeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  localAddr: '',
  sdAddr: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const offers = ref([])
const subscriptions = ref([])
const notifications = ref([])
const lastRpc = ref(null)
const services = ref([])

const findForm = reactive({
  serviceId: '0xFFFF',
  instanceId: '0xFFFF',
  majorVersion: '0xFF',
  minorVersion: '0xFFFFFFFF',
})

const subForm = reactive({
  serviceId: '0x1234',
  instanceId: '0x0001',
  eventgroupId: '0x0001',
  majorVersion: 1,
  ttl: 10,
  useTcp: true,
})

const rpcForm = reactive({
  preset: '1234:0001',
  serviceId: '0x1234',
  methodId: '0x0001',
  interfaceVersion: 1,
  messageType: 0,
  payloadFormat: 'hex',
  payloadHex: '',
  payloadText: '',
  payloadFloat: 22.5,
  payloadByte: 1,
})

const rawHex = ref('FFFF8100000000240000000101010200C00000000000001000000000FFFFFFFFFF000003FFFFFFFF00000000')

const hex4 = (n) => '0x' + Number(n || 0).toString(16).toUpperCase().padStart(4, '0')

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
])

const msgTypeOptions = computed(() => [
  { value: 0, label: '0x00 REQUEST' },
  { value: 1, label: '0x01 REQUEST_NO_RETURN' },
])

const payloadFormatOptions = computed(() => [
  { value: 'hex', label: 'HEX' },
  { value: 'text', label: 'UTF-8 / ASCII' },
  { value: 'float32_be', label: 'Float32 BE' },
  { value: 'uint8', label: 'UInt8 (1B)' },
])

const rpcPresets = computed(() => [
  { value: '1234:0001', label: '0x1234.0001 GetSpeed [R/R]', serviceId: '0x1234', methodId: '0x0001', ver: 1, msgType: 0, fmt: 'hex', hex: '' },
  { value: '1234:0002', label: '0x1234.0002 SetDriveMode [R/R]', serviceId: '0x1234', methodId: '0x0002', ver: 1, msgType: 0, fmt: 'uint8', byte: 2 },
  { value: '1234:0003', label: '0x1234.0003 ResetTrip [NO_RET]', serviceId: '0x1234', methodId: '0x0003', ver: 1, msgType: 1, fmt: 'hex', hex: '' },
  { value: '2000:0001', label: '0x2000.0001 GetCabinTemp [R/R]', serviceId: '0x2000', methodId: '0x0001', ver: 1, msgType: 0, fmt: 'hex', hex: '' },
  { value: '2000:0002', label: '0x2000.0002 SetTargetTemp [R/R]', serviceId: '0x2000', methodId: '0x0002', ver: 1, msgType: 0, fmt: 'float32_be', fval: 21.5 },
  { value: '2000:0003', label: '0x2000.0003 ToggleAC [R/R]', serviceId: '0x2000', methodId: '0x0003', ver: 1, msgType: 0, fmt: 'hex', hex: '' },
])

const stateLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('已停止')
  }
})

function applyPreset(val) {
  const p = rpcPresets.value.find((x) => x.value === val)
  if (!p) return
  rpcForm.serviceId = p.serviceId
  rpcForm.methodId = p.methodId
  rpcForm.interfaceVersion = p.ver
  rpcForm.messageType = p.msgType
  rpcForm.payloadFormat = p.fmt
  if (p.hex !== undefined) rpcForm.payloadHex = p.hex
  if (p.byte !== undefined) rpcForm.payloadByte = p.byte
  if (p.fval !== undefined) rpcForm.payloadFloat = p.fval
}

function selectOffer(row) {
  subForm.serviceId = hex4(row.serviceId)
  subForm.instanceId = hex4(row.instanceId)
  subForm.majorVersion = row.majorVersion
  subForm.useTcp = row.l4Proto === 6 || config.transport === 'tcp'
  rpcForm.serviceId = hex4(row.serviceId)
  rpcForm.interfaceVersion = row.majorVersion
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 30490,
    sdPort: Number(config.sdPort) || 0,
    clientId: Number(config.clientId) || 1,
    localPort: Number(config.localPort) || 0,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 3000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.offers)) offers.value = s.offers
  if (Array.isArray(s.subscriptions)) subscriptions.value = s.subscriptions
  if (Array.isArray(s.notifications)) notifications.value = s.notifications
  if (Array.isArray(s.services)) services.value = s.services
  if (s.lastRpc !== undefined) lastRpc.value = s.lastRpc
}

async function runCmd(method, params, okMsg) {
  try {
    const r = await invoke(method, params || {})
    applySnap(r)
    if (okMsg) ElMessage.success(okMsg)
    return r
  } catch (e) {
    ElMessage.error(formatError(e))
    return null
  }
}

async function doFind() {
  await runCmd('find_service', { ...findForm }, tr('已发送 FindService', 'Sent FindService'))
}
async function doSubscribe() {
  await runCmd('subscribe_eventgroup', {
    ...subForm,
    ttl: Number(subForm.ttl) || 10,
    useTcp: config.transport === 'tcp' ? Boolean(subForm.useTcp) : false,
  }, tr('已发送 SubscribeEventgroup', 'Sent SubscribeEventgroup'))
}
async function doStopSub(row) {
  await runCmd('stop_subscribe', {
    serviceId: row.serviceId,
    instanceId: row.instanceId,
    eventgroupId: row.eventgroupId,
    majorVersion: row.majorVersion,
  }, tr('已发送 StopSubscribe (TTL=0)', 'Sent StopSubscribe (TTL=0)'))
}
async function doRpc(overrides = null) {
  const payload = overrides ? { ...rpcForm, ...overrides } : { ...rpcForm }
  const r = await runCmd('send_request', payload)
  if (r?.result) {
    lastRpc.value = r.result
    if (r.result.isError) ElMessage.warning(`${r.result.messageTypeName}: ${r.result.returnCodeDesc}`)
    else if (r.result.noResponse) ElMessage.success(tr('已发送 REQUEST_NO_RETURN', 'Sent REQUEST_NO_RETURN'))
    else ElMessage.success(`${r.result.returnCodeName} (${r.result.latencyMs}ms)`)
  }
}
async function doReconnect() {
  await runCmd('reconnect', null, tr('正在触发手动重连...', 'Triggering manual reconnect...'))
}

const unsubs = []
onMounted(async () => {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    applySnap(s)
    subForm.useTcp = config.transport === 'tcp'
  } catch {}
  unsubs.push(onEvent('someip:client', (p) => applySnap(p)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.state === 'connected' }">
          <span class="dot"></span>{{ stateLabel }}
        </span>
        <span class="muted mono" style="font-size: 12px">
          TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}
          <span v-if="status.sdAddr"> · SD={{ status.sdAddr }}</span>
        </span>
        <el-button v-if="config.transport === 'tcp'" size="small" :icon="Refresh" :disabled="!running" @click="doReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="104px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端地址', 'Server Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层协议', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 90px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 104px" /></el-form-item>
        <el-form-item label="ClientID"><el-input-number v-model="config.clientId" :min="0" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('启用 SD', 'Enable SD')"><el-switch v-model="config.sdEnabled" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('SD 端口', 'SD Port')"><el-input-number v-model="config.sdPort" :min="0" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <template v-if="config.transport === 'tcp'">
          <el-form-item><el-checkbox v-model="config.autoReconnect">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox></el-form-item>
          <el-form-item :label="tr('重连间隔(ms)', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" style="width: 104px" /></el-form-item>
        </template>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('SD 服务发现', 'SD Discovery')" name="sd">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('FindService 查询 (0xFFFF = ANY)', 'FindService Query (0xFFFF = ANY)') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Delete" @click="runCmd('clear_offers')">{{ tr('清空列表', 'Clear Offers') }}</el-button>
              <el-button size="small" type="primary" :icon="Search" :disabled="!running" @click="doFind">{{ tr('发送 FindService', 'Send FindService') }}</el-button>
            </div>
          </div>
          <el-form inline label-width="96px">
            <el-form-item label="ServiceID"><el-input v-model="findForm.serviceId" class="mono" style="width: 98px" /></el-form-item>
            <el-form-item label="InstanceID"><el-input v-model="findForm.instanceId" class="mono" style="width: 98px" /></el-form-item>
            <el-form-item label="MajorVer"><el-input v-model="findForm.majorVersion" class="mono" style="width: 82px" /></el-form-item>
            <el-form-item label="MinorVer"><el-input v-model="findForm.minorVersion" class="mono" style="width: 112px" /></el-form-item>
          </el-form>
          <el-table :data="offers" border stripe size="small" max-height="155" :empty-text="tr('暂无发现的服务，点击 FindService', 'No services discovered yet; click FindService')" @row-click="selectOffer">
            <el-table-column :label="tr('服务 ID / 名称', 'Service ID / Name')" min-width="165">
              <template #default="{ row }"><span class="mono">{{ hex4(row.serviceId) }}</span> {{ row.serviceName }}</template>
            </el-table-column>
            <el-table-column :label="tr('实例 / 版本', 'Inst / Ver')" width="118" class-name="mono">
              <template #default="{ row }">{{ hex4(row.instanceId) }} v{{ row.majorVersion }}.{{ row.minorVersion }}</template>
            </el-table-column>
            <el-table-column :label="tr('端点', 'Endpoint')" min-width="155" class-name="mono">
              <template #default="{ row }">{{ row.ip }}:{{ row.port }} ({{ row.l4ProtoName }})</template>
            </el-table-column>
            <el-table-column :label="tr('状态 / TTL', 'State / TTL')" width="110" class-name="mono">
              <template #default="{ row }">
                <span :style="{ color: row.stopped ? 'var(--el-color-danger)' : 'var(--el-color-success)' }">{{ row.stopped ? 'StopOffer' : `TTL=${row.ttl}s` }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="lastSeen" :label="tr('最近发现', 'Last Seen')" width="88" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('事件组订阅 (SubscribeEventgroup / StopSubscribe)', 'Eventgroup Subscription') }}</span></div>
          <el-form inline label-width="96px">
            <el-form-item label="ServiceID"><el-input v-model="subForm.serviceId" class="mono" style="width: 96px" /></el-form-item>
            <el-form-item label="InstanceID"><el-input v-model="subForm.instanceId" class="mono" style="width: 96px" /></el-form-item>
            <el-form-item label="Eventgroup"><el-input v-model="subForm.eventgroupId" class="mono" style="width: 96px" /></el-form-item>
            <el-form-item label="MajorVer"><el-input-number v-model="subForm.majorVersion" :min="0" :max="255" style="width: 78px" /></el-form-item>
            <el-form-item label="TTL(s)"><el-input-number v-model="subForm.ttl" :min="1" :max="3600" style="width: 86px" /></el-form-item>
            <el-form-item v-if="config.transport === 'tcp'"><el-checkbox v-model="subForm.useTcp">{{ tr('走当前 TCP 推送', 'Push via TCP') }}</el-checkbox></el-form-item>
            <el-form-item><el-button type="primary" :disabled="!running" @click="doSubscribe">{{ tr('订阅', 'Subscribe') }}</el-button></el-form-item>
          </el-form>
          <el-table :data="subscriptions" border stripe size="small" max-height="130" :empty-text="tr('暂无订阅记录', 'No subscriptions')">
            <el-table-column :label="tr('服务 / 实例 / EG', 'Svc / Inst / EG')" min-width="180" class-name="mono">
              <template #default="{ row }">{{ hex4(row.serviceId) }} / {{ hex4(row.instanceId) }} / {{ hex4(row.eventgroupId) }}</template>
            </el-table-column>
            <el-table-column prop="status" :label="tr('状态', 'Status')" width="96" class-name="mono" />
            <el-table-column prop="ttl" label="TTL(s)" width="74" align="right" class-name="mono" />
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="92" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="110" align="center">
              <template #default="{ row }">
                <el-button link type="danger" :disabled="!running" @click="doStopSub(row)">{{ tr('退订', 'StopSub') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('RPC 调用', 'RPC Builder')" name="rpc">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('构造 SOME/IP RPC 请求', 'Build SOME/IP RPC Request') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :disabled="!running" @click="doRpc({ serviceId: '0x9999', methodId: '0x0001', interfaceVersion: 1, messageType: 0 })">{{ tr('测未知服务', 'Test Unknown Svc') }}</el-button>
              <el-button size="small" :disabled="!running" @click="doRpc({ serviceId: '0x1234', methodId: '0x0099', interfaceVersion: 1, messageType: 0 })">{{ tr('测未知方法', 'Test Unknown Method') }}</el-button>
              <el-button size="small" :disabled="!running" @click="doRpc({ serviceId: '0x1234', methodId: '0x0001', interfaceVersion: 9, messageType: 0 })">{{ tr('测版本错误', 'Test Bad Ver') }}</el-button>
            </div>
          </div>
          <el-form inline label-width="102px">
            <el-form-item :label="tr('演示方法预设', 'Preset')">
              <el-select v-model="rpcForm.preset" style="width: 245px" @change="applyPreset">
                <el-option v-for="p in rpcPresets" :key="p.value" :value="p.value" :label="p.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="ServiceID"><el-input v-model="rpcForm.serviceId" class="mono" style="width: 96px" /></el-form-item>
            <el-form-item label="MethodID"><el-input v-model="rpcForm.methodId" class="mono" style="width: 96px" /></el-form-item>
            <el-form-item label="IfaceVer"><el-input-number v-model="rpcForm.interfaceVersion" :min="0" :max="255" style="width: 78px" /></el-form-item>
            <el-form-item label="MsgType">
              <el-select v-model="rpcForm.messageType" style="width: 190px">
                <el-option v-for="o in msgTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('载荷格式', 'Payload Format')">
              <el-select v-model="rpcForm.payloadFormat" style="width: 132px">
                <el-option v-for="o in payloadFormatOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="rpcForm.payloadFormat === 'hex'" :label="tr('载荷 HEX', 'Payload HEX')">
              <el-input v-model="rpcForm.payloadHex" class="mono" placeholder="00 01 ..." style="width: 200px" />
            </el-form-item>
            <el-form-item v-else-if="rpcForm.payloadFormat === 'text'" :label="tr('载荷文本', 'Payload Text')">
              <el-input v-model="rpcForm.payloadText" style="width: 200px" />
            </el-form-item>
            <el-form-item v-else-if="rpcForm.payloadFormat === 'float32_be'" label="Float32">
              <el-input-number v-model="rpcForm.payloadFloat" :precision="2" style="width: 120px" />
            </el-form-item>
            <el-form-item v-else-if="rpcForm.payloadFormat === 'uint8'" label="UInt8">
              <el-input-number v-model="rpcForm.payloadByte" :min="0" :max="255" style="width: 96px" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="doRpc()">{{ tr('发送请求', 'Send Request') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('最近应答 / 返回码', 'Last Response / Return Code') }}</span></div>
          <div v-if="lastRpc" class="mono" style="font-size: 12px; line-height: 1.7">
            <div>
              <strong>{{ lastRpc.messageTypeName }}</strong> ·
              {{ hex4(lastRpc.serviceId) }}.{{ hex4(lastRpc.methodId) }} ·
              Session={{ lastRpc.sessionId }} ·
              Latency={{ lastRpc.latencyMs }}ms
            </div>
            <div>
              ReturnCode:
              <span :style="{ color: lastRpc.isError ? 'var(--el-color-danger)' : 'var(--el-color-success)' }">
                {{ lastRpc.returnCodeDesc }}
              </span>
            </div>
            <div v-if="lastRpc.noResponse" class="muted">{{ tr('Fire & Forget（无应答）', 'Fire & Forget (no response expected)') }}</div>
            <template v-else>
              <div>Decoded: <span style="white-space: pre-wrap; word-break: break-all">{{ lastRpc.decoded }}</span></div>
              <div>Payload HEX: <span style="white-space: pre-wrap; word-break: break-all">{{ lastRpc.payloadHex || '(empty)' }}</span></div>
            </template>
          </div>
          <div v-else class="muted" style="font-size: 12px">{{ tr('暂无 RPC 应答记录', 'No RPC response yet') }}</div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('事件通知', 'Notifications') + ` (${notifications.length})`" name="notifications">
        <div class="toolbar-group" style="margin-bottom: 8px">
          <el-button size="small" :icon="Delete" @click="runCmd('clear_notifications')">{{ tr('清空通知', 'Clear') }}</el-button>
        </div>
        <el-table :data="notifications" border stripe size="small" max-height="310" :empty-text="tr('暂无事件推送，请先在 SD 页签订阅事件组', 'No notifications yet; subscribe an eventgroup in the SD tab')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column :label="tr('服务 / 事件', 'Service / Event')" min-width="180" class-name="mono">
            <template #default="{ row }">{{ hex4(row.serviceId) }}({{ row.serviceName }}) / {{ hex4(row.eventId) }}({{ row.eventName }})</template>
          </el-table-column>
          <el-table-column prop="sessionId" label="Sess" width="60" align="right" class-name="mono" />
          <el-table-column prop="peer" :label="tr('来源', 'Peer')" width="138" class-name="mono" />
          <el-table-column :label="tr('解析结果', 'Decoded')" min-width="200">
            <template #default="{ row }"><span class="mono" style="white-space: pre-wrap; word-break: break-all">{{ row.decoded }}</span></template>
          </el-table-column>
          <el-table-column :label="tr('载荷 HEX', 'Payload HEX')" min-width="150">
            <template #default="{ row }"><span class="mono" style="white-space: pre-wrap; word-break: break-all">{{ row.payloadHex }}</span></template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX', 'Raw HEX')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('发送自定义原始 SOME/IP 帧 (HEX)', 'Send Raw SOME/IP Frame (HEX)') }}</span>
            <div class="toolbar-group">
              <el-button size="small" @click="rawHex = 'FFFF8100000000240000000101010200C00000000000001000000000FFFFFFFFFF000003FFFFFFFF00000000'">FindService ANY</el-button>
              <el-button size="small" @click="rawHex = '12340001000000080001000101010000'">GetSpeed</el-button>
            </div>
          </div>
          <el-input v-model="rawHex" type="textarea" :rows="4" class="mono" />
          <div style="margin-top: 8px">
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('send_raw_hex', { hex: rawHex }, tr('原始帧已发送', 'Raw frame sent'))">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
