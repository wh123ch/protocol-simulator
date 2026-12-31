<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr, mapStatus } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('rw')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 48898,
  transport: 'tcp',
  targetNetId: '127.0.0.1.1.1',
  targetPort: 851,
  sourceNetId: '127.0.0.1.1.2',
  sourcePort: 32905,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  lastError: '',
  adsState: '',
  deviceState: 0,
  deviceName: '',
  deviceVersion: '',
  requests: 0,
  responses: 0,
  notifications: 0,
  errors: 0,
  cachedHandles: 0,
  activeSubCount: 0,
})

const rwMode = ref('symbol')
const symName = ref('MAIN.fTemp')
const symType = ref('REAL')
const symSize = ref(4)
const symWriteVal = ref('28.5')

const addrGrpHex = ref('0x4020')
const addrOffset = ref(8)
const addrLen = ref(4)
const addrType = ref('REAL')
const addrWriteVal = ref('26.5')
const rwResult = ref(null)

const devInfo = ref(null)
const ctrlTarget = ref('RUN')
const ctrlDevState = ref(0)

const serverSymbols = ref([])
const cachedHandles = ref([])
const subscriptions = ref([])
const notifEvents = ref([])
const polls = ref([])

const subForm = reactive({
  mode: 'symbol',
  symbol: 'MAIN.nCounter',
  indexGroupHex: '0x4020',
  indexOffset: 4,
  length: 4,
  dataType: 'DINT',
  transMode: 4,
  cycleMs: 500,
  maxDelayMs: 0,
})

const sumItems = ref([
  { indexGroupHex: '0x4020', indexOffset: 8, length: 4, dataType: 'REAL' },
  { indexGroupHex: '0x4020', indexOffset: 4, length: 4, dataType: 'DINT' },
])
const sumResults = ref([])

const rawHex = ref('00 00 20 00 00 00 7F 00 00 01 01 01 53 03 7F 00 00 01 01 02 89 80 04 00 04 00 00 00 00 00 00 00 00 00 01 00 00 00')

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('未连接')
  }
})

const dataTypeOptions = computed(() => [
  { value: 'BOOL', label: 'BOOL (1B)' },
  { value: 'BYTE', label: 'BYTE (1B)' },
  { value: 'INT', label: 'INT (2B)' },
  { value: 'UINT', label: 'UINT / WORD (2B)' },
  { value: 'DINT', label: 'DINT (4B)' },
  { value: 'UDINT', label: 'UDINT / DWORD (4B)' },
  { value: 'REAL', label: 'REAL (4B)' },
  { value: 'LREAL', label: 'LREAL (8B)' },
  { value: 'STRING', label: 'STRING (32B)' },
  { value: 'HEX', label: 'HEX (Raw)' },
])

const areaOptions = computed(() => [
  { value: '0x4020', label: tr('0x4020 · %M 标志字节', '0x4020 · %M Marker Bytes') },
  { value: '0x4040', label: tr('0x4040 · %MX 标志位', '0x4040 · %MX Marker Bits') },
  { value: '0x4021', label: tr('0x4021 · %MX 位别名', '0x4021 · %MX Bit Alias') },
  { value: '0xF020', label: tr('0xF020 · %I 输入映像', '0xF020 · %I Input Image') },
  { value: '0xF030', label: tr('0xF030 · %Q 输出映像', '0xF030 · %Q Output Image') },
])

const stateOptions = computed(() => [
  { value: 'RUN', label: `RUN (5) · ${mapStatus('运行中')}` },
  { value: 'STOP', label: `STOP (6) · ${mapStatus('已停止')}` },
  { value: 'CONFIG', label: `CONFIG (15) · ${tr('配置模式', 'Config Mode')}` },
])

const transModeOptions = computed(() => [
  { value: 4, label: tr('SERVERONCHA (4 · 变化推送)', 'SERVERONCHA (4 · On Change)') },
  { value: 3, label: tr('SERVERCYCLE (3 · 周期推送)', 'SERVERCYCLE (3 · Cyclic)') },
])

function parseHexOrDec(v, fallback = 0x4020) {
  const n = Number.parseInt(String(v).trim(), 0)
  return Number.isFinite(n) ? n : fallback
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 48898,
    targetPort: Number(config.targetPort) || 851,
    sourcePort: Number(config.sourcePort) || 32905,
  }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 ADS TCP 会话', 'Click "Start Connection" at the top right to connect first'))
    return false
  }
  return true
}

async function loadSnapshot(includeConfig = true) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) Object.assign(config, snap.config)
    if (snap.status) Object.assign(status, snap.status)
    if (Array.isArray(snap.handles)) cachedHandles.value = snap.handles
    if (Array.isArray(snap.subscriptions)) subscriptions.value = snap.subscriptions
    if (Array.isArray(snap.notificationEvents)) notifEvents.value = snap.notificationEvents
    if (Array.isArray(snap.polls)) {
      if (includeConfig) polls.value = snap.polls
      else mergePollResults(polls.value, snap.polls)
    }
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReadDeviceInfo() {
  if (!requireConnected()) return
  try {
    devInfo.value = await invoke('read_device_info')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReadState() {
  if (!requireConnected()) return
  try {
    const res = await invoke('read_state')
    ctrlTarget.value = res.stateName
    ElMessage.success(`AdsState = ${res.stateName} (${res.adsState}), DevState = ${res.deviceState}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onWriteControl() {
  if (!requireConnected()) return
  try {
    const res = await invoke('write_control', { state: ctrlTarget.value, deviceState: Number(ctrlDevState.value) || 0 })
    ElMessage.success(tr(`已切换至 ${res.stateName}`, `Switched state to ${res.stateName}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReadSymbol() {
  if (!requireConnected()) return
  try {
    rwResult.value = await invoke('read_symbol', { name: symName.value, dataType: symType.value, size: Number(symSize.value) || 0 })
    await loadSnapshot(false)
  } catch (e) {
    rwResult.value = { error: formatError(e) }
    ElMessage.error(formatError(e))
  }
}

async function onWriteSymbol() {
  if (!requireConnected()) return
  try {
    rwResult.value = await invoke('write_symbol', { name: symName.value, dataType: symType.value, value: symWriteVal.value, size: Number(symSize.value) || 0 })
    await loadSnapshot(false)
    ElMessage.success(tr(`符号 ${symName.value} 写入成功`, `Wrote symbol ${symName.value}`))
  } catch (e) {
    rwResult.value = { error: formatError(e) }
    ElMessage.error(formatError(e))
  }
}

async function onReleaseHandle(h) {
  if (!requireConnected()) return
  try {
    await invoke('release_symbol_handle', { name: h.symbol, handle: h.handle })
    await loadSnapshot(false)
    ElMessage.success(tr(`已释放句柄 ${h.symbol}`, `Released handle ${h.symbol}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onListSymbols() {
  if (!requireConnected()) return
  try {
    serverSymbols.value = (await invoke('list_symbols')) || []
    ElMessage.success(tr(`已读取 ${serverSymbols.value.length} 个符号`, `Loaded ${serverSymbols.value.length} symbols`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function pickSymbol(row) {
  symName.value = row.name
  symType.value = row.dataType
  symSize.value = row.size
  subForm.symbol = row.name
  subForm.dataType = row.dataType
  subForm.length = row.size
  rwMode.value = 'symbol'
}

async function onReadAddress() {
  if (!requireConnected()) return
  try {
    rwResult.value = await invoke('read_address', {
      indexGroup: parseHexOrDec(addrGrpHex.value, 0x4020),
      indexOffset: Number(addrOffset.value) || 0,
      length: Number(addrLen.value) || 0,
      dataType: addrType.value,
    })
  } catch (e) {
    rwResult.value = { error: formatError(e) }
    ElMessage.error(formatError(e))
  }
}

async function onWriteAddress() {
  if (!requireConnected()) return
  try {
    rwResult.value = await invoke('write_address', {
      indexGroup: parseHexOrDec(addrGrpHex.value, 0x4020),
      indexOffset: Number(addrOffset.value) || 0,
      dataType: addrType.value,
      value: addrWriteVal.value,
      size: Number(addrLen.value) || 0,
    })
    ElMessage.success(tr('地址写入成功', 'Address write OK'))
  } catch (e) {
    rwResult.value = { error: formatError(e) }
    ElMessage.error(formatError(e))
  }
}

async function onSumUpRead() {
  if (!requireConnected()) return
  try {
    const items = sumItems.value.map((it) => ({
      indexGroup: parseHexOrDec(it.indexGroupHex, 0x4020),
      indexOffset: Number(it.indexOffset) || 0,
      length: Number(it.length) || 0,
      dataType: it.dataType,
    }))
    sumResults.value = (await invoke('sumup_read', { items })) || []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addSumItem() {
  sumItems.value.push({ indexGroupHex: '0x4020', indexOffset: 0, length: 4, dataType: 'DINT' })
}

async function onAddSub() {
  if (!requireConnected()) return
  try {
    await invoke('add_notification', {
      mode: subForm.mode,
      symbol: subForm.symbol,
      indexGroup: parseHexOrDec(subForm.indexGroupHex, 0x4020),
      indexOffset: Number(subForm.indexOffset) || 0,
      length: Number(subForm.length) || 0,
      dataType: subForm.dataType,
      transMode: Number(subForm.transMode) || 4,
      cycleMs: Number(subForm.cycleMs) || 500,
      maxDelayMs: Number(subForm.maxDelayMs) || 0,
    })
    await loadSnapshot(false)
    ElMessage.success(tr('已添加通知订阅', 'Notification subscription added'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDelSub(handle) {
  if (!requireConnected()) return
  try {
    await invoke('delete_notification', { handle })
    await loadSnapshot(false)
    ElMessage.success(tr('已取消订阅', 'Subscription deleted'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearNotifs() {
  try {
    await invoke('clear_notifications')
    notifEvents.value = []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addPoll() {
  polls.value.push({
    id: `poll-${Date.now()}`,
    enabled: true,
    mode: 'symbol',
    symbol: 'MAIN.fTemp',
    indexGroup: 0x4020,
    indexOffset: 8,
    length: 4,
    dataType: 'REAL',
    intervalMs: 1000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
  })
}

async function savePolls() {
  try {
    polls.value = await invoke('set_polls', polls.value)
    ElMessage.success(tr('轮询任务已更新', 'Poll tasks updated'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRaw() {
  if (!requireConnected()) return
  try {
    await invoke('send_raw_hex', { hex: rawHex.value })
    ElMessage.success(tr('原始 AMS/TCP 帧已发送', 'Raw AMS/TCP frame sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('beckhoff-ads:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('beckhoff-ads:client_notification', (p) => {
    if (!p) return
    if (Array.isArray(p.subscriptions)) subscriptions.value = p.subscriptions
    if (p.notifications !== undefined) status.notifications = p.notifications
    if (Array.isArray(p.events) && p.events.length) {
      notifEvents.value.push(...p.events)
      if (notifEvents.value.length > 100) notifEvents.value = notifEvents.value.slice(-100)
    }
  }))
  unsubs.push(onEvent('beckhoff-ads:polls', (list) => mergePollResults(polls.value, list)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px; flex-wrap: wrap">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 126px" class="mono" placeholder="TwinCAT IP" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 96px" controls-position="right" />
        <el-input v-model="config.targetNetId" :disabled="running" size="small" style="width: 138px" class="mono" placeholder="Target NetId" />
        <el-input-number v-model="config.targetPort" :disabled="running" :min="1" :max="65535" size="small" style="width: 78px" controls-position="right" />
        <el-checkbox v-model="config.autoReconnect" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? tr('收起', 'Hide') : tr('高级', 'Adv') }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form inline label-width="112px">
        <el-form-item label="Source NetId"><el-input v-model="config.sourceNetId" :disabled="running" size="small" class="mono" style="width: 150px" /></el-form-item>
        <el-form-item label="Source Port"><el-input-number v-model="config.sourcePort" :disabled="running" size="small" :min="1" :max="65535" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('连接超时(ms)', 'Conn Timeout')"><el-input-number v-model="config.connectTimeoutMs" size="small" :min="500" :max="60000" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('请求超时(ms)', 'Req Timeout')"><el-input-number v-model="config.requestTimeoutMs" size="small" :min="500" :max="60000" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Reconnect(ms)')"><el-input-number v-model="config.reconnectIntervalMs" size="small" :min="500" :max="60000" style="width: 100px" /></el-form-item>
      </el-form>
    </div>

    <div v-if="status.lastError" class="muted mono" style="padding: 0 12px 4px; font-size: 11px; color: var(--el-color-danger)">
      {{ status.lastError }}
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('符号与地址读写', 'Read / Write')" name="rw">
        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title">
            <span>{{ tr('读写模式', 'Access Mode') }}</span>
            <el-radio-group v-model="rwMode" size="small">
              <el-radio-button value="symbol">{{ tr('按符号名 (0xF003/0xF005)', 'By Symbol') }}</el-radio-button>
              <el-radio-button value="address">{{ tr('按地址 (IGrp/IOffs)', 'By Address') }}</el-radio-button>
            </el-radio-group>
          </div>

          <el-form v-if="rwMode === 'symbol'" inline label-width="84px">
            <el-form-item :label="tr('符号名', 'Symbol')"><el-input v-model="symName" class="mono" style="width: 210px" /></el-form-item>
            <el-form-item :label="tr('类型', 'Type')">
              <el-select v-model="symType" style="width: 150px">
                <el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('字节数', 'Size')"><el-input-number v-model="symSize" :min="0" :max="512" style="width: 90px" /></el-form-item>
            <el-form-item :label="tr('写入值', 'Value')"><el-input v-model="symWriteVal" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" @click="onReadSymbol">{{ tr('读取符号', 'Read') }}</el-button>
              <el-button type="warning" @click="onWriteSymbol">{{ tr('写入符号', 'Write') }}</el-button>
            </el-form-item>
          </el-form>

          <el-form v-else inline label-width="84px">
            <el-form-item label="IndexGroup">
              <el-select v-model="addrGrpHex" filterable allow-create default-first-option style="width: 210px">
                <el-option v-for="a in areaOptions" :key="a.value" :value="a.value" :label="a.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="Offset"><el-input-number v-model="addrOffset" :min="0" :max="65535" style="width: 100px" /></el-form-item>
            <el-form-item :label="tr('长度', 'Length')"><el-input-number v-model="addrLen" :min="1" :max="512" style="width: 90px" /></el-form-item>
            <el-form-item :label="tr('类型', 'Type')">
              <el-select v-model="addrType" style="width: 140px">
                <el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('写入值', 'Value')"><el-input v-model="addrWriteVal" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" @click="onReadAddress">{{ tr('读取地址', 'Read') }}</el-button>
              <el-button type="warning" @click="onWriteAddress">{{ tr('写入地址', 'Write') }}</el-button>
            </el-form-item>
          </el-form>

          <pre v-if="rwResult" class="mono" style="margin: 6px 0 0; padding: 8px; background: var(--el-fill-color-light); border-radius: 4px; font-size: 12px; overflow: auto">{{ JSON.stringify(rwResult, null, 2) }}</pre>
        </div>

        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title">
            <span>{{ tr(`符号浏览与 Handle 缓存 (${cachedHandles.length})`, `Symbol Browser & Handle Cache (${cachedHandles.length})`) }}</span>
            <el-button size="small" :icon="Refresh" @click="onListSymbols">{{ tr('上传符号表 (0xF00B)', 'Browse Symbols (0xF00B)') }}</el-button>
          </div>
          <el-table :data="serverSymbols" border stripe size="small" max-height="180" style="margin-bottom: 8px" :empty-text="tr('点击上方按钮获取服务端符号表', 'Click Browse Symbols to load table')">
            <el-table-column prop="name" :label="tr('符号名', 'Symbol')" min-width="160" class-name="mono" />
            <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="84" class-name="mono" />
            <el-table-column :label="tr('地址', 'Address')" width="130" class-name="mono">
              <template #default="{ row }">{{ row.indexGroupHex }}:{{ row.indexOffset }}</template>
            </el-table-column>
            <el-table-column prop="size" :label="tr('字节', 'Size')" width="58" align="right" class-name="mono" />
            <el-table-column prop="comment" :label="tr('备注', 'Comment')" min-width="140" />
            <el-table-column :label="tr('操作', 'Use')" width="70" align="center">
              <template #default="{ row }"><el-button link type="primary" @click="pickSymbol(row)">{{ tr('选用', 'Pick') }}</el-button></template>
            </el-table-column>
          </el-table>
          <div v-if="cachedHandles.length" style="display: flex; gap: 6px; flex-wrap: wrap">
            <el-tag v-for="h in cachedHandles" :key="h.handle" closable @close="onReleaseHandle(h)" class="mono">
              {{ h.symbol }} = {{ h.handleHex }}
            </el-tag>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('SumUp 批量读 (0xF080)', 'SumUp Batch Read (0xF080)') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addSumItem">{{ tr('添加项', 'Add Item') }}</el-button>
              <el-button size="small" type="primary" @click="onSumUpRead">{{ tr('执行批量读', 'Run SumUp Read') }}</el-button>
            </div>
          </div>
          <el-table :data="sumItems" border size="small" style="margin-bottom: 8px">
            <el-table-column label="IGrp" width="140"><template #default="{ row }"><el-input v-model="row.indexGroupHex" size="small" class="mono" /></template></el-table-column>
            <el-table-column label="Offset" width="100"><template #default="{ row }"><el-input-number v-model="row.indexOffset" :min="0" size="small" :controls="false" style="width: 100%" /></template></el-table-column>
            <el-table-column :label="tr('长度', 'Len')" width="84"><template #default="{ row }"><el-input-number v-model="row.length" :min="1" size="small" :controls="false" style="width: 100%" /></template></el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="130">
              <template #default="{ row }">
                <el-select v-model="row.dataType" size="small" style="width: 100%">
                  <el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.value" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="sumItems.splice($index, 1)" /></template></el-table-column>
          </el-table>
          <pre v-if="sumResults.length" class="mono" style="margin: 0; padding: 6px 8px; background: var(--el-fill-color-light); border-radius: 4px; font-size: 12px">{{ JSON.stringify(sumResults, null, 2) }}</pre>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('通知订阅 (Cmd 6/7/8)', 'Notifications (Cmd 6/7/8)')" name="notif">
        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title"><span>{{ tr('添加 DeviceNotification 订阅', 'Add DeviceNotification Subscription') }}</span></div>
          <el-form inline label-width="84px">
            <el-form-item :label="tr('目标方式', 'Target')">
              <el-select v-model="subForm.mode" style="width: 120px">
                <el-option value="symbol" :label="tr('符号名', 'Symbol')" />
                <el-option value="address" :label="tr('地址', 'Address')" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="subForm.mode === 'symbol'" :label="tr('符号名', 'Symbol')"><el-input v-model="subForm.symbol" class="mono" style="width: 170px" /></el-form-item>
            <template v-else>
              <el-form-item label="IGrp"><el-input v-model="subForm.indexGroupHex" class="mono" style="width: 100px" /></el-form-item>
              <el-form-item label="Offset"><el-input-number v-model="subForm.indexOffset" :min="0" style="width: 90px" /></el-form-item>
            </template>
            <el-form-item :label="tr('类型', 'Type')">
              <el-select v-model="subForm.dataType" style="width: 120px">
                <el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.value" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('长度', 'Len')"><el-input-number v-model="subForm.length" :min="1" :max="4096" style="width: 80px" /></el-form-item>
            <el-form-item :label="tr('模式', 'Mode')">
              <el-select v-model="subForm.transMode" style="width: 220px">
                <el-option v-for="m in transModeOptions" :key="m.value" :value="m.value" :label="m.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('周期(ms)', 'Cycle(ms)')"><el-input-number v-model="subForm.cycleMs" :min="50" :max="60000" style="width: 100px" /></el-form-item>
            <el-form-item><el-button type="primary" :icon="Plus" @click="onAddSub">{{ tr('订阅', 'Subscribe') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title"><span>{{ tr(`当前订阅 (${subscriptions.length})`, `Active Subscriptions (${subscriptions.length})`) }}</span></div>
          <el-table :data="subscriptions" border stripe size="small" max-height="180" :empty-text="tr('暂无订阅', 'No subscriptions')">
            <el-table-column prop="handle" :label="tr('句柄', 'Handle')" width="78" class-name="mono" />
            <el-table-column prop="target" :label="tr('目标', 'Target')" min-width="140" class-name="mono" />
            <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="80" class-name="mono" />
            <el-table-column prop="transName" :label="tr('模式', 'Mode')" width="118" class-name="mono" />
            <el-table-column prop="cycleMs" :label="tr('周期(ms)', 'Cycle')" width="82" align="right" class-name="mono" />
            <el-table-column prop="lastValue" :label="tr('最新值', 'Last Value')" min-width="110" class-name="mono" />
            <el-table-column prop="pushCount" :label="tr('推送数', 'Pushes')" width="74" align="right" class-name="mono" />
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="102" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="76" align="center">
              <template #default="{ row }"><el-button link type="danger" @click="onDelSub(row.handle)">{{ tr('退订', 'Delete') }}</el-button></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`实时推送流 (${notifEvents.length})`, `Live Notification Stream (${notifEvents.length})`) }}</span>
            <el-button size="small" @click="onClearNotifs">{{ tr('清空', 'Clear') }}</el-button>
          </div>
          <el-table :data="notifEvents.slice().reverse()" border stripe size="small" max-height="220" :empty-text="tr('等待服务端 Cmd 8 推送...', 'Waiting for Cmd 8 pushes...')">
            <el-table-column prop="time" :label="tr('接收时间', 'Recv Time')" width="102" class-name="mono" />
            <el-table-column prop="timestamp" :label="tr('PLC 时间戳', 'PLC Time')" width="102" class-name="mono" />
            <el-table-column prop="handle" :label="tr('句柄', 'Hdl')" width="68" class-name="mono" />
            <el-table-column prop="target" :label="tr('目标', 'Target')" min-width="140" class-name="mono" />
            <el-table-column prop="value" :label="tr('值', 'Value')" width="120" class-name="mono" />
            <el-table-column prop="rawHex" label="HEX" min-width="120" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Periodic Polls')" name="polls">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('周期读取任务', 'Periodic Read Tasks') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
              <el-button size="small" type="primary" @click="savePolls">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
            </div>
          </div>
          <el-table :data="polls" border stripe size="small" :empty-text="tr('暂无轮询任务', 'No poll tasks')">
            <el-table-column :label="tr('启用', 'On')" width="54" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template>
            </el-table-column>
            <el-table-column :label="tr('模式', 'Mode')" width="104">
              <template #default="{ row }">
                <el-select v-model="row.mode" size="small" style="width: 100%">
                  <el-option value="symbol" :label="tr('符号', 'Symbol')" />
                  <el-option value="address" :label="tr('地址', 'Addr')" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('目标 (符号 / IGrp:IOffs)', 'Target')" min-width="180">
              <template #default="{ row }">
                <el-input v-if="row.mode === 'symbol'" v-model="row.symbol" size="small" class="mono" />
                <div v-else style="display: flex; gap: 4px">
                  <el-input-number v-model="row.indexGroup" size="small" :controls="false" style="width: 90px" />
                  <el-input-number v-model="row.indexOffset" size="small" :controls="false" style="width: 72px" />
                </div>
              </template>
            </el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="108">
              <template #default="{ row }">
                <el-select v-model="row.dataType" size="small" style="width: 100%">
                  <el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.value" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval')" width="90">
              <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" :controls="false" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column prop="lastValue" :label="tr('最新值', 'Last Value')" width="110" class-name="mono" />
            <el-table-column prop="okCount" label="OK" width="56" align="right" class-name="mono" />
            <el-table-column prop="errCount" label="ERR" width="56" align="right" class-name="mono" />
            <el-table-column prop="lastLatencyMs" label="RTT(ms)" width="76" align="right" class-name="mono" />
            <el-table-column prop="lastError" :label="tr('错误', 'Error')" min-width="110" />
            <el-table-column width="46" align="center">
              <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('设备控制与原始帧', 'Device Control & Raw')" name="ctrl">
        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title"><span>{{ tr('设备信息与运行状态 (Cmd 1 / 4 / 5)', 'Device Info & State (Cmd 1 / 4 / 5)') }}</span></div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
            <el-button type="primary" @click="onReadDeviceInfo">ReadDeviceInfo (Cmd 1)</el-button>
            <el-button @click="onReadState">ReadState (Cmd 4)</el-button>
            <el-select v-model="ctrlTarget" style="width: 185px">
              <el-option v-for="o in stateOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-input-number v-model="ctrlDevState" :min="0" :max="65535" style="width: 100px" />
            <el-button type="warning" @click="onWriteControl">WriteControl (Cmd 5)</el-button>
          </div>
          <div v-if="devInfo" class="mono" style="font-size: 12px; color: var(--el-text-color-regular)">
            {{ devInfo.deviceName }} · v{{ devInfo.majorVersion }}.{{ devInfo.minorVersion }}.{{ devInfo.build }}
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('发送原始 AMS/TCP 帧 (HEX)', 'Send Raw AMS/TCP Frame (HEX)') }}</span></div>
          <el-input v-model="rawHex" type="textarea" :rows="3" class="mono" style="margin-bottom: 8px" />
          <el-button type="primary" @click="onSendRaw">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
