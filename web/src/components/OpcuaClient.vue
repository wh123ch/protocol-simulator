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

const tab = ref('browse')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 4840,
  endpointPath: '/protosim',
  securityPolicy: 'None',
  securityMode: 'None',
  authMode: 'anonymous',
  username: 'admin',
  password: '',
  connectTimeoutMs: 5000,
  requestTimeoutMs: 8000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  endpointUrl: '',
  channelId: 0,
  tokenId: 0,
  sessionId: '',
  securityPolicy: 'None',
  securityMode: 'None',
  lastError: '',
  requests: 0,
  notifications: 0,
})

const browseNodeId = ref('i=85')
const browseRefs = ref([])
const endpoints = ref([])

const rwNodeId = ref('ns=2;s=Simulation/Temperature')
const rwAttrId = ref(13)
const rwType = ref('Double')
const rwValue = ref('27.5')
const readResult = ref(null)
const histMax = ref(20)
const histRows = ref([])

const callObjId = ref('ns=2;s=Simulation')
const callMethodId = ref('ns=2;s=Simulation/Add')
const callArgs = ref([{ dataType: 'Double', value: '12.5' }, { dataType: 'Double', value: '7.5' }])
const callResult = ref(null)

const subPubMs = ref(500)
const currentSubId = ref(0)
const monNodeId = ref('ns=2;s=Simulation/Temperature')
const monDeadband = ref(0)
const dataChanges = ref([])
const polls = ref([])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('未连接')
  }
})

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 OPC UA 会话', 'Please click "Start Connection" in the top-right to establish an OPC UA session first'))
    return false
  }
  return true
}

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) Object.assign(config, snap.config)
    if (snap.status) Object.assign(status, snap.status)
    dataChanges.value = Array.isArray(snap.changes) ? snap.changes : []
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) { ElMessage.error(tr(`加载 OPC UA 客户端失败: ${formatError(e)}`, `Failed to load OPC UA client: ${formatError(e)}`)) }
}

async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onGetEndpoints() {
  if (!requireConnected()) return
  try { endpoints.value = await invoke('get_endpoints') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onBrowse(targetId) {
  if (!requireConnected()) return
  if (targetId) browseNodeId.value = targetId
  try {
    const res = await invoke('browse', { nodeId: browseNodeId.value, maxRefs: 50 })
    browseRefs.value = Array.isArray(res?.refs) ? res.refs : []
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onRead() {
  if (!requireConnected()) return
  try {
    readResult.value = await invoke('read', { nodeId: rwNodeId.value, attrId: Number(rwAttrId.value) })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onWrite() {
  if (!requireConnected()) return
  try {
    const res = await invoke('write', { nodeId: rwNodeId.value, dataType: rwType.value, value: rwValue.value })
    ElMessage.success(tr(`写入成功: ${res.status}`, `Write succeeded: ${res.status}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onHistoryRead() {
  if (!requireConnected()) return
  try {
    const res = await invoke('history_read', { nodeId: rwNodeId.value, maxValues: Number(histMax.value) })
    histRows.value = Array.isArray(res?.values) ? res.values : []
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onCallMethod() {
  if (!requireConnected()) return
  try {
    callResult.value = await invoke('call_method', {
      objectId: callObjId.value,
      methodId: callMethodId.value,
      args: callArgs.value,
    })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onCreateSub() {
  if (!requireConnected()) return
  try {
    const res = await invoke('create_subscription', { pubIntervalMs: Number(subPubMs.value) })
    currentSubId.value = res.subscriptionId
    ElMessage.success(tr(`创建订阅成功: SubId=${res.subscriptionId}`, `Subscription created: SubId=${res.subscriptionId}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAddMonItem() {
  if (!requireConnected()) return
  if (!currentSubId.value) {
    await onCreateSub()
  }
  try {
    const res = await invoke('add_monitored_item', {
      subscriptionId: Number(currentSubId.value),
      nodeId: monNodeId.value,
      deadband: Number(monDeadband.value || 0),
    })
    ElMessage.success(tr(`监控项已创建: MI=${res.monitoredItemId}`, `Monitored item created: MI=${res.monitoredItemId}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({
    id: `uapoll-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    enabled: true,
    nodeId: 'ns=2;s=Simulation/Temperature',
    intervalMs: 1000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
  })
}
function removePoll(i) {
  polls.value.splice(i, 1)
}
async function savePolls() {
  try {
    polls.value = await invoke('set_polls', polls.value)
    ElMessage.success(tr('轮询任务已更新', 'Polling tasks updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('opcua:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('opcua:data_changes', (l) => { if (Array.isArray(l)) dataChanges.value = l }))
  unsubs.push(onEvent('opcua:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 115px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        <el-input v-model="config.endpointPath" :disabled="running" size="small" style="width: 105px" class="mono" />
        <el-select v-model="config.securityPolicy" :disabled="running" size="small" style="width: 140px" @change="(v) => { config.securityMode = v === 'None' ? 'None' : 'SignAndEncrypt' }">
          <el-option value="None" label="None" />
          <el-option value="Basic256Sha256" label="Basic256Sha256" />
        </el-select>
        <el-select v-if="config.securityPolicy !== 'None'" v-model="config.securityMode" :disabled="running" size="small" style="width: 130px">
          <el-option value="Sign" label="Sign" />
          <el-option value="SignAndEncrypt" label="SignAndEncrypt" />
        </el-select>
        <el-checkbox v-model="config.autoReconnect" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? tr('收起参数', 'Hide Options') : tr('认证/高级', 'Auth / Advanced') }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
    </div>

    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">
      {{ status.lastError }}
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form size="small" :inline="true">
        <el-form-item :label="tr('认证方式', 'Auth Mode')">
          <el-select v-model="config.authMode" :disabled="running" style="width: 165px">
            <el-option value="anonymous" :label="tr('匿名 (Anonymous)', 'Anonymous')" />
            <el-option value="username" :label="tr('用户名密码', 'Username / Password')" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="config.authMode === 'username'" :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running" style="width: 110px" /></el-form-item>
        <el-form-item v-if="config.authMode === 'username'" :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password style="width: 110px" /></el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Reconnect Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('浏览与发现 (Browse)', 'Browse & Discovery')" name="browse">
        <div class="toolbar">
          <div class="toolbar-group">
            <el-input v-model="browseNodeId" size="small" style="width: 220px" class="mono" placeholder="i=85 / ns=2;s=Simulation" />
            <el-button size="small" type="primary" @click="onBrowse()">{{ tr('浏览', 'Browse') }}</el-button>
            <el-button size="small" @click="onBrowse('i=84')">Root</el-button>
            <el-button size="small" @click="onBrowse('i=85')">Objects</el-button>
            <el-button size="small" @click="onBrowse('ns=2;s=Simulation')">Simulation</el-button>
            <el-button size="small" @click="onGetEndpoints">GetEndpoints</el-button>
          </div>
          <span class="muted mono">Ch={{ status.channelId }} Sess={{ status.sessionId }}</span>
        </div>
        <div class="table-scroll">
          <el-table :data="browseRefs" border stripe size="small" height="100%" :empty-text="tr('点击“浏览”查看子节点', 'Click Browse to view child nodes')">
            <el-table-column prop="nodeId" label="NodeId" min-width="220" class-name="mono" />
            <el-table-column prop="browseName" label="BrowseName" width="160" class-name="mono" />
            <el-table-column prop="displayName" label="DisplayName" width="150" />
            <el-table-column prop="nodeClass" label="NodeClass" width="100" />
            <el-table-column :label="tr('操作', 'Action')" width="180" fixed="right">
              <template #default="{ row }">
                <el-button v-if="row.nodeClass === 'Object'" size="small" type="primary" link @click="onBrowse(row.nodeId)">{{ tr('进入', 'Open') }}</el-button>
                <el-button v-if="row.nodeClass === 'Variable'" size="small" type="success" link @click="rwNodeId = row.nodeId; monNodeId = row.nodeId; tab = 'rw'">{{ tr('读写', 'Read/Write') }}</el-button>
                <el-button v-if="row.nodeClass === 'Method'" size="small" type="warning" link @click="callMethodId = row.nodeId; tab = 'method'">{{ tr('调用', 'Call') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
        <el-table v-if="endpoints.length" :data="endpoints" border size="small" style="margin-top: 8px" max-height="120">
          <el-table-column prop="url" label="Endpoint URL" min-width="220" class-name="mono" />
          <el-table-column prop="securityPolicy" :label="tr('策略', 'Policy')" width="150" />
          <el-table-column prop="securityMode" :label="tr('模式', 'Mode')" width="130" />
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('读写与历史 (Read/Write/History)', 'Read / Write / History')" name="rw">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-input v-model="rwNodeId" size="small" style="width: 240px" class="mono" />
            <el-select v-model="rwAttrId" size="small" style="width: 120px">
              <el-option :value="13" label="Value (13)" />
              <el-option :value="3" label="BrowseName (3)" />
              <el-option :value="4" label="DisplayName (4)" />
              <el-option :value="14" label="DataType (14)" />
              <el-option :value="17" label="AccessLevel (17)" />
            </el-select>
            <el-button size="small" type="primary" @click="onRead">{{ tr('读取', 'Read') }}</el-button>
            <el-select v-model="rwType" size="small" style="width: 95px">
              <el-option v-for="t in ['Boolean', 'Int32', 'UInt32', 'Float', 'Double', 'String']" :key="t" :value="t" :label="t" />
            </el-select>
            <el-input v-model="rwValue" size="small" style="width: 110px" class="mono" />
            <el-button size="small" type="warning" @click="onWrite">{{ tr('写入', 'Write') }}</el-button>
          </div>
          <div v-if="readResult" class="mono" style="font-size: 12px">
            {{ tr('值', 'Value') }}: <strong>{{ readResult.value }}</strong> | {{ tr('类型', 'Type') }}: {{ readResult.dataType }} | {{ tr('状态', 'Status') }}: {{ readResult.status }} | {{ tr('时间', 'Time') }}: {{ readResult.sourceTs }}
          </div>
        </div>
        <div class="toolbar">
          <span class="muted">{{ tr('历史数据读取 (HistoryRead - ReadRawModifiedDetails)', 'History Read (ReadRawModifiedDetails)') }}</span>
          <div class="toolbar-group">
            <span class="muted">{{ tr('最大条数', 'Max Values') }}</span>
            <el-input-number v-model="histMax" :min="1" :max="500" size="small" style="width: 90px" />
            <el-button size="small" type="primary" @click="onHistoryRead">{{ tr('读取历史', 'Read History') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="histRows" border stripe size="small" height="100%" :empty-text="tr('暂无历史数据', 'No history data')">
            <el-table-column prop="time" :label="tr('源时间戳', 'Source Timestamp')" width="190" class-name="mono" />
            <el-table-column prop="value" :label="tr('值', 'Value')" min-width="180" class-name="mono" />
            <el-table-column prop="status" :label="tr('状态', 'Status')" width="180" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('方法调用 (Call)', 'Method Call')" name="method">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px">
            <span class="muted">ObjectId</span>
            <el-input v-model="callObjId" size="small" style="width: 190px" class="mono" />
            <span class="muted">MethodId</span>
            <el-input v-model="callMethodId" size="small" style="width: 220px" class="mono" />
            <el-button size="small" :icon="Plus" @click="callArgs.push({ dataType: 'Double', value: '0' })">{{ tr('加参数', 'Add Arg') }}</el-button>
            <el-button size="small" type="primary" @click="onCallMethod">{{ tr('调用方法', 'Call Method') }}</el-button>
          </div>
          <div v-for="(a, i) in callArgs" :key="i" style="display: flex; gap: 6px; margin-bottom: 4px">
            <el-select v-model="a.dataType" size="small" style="width: 100px">
              <el-option v-for="t in ['Boolean', 'Int32', 'UInt32', 'Float', 'Double', 'String']" :key="t" :value="t" :label="t" />
            </el-select>
            <el-input v-model="a.value" size="small" style="width: 160px" class="mono" />
            <el-button size="small" type="danger" link :icon="Delete" @click="callArgs.splice(i, 1)" />
          </div>
          <div v-if="callResult" class="mono" style="margin-top: 8px">
            {{ tr('状态', 'Status') }}: {{ callResult.status }} | {{ tr('返回值', 'Outputs') }}: <strong>{{ callResult.outputs?.join(', ') || tr('(无)', '(none)') }}</strong>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('订阅推送 (Publish)', 'Subscriptions (Publish)')" name="sub">
        <div class="toolbar">
          <div class="toolbar-group">
            <span class="muted">{{ tr('发布周期(ms)', 'Publish Interval (ms)') }}</span>
            <el-input-number v-model="subPubMs" :min="100" :step="200" size="small" style="width: 95px" />
            <el-button size="small" type="primary" @click="onCreateSub">{{ tr('创建订阅', 'Create Sub') }}</el-button>
            <el-tag v-if="currentSubId" size="small" type="success">SubId={{ currentSubId }}</el-tag>
            <el-input v-model="monNodeId" size="small" style="width: 220px" class="mono" :placeholder="tr('监控 NodeId', 'NodeId to monitor')" />
            <span class="muted">{{ tr('死区', 'Deadband') }}</span>
            <el-input-number v-model="monDeadband" :min="0" :step="0.5" size="small" style="width: 85px" />
            <el-button size="small" type="success" @click="onAddMonItem">{{ tr('添加监控项', 'Add Monitored Item') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="dataChanges" border stripe size="small" height="100%" :empty-text="tr('创建订阅并添加监控项后实时显示 DataChangeNotification', 'Create a subscription and add monitored items to see DataChangeNotification events')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="100" class-name="mono" />
            <el-table-column prop="subId" label="SubId" width="70" align="center" />
            <el-table-column prop="seqNum" label="Seq" width="60" align="center" />
            <el-table-column prop="nodeId" label="NodeId" min-width="210" class-name="mono" />
            <el-table-column prop="value" :label="tr('值', 'Value')" min-width="130" class-name="mono" />
            <el-table-column prop="status" :label="tr('状态', 'Status')" width="160" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar">
          <span class="muted">{{ tr('定时 Read 指定 NodeId，轮询推送仅更新结果列（增删改及启停点击“应用轮询配置”后生效）', 'Periodically read specified NodeIds; updates only refresh result columns (click "Apply Polling" after add/edit/delete/toggle)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
            <el-button size="small" type="primary" @click="savePolls">{{ tr('应用轮询配置', 'Apply Polling') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="polls" border stripe size="small" height="100%">
            <el-table-column :label="tr('启用', 'Enabled')" width="78" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="NodeId" min-width="210"><template #default="{ row }"><el-input v-model="row.nodeId" size="small" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="118"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 85px" /></template></el-table-column>
            <el-table-column :label="tr('最新值 / 错误', 'Last Value / Error')" min-width="260">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-all; line-height: 1.4" class="mono">
                  <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                  <span v-else>{{ row.lastValue || '-' }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated At')" width="110" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="70" fixed="right"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removePoll($index)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
