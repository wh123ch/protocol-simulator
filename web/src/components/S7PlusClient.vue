<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete, Search } from '@element-plus/icons-vue'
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
  port: 102,
  transport: 'tcp',
  protocolVersion: 'V2',
  srcTsap: '06 20',
  dstTsap: 'SIMATIC-ROOT-HMI',
  tpduSizeExp: 10,
  clientName: 'ProtoSim_S7Plus_Client',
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
  sessionId: 0,
  sessionIdHex: '0x00000000',
  pduType: 'V2',
  activeSubs: 0,
  exploredCount: 0,
  requests: 0,
  responses: 0,
  notifications: 0,
  errors: 0,
})

const exploreArea = ref('0x00000003')
const exploredObjects = ref([])
const exploredTags = ref([])

const rwItems = ref([
  { name: 'DB1.Temp', area: 'DB', dbNumber: 1, lid: 12, dataType: 'Real', value: '48.5' },
  { name: 'DB1.Counter', area: 'DB', dbNumber: 1, lid: 15, dataType: 'DInt', value: '2048' },
  { name: 'DB1.Label', area: 'DB', dbNumber: 1, lid: 16, dataType: 'WString', value: 'BATCH-02' },
])
const rwResults = ref([])

const singleVar = reactive({
  objId: '0x10000001',
  aid: 1049,
  dataType: 'UDInt',
  value: '1000',
  result: '',
})

const linkQuery = reactive({
  rid: '0x31',
  result: '',
})

const seqResult = ref('')
const subscriptions = ref([])
const notifEvents = ref([])
const subForm = reactive({
  name: 'Sub_HMI_01',
  rateMs: 1000,
  selectedTag: 'DB1.Temp',
  area: 'DB',
  dbNumber: 1,
  lid: 12,
})

const polls = ref([])
const rawHex = ref('72 FF 01 00')

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('未连接')
  }
})

const versionOptions = computed(() => [
  { value: 'V2', label: 'V2 (0x02)' },
  { value: 'V1', label: 'V1 (0x01)' },
])

const exploreAreaOptions = computed(() => [
  { value: '0x00000003', label: tr('ASRoot (全部对象树)', 'ASRoot (All Objects)') },
  { value: 'DB1', label: 'DB1 (0x92000001)' },
  { value: 'DB2', label: 'DB2 (0x92000002)' },
  { value: 'M', label: tr('M 标志区 (0x90030000)', 'M Merkers (0x90030000)') },
  { value: 'I', label: tr('I 输入区 (0x90010000)', 'I Inputs (0x90010000)') },
  { value: 'Q', label: tr('Q 输出区 (0x90020000)', 'Q Outputs (0x90020000)') },
])

const areaOptions = computed(() => [
  { value: 'DB', label: 'DB' },
  { value: 'M', label: 'M' },
  { value: 'I', label: 'I' },
  { value: 'Q', label: 'Q' },
  { value: 'C', label: 'C' },
  { value: 'T', label: 'T' },
])

const dataTypeOptions = computed(() => [
  { value: 'Bool', label: 'Bool' },
  { value: 'Byte', label: 'Byte' },
  { value: 'Word', label: 'Word' },
  { value: 'DWord', label: 'DWord' },
  { value: 'Int', label: 'Int' },
  { value: 'UInt', label: 'UInt' },
  { value: 'DInt', label: 'DInt' },
  { value: 'UDInt', label: 'UDInt' },
  { value: 'Real', label: 'Real' },
  { value: 'LReal', label: 'LReal' },
  { value: 'WString', label: 'WString' },
  { value: 'Blob', label: 'Blob' },
])

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 102,
    tpduSizeExp: Number(config.tpduSizeExp) || 10,
  }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 S7-PLUS 会话', 'Click "Start Connection" at the top right first'))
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
    if (Array.isArray(snap.exploredTags)) exploredTags.value = snap.exploredTags
    if (Array.isArray(snap.subscriptions)) subscriptions.value = snap.subscriptions
    if (Array.isArray(snap.notifications)) notifEvents.value = snap.notifications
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

async function onExplore() {
  if (!requireConnected()) return
  try {
    const res = await invoke('explore', { area: exploreArea.value })
    exploredObjects.value = Array.isArray(res?.objects) ? res.objects : []
    exploredTags.value = Array.isArray(res?.tags) ? res.tags : []
    ElMessage.success(tr(`浏览完成，共发现 ${exploredTags.value.length} 个符号`, `Explored ${exploredTags.value.length} symbol(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addExploredToBatch(row) {
  rwItems.value.push({
    name: row.name,
    area: row.area,
    dbNumber: row.dbNumber || 0,
    lid: row.lid,
    dataType: row.dataType,
    value: '',
  })
  tab.value = 'rw'
}

function addRWItem() {
  rwItems.value.push({ name: 'DB1.MotorRun', area: 'DB', dbNumber: 1, lid: 9, dataType: 'Bool', value: 'true' })
}

async function onGetMulti() {
  if (!requireConnected()) return
  try {
    rwResults.value = (await invoke('get_multi_variables', { items: rwItems.value })) || []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSetMulti() {
  if (!requireConnected()) return
  try {
    const res = await invoke('set_multi_variables', { items: rwItems.value })
    ElMessage.success(`SetMultiVariables (0x0542) → ${res.errText} (${res.errCode})`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSetVariable() {
  if (!requireConnected()) return
  try {
    const res = await invoke('set_variable', {
      objId: singleVar.objId,
      aid: Number(singleVar.aid) || 1049,
      dataType: singleVar.dataType,
      value: singleVar.value,
    })
    singleVar.result = `SetVariable (0x04F2) → ${res.errText} (${res.errCode})`
    ElMessage.success(singleVar.result)
  } catch (e) {
    singleVar.result = formatError(e)
    ElMessage.error(formatError(e))
  }
}

async function onGetLink() {
  if (!requireConnected()) return
  try {
    const res = await invoke('get_link', { rid: linkQuery.rid })
    linkQuery.result = `${res.errText} | Links: ${(res.linkIds || []).join(', ')}`
  } catch (e) {
    linkQuery.result = formatError(e)
    ElMessage.error(formatError(e))
  }
}

async function onBeginSeq() {
  if (!requireConnected()) return
  try {
    const res = await invoke('begin_sequence')
    seqResult.value = `BeginSequence (0x0556) → Handle=${res.handle} (code=${res.errCode})`
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onEndSeq() {
  if (!requireConnected()) return
  try {
    const res = await invoke('end_sequence')
    seqResult.value = `EndSequence (0x0560) → ${res.errText} (${res.errCode})`
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onKeepAlive() {
  if (!requireConnected()) return
  try {
    await invoke('keep_alive')
    ElMessage.success(tr('KeepAlive (0x72 0xFF) 应答正常', 'KeepAlive (0x72 0xFF) acknowledged'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSubscribe() {
  if (!requireConnected()) return
  try {
    await invoke('subscribe', {
      name: subForm.name,
      rateMs: Number(subForm.rateMs) || 1000,
      items: [{ name: subForm.selectedTag, area: subForm.area, dbNumber: Number(subForm.dbNumber) || 1, lid: Number(subForm.lid) || 1 }],
    })
    await loadSnapshot(false)
    ElMessage.success(tr('订阅对象已创建', 'Subscription created'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onUnsubscribe(subId) {
  if (!requireConnected()) return
  try {
    await invoke('unsubscribe', { subId })
    await loadSnapshot(false)
    ElMessage.success(tr('已删除订阅对象', 'Subscription removed'))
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
    name: 'DB1.Temp',
    area: 'DB',
    dbNumber: 1,
    lid: 12,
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
    ElMessage.success(tr('原始 0x72 报文已发送', 'Raw 0x72 frame sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('s7-plus:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('s7-plus:client_notification', (p) => {
    if (!p) return
    if (Array.isArray(p.subscriptions)) subscriptions.value = p.subscriptions
    if (p.notifications !== undefined) status.notifications = p.notifications
    if (p.event) {
      notifEvents.value.push(p.event)
      if (notifEvents.value.length > 100) notifEvents.value = notifEvents.value.slice(-100)
    }
  }))
  unsubs.push(onEvent('s7-plus:polls', (list) => mergePollResults(polls.value, list)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px; flex-wrap: wrap">
      <div class="toolbar-group">
        <el-input v-model="config.host" size="small" style="width: 128px" class="mono" placeholder="PLC IP" />
        <el-select v-model="config.transport" size="small" style="width: 78px">
          <el-option value="tcp" label="TCP" />
        </el-select>
        <el-input-number v-model="config.port" :min="1" :max="65535" size="small" style="width: 92px" controls-position="right" />
        <el-select v-model="config.protocolVersion" size="small" style="width: 104px">
          <el-option v-for="v in versionOptions" :key="v.value" :value="v.value" :label="v.label" />
        </el-select>
        <el-checkbox v-model="config.autoReconnect" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? tr('收起', 'Hide') : tr('高级', 'Adv') }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span v-if="status.sessionId" class="muted mono" style="font-size: 11px">Sess={{ status.sessionIdHex }}</span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
    </div>

    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 4px; color: var(--err); font-size: 12px">
      {{ status.lastError }}
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form inline label-width="112px">
        <el-form-item label="Src TSAP"><el-input v-model="config.srcTsap" size="small" class="mono" style="width: 120px" /></el-form-item>
        <el-form-item label="Dst TSAP"><el-input v-model="config.dstTsap" size="small" class="mono" style="width: 175px" /></el-form-item>
        <el-form-item :label="tr('客户端名', 'Client Name')"><el-input v-model="config.clientName" size="small" style="width: 170px" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.requestTimeoutMs" size="small" :min="500" :max="60000" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Reconnect(ms)')"><el-input-number v-model="config.reconnectIntervalMs" size="small" :min="500" :max="60000" style="width: 100px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('批量变量读写', 'Multi-Var R/W')" name="rw">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('GetMultiVariables (0x054C) / SetMultiVariables (0x0542)', 'GetMultiVariables (0x054C) / SetMultiVariables (0x0542)') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addRWItem">{{ tr('添加项', 'Add Item') }}</el-button>
              <el-button size="small" type="primary" @click="onGetMulti">{{ tr('批量读取 (0x054C)', 'Read Multi (0x054C)') }}</el-button>
              <el-button size="small" type="warning" @click="onSetMulti">{{ tr('批量写入 (0x0542)', 'Write Multi (0x0542)') }}</el-button>
            </div>
          </div>
          <el-table :data="rwItems" border stripe size="small" max-height="210">
            <el-table-column :label="tr('符号名', 'Name')" min-width="140">
              <template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template>
            </el-table-column>
            <el-table-column :label="tr('区域', 'Area')" width="84">
              <template #default="{ row }">
                <el-select v-model="row.area" size="small"><el-option v-for="a in areaOptions" :key="a.value" :value="a.value" :label="a.label" /></el-select>
              </template>
            </el-table-column>
            <el-table-column label="DB#" width="82">
              <template #default="{ row }"><el-input-number v-model="row.dbNumber" :min="0" :controls="false" size="small" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="LID" width="82">
              <template #default="{ row }"><el-input-number v-model="row.lid" :min="1" :controls="false" size="small" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="102">
              <template #default="{ row }">
                <el-select v-model="row.dataType" size="small"><el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.label" /></el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('写入值', 'Write Value')" width="128">
              <template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template>
            </el-table-column>
            <el-table-column width="46" align="center">
              <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="rwItems.splice($index, 1)" /></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" v-if="rwResults.length">
          <div class="section-title"><span>{{ tr('读取结果', 'Read Results') }}</span></div>
          <el-table :data="rwResults" border stripe size="small" max-height="190">
            <el-table-column prop="index" label="#" width="46" align="center" />
            <el-table-column prop="name" :label="tr('符号名', 'Name')" min-width="140" class-name="mono" />
            <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="84" class-name="mono" />
            <el-table-column prop="value" :label="tr('值', 'Value')" min-width="140" class-name="mono" />
            <el-table-column :label="tr('状态', 'Status')" width="130">
              <template #default="{ row }">
                <span v-if="row.error" style="color: var(--err)">{{ row.error }} ({{ row.errCode }})</span>
                <el-tag v-else size="small" type="success">OK</el-tag>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('浏览符号 (Explore)', 'Explore Symbols')" name="explore">
        <div class="toolbar">
          <div class="toolbar-group">
            <el-select v-model="exploreArea" filterable allow-create size="small" style="width: 230px">
              <el-option v-for="o in exploreAreaOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-button size="small" type="primary" :icon="Search" @click="onExplore">{{ tr('浏览对象树 (0x04BB)', 'Explore (0x04BB)') }}</el-button>
          </div>
          <span class="muted mono" v-if="exploredObjects.length">{{ exploredObjects.join(' / ') }}</span>
        </div>
        <div class="table-scroll">
          <el-table :data="exploredTags" border stripe size="small" height="100%" :empty-text="tr('点击上方“浏览对象树”获取 PLC 符号列表', 'Click Explore to fetch PLC symbolic tags')">
            <el-table-column prop="name" :label="tr('符号名', 'Name')" min-width="160" class-name="mono" />
            <el-table-column prop="blockName" :label="tr('块', 'Block')" width="80" class-name="mono" />
            <el-table-column :label="tr('区域 / LID', 'Area / LID')" width="110" class-name="mono">
              <template #default="{ row }">{{ row.area === 'DB' ? `DB${row.dbNumber}` : row.area }}:{{ row.lid }}</template>
            </el-table-column>
            <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="88" class-name="mono" />
            <el-table-column :label="tr('只读', 'RO')" width="56" align="center">
              <template #default="{ row }">{{ row.readOnly ? mapStatus('是') : mapStatus('否') }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="116" fixed="right">
              <template #default="{ row }">
                <el-button size="small" type="primary" link @click="addExploredToBatch(row)">{{ tr('加入读写', 'Add to R/W') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('订阅与通知 (0x33)', 'Notifications (0x33)')" name="notif">
        <div class="section-card">
          <div class="section-title"><span>{{ tr('创建订阅对象 (0x04CA CreateObject)', 'Create Subscription (0x04CA)') }}</span></div>
          <el-form inline size="small" label-width="76px">
            <el-form-item :label="tr('订阅名', 'Name')"><el-input v-model="subForm.name" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item :label="tr('周期(ms)', 'Rate(ms)')"><el-input-number v-model="subForm.rateMs" :min="200" :step="200" style="width: 96px" /></el-form-item>
            <el-form-item :label="tr('符号名', 'Tag')"><el-input v-model="subForm.selectedTag" class="mono" style="width: 130px" /></el-form-item>
            <el-form-item :label="tr('区域', 'Area')"><el-select v-model="subForm.area" style="width: 72px"><el-option v-for="a in areaOptions" :key="a.value" :value="a.value" :label="a.label" /></el-select></el-form-item>
            <el-form-item v-if="subForm.area === 'DB'" label="DB#"><el-input-number v-model="subForm.dbNumber" :min="1" style="width: 72px" /></el-form-item>
            <el-form-item label="LID"><el-input-number v-model="subForm.lid" :min="1" style="width: 72px" /></el-form-item>
            <el-form-item><el-button type="primary" @click="onSubscribe">{{ tr('创建订阅', 'Subscribe') }}</el-button></el-form-item>
          </el-form>
          <el-table :data="subscriptions" border stripe size="small" max-height="120" :empty-text="tr('暂无订阅', 'No subscriptions')">
            <el-table-column prop="idHex" label="ObjID" width="110" class-name="mono" />
            <el-table-column prop="name" :label="tr('订阅名', 'Name')" min-width="140" class-name="mono" />
            <el-table-column prop="updateRateMs" :label="tr('周期(ms)', 'Rate')" width="84" align="right" class-name="mono" />
            <el-table-column prop="pushCount" :label="tr('收到推送', 'Received')" width="84" align="right" class-name="mono" />
            <el-table-column width="90" fixed="right">
              <template #default="{ row }"><el-button link type="danger" @click="onUnsubscribe(row.id)">{{ tr('取消订阅', 'Delete') }}</el-button></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`收到的 Notification (0x33) 事件 (${notifEvents.length})`, `Received Notifications (0x33) (${notifEvents.length})`) }}</span>
            <el-button size="small" @click="onClearNotifs">{{ tr('清空', 'Clear') }}</el-button>
          </div>
          <el-table :data="notifEvents" border stripe size="small" max-height="220" :empty-text="tr('尚未收到主动通知', 'No notifications received yet')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="108" class-name="mono" />
            <el-table-column prop="subscrObjId" label="SubObjID" width="110" class-name="mono" />
            <el-table-column prop="seqNum" label="NSeq" width="66" align="right" class-name="mono" />
            <el-table-column :label="tr('变化项详情', 'Items')" min-width="260" class-name="mono">
              <template #default="{ row }">
                <span v-for="(it, i) in row.items" :key="i" style="margin-right: 12px">
                  [0x{{ (it.itemRef >>> 0).toString(16).toUpperCase() }}]={{ it.value }} ({{ it.dataType }})
                </span>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('对象控制与原始帧', 'Object & Raw Frame')" name="obj">
        <div class="section-card">
          <div class="section-title">{{ tr('单点 SetVariable (0x04F2)', 'SetVariable (0x04F2)') }}</div>
          <div class="toolbar-group">
            <span class="muted">ObjID</span><el-input v-model="singleVar.objId" size="small" class="mono" style="width: 118px" />
            <span class="muted">AID</span><el-input-number v-model="singleVar.aid" :min="1" size="small" style="width: 96px" />
            <el-select v-model="singleVar.dataType" size="small" style="width: 98px"><el-option v-for="d in dataTypeOptions" :key="d.value" :value="d.value" :label="d.label" /></el-select>
            <el-input v-model="singleVar.value" size="small" class="mono" style="width: 120px" />
            <el-button size="small" type="warning" @click="onSetVariable">{{ tr('写入', 'Write') }}</el-button>
          </div>
          <div v-if="singleVar.result" class="muted mono" style="margin-top: 6px">{{ singleVar.result }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('GetLink (0x0524) / Sequence (0x0556, 0x0560) / KeepAlive', 'GetLink / Sequence / KeepAlive') }}</div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <span class="muted">RID</span><el-input v-model="linkQuery.rid" size="small" class="mono" style="width: 96px" />
            <el-button size="small" type="primary" @click="onGetLink">GetLink (0x0524)</el-button>
            <el-button size="small" @click="onBeginSeq">BeginSequence (0x0556)</el-button>
            <el-button size="small" @click="onEndSeq">EndSequence (0x0560)</el-button>
            <el-button size="small" @click="onKeepAlive">KeepAlive (0xFF)</el-button>
          </div>
          <div v-if="linkQuery.result" class="muted mono">{{ linkQuery.result }}</div>
          <div v-if="seqResult" class="muted mono">{{ seqResult }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 0x72 HEX 报文 (自动封装 TPKT/COTP DT)', 'Send Raw 0x72 HEX (auto TPKT/COTP DT)') }}</div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" size="small" class="mono" :placeholder="tr('如 72 FF 01 00 或完整 03 00 ... TPKT 报文', 'e.g. 72 FF 01 00 or full 03 00 ... TPKT')" />
            <el-button size="small" type="primary" @click="onSendRaw">{{ tr('发送', 'Send') }}</el-button>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar">
          <span class="muted">{{ tr('周期性调用 GetMultiVariables (0x054C) 读取变量并更新实时结果', 'Periodically poll variables via GetMultiVariables (0x054C)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
            <el-button size="small" type="primary" @click="savePolls">{{ tr('应用轮询配置', 'Apply Polls') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="polls" border stripe size="small" height="100%">
            <el-table-column :label="tr('启用', 'Enabled')" width="68" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column :label="tr('符号名', 'Name')" min-width="140">
              <template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template>
            </el-table-column>
            <el-table-column :label="tr('区域', 'Area')" width="78">
              <template #default="{ row }"><el-select v-model="row.area" size="small"><el-option v-for="a in areaOptions" :key="a.value" :value="a.value" :label="a.label" /></el-select></template>
            </el-table-column>
            <el-table-column label="DB#" width="74">
              <template #default="{ row }"><el-input-number v-model="row.dbNumber" :min="0" :controls="false" size="small" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column label="LID" width="74">
              <template #default="{ row }"><el-input-number v-model="row.lid" :min="1" :controls="false" size="small" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval')" width="96">
              <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" :controls="false" size="small" style="width: 100%" /></template>
            </el-table-column>
            <el-table-column :label="tr('最新值 / 错误', 'Value / Error')" min-width="200">
              <template #default="{ row }">
                <div class="mono" style="white-space: normal; word-break: break-all">
                  <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                  <span v-else>{{ row.lastValue || '-' }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" :label="tr('时间', 'Updated')" width="88" class-name="mono" />
            <el-table-column width="46" align="center">
              <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
