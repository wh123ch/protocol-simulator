<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Search, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('meta')

const config = reactive({
  host: '127.0.0.1',
  port: 9092,
  transport: 'tcp',
  clientId: 'protosim-kafka',
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
  autoApiVersions: false,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  clientId: '',
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
  supportedApis: [],
})

const apiVersionsVer = ref(3)
const apiVersionsRes = ref(null)
const metaVer = ref(4)
const metaTopicsText = ref('')
const metaRes = ref(null)

const topicForm = reactive({ name: 'orders', partitions: 2, version: 2, validateOnly: false })
const topicResp = ref(null)

const prodForm = reactive({
  version: 5,
  topic: 'demo-events',
  partition: 0,
  key: 'order-2001',
  hasKey: true,
  value: '{"event":"shipped"}',
  acks: 1,
  headerKey: '',
  headerVal: '',
})
const prodResp = ref(null)

const fetchForm = reactive({
  version: 7,
  topic: 'demo-events',
  partition: 0,
  offset: 0,
  maxBytes: 65536,
})
const fetchResp = ref(null)

const listOffForm = reactive({
  version: 2,
  topic: 'demo-events',
  partition: 0,
  timestamp: -2,
})
const listOffResp = ref(null)

const groupForm = reactive({
  groupId: 'demo-group',
  topic: 'demo-events',
  partition: 0,
  offset: 1,
  metadata: 'client-commit',
  fetchVer: 3,
  allTopics: false,
  memberId: 'protosim-member-1',
  generationId: 1,
})
const groupResp = ref(null)

const rawHex = ref('00 12 00 00 00 00 00 01 00 08 70 72 6F 74 6F 73 69 6D')
const rawAddPrefix = ref(true)
const rawWaitReply = ref(true)
const rawRespHex = ref('')

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

const apiVerOptions = computed(() => [
  { value: 3, label: 'v3 (KIP-482 flexible / RespHdr v0)' },
  { value: 2, label: 'v2' },
  { value: 1, label: 'v1' },
  { value: 0, label: 'v0' },
])

const metaVerOptions = computed(() => [4, 3, 2, 1].map((v) => ({ value: v, label: `v${v}` })))
const prodVerOptions = computed(() => [5, 4, 3].map((v) => ({ value: v, label: `v${v}` })))
const fetchVerOptions = computed(() => [7, 6, 5, 4].map((v) => ({ value: v, label: `v${v}` })))
const listOffVerOptions = computed(() => [2, 1].map((v) => ({ value: v, label: `v${v}` })))
const offsetFetchVerOptions = computed(() => [3, 2, 1].map((v) => ({ value: v, label: `v${v}` })))

const listOffTsOptions = computed(() => [
  { value: -2, label: tr('-2 (最早 earliest)', '-2 (earliest)') },
  { value: -1, label: tr('-1 (最新 latest)', '-1 (latest)') },
])

const acksOptions = computed(() => [
  { value: 1, label: tr('1 (Leader 确认)', '1 (Leader)') },
  { value: -1, label: tr('-1 (全部 ISR)', '-1 (All ISR)') },
  { value: 0, label: tr('0 (不等待应答)', '0 (No Ack)') },
])

const fetchedRecords = computed(() => {
  const r = fetchResp.value
  if (!r?.responses?.length) return []
  const out = []
  for (const t of r.responses) {
    for (const p of t.partitions || []) {
      for (const rec of p.records || []) {
        out.push({ topic: t.topic, partition: p.partitionIndex, ...rec })
      }
    }
  }
  return out
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 9092,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 Kafka Broker', 'Please connect to Kafka broker first'))
    return false
  }
  return true
}

function fmtJSON(v) {
  if (!v) return ''
  try { return JSON.stringify(v, null, 2) } catch { return String(v) }
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function doApiVersions() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('api_versions', { version: Number(apiVersionsVer.value) })
    if (r?.status) Object.assign(status, r.status)
    apiVersionsRes.value = r?.response || null
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doMetadata() {
  if (!ensureConnected()) return
  const list = String(metaTopicsText.value || '').split(',').map((s) => s.trim()).filter(Boolean)
  try {
    const r = await invoke('metadata', {
      version: Number(metaVer.value),
      topics: list,
      allTopics: list.length === 0,
      allowAutoCreate: false,
    })
    if (r?.status) Object.assign(status, r.status)
    metaRes.value = r?.response || null
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doCreateTopic() {
  if (!ensureConnected()) return
  if (!topicForm.name.trim()) return ElMessage.warning(tr('请输入主题名', 'Enter topic name'))
  try {
    const r = await invoke('create_topic', {
      version: Number(topicForm.version),
      name: topicForm.name.trim(),
      partitions: Number(topicForm.partitions) || 1,
      validateOnly: Boolean(topicForm.validateOnly),
    })
    if (r?.status) Object.assign(status, r.status)
    topicResp.value = r?.response || null
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doDeleteTopic() {
  if (!ensureConnected()) return
  if (!topicForm.name.trim()) return ElMessage.warning(tr('请输入主题名', 'Enter topic name'))
  try {
    const r = await invoke('delete_topic', { name: topicForm.name.trim() })
    if (r?.status) Object.assign(status, r.status)
    topicResp.value = r?.response || null
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doProduce() {
  if (!ensureConnected()) return
  const headers = []
  if (prodForm.headerKey.trim()) headers.push({ key: prodForm.headerKey.trim(), value: prodForm.headerVal })
  try {
    const r = await invoke('produce', {
      version: Number(prodForm.version),
      topic: prodForm.topic.trim(),
      partition: Number(prodForm.partition) || 0,
      key: prodForm.key,
      hasKey: Boolean(prodForm.hasKey),
      value: prodForm.value,
      acks: Number(prodForm.acks),
      headers,
    })
    if (r?.status) Object.assign(status, r.status)
    prodResp.value = r?.response || null
    if (Number(prodForm.acks) === 0) {
      ElMessage.success(tr('已发送 acks=0 报文（不等待回包）', 'Sent acks=0 batch (no reply expected)'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doListOffsets() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('list_offsets', {
      version: Number(listOffForm.version),
      topic: listOffForm.topic.trim(),
      partition: Number(listOffForm.partition) || 0,
      timestamp: Number(listOffForm.timestamp),
    })
    if (r?.status) Object.assign(status, r.status)
    listOffResp.value = r?.response || null
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doFetch() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('fetch', {
      version: Number(fetchForm.version),
      topic: fetchForm.topic.trim(),
      partition: Number(fetchForm.partition) || 0,
      offset: Number(fetchForm.offset) || 0,
      maxBytes: Number(fetchForm.maxBytes) || 65536,
    })
    if (r?.status) Object.assign(status, r.status)
    fetchResp.value = r?.response || null
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doGroup(action) {
  if (!ensureConnected()) return
  try {
    let r = null
    if (action === 'find') {
      r = await invoke('find_coordinator', { key: groupForm.groupId, keyType: 0 })
    } else if (action === 'commit') {
      r = await invoke('offset_commit', {
        groupId: groupForm.groupId,
        topic: groupForm.topic,
        partition: Number(groupForm.partition) || 0,
        offset: Number(groupForm.offset) || 0,
        metadata: groupForm.metadata,
      })
    } else if (action === 'fetch') {
      r = await invoke('offset_fetch', {
        version: Number(groupForm.fetchVer),
        groupId: groupForm.groupId,
        topic: groupForm.topic,
        partitions: [Number(groupForm.partition) || 0],
        allTopics: Boolean(groupForm.allTopics),
      })
    } else if (action === 'heartbeat') {
      r = await invoke('heartbeat', {
        groupId: groupForm.groupId,
        generationId: Number(groupForm.generationId) || 1,
        memberId: groupForm.memberId,
      })
    } else if (action === 'leave') {
      r = await invoke('leave_group', {
        groupId: groupForm.groupId,
        memberId: groupForm.memberId,
      })
    }
    if (r?.status) Object.assign(status, r.status)
    groupResp.value = r?.response || null
  } catch (e) { ElMessage.error(formatError(e)) }
}

function loadRawPreset(kind) {
  if (kind === 'av0') {
    rawHex.value = '00 12 00 00 00 00 00 01 00 08 70 72 6F 74 6F 73 69 6D'
  } else if (kind === 'av3') {
    rawHex.value = '00 12 00 03 00 00 00 02 00 08 70 72 6F 74 6F 73 69 6D 00 09 70 72 6F 74 6F 73 69 6D 06 31 2E 30 2E 30 00'
  } else if (kind === 'meta') {
    rawHex.value = '00 03 00 04 00 00 00 03 00 08 70 72 6F 74 6F 73 69 6D FF FF FF FF 00'
  }
}

async function doSendRaw() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('send_raw_hex', {
      hex: rawHex.value,
      addSizePrefix: Boolean(rawAddPrefix.value),
      waitReply: Boolean(rawWaitReply.value),
    })
    if (r?.status) Object.assign(status, r.status)
    rawRespHex.value = r?.responseHex || ''
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('kafka:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <el-tag size="small" type="info">PLAINTEXT</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="88px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 88px" /></el-form-item>
        <el-form-item :label="tr('Client ID', 'Client ID')"><el-input v-model="config.clientId" :disabled="running" class="mono" style="width: 148px" /></el-form-item>
        <el-form-item :label="tr('连后查版本', 'Auto ApiVer')"><el-checkbox v-model="config.autoApiVersions" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('ApiVersions / Metadata', 'ApiVersions / Metadata')" name="meta">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>ApiVersions (Key=18)</span>
              <div class="toolbar-group">
                <el-select v-model="apiVersionsVer" size="small" style="width: 245px">
                  <el-option v-for="o in apiVerOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
                <el-button size="small" type="primary" :disabled="!running" @click="doApiVersions">{{ tr('查询版本', 'Query') }}</el-button>
              </div>
            </div>
            <el-table v-if="apiVersionsRes?.apiKeys?.length" :data="apiVersionsRes.apiKeys" border stripe size="small" max-height="190">
              <el-table-column prop="apiKey" label="API Key" width="84" align="right" class-name="mono" />
              <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="160" class-name="mono" />
              <el-table-column prop="minVersion" :label="tr('最小版本', 'Min')" width="90" align="right" class-name="mono" />
              <el-table-column prop="maxVersion" :label="tr('最大版本', 'Max')" width="90" align="right" class-name="mono" />
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>Metadata (Key=3)</span>
              <div class="toolbar-group">
                <el-select v-model="metaVer" size="small" style="width: 72px">
                  <el-option v-for="o in metaVerOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
                <el-input v-model="metaTopicsText" size="small" class="mono" style="width: 210px" :placeholder="tr('主题逗号分隔 (空=全部)', 'Topics CSV (blank=all)')" />
                <el-button size="small" type="primary" :icon="Search" :disabled="!running" @click="doMetadata">{{ tr('查询元数据', 'Fetch Metadata') }}</el-button>
              </div>
            </div>
            <pre v-if="metaRes" class="mono" style="margin: 0; max-height: 220px; overflow: auto; white-space: pre-wrap; font-size: 12px; background: var(--bg-subtle); padding: 8px; border-radius: 4px">{{ fmtJSON(metaRes) }}</pre>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('主题管理与生产 (Produce)', 'Topics & Producer')" name="produce">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('创建 / 删除主题 (CreateTopics=19 / DeleteTopics=20)', 'Create / Delete Topic') }}</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
              <el-input v-model="topicForm.name" size="small" class="mono" :placeholder="tr('主题名', 'Topic name')" style="width: 190px" />
              <el-input-number v-model="topicForm.partitions" :min="1" :max="64" size="small" controls-position="right" style="width: 88px" />
              <el-select v-model="topicForm.version" size="small" style="width: 72px">
                <el-option :value="2" label="v2" />
                <el-option :value="1" label="v1" />
              </el-select>
              <el-checkbox v-model="topicForm.validateOnly">{{ tr('仅校验', 'ValidateOnly') }}</el-checkbox>
              <el-button size="small" type="primary" :icon="Plus" :disabled="!running" @click="doCreateTopic">{{ tr('创建', 'Create') }}</el-button>
              <el-button size="small" type="danger" :icon="Delete" :disabled="!running" @click="doDeleteTopic">{{ tr('删除', 'Delete') }}</el-button>
            </div>
            <pre v-if="topicResp" class="mono" style="margin: 8px 0 0 0; font-size: 12px; background: var(--bg-subtle); padding: 6px 8px; border-radius: 4px">{{ fmtJSON(topicResp) }}</pre>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('发送 RecordBatch v2 (Produce=0)', 'Produce RecordBatch v2 (Key=0)') }}</span></div>
            <el-form inline label-width="76px" size="small">
              <el-form-item :label="tr('版本', 'Ver')"><el-select v-model="prodForm.version" style="width: 72px"><el-option v-for="o in prodVerOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select></el-form-item>
              <el-form-item :label="tr('主题', 'Topic')"><el-input v-model="prodForm.topic" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('分区', 'Part')"><el-input-number v-model="prodForm.partition" :min="0" :max="63" controls-position="right" style="width: 76px" /></el-form-item>
              <el-form-item label="Acks"><el-select v-model="prodForm.acks" style="width: 130px"><el-option v-for="o in acksOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select></el-form-item>
              <el-form-item :label="tr('包含Key', 'HasKey')"><el-switch v-model="prodForm.hasKey" /></el-form-item>
              <el-form-item label="Key"><el-input v-model="prodForm.key" :disabled="!prodForm.hasKey" class="mono" style="width: 140px" /></el-form-item>
              <el-form-item :label="tr('Header键', 'Hdr Key')"><el-input v-model="prodForm.headerKey" class="mono" style="width: 110px" /></el-form-item>
              <el-form-item :label="tr('Header值', 'Hdr Val')"><el-input v-model="prodForm.headerVal" class="mono" style="width: 120px" /></el-form-item>
            </el-form>
            <el-input v-model="prodForm.value" type="textarea" :rows="3" class="mono" :placeholder="tr('消息体 Value', 'Record value payload')" />
            <el-button type="primary" size="small" :icon="Promotion" :disabled="!running" style="margin-top: 8px" @click="doProduce">{{ tr('发送 Produce', 'Send Produce') }}</el-button>
            <pre v-if="prodResp" class="mono" style="margin: 8px 0 0 0; font-size: 12px; background: var(--bg-subtle); padding: 8px; border-radius: 4px">{{ fmtJSON(prodResp) }}</pre>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('消费拉取与偏移 (Fetch/Offsets)', 'Consumer & Offsets')" name="consume">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('拉取消息 (Fetch=1) 与偏移查询 (ListOffsets=2)', 'Fetch (Key=1) & ListOffsets (Key=2)') }}</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
              <el-select v-model="listOffForm.version" size="small" style="width: 68px"><el-option v-for="o in listOffVerOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select>
              <el-input v-model="listOffForm.topic" size="small" class="mono" style="width: 140px" :placeholder="tr('主题', 'Topic')" />
              <el-input-number v-model="listOffForm.partition" :min="0" :max="63" size="small" controls-position="right" style="width: 76px" />
              <el-select v-model="listOffForm.timestamp" size="small" filterable allow-create default-first-option style="width: 170px">
                <el-option v-for="o in listOffTsOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-button size="small" :disabled="!running" @click="doListOffsets">ListOffsets</el-button>
              <span v-if="listOffResp" class="mono muted" style="font-size: 12px">{{ fmtJSON(listOffResp.topics?.[0]?.partitions?.[0] || listOffResp) }}</span>
            </div>

            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
              <el-select v-model="fetchForm.version" size="small" style="width: 68px"><el-option v-for="o in fetchVerOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select>
              <el-input v-model="fetchForm.topic" size="small" class="mono" style="width: 140px" :placeholder="tr('主题', 'Topic')" />
              <el-input-number v-model="fetchForm.partition" :min="0" :max="63" size="small" controls-position="right" style="width: 76px" />
              <span class="muted" style="font-size: 12px">Offset</span>
              <el-input-number v-model="fetchForm.offset" :min="0" size="small" controls-position="right" style="width: 90px" />
              <span class="muted" style="font-size: 12px">MaxBytes</span>
              <el-input-number v-model="fetchForm.maxBytes" :min="64" :step="4096" size="small" controls-position="right" style="width: 112px" />
              <el-button size="small" type="primary" :disabled="!running" @click="doFetch">Fetch</el-button>
            </div>

            <el-table :data="fetchedRecords" border stripe size="small" max-height="190" :empty-text="tr('点击 Fetch 拉取 RecordBatch v2 消息', 'Click Fetch to read RecordBatch v2 records')">
              <el-table-column prop="topic" :label="tr('主题', 'Topic')" width="130" class-name="mono" />
              <el-table-column prop="partition" label="P" width="46" align="right" class-name="mono" />
              <el-table-column prop="offset" label="Offset" width="70" align="right" class-name="mono" />
              <el-table-column prop="key" label="Key" width="110" class-name="mono" />
              <el-table-column prop="value" label="Value" min-width="220" class-name="mono" />
              <el-table-column prop="crc32c" label="CRC-32C" width="106" class-name="mono" />
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('消费组管理（FindCoordinator=10 / OffsetCommit=8 / OffsetFetch=9 / Heartbeat=12 / LeaveGroup=13）', 'Consumer Group Operations') }}</span></div>
            <el-form inline label-width="82px" size="small">
              <el-form-item :label="tr('消费组', 'Group ID')"><el-input v-model="groupForm.groupId" class="mono" style="width: 140px" /></el-form-item>
              <el-form-item :label="tr('主题', 'Topic')"><el-input v-model="groupForm.topic" class="mono" style="width: 130px" /></el-form-item>
              <el-form-item :label="tr('分区', 'Part')"><el-input-number v-model="groupForm.partition" :min="0" :max="63" controls-position="right" style="width: 74px" /></el-form-item>
              <el-form-item label="Offset"><el-input-number v-model="groupForm.offset" :min="0" controls-position="right" style="width: 82px" /></el-form-item>
              <el-form-item :label="tr('元数据', 'Meta')"><el-input v-model="groupForm.metadata" class="mono" style="width: 120px" /></el-form-item>
              <el-form-item :label="tr('查版本', 'FetchVer')"><el-select v-model="groupForm.fetchVer" style="width: 68px"><el-option v-for="o in offsetFetchVerOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select></el-form-item>
              <el-form-item :label="tr('成员ID', 'MemberID')"><el-input v-model="groupForm.memberId" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('世代', 'Gen')"><el-input-number v-model="groupForm.generationId" :min="0" controls-position="right" style="width: 72px" /></el-form-item>
            </el-form>
            <div style="display: flex; gap: 6px; flex-wrap: wrap">
              <el-button size="small" :disabled="!running" @click="doGroup('find')">FindCoordinator</el-button>
              <el-button size="small" type="primary" :disabled="!running" @click="doGroup('commit')">OffsetCommit</el-button>
              <el-button size="small" type="success" :disabled="!running" @click="doGroup('fetch')">OffsetFetch</el-button>
              <el-button size="small" :disabled="!running" @click="doGroup('heartbeat')">Heartbeat</el-button>
              <el-button size="small" type="warning" :disabled="!running" @click="doGroup('leave')">LeaveGroup</el-button>
            </div>
            <pre v-if="groupResp" class="mono" style="margin: 8px 0 0 0; max-height: 150px; overflow: auto; font-size: 12px; background: var(--bg-subtle); padding: 8px; border-radius: 4px">{{ fmtJSON(groupResp) }}</pre>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX 帧', 'Raw HEX')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('发送自定义 Kafka 二进制帧', 'Send Custom Kafka Wire Frame') }}</span>
            <div class="toolbar-group">
              <el-button size="small" @click="loadRawPreset('av0')">ApiVersions v0</el-button>
              <el-button size="small" @click="loadRawPreset('av3')">ApiVersions v3</el-button>
              <el-button size="small" @click="loadRawPreset('meta')">Metadata v4</el-button>
            </div>
          </div>
          <div style="display: flex; gap: 14px; margin-bottom: 8px">
            <el-checkbox v-model="rawAddPrefix">{{ tr('自动前置 4B BE 长度头', 'Prepend 4B BE size prefix') }}</el-checkbox>
            <el-checkbox v-model="rawWaitReply">{{ tr('等待应答', 'Wait Reply') }}</el-checkbox>
          </div>
          <el-input v-model="rawHex" type="textarea" :rows="4" class="mono" placeholder="00 12 00 00 ..." />
          <el-button type="primary" size="small" style="margin-top: 8px" :disabled="!running" @click="doSendRaw">{{ tr('发送 HEX', 'Send HEX') }}</el-button>
          <pre v-if="rawRespHex" class="mono" style="margin: 8px 0 0 0; max-height: 200px; overflow: auto; white-space: pre-wrap; word-break: break-all; font-size: 11px; background: var(--bg-subtle); padding: 8px; border-radius: 4px">{{ rawRespHex }}</pre>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
