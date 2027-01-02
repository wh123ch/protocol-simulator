<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })

const tab = ref('topics')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const topics = ref([])
const groups = ref([])
const supportedApis = ref([])

const selectedTopic = ref('')
const selectedPartition = ref(0)
const partitionRecords = ref([])

const createDialog = ref(false)
const topicForm = reactive({ name: '', partitions: 1 })
const publishForm = reactive({ topic: 'demo-events', partition: 0, key: '', value: '{"event":"manual"}' })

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
  topicCount: 0,
  partitionCount: 0,
  recordCount: 0,
  groupCount: 0,
  totalProduces: 0,
  totalFetches: 0,
  badCrcCount: 0,
  totalApiReqs: 0,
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
  port: 9092,
  transport: 'tcp',
  advertisedHost: '',
  advertisedPort: 0,
  brokerId: 1,
  clusterId: 'protosim-kafka-cluster',
  rack: 'rack-a',
  autoCreateTopics: false,
  defaultPartitions: 1,
  maxFrameBytes: 16777216,
  maxRecordsPerPartition: 5000,
  idleTimeoutSec: 600,
  seedDemoData: true,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  'ApiVersions', 'Metadata', 'Produce', 'Fetch', 'ListOffsets',
  'CreateTopics', 'DeleteTopics', 'FindCoordinator', 'OffsetCommit',
  'OffsetFetch', 'Heartbeat', 'LeaveGroup',
].map((v) => ({ value: v, label: v })))

const errorCodeOptions = computed(() => [
  { value: '3', label: tr('3 — 未知主题或分区', '3 — UNKNOWN_TOPIC_OR_PARTITION') },
  { value: '2', label: tr('2 — 消息损坏/CRC 错', '2 — CORRUPT_MESSAGE') },
  { value: '1', label: tr('1 — 偏移越界', '1 — OFFSET_OUT_OF_RANGE') },
  { value: '35', label: tr('35 — 版本不支持', '35 — UNSUPPORTED_VERSION') },
  { value: '36', label: tr('36 — 主题已存在', '36 — TOPIC_ALREADY_EXISTS') },
  { value: '42', label: tr('42 — 非法请求', '42 — INVALID_REQUEST') },
  { value: '-1', label: tr('-1 — 服务端未知错误', '-1 — UNKNOWN_SERVER_ERROR') },
])

const extraStats = computed(() => [
  { label: tr('主题 / 分区', 'Topics / Parts'), value: `${stats.topicCount} / ${stats.partitionCount}` },
  { label: tr('消息总数', 'Records'), value: stats.recordCount },
  { label: tr('Produce / Fetch', 'Produce / Fetch'), value: `${stats.totalProduces} / ${stats.totalFetches}` },
  { label: tr('CRC-32C 错', 'Bad CRC-32C'), value: stats.badCrcCount, tone: stats.badCrcCount > 0 ? 'err' : '' },
])

const activeTopicObj = computed(() => topics.value.find((t) => t.name === selectedTopic.value) || null)
const partitionOptions = computed(() => {
  const t = activeTopicObj.value
  if (!t || !Array.isArray(t.partitions)) return []
  return t.partitions.map((p) => ({ value: p.index, label: `P${p.index} (LSO=${p.logStartOffset}, HWM=${p.highWatermark})` }))
})

const groupOffsetsFlat = computed(() => {
  const rows = []
  for (const g of groups.value) {
    if (Array.isArray(g.offsets)) {
      for (const o of g.offsets) rows.push(o)
    }
  }
  return rows
})

const groupMembersFlat = computed(() => {
  const rows = []
  for (const g of groups.value) {
    if (Array.isArray(g.members)) {
      for (const m of g.members) rows.push({ groupId: g.groupId, ...m })
    }
  }
  return rows
})

function syncGov(gov) {
  const g = gov || defaultGovernance()
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  config.governance = {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildGovernancePayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl.length ? wl : ['127.0.0.1', '::1'],
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 9092,
    transport: 'tcp',
    advertisedHost: config.advertisedHost,
    advertisedPort: Number(config.advertisedPort) || 0,
    brokerId: Number(config.brokerId) || 1,
    clusterId: config.clusterId || 'protosim-kafka-cluster',
    rack: config.rack || '',
    autoCreateTopics: Boolean(config.autoCreateTopics),
    defaultPartitions: Number(config.defaultPartitions) || 1,
    maxFrameBytes: Number(config.maxFrameBytes) || 16777216,
    maxRecordsPerPartition: Number(config.maxRecordsPerPartition) || 5000,
    idleTimeoutSec: Number(config.idleTimeoutSec) || 600,
    seedDemoData: Boolean(config.seedDemoData),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.topics)) {
    topics.value = p.topics
    if (!selectedTopic.value && p.topics.length) {
      selectedTopic.value = p.topics[0].name
      selectedPartition.value = 0
      publishForm.topic = p.topics[0].name
    } else if (selectedTopic.value && !p.topics.find((t) => t.name === selectedTopic.value)) {
      selectedTopic.value = p.topics[0]?.name || ''
      selectedPartition.value = 0
    }
  }
  if (Array.isArray(p.groups)) groups.value = p.groups
  if (Array.isArray(p.supportedApis)) supportedApis.value = p.supportedApis
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function loadRecords() {
  if (!selectedTopic.value) {
    partitionRecords.value = []
    return
  }
  try {
    const r = await invoke('get_partition_records', {
      topic: selectedTopic.value,
      partition: Number(selectedPartition.value) || 0,
      limit: 200,
    })
    partitionRecords.value = Array.isArray(r?.records) ? r.records : []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function selectTopicRow(row) {
  if (!row) return
  selectedTopic.value = row.name
  selectedPartition.value = 0
  publishForm.topic = row.name
  publishForm.partition = 0
  loadRecords()
}

async function submitCreateTopic() {
  const name = topicForm.name.trim()
  if (!name) return ElMessage.warning(tr('请输入主题名', 'Topic name is required'))
  try {
    applyData(await invoke('create_topic', { name, partitions: Number(topicForm.partitions) || 1 }), false)
    createDialog.value = false
    topicForm.name = ''
    selectedTopic.value = name
    selectedPartition.value = 0
    await loadRecords()
    ElMessage.success(tr(`已创建主题 ${name}`, `Created topic ${name}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteTopic(row) {
  try {
    await ElMessageBox.confirm(
      tr(`确认删除主题 "${row.name}" 及其全部消息和消费偏移？`, `Delete topic "${row.name}" and all its records/offsets?`),
      tr('删除主题', 'Delete Topic'),
      { type: 'warning' },
    )
    applyData(await invoke('delete_topic', { name: row.name }), false)
    await loadRecords()
    ElMessage.success(tr(`已删除主题 ${row.name}`, `Deleted topic ${row.name}`))
  } catch {}
}

async function publishDirect() {
  if (!publishForm.topic) return ElMessage.warning(tr('请选择主题', 'Select a topic'))
  try {
    const snap = await invoke('produce_record', {
      topic: publishForm.topic,
      partition: Number(publishForm.partition) || 0,
      key: publishForm.key,
      value: publishForm.value,
    })
    applyData(snap, false)
    if (selectedTopic.value === publishForm.topic && Number(selectedPartition.value) === Number(publishForm.partition)) {
      await loadRecords()
    }
    ElMessage.success(tr(`已写入偏移 #${snap?.record?.offset ?? ''}`, `Appended offset #${snap?.record?.offset ?? ''}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteGroupOffset(row) {
  try {
    applyData(await invoke('delete_group_offset', {
      groupId: row.groupId,
      topic: row.topic,
      partition: Number(row.partition) || 0,
    }), false)
    ElMessage.success(tr('已移除消费偏移记录', 'Removed committed offset'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function seedDemo() {
  try {
    applyData(await invoke('seed_demo'), false)
    await loadRecords()
    ElMessage.success(tr('已填充演示主题与消息', 'Seeded demo topics and records'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('Kafka 配置已保存并生效', 'Kafka config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入已保存并生效', 'Connection controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 Kafka 配置文件', 'Select Kafka Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('kafka-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
watch(tab, (next) => { if (next === 'topics') loadRecords() })

let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  await loadRecords()
  unsubs.push(onEvent('kafka:data', (p) => {
    applyData(p, false)
    if (tab.value === 'topics') loadRecords()
  }))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('主题 / 分区 / 消息', 'Topics / Partitions / Records')" name="topics">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr('单节点内存 Broker 主题列表', 'In-Memory Broker Topics') }}</span>
              <el-tag size="small" type="info">PLAINTEXT TCP</el-tag>
              <el-tag size="small" type="success">RecordBatch v2 / CRC-32C</el-tag>
            </div>
            <div class="toolbar-group">
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false); loadRecords()">{{ tr('刷新', 'Refresh') }}</el-button>
              <el-button size="small" type="primary" :icon="Plus" @click="createDialog = true">{{ tr('新建主题', 'Create Topic') }}</el-button>
              <el-button size="small" @click="seedDemo">{{ tr('填充示例', 'Seed Demo') }}</el-button>
            </div>
          </div>

          <el-table :data="topics" border stripe size="small" max-height="170" highlight-current-row @row-click="selectTopicRow" :empty-text="tr('暂无主题', 'No topics')">
            <el-table-column prop="name" :label="tr('主题名', 'Topic')" min-width="180" class-name="mono" />
            <el-table-column prop="partitionCount" :label="tr('分区数', 'Partitions')" width="96" align="right" class-name="mono" />
            <el-table-column prop="totalRecords" :label="tr('消息数', 'Records')" width="96" align="right" class-name="mono" />
            <el-table-column prop="createdAt" :label="tr('创建时间', 'Created')" width="100" class-name="mono" />
            <el-table-column :label="tr('操作', 'Actions')" width="96" align="center">
              <template #default="{ row }">
                <el-button link type="danger" size="small" :icon="Delete" @click.stop="deleteTopic(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr('分区消息浏览器（最新在前）', 'Partition Record Browser (newest first)') }}</span>
              <span v-if="selectedTopic" class="mono muted" style="font-size: 12px">{{ selectedTopic }}</span>
            </div>
            <div class="toolbar-group">
              <el-select v-model="selectedPartition" size="small" style="width: 240px" @change="loadRecords">
                <el-option v-for="o in partitionOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-button size="small" :icon="Refresh" @click="loadRecords">{{ tr('刷新消息', 'Reload') }}</el-button>
            </div>
          </div>

          <el-table :data="partitionRecords" border stripe size="small" max-height="220" :empty-text="tr('当前分区暂无消息', 'No records in partition')">
            <el-table-column prop="offset" label="Offset" width="76" align="right" class-name="mono" />
            <el-table-column prop="timeText" :label="tr('时间戳', 'Timestamp')" width="166" class-name="mono" />
            <el-table-column :label="tr('Key', 'Key')" width="130" class-name="mono">
              <template #default="{ row }">{{ row.hasKey ? row.key : '(null)' }}</template>
            </el-table-column>
            <el-table-column prop="value" :label="tr('Value 载荷', 'Value')" min-width="240" class-name="mono" />
            <el-table-column prop="crc32c" label="CRC-32C" width="110" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('从服务端直接写入消息', 'Append Record Directly') }}</span></div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
            <el-select v-model="publishForm.topic" size="small" style="width: 170px">
              <el-option v-for="t in topics" :key="t.name" :value="t.name" :label="t.name" />
            </el-select>
            <el-input-number v-model="publishForm.partition" :min="0" :max="63" size="small" controls-position="right" style="width: 82px" />
            <el-input v-model="publishForm.key" size="small" class="mono" :placeholder="tr('Key (空=null)', 'Key (blank=null)')" style="width: 140px" />
            <el-input v-model="publishForm.value" size="small" class="mono" :placeholder="tr('消息体', 'Payload value')" style="flex: 1; min-width: 220px" @keyup.enter="publishDirect" />
            <el-button size="small" type="primary" :icon="Promotion" @click="publishDirect">{{ tr('写入', 'Append') }}</el-button>
          </div>
        </div>
      </div>

      <el-dialog v-model="createDialog" :title="tr('新建 Kafka 主题', 'Create Kafka Topic')" width="420px">
        <el-form label-width="96px" size="small">
          <el-form-item :label="tr('主题名', 'Topic Name')"><el-input v-model="topicForm.name" class="mono" placeholder="orders.events" /></el-form-item>
          <el-form-item :label="tr('分区数', 'Partitions')"><el-input-number v-model="topicForm.partitions" :min="1" :max="64" /></el-form-item>
        </el-form>
        <template #footer>
          <el-button @click="createDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
          <el-button type="primary" @click="submitCreateTopic">{{ tr('创建', 'Create') }}</el-button>
        </template>
      </el-dialog>
    </el-tab-pane>

    <el-tab-pane :label="tr('消费组与偏移量', 'Consumer Groups & Offsets')" name="groups">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`已提交偏移量 (${groupOffsetsFlat.length})`, `Committed Offsets (${groupOffsetsFlat.length})`) }}</span>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
          <el-table :data="groupOffsetsFlat" border stripe size="small" max-height="240" :empty-text="tr('暂无消费组偏移记录', 'No committed offsets')">
            <el-table-column prop="groupId" :label="tr('消费组', 'Group ID')" min-width="150" class-name="mono" />
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" min-width="150" class-name="mono" />
            <el-table-column prop="partition" :label="tr('分区', 'Part')" width="70" align="right" class-name="mono" />
            <el-table-column prop="offset" label="Offset" width="84" align="right" class-name="mono" />
            <el-table-column prop="lag" label="Lag" width="76" align="right" class-name="mono" />
            <el-table-column prop="metadata" :label="tr('元数据', 'Metadata')" min-width="120" class-name="mono" />
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="96" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="72" align="center">
              <template #default="{ row }">
                <el-button link type="danger" size="small" :icon="Delete" @click="deleteGroupOffset(row)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr(`活跃心跳成员 (${groupMembersFlat.length})`, `Active Heartbeat Members (${groupMembersFlat.length})`) }}</span></div>
          <el-table :data="groupMembersFlat" border stripe size="small" max-height="200" :empty-text="tr('暂无心跳成员', 'No active heartbeat members')">
            <el-table-column prop="groupId" :label="tr('消费组', 'Group ID')" min-width="160" class-name="mono" />
            <el-table-column prop="memberId" :label="tr('成员 ID', 'Member ID')" min-width="180" class-name="mono" />
            <el-table-column prop="generationId" :label="tr('世代', 'Generation')" width="100" align="right" class-name="mono" />
            <el-table-column prop="lastHeartbeat" :label="tr('最近心跳', 'Last Heartbeat')" width="120" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('ClientID / 最近 API', 'ClientID / Last API')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('ClientID/IP或空=全部', 'ClientID/IP or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 kafka-server.json', 'Saved independently as kafka-server.json') }}</span>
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
        <div class="section-title"><span>{{ tr('监听与 Broker 参数（PLAINTEXT / RecordBatch v2）', 'Listen & Broker Parameters (PLAINTEXT / RecordBatch v2)') }}</span></div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('对外公告主机', 'Advertised Host')"><el-input v-model="config.advertisedHost" class="mono" :placeholder="tr('空=自动', 'blank=auto')" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('对外公告端口', 'Advertised Port')"><el-input-number v-model="config.advertisedPort" :min="0" :max="65535" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('Broker ID', 'Broker ID')"><el-input-number v-model="config.brokerId" :min="1" :max="65535" style="width: 95px" /></el-form-item>
          <el-form-item :label="tr('集群 ID', 'Cluster ID')"><el-input v-model="config.clusterId" class="mono" style="width: 210px" /></el-form-item>
          <el-form-item :label="tr('机架标识', 'Rack')"><el-input v-model="config.rack" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('默认分区数', 'Default Partitions')"><el-input-number v-model="config.defaultPartitions" :min="1" :max="64" style="width: 95px" /></el-form-item>
          <el-form-item :label="tr('最大帧字节', 'Max Frame (B)')"><el-input-number v-model="config.maxFrameBytes" :min="4096" :step="1048576" style="width: 145px" /></el-form-item>
          <el-form-item :label="tr('单分区保留条数', 'Max Records/Part')"><el-input-number v-model="config.maxRecordsPerPartition" :min="50" :max="100000" :step="100" style="width: 125px" /></el-form-item>
          <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="7200" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('自动创建主题', 'Auto Create Topic')"><el-switch v-model="config.autoCreateTopics" /></el-form-item>
          <el-form-item :label="tr('启动填充演示数据', 'Seed Demo Data')"><el-switch v-model="config.seedDemoData" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
