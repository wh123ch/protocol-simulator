<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const sessions = ref([])
const collections = ref([])
const selectedColl = ref(null)
const collPreview = ref(null)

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
  opMsgCount: 0,
  opQueryCount: 0,
  handshakeOk: 0,
  reads: 0,
  writes: 0,
  checksumErrs: 0,
  mongoErrors: 0,
  activeCursors: 0,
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
  port: 27017,
  transport: 'tcp',
  defaultDatabase: 'demo',
  serverVersion: '7.0.14 (ProtoSim MongoDB)',
  maxWireVersion: 21,
  defaultBatchSize: 101,
  requireChecksum: false,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: 'hello', label: 'hello' },
  { value: 'isMaster', label: 'isMaster' },
  { value: 'ping', label: 'ping' },
  { value: 'buildInfo', label: 'buildInfo' },
  { value: 'listDatabases', label: 'listDatabases' },
  { value: 'listCollections', label: 'listCollections' },
  { value: 'create', label: 'create' },
  { value: 'drop', label: 'drop' },
  { value: 'dropDatabase', label: 'dropDatabase' },
  { value: 'insert', label: 'insert' },
  { value: 'find', label: 'find' },
  { value: 'getMore', label: 'getMore' },
  { value: 'killCursors', label: 'killCursors' },
  { value: 'update', label: 'update' },
  { value: 'delete', label: 'delete' },
  { value: 'count', label: 'count' },
])

const errorCodeOptions = computed(() => [
  { value: '2', label: tr('2 (BadValue 参数错误)', '2 (BadValue)') },
  { value: '9', label: tr('9 (FailedToParse 解析错误)', '9 (FailedToParse)') },
  { value: '13', label: tr('13 (Unauthorized 未授权)', '13 (Unauthorized)') },
  { value: '20', label: tr('20 (IllegalOperation 非法操作)', '20 (IllegalOperation)') },
  { value: '26', label: tr('26 (NamespaceNotFound 集合不存在)', '26 (NamespaceNotFound)') },
  { value: '43', label: tr('43 (CursorNotFound 游标不存在)', '43 (CursorNotFound)') },
  { value: '48', label: tr('48 (NamespaceExists 集合已存在)', '48 (NamespaceExists)') },
  { value: '59', label: tr('59 (CommandNotFound 未知命令)', '59 (CommandNotFound)') },
  { value: '11000', label: tr('11000 (DuplicateKey 主键冲突)', '11000 (DuplicateKey)') },
])

const extraStats = computed(() => [
  { label: 'OP_MSG', value: stats.opMsgCount ?? 0 },
  { label: 'OP_QUERY', value: stats.opQueryCount ?? 0 },
  { label: tr('握手成功', 'Handshakes'), value: stats.handshakeOk ?? 0, tone: 'ok' },
  { label: tr('读 / 写操作', 'Reads / Writes'), value: `${stats.reads ?? 0} / ${stats.writes ?? 0}` },
  { label: tr('活动游标', 'Cursors'), value: stats.activeCursors ?? 0 },
  { label: tr('CRC-32C 校验错', 'CRC-32C Errs'), value: stats.checksumErrs ?? 0, tone: (stats.checksumErrs ?? 0) > 0 ? 'warn' : '' },
  { label: tr('Mongo 错误响应', 'Mongo Errs'), value: stats.mongoErrors ?? 0, tone: (stats.mongoErrors ?? 0) > 0 ? 'err' : '' },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const wl = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: wl,
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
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
    port: Number(config.port) || 27017,
    transport: 'tcp',
    defaultDatabase: config.defaultDatabase || 'demo',
    serverVersion: config.serverVersion,
    maxWireVersion: Number(config.maxWireVersion) || 21,
    defaultBatchSize: Number(config.defaultBatchSize) || 101,
    requireChecksum: Boolean(config.requireChecksum),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (Array.isArray(p.collections)) {
    collections.value = p.collections
    if (!selectedColl.value && collections.value.length > 0) {
      selectedColl.value = collections.value.find((x) => x.database === 'demo' && x.name === 'devices') || collections.value[0]
    } else if (selectedColl.value) {
      const stillExists = collections.value.find((x) => x.database === selectedColl.value.database && x.name === selectedColl.value.name)
      if (!stillExists) selectedColl.value = collections.value[0] || null
    }
  }
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadCollPreview(coll = selectedColl.value) {
  if (!coll) {
    collPreview.value = null
    return
  }
  selectedColl.value = coll
  try {
    collPreview.value = await invoke('query_collection', { database: coll.database, name: coll.name, limit: 100 })
  } catch {
    collPreview.value = null
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
    if (tab.value === 'overview' && selectedColl.value) {
      await loadCollPreview(selectedColl.value)
    }
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function resetDatabases() {
  try {
    applyData(await invoke('reset_databases'), false)
    await loadCollPreview(collections.value.find((x) => x.database === 'demo' && x.name === 'devices') || collections.value[0])
    ElMessage.success(tr('已重置预置文档库 demo (devices / measurements / users)', 'Reset seeded DB demo (devices / measurements / users)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('已保存 mongodb-server.json', 'Saved mongodb-server.json'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入规则已保存', 'Connection controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats reset')) } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 MongoDB 配置文件', 'Select MongoDB Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('mongodb-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetCfg() {
  try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) }
}

const prettyDocs = computed(() => {
  const cp = collPreview.value
  if (!cp || !Array.isArray(cp.docs)) return []
  return cp.docs.map((d, i) => ({
    idx: i + 1,
    id: d._id?.$oid || d._id || '',
    json: JSON.stringify(d, null, 2),
  }))
})

watch(() => props.running, () => { loadSnapshot(false) })

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  await loadCollPreview()
  unsubs.push(onEvent('mongodb:data', (p) => applyData(p, false)))
  timer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('数据库 / 集合 / 文档浏览', 'Databases / Collections / Docs')" name="overview">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('活动会话', 'Active Sessions') }}</div><div class="stat-val ok">{{ sessions.length }}</div></div>
          <div class="stat-card"><div class="stat-label">OP_MSG / OP_QUERY</div><div class="stat-val">{{ stats.opMsgCount }} / {{ stats.opQueryCount }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('读 / 写操作', 'Reads / Writes') }}</div><div class="stat-val">{{ stats.reads }} / {{ stats.writes }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('活动游标 / 错误', 'Cursors / Errors') }}</div><div class="stat-val" :class="stats.mongoErrors ? 'err' : ''">{{ stats.activeCursors }} / {{ stats.mongoErrors }}</div></div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr(`活动 MongoDB 会话 (${sessions.length})`, `Active MongoDB Sessions (${sessions.length})`) }}</span>
              <el-tag type="warning" size="small">{{ tr('纯明文 · 无 TLS/SCRAM/压缩', 'Plaintext · No TLS/SCRAM/Compression') }}</el-tag>
            </div>
            <div class="toolbar-group">
              <span class="muted mono" style="font-size: 12px">TCP: {{ listenAddr || `${config.host}:${config.port}` }}</span>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <el-table :data="sessions" border stripe size="small" max-height="135" :empty-text="tr('暂无客户端连接', 'No connected clients')">
            <el-table-column prop="connectionId" label="ConnID" width="76" align="center" class-name="mono" />
            <el-table-column prop="appName" :label="tr('应用名 (appName)', 'App Name')" min-width="140" class-name="mono" show-overflow-tooltip />
            <el-table-column prop="driver" :label="tr('驱动', 'Driver')" min-width="130" class-name="mono" show-overflow-tooltip />
            <el-table-column prop="lastOpCode" label="OpCode" width="94" align="center" class-name="mono" />
            <el-table-column prop="lastCommand" :label="tr('最近命令', 'Last Cmd')" width="118" class-name="mono" />
            <el-table-column prop="state" :label="tr('状态', 'State')" width="96" class-name="mono">
              <template #default="{ row }">{{ mapStatus(row.state) }}</template>
            </el-table-column>
            <el-table-column prop="remote" :label="tr('来源地址', 'Remote')" min-width="136" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 220px; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr(`内存文档集合 (${collections.length})`, `In-Memory Collections (${collections.length})`) }}</span>
            <el-button size="small" :icon="Refresh" @click="resetDatabases">{{ tr('重置预置库', 'Reset Seeded DB') }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px">
            <el-button
              v-for="c in collections"
              :key="`${c.database}.${c.name}`"
              size="small"
              :type="selectedColl?.database === c.database && selectedColl?.name === c.name ? 'primary' : 'default'"
              class="mono"
              @click="loadCollPreview(c)"
            >
              {{ c.database }}.{{ c.name }} ({{ c.docCount }})
            </el-button>
          </div>
          <el-table :data="prettyDocs" border stripe size="small" style="flex: 1" height="240" :empty-text="tr('集合为空', 'Empty collection')">
            <el-table-column prop="idx" label="#" width="48" align="center" class-name="mono" />
            <el-table-column prop="id" label="_id" width="220" class-name="mono" show-overflow-tooltip />
            <el-table-column :label="tr('文档内容 (Extended JSON)', 'Document (Extended JSON)')" min-width="320">
              <template #default="{ row }">
                <pre class="mono" style="margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 11px; line-height: 1.35">{{ row.json }}</pre>
              </template>
            </el-table-column>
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
        :identity-label="tr('应用名 (connID)', 'App (connID)')"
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
        :target-placeholder="tr('db.coll 或空=全部', 'db.coll or blank')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 mongodb-server.json', 'Saved independently as mongodb-server.json') }}</span>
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
        <div class="section-title">
          <span>{{ tr('监听与 MongoDB 线协议参数', 'Listen & MongoDB Wire Parameters') }}</span>
          <el-tag type="warning" size="small">{{ tr('纯明文 TCP · OP_MSG / OP_QUERY', 'Plaintext TCP · OP_MSG / OP_QUERY') }}</el-tag>
        </div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 138px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 90px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('默认数据库', 'Default Database')"><el-input v-model="config.defaultDatabase" style="width: 130px" class="mono" /></el-form-item>
          <el-form-item :label="tr('服务版本字符串', 'Server Version')"><el-input v-model="config.serverVersion" style="width: 240px" class="mono" /></el-form-item>
          <el-form-item :label="tr('最大 Wire 版本', 'Max Wire Version')"><el-input-number v-model="config.maxWireVersion" :min="6" :max="25" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('默认批大小 (batchSize)', 'Default batchSize')"><el-input-number v-model="config.defaultBatchSize" :min="1" :max="10000" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('强制 CRC-32C 校验', 'Require CRC-32C')">
            <el-switch v-model="config.requireChecksum" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
