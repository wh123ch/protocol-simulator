<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('routes')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const certPath = ref('')
const conns = ref([])
const streams = ref([])
const items = ref([])
const routes = ref([])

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
  activeStreams: 0,
  totalStreams: 0,
  pingCount: 0,
  rstCount: 0,
  goawayCount: 0,
  winUpdateCnt: 0,
  contCount: 0,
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
  port: 8080,
  transport: 'tcp',
  useTls: false,
  alpn: 'h2',
  certDir: '',
  staticDir: '',
  maxConcurrentStreams: 100,
  initialWindowSize: 65535,
  maxFrameSize: 16384,
  headerTableSize: 4096,
  maxHeaderListSize: 65536,
  enableHuffman: true,
  governance: defaultGovernance(),
})

const routeDialog = reactive({
  visible: false,
  id: '',
  enabled: true,
  method: 'GET',
  path: '/api/custom',
  statusCode: 200,
  contentType: 'application/json; charset=utf-8',
  body: '{"ok":true}',
  headersText: '',
  delayMs: 0,
  note: '',
})

const opOptions = [
  { value: 'GET', label: 'GET' },
  { value: 'POST', label: 'POST' },
  { value: 'PUT', label: 'PUT' },
  { value: 'DELETE', label: 'DELETE' },
  { value: 'HEAD', label: 'HEAD' },
  { value: 'OPTIONS', label: 'OPTIONS' },
]

const errorCodeOptions = computed(() => [
  { value: '0x00', label: tr('0x00 NO_ERROR (正常关闭)', '0x00 NO_ERROR (Graceful shutdown)') },
  { value: '0x01', label: tr('0x01 PROTOCOL_ERROR (协议错误)', '0x01 PROTOCOL_ERROR (Protocol error)') },
  { value: '0x02', label: tr('0x02 INTERNAL_ERROR (内部错误)', '0x02 INTERNAL_ERROR (Internal error)') },
  { value: '0x03', label: tr('0x03 FLOW_CONTROL_ERROR (流控错误)', '0x03 FLOW_CONTROL_ERROR (Flow control)') },
  { value: '0x05', label: tr('0x05 STREAM_CLOSED (流已关闭)', '0x05 STREAM_CLOSED (Stream closed)') },
  { value: '0x06', label: tr('0x06 FRAME_SIZE_ERROR (帧长错误)', '0x06 FRAME_SIZE_ERROR (Frame size error)') },
  { value: '0x07', label: tr('0x07 REFUSED_STREAM (拒绝流)', '0x07 REFUSED_STREAM (Refused stream)') },
  { value: '0x08', label: tr('0x08 CANCEL (取消流)', '0x08 CANCEL (Stream cancelled)') },
  { value: '0x09', label: tr('0x09 COMPRESSION_ERROR (HPACK 错误)', '0x09 COMPRESSION_ERROR (HPACK error)') },
  { value: '0x0B', label: tr('0x0B ENHANCE_YOUR_CALM (过载/限流)', '0x0B ENHANCE_YOUR_CALM (Rate limit)') },
  { value: '0x0D', label: tr('0x0D HTTP_1_1_REQUIRED (需 HTTP/1.1)', '0x0D HTTP_1_1_REQUIRED (HTTP/1.1 req)') },
])

const extraStats = computed(() => [
  { label: tr('活跃 / 总流数', 'Active / Total Streams'), value: `${stats.activeStreams ?? 0} / ${stats.totalStreams ?? 0}`, tone: 'ok' },
  { label: 'PING / WIN_UPD', value: `${stats.pingCount ?? 0} / ${stats.winUpdateCnt ?? 0}` },
  { label: 'CONTINUATION', value: stats.contCount ?? 0 },
  { label: 'RST / GOAWAY', value: `${stats.rstCount ?? 0} / ${stats.goawayCount ?? 0}`, tone: (stats.rstCount ?? 0) > 0 ? 'warn' : '' },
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
    ipWhitelist: wl,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 8080,
    transport: 'tcp',
    useTls: Boolean(config.useTls),
    alpn: 'h2',
    certDir: config.certDir,
    staticDir: config.staticDir,
    maxConcurrentStreams: Number(config.maxConcurrentStreams) || 100,
    initialWindowSize: Number(config.initialWindowSize) || 65535,
    maxFrameSize: Number(config.maxFrameSize) || 16384,
    headerTableSize: Number(config.headerTableSize) || 4096,
    maxHeaderListSize: Number(config.maxHeaderListSize) || 65536,
    enableHuffman: Boolean(config.enableHuffman),
    routes: routes.value.map((r) => ({ ...r, headers: Array.isArray(r.headers) ? r.headers.map((h) => ({ ...h })) : [] })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.streams)) streams.value = p.streams
  if (Array.isArray(p.items)) items.value = p.items
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (p.config && Array.isArray(p.config.routes) && (includeConfig || routes.value.length === 0)) {
    routes.value = p.config.routes.map((r) => ({ ...r, headers: Array.isArray(r.headers) ? r.headers.map((h) => ({ ...h })) : [] }))
  }
  if (includeConfig && p.config) {
    const { governance, routes: _r, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
    if (Array.isArray(_r)) {
      routes.value = _r.map((r) => ({ ...r, headers: Array.isArray(r.headers) ? r.headers.map((h) => ({ ...h })) : [] }))
    }
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) }
  catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存并实时生效', 'Configuration saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入配置已保存', 'Access control & fault injection config saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics cleared')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false); ElMessage.success(tr('已断开连接', 'Disconnected')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 HTTP/2 配置文件', 'Select HTTP/2 Configuration File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('http2-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) }
  catch (e) { ElMessage.error(formatError(e)) }
}

function openNewRoute() {
  Object.assign(routeDialog, {
    visible: true,
    id: '',
    enabled: true,
    method: 'GET',
    path: '/api/custom',
    statusCode: 200,
    contentType: 'application/json; charset=utf-8',
    body: '{"ok":true}',
    headersText: '',
    delayMs: 0,
    note: '',
  })
}
function editRoute(row) {
  Object.assign(routeDialog, {
    visible: true,
    id: row.id,
    enabled: Boolean(row.enabled),
    method: row.method || 'GET',
    path: row.path || '/',
    statusCode: Number(row.statusCode) || 200,
    contentType: row.contentType || 'application/json; charset=utf-8',
    body: row.body || '',
    headersText: Array.isArray(row.headers) ? row.headers.map((h) => `${h.key}: ${h.value}`).join('\n') : '',
    delayMs: Number(row.delayMs) || 0,
    note: row.note || '',
  })
}
async function saveRoute() {
  const headers = String(routeDialog.headersText || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((l) => l.includes(':'))
    .map((l) => {
      const idx = l.indexOf(':')
      return { key: l.slice(0, idx).trim(), value: l.slice(idx + 1).trim() }
    })
  const payload = {
    id: routeDialog.id,
    enabled: routeDialog.enabled,
    method: routeDialog.method,
    path: routeDialog.path,
    statusCode: Number(routeDialog.statusCode) || 200,
    contentType: routeDialog.contentType,
    body: routeDialog.body,
    headers,
    delayMs: Number(routeDialog.delayMs) || 0,
    note: routeDialog.note,
  }
  try {
    const snap = await invoke('upsert_route', payload)
    applyData(snap, true)
    routeDialog.visible = false
    ElMessage.success(tr('自定义路由已保存', 'Custom route saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteRoute(id) {
  try {
    const snap = await invoke('delete_route', { id })
    applyData(snap, true)
    ElMessage.success(tr('已删除路由', 'Route deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function streamStateTag(st) {
  if (st === 'closed') return 'info'
  if (st === 'open') return 'success'
  return 'warning'
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('http2:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('路由与流状态', 'Routes & Streams')" name="routes">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('自定义模拟路由（内置：/ · /api/status · /api/echo · /api/items）', 'Custom Mock Routes (Built-in: / · /api/status · /api/echo · /api/items)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openNewRoute">{{ tr('新增路由', 'Add Route') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="routes" border stripe size="small" max-height="170" :empty-text="tr('暂无自定义路由', 'No custom routes')">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('开', 'On') : tr('关', 'Off') }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="method" :label="tr('方法', 'Method')" width="80" align="center" class-name="mono" />
          <el-table-column prop="path" :label="tr('路径', 'Path')" min-width="140" class-name="mono" />
          <el-table-column prop="statusCode" :label="tr('状态码', 'Status')" width="80" align="center" class-name="mono" />
          <el-table-column prop="contentType" label="Content-Type" width="180" class-name="mono" />
          <el-table-column prop="body" :label="tr('响应体', 'Body')" min-width="180" class-name="mono" show-overflow-tooltip />
          <el-table-column :label="tr('操作', 'Actions')" width="124" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="editRoute(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteRoute(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card">
        <div class="section-title"><span>{{ tr('活跃 / 最近 HTTP/2 流（', 'Active / Recent HTTP/2 Streams (') }}{{ streams.length }}{{ tr('）', ')') }}</span></div>
        <el-table :data="streams" border stripe size="small" max-height="210" :empty-text="tr('暂无流记录', 'No streams recorded')">
          <el-table-column prop="streamId" :label="tr('流ID', 'Stream ID')" width="84" align="center" class-name="mono" />
          <el-table-column prop="peer" :label="tr('对端', 'Peer')" width="142" class-name="mono" />
          <el-table-column prop="state" :label="tr('状态', 'State')" width="136" align="center">
            <template #default="{ row }"><el-tag :type="streamStateTag(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="method" :label="tr('方法', 'Method')" width="78" align="center" class-name="mono" />
          <el-table-column prop="path" :label="tr('路径', 'Path')" min-width="130" class-name="mono" />
          <el-table-column prop="status" :label="tr('状态码', 'Status')" width="74" align="center" class-name="mono" />
          <el-table-column prop="rxBytes" label="RX(B)" width="76" align="right" class-name="mono" />
          <el-table-column prop="txBytes" label="TX(B)" width="76" align="right" class-name="mono" />
          <el-table-column prop="error" :label="tr('错误', 'Error')" min-width="120" />
          <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="104" class-name="mono" />
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr('/api/items 内存数据表（', '/api/items In-Memory Table (') }}{{ items.length }}{{ tr('）', ')') }}</span></div>
        <el-table :data="items" border stripe size="small" max-height="130" :empty-text="tr('空', 'Empty')">
          <el-table-column prop="id" label="ID" width="66" class-name="mono" />
          <el-table-column prop="name" :label="tr('名称', 'Name')" width="160" />
          <el-table-column prop="value" :label="tr('值', 'Value')" min-width="180" class-name="mono" />
          <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="160" class-name="mono" />
        </el-table>
      </div>

      <el-dialog v-model="routeDialog.visible" :title="routeDialog.id ? tr('编辑自定义路由', 'Edit Custom Route') : tr('新增自定义路由', 'Add Custom Route')" width="560px">
        <el-form label-width="132px" size="small">
          <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="routeDialog.enabled" /></el-form-item>
          <el-form-item :label="tr('HTTP 方法', 'HTTP Method')">
            <el-select v-model="routeDialog.method" style="width: 140px">
              <el-option v-for="m in ['*', 'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS']" :key="m" :value="m" :label="m" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('路径匹配', 'Path Match')"><el-input v-model="routeDialog.path" class="mono" :placeholder="tr('/api/hello 或 /mock/*', '/api/hello or /mock/*')" /></el-form-item>
          <el-form-item :label="tr('状态码', 'Status Code')"><el-input-number v-model="routeDialog.statusCode" :min="100" :max="599" /></el-form-item>
          <el-form-item label="Content-Type"><el-input v-model="routeDialog.contentType" class="mono" /></el-form-item>
          <el-form-item :label="tr('附加延时(ms)', 'Delay (ms)')"><el-input-number v-model="routeDialog.delayMs" :min="0" :max="30000" /></el-form-item>
          <el-form-item :label="tr('自定义首部', 'Custom Headers')"><el-input v-model="routeDialog.headersText" type="textarea" :rows="2" class="mono" :placeholder="tr('每行 Key: Value', 'One Key: Value per line')" /></el-form-item>
          <el-form-item :label="tr('响应正文', 'Response Body')"><el-input v-model="routeDialog.body" type="textarea" :rows="4" class="mono" /></el-form-item>
          <el-form-item :label="tr('备注', 'Note')"><el-input v-model="routeDialog.note" /></el-form-item>
        </el-form>
        <template #footer>
          <el-button @click="routeDialog.visible = false">{{ tr('取消', 'Cancel') }}</el-button>
          <el-button type="primary" @click="saveRoute">{{ tr('保存', 'Save') }}</el-button>
        </template>
      </el-dialog>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('模式 / ALPN', 'Mode / ALPN')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('路径如 /api/echo 或空=全部', 'Path e.g. /api/echo or empty=all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (http2-server.json)', 'Defaults to protocolSim/http2-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与 HTTP/2 SETTINGS 参数（RFC 9113 / RFC 7541）', 'Listener & HTTP/2 SETTINGS (RFC 9113 / RFC 7541)') }}</div>
        <el-form inline label-width="170px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 108px" /></el-form-item>
          <el-form-item :label="tr('协议模式 (TLS)', 'TLS Mode')">
            <el-switch v-model="config.useTls" :disabled="running" active-text="h2 (TLS)" :inactive-text="tr('h2c (明文)', 'h2c (cleartext)')" />
          </el-form-item>
          <el-form-item label="ALPN">
            <el-tag size="small" type="info" class="mono">{{ config.useTls ? 'h2' : 'Prior Knowledge' }}</el-tag>
          </el-form-item>
          <el-form-item :label="tr('最大并发流', 'Max Concurrent Streams')"><el-input-number v-model="config.maxConcurrentStreams" :min="1" :max="10000" style="width: 120px" /></el-form-item>
          <el-form-item :label="tr('初始流控窗口', 'Initial Window Size')"><el-input-number v-model="config.initialWindowSize" :min="1024" :max="2147483647" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('最大帧载荷', 'Max Frame Size')"><el-input-number v-model="config.maxFrameSize" :min="16384" :max="16777215" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('HPACK 动态表', 'HPACK Table Size')"><el-input-number v-model="config.headerTableSize" :min="256" :max="1048576" style="width: 125px" /></el-form-item>
          <el-form-item :label="tr('首部列表上限', 'Max Header List Size')"><el-input-number v-model="config.maxHeaderListSize" :min="1024" :max="1048576" style="width: 125px" /></el-form-item>
          <el-form-item :label="tr('启用 Huffman 压缩', 'Enable Huffman')"><el-switch v-model="config.enableHuffman" /></el-form-item>
          <el-form-item :label="tr('静态文件目录', 'Static File Dir')"><el-input v-model="config.staticDir" class="mono" :placeholder="tr('可选，如 ./public', 'Optional, e.g. ./public')" style="width: 260px" /></el-form-item>
          <el-form-item :label="tr('证书目录', 'Cert Directory')"><el-input v-model="config.certDir" class="mono" :placeholder="tr('默认 protocolSim/http2-certs', 'Default protocolSim/http2-certs')" style="width: 260px" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 6px">{{ tr('当前自签名证书：', 'Self-signed cert: ') }}{{ certPath }}</div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr(
            '纯 Go 实现 RFC 9113 二进制帧与 RFC 7541 HPACK 编解码；启用 TLS 时自动在',
            'Pure Go RFC 9113 binary framing & RFC 7541 HPACK codec. When TLS is enabled, a self-signed ECDSA certificate is generated in',
          ) }} <code>protocolSim/http2-certs/</code> {{ tr(
            '生成自签名 ECDSA 证书并协商 ALPN',
            'and ALPN',
          ) }} <code>h2</code>{{ tr(
            '。异常注入',
            ' is negotiated. Fault injection',
          ) }} <code>error_code</code> {{ tr('发送', 'sends') }} <code>RST_STREAM</code>{{ tr('，', ', and ') }}<code>disconnect</code> {{ tr('发送', 'sends') }} <code>GOAWAY</code>.
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
