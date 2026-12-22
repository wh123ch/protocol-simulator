<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, pickOpenFile, pickSaveFile, formatError } from '../api'

defineProps({
  running: Boolean,
})

const tab = ref('overview')
const configPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const items = ref([])
const files = ref([])
const stats = reactive({
  activeConns: 0,
  totalConns: 0,
  requests: 0,
  responses2x: 0,
  responses3x: 0,
  responses4x: 0,
  responses5x: 0,
  keepAliveHits: 0,
})

const config = reactive({
  host: '0.0.0.0',
  port: 80,
  serverName: 'ProtoSim-HTTP/1.1',
  maxConnections: 64,
  idleTimeoutSec: 60,
  maxBodyBytes: 16777216,
  fileStoreDir: 'http-files',
  allowFileUpload: true,
  allowFileDelete: true,
  keepAliveEnabled: true,
  strictHostHeader: true,
  enableCors: true,
  enableTrace: true,
  routes: [],
})

function buildConfigPayload() {
  return {
    ...config,
    routes: config.routes.map((r) => ({ ...r, headers: Array.isArray(r.headers) ? r.headers.map((h) => ({ ...h })) : [] })),
  }
}
defineExpose({ buildConfigPayload })

function applyServerConfig(c) {
  if (!c) return
  Object.assign(config, c)
  config.routes = Array.isArray(c.routes) ? c.routes.map((r) => ({ ...r, headers: Array.isArray(r.headers) ? r.headers.map((h) => ({ ...h })) : [] })) : []
}

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) applyServerConfig(snap.config)
    configPath.value = snap.configPath || snap.defaultConfigPath || ''
    listenAddr.value = snap.listenAddr || ''
    conns.value = Array.isArray(snap.conns) ? snap.conns : []
    items.value = Array.isArray(snap.items) ? snap.items : []
    files.value = Array.isArray(snap.files) ? snap.files : []
    if (snap.stats) Object.assign(stats, snap.stats)
  } catch (e) {
    ElMessage.error(`加载 HTTP 状态失败: ${formatError(e)}`)
  }
}

function formatBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

async function refreshFiles() {
  try {
    const list = await invoke('list_files')
    files.value = Array.isArray(list) ? list : []
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onImportFile() {
  try {
    const p = await pickOpenFile('选择要放入 HTTP 文件目录的文件', '*')
    if (!p) return
    const info = await invoke('import_local_file', { path: p })
    ElMessage.success(`已导入 ${info.name}`)
    await refreshFiles()
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onExportFile(row) {
  try {
    const p = await pickSaveFile(row.name, '*')
    if (!p) return
    const res = await invoke('export_local_file', { name: row.name, savePath: p })
    ElMessage.success(`已导出 ${formatBytes(res.bytes)} 至 ${res.savePath}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDeleteServerFile(row) {
  try {
    await invoke('delete_file', { name: row.name })
    ElMessage.success(`已删除 ${row.name}`)
    await refreshFiles()
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDisconnect(id) {
  try { await invoke('disconnect_conn', { id }) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSaveConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success('配置已保存至 http-server.json')
    await loadSnapshot(true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigAs() {
  try {
    const p = await saveTextFile('http-server.json', '')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    configPath.value = res.configPath
    ElMessage.success(`已保存: ${res.configPath}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onLoadConfigFile() {
  try {
    const p = await openTextFile()
    if (!p) return
    const res = await invoke('load_config_file', { path: p })
    configPath.value = res.configPath
    applyServerConfig(res.config)
    ElMessage.success(`已加载: ${res.configPath}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onResetConfig() {
  try {
    applyServerConfig(await invoke('reset_config'))
    ElMessage.success('已恢复默认配置')
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addRoute() {
  config.routes.push({
    id: `route-${Date.now()}`,
    enabled: true,
    method: 'GET',
    path: '/custom/new',
    statusCode: 200,
    contentType: 'application/json; charset=utf-8',
    body: '{"ok":true}',
    headers: [],
    delayMs: 0,
    useChunked: false,
    redirectTo: '',
  })
}
function removeRoute(i) {
  config.routes.splice(i, 1)
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('http:conns', (l) => { if (Array.isArray(l)) conns.value = l }))
  unsubs.push(onEvent('http:items', (l) => { if (Array.isArray(l)) items.value = l }))
  unsubs.push(onEvent('http:files', (l) => { if (Array.isArray(l)) files.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="连接与统计" name="overview">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">活动连接 / Keep-Alive</div><div class="stat-val">{{ conns.length }} / {{ stats.keepAliveHits }}</div></div>
        <div class="stat-card"><div class="stat-label">总请求 / 2xx</div><div class="stat-val ok">{{ stats.requests }} / {{ stats.responses2x }}</div></div>
        <div class="stat-card"><div class="stat-label">3xx / 4xx</div><div class="stat-val warn">{{ stats.responses3x }} / {{ stats.responses4x }}</div></div>
        <div class="stat-card"><div class="stat-label">5xx</div><div class="stat-val" :class="stats.responses5x ? 'err' : ''">{{ stats.responses5x }}</div></div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">监听：<span class="mono">{{ listenAddr || `${config.host}:${config.port}` }}</span></span>
          <el-tag size="small" type="info">内置: /health /echo /chunked /redirect /status/:code /delay/:ms /api/items /files</el-tag>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>

      <div class="table-scroll">
        <el-table :data="conns" border stripe size="small" height="100%" empty-text="暂无 HTTP 连接">
          <el-table-column prop="id" label="ID" width="90" class-name="mono" />
          <el-table-column prop="remoteAddr" label="客户端地址" min-width="160" class-name="mono" />
          <el-table-column prop="requests" label="请求数" width="85" class-name="mono" />
          <el-table-column label="长连接" width="85"><template #default="{ row }">{{ row.keepAlive ? 'Keep-Alive' : 'Close' }}</template></el-table-column>
          <el-table-column prop="connectedAt" label="接入时间" width="95" class-name="mono" />
          <el-table-column prop="lastActiveAt" label="最近活跃" width="95" class-name="mono" />
          <el-table-column label="操作" width="70" fixed="right"><template #default="{ row }"><el-button size="small" type="danger" link @click="onDisconnect(row.id)">断开</el-button></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="文件服务 (/files)" name="files">
      <div class="toolbar">
        <span class="muted">目录：<span class="mono">{{ config.fileStoreDir || 'protocolSim/http-files' }}</span>（支持 Range 206/416、ETag/304、Content-Disposition、PUT 与 multipart 上传）</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Upload" @click="onImportFile">导入文件</el-button>
          <el-button size="small" :icon="Refresh" @click="refreshFiles">刷新</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="files" border stripe size="small" height="100%" empty-text="文件目录为空">
          <el-table-column prop="name" label="文件名" min-width="180" class-name="mono" />
          <el-table-column label="大小" width="100" class-name="mono"><template #default="{ row }">{{ formatBytes(row.size) }}</template></el-table-column>
          <el-table-column prop="contentType" label="Content-Type" width="190" class-name="mono" />
          <el-table-column prop="etag" label="ETag" width="160" class-name="mono" />
          <el-table-column prop="downloadUrl" label="下载路径" min-width="170" class-name="mono" />
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button size="small" type="primary" link @click="onExportFile(row)">导出</el-button>
              <el-button size="small" type="danger" link @click="onDeleteServerFile(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="REST 资源 (/api/items)" name="items">
      <div class="toolbar">
        <span class="muted">支持 GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS 及 ETag + If-None-Match (304)</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="items" border stripe size="small" height="100%">
          <el-table-column prop="id" label="ID" width="80" class-name="mono" />
          <el-table-column prop="etag" label="ETag" width="180" class-name="mono" />
          <el-table-column prop="value" label="内容" min-width="260" class-name="mono" />
          <el-table-column prop="updatedAt" label="Last-Modified" width="210" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="自定义模拟路由" name="routes">
      <div class="toolbar">
        <span class="muted">优先于内置路由匹配（支持末尾 * 前缀匹配）</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addRoute">新增路由</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="config.routes" border stripe size="small" height="100%">
          <el-table-column label="启用" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="方法" width="95">
            <template #default="{ row }">
              <el-select v-model="row.method" size="small">
                <el-option v-for="m in ['*', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']" :key="m" :value="m" :label="m" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="路径" width="150"><template #default="{ row }"><el-input v-model="row.path" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="状态码" width="90"><template #default="{ row }"><el-input-number v-model="row.statusCode" :min="100" :max="599" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
          <el-table-column label="Chunked" width="75" align="center"><template #default="{ row }"><el-checkbox v-model="row.useChunked" /></template></el-table-column>
          <el-table-column label="响应正文" min-width="200"><template #default="{ row }"><el-input v-model="row.body" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="操作" width="60" fixed="right"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removeRoute($index)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar">
        <span class="muted">配置文件：<span class="mono">{{ configPath || 'http-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Upload" @click="onLoadConfigFile">导入配置</el-button>
          <el-button size="small" :icon="Download" @click="onSaveConfigAs">另存为</el-button>
          <el-button size="small" @click="onResetConfig">恢复默认</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form label-width="140px" size="small" :inline="true">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 140px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select model-value="TCP" style="width: 90px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="Server 头"><el-input v-model="config.serverName" style="width: 180px" /></el-form-item>
          <el-form-item label="最大请求体(B)"><el-input-number v-model="config.maxBodyBytes" :min="64" :max="67108864" :step="1024" /></el-form-item>
          <el-form-item label="文件目录"><el-input v-model="config.fileStoreDir" style="width: 240px" class="mono" /></el-form-item>
          <el-form-item label="允许文件上传"><el-switch v-model="config.allowFileUpload" /></el-form-item>
          <el-form-item label="允许文件删除"><el-switch v-model="config.allowFileDelete" /></el-form-item>
          <el-form-item label="空闲超时(s)"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="3600" /></el-form-item>
          <el-form-item label="启用 Keep-Alive"><el-switch v-model="config.keepAliveEnabled" /></el-form-item>
          <el-form-item label="严格校验 Host 头"><el-switch v-model="config.strictHostHeader" /></el-form-item>
          <el-form-item label="启用 CORS"><el-switch v-model="config.enableCors" /></el-form-item>
          <el-form-item label="启用 TRACE"><el-switch v-model="config.enableTrace" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
