<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { mergePollResults } from '../utils/polls'

defineProps({
  running: Boolean,
})

const tab = ref('request')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 80,
  httpVersion: 'HTTP/1.1',
  keepAlive: true,
  followRedirects: true,
  maxRedirects: 5,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 8000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  localAddr: '',
  lastError: '',
  requests: 0,
  responses: 0,
  errors: 0,
})

const reqMethod = ref('GET')
const reqTarget = ref('/health')
const reqBody = ref('{"name":"demo","val":123}')
const reqHeaders = ref([{ key: 'Content-Type', value: 'application/json' }])
const sendChunked = ref(false)
const expectContinue = ref(false)
const connMode = ref('')
const resp = ref(null)

const rawText = ref('POST /echo HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nTransfer-Encoding: chunked\\r\\nContent-Length: 5\\r\\n\\r\\n0\\r\\n\\r\\n')
const rawResult = ref(null)
const polls = ref([])

const remoteFiles = ref([])
const dlTarget = ref('/files/readme.txt')
const dlRange = ref('')
const dlIfRange = ref('')
const dlResume = ref(false)
const dlChunked = ref(false)
const dlResult = ref(null)
const upLocalPath = ref('')
const upRemoteName = ref('')
const upMode = ref('put')
const upChunked = ref(false)
const upExpect100 = ref(false)
const upResult = ref(null)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return '已连接'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先点击右上角“启动连接”建立 HTTP 连接')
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
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(`加载 HTTP 客户端状态失败: ${formatError(e)}`)
  }
}

async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSend() {
  if (!requireConnected()) return
  try {
    resp.value = await invoke('send_request', {
      method: reqMethod.value,
      target: reqTarget.value,
      headers: reqHeaders.value.filter((h) => h.key.trim() !== ''),
      body: reqBody.value,
      sendChunked: sendChunked.value,
      expectContinue: expectContinue.value,
      connectionMode: connMode.value,
    })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function formatBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

async function onListRemoteFiles() {
  if (!requireConnected()) return
  try {
    const list = await invoke('list_remote_files')
    remoteFiles.value = Array.isArray(list) ? list : []
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDownloadFile(row) {
  if (!requireConnected()) return
  const target = row?.downloadUrl || dlTarget.value
  const suggested = row?.name || target.split('/').pop() || 'download.bin'
  try {
    const savePath = await pickSaveFile(suggested, '*')
    if (!savePath) return
    const res = await invoke('download_file', {
      target,
      savePath,
      rangeHeader: dlRange.value.trim(),
      ifRange: dlIfRange.value.trim(),
      resume: dlResume.value,
      useChunked: dlChunked.value,
    })
    dlResult.value = res
    ElMessage.success(`下载完成: HTTP ${res.statusCode} (${formatBytes(res.bytesWritten)})`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onPickUploadFile() {
  try {
    const p = await pickOpenFile('选择要上传的本地文件', '*')
    if (!p) return
    upLocalPath.value = p
    if (!upRemoteName.value) {
      upRemoteName.value = p.split(/[\\/]/).pop() || ''
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onUploadFile() {
  if (!requireConnected()) return
  if (!upLocalPath.value) {
    ElMessage.warning('请先选择本地文件')
    return
  }
  try {
    const res = await invoke('upload_file', {
      localPath: upLocalPath.value,
      remoteName: upRemoteName.value.trim(),
      mode: upMode.value,
      sendChunked: upChunked.value,
      expectContinue: upExpect100.value,
    })
    upResult.value = res
    ElMessage.success(`上传成功: HTTP ${res.statusCode} (${formatBytes(res.bytesSent)})`)
    await onListRemoteFiles()
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDeleteRemoteFile(row) {
  if (!requireConnected()) return
  try {
    await invoke('delete_remote_file', { name: row.name })
    ElMessage.success(`已删除远端文件 ${row.name}`)
    await onListRemoteFiles()
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendRaw() {
  try {
    rawResult.value = await invoke('send_raw', { text: rawText.value })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addHeader() { reqHeaders.value.push({ key: '', value: '' }) }
function removeHeader(i) { reqHeaders.value.splice(i, 1) }

function addPoll() {
  polls.value.push({
    id: `hpoll-${Date.now()}`,
    enabled: true,
    method: 'GET',
    target: '/health',
    intervalMs: 2000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
  })
}
function removePoll(i) { polls.value.splice(i, 1) }
async function savePolls() {
  try {
    polls.value = await invoke('set_polls', polls.value)
    ElMessage.success('轮询任务已更新')
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('http:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('http:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 130px" placeholder="Host" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 95px" controls-position="right" />
        <el-select v-model="config.httpVersion" :disabled="running" size="small" style="width: 100px">
          <el-option value="HTTP/1.1" label="HTTP/1.1" />
          <el-option value="HTTP/1.0" label="HTTP/1.0" />
        </el-select>
        <el-checkbox v-model="config.autoReconnect" size="small">自动重连</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? '收起参数' : '高级参数' }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">重连</el-button>
      </div>
    </div>

    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">
      {{ status.lastError }}
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form size="small" :inline="true">
        <el-form-item label="默认 Keep-Alive"><el-switch v-model="config.keepAlive" /></el-form-item>
        <el-form-item label="跟随重定向"><el-switch v-model="config.followRedirects" /></el-form-item>
        <el-form-item label="最大跳转"><el-input-number v-model="config.maxRedirects" :min="0" :max="20" /></el-form-item>
        <el-form-item label="重连间隔(ms)"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="HTTP 请求构造" name="request">
        <div class="section-card">
          <div style="display: flex; gap: 8px; margin-bottom: 8px; flex-wrap: wrap; align-items: center">
            <el-select v-model="reqMethod" size="small" style="width: 105px">
              <el-option v-for="m in ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE']" :key="m" :value="m" :label="m" />
            </el-select>
            <el-input v-model="reqTarget" size="small" style="flex: 1; min-width: 200px" placeholder="/health 或 * (OPTIONS)" class="mono" />
            <el-checkbox v-model="sendChunked" size="small">Chunked</el-checkbox>
            <el-checkbox v-model="expectContinue" size="small">Expect: 100-continue</el-checkbox>
            <el-select v-model="connMode" size="small" style="width: 115px" placeholder="默认连接">
              <el-option value="" label="默认策略" />
              <el-option value="keep-alive" label="keep-alive" />
              <el-option value="close" label="close" />
            </el-select>
            <el-button size="small" type="primary" @click="onSend">发送请求</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-button size="small" @click="reqMethod='GET'; reqTarget='/health'">/health</el-button>
            <el-button size="small" @click="reqMethod='GET'; reqTarget='/chunked'">/chunked</el-button>
            <el-button size="small" @click="reqMethod='POST'; reqTarget='/echo'">/echo</el-button>
            <el-button size="small" @click="reqMethod='GET'; reqTarget='/api/items'">/api/items</el-button>
            <el-button size="small" @click="reqMethod='OPTIONS'; reqTarget='*'">OPTIONS *</el-button>
            <el-button size="small" @click="reqMethod='TRACE'; reqTarget='/health'">TRACE</el-button>
            <el-button size="small" @click="reqMethod='POST'; reqTarget='/redirect?to=/echo&code=302'">302 跳转</el-button>
            <el-button size="small" :icon="Plus" @click="addHeader">加 Header</el-button>
          </div>
          <div v-for="(h, idx) in reqHeaders" :key="idx" style="display: flex; gap: 6px; margin-bottom: 4px">
            <el-input v-model="h.key" size="small" placeholder="Header Name" style="width: 180px" class="mono" />
            <el-input v-model="h.value" size="small" placeholder="Value" style="flex: 1" class="mono" />
            <el-button size="small" type="danger" link :icon="Delete" @click="removeHeader(idx)" />
          </div>
          <el-input v-if="['POST', 'PUT', 'PATCH'].includes(reqMethod)" v-model="reqBody" type="textarea" :rows="3" placeholder="请求正文" class="mono" style="margin-top: 6px" />
        </div>

        <div v-if="resp" class="section-card" style="flex: 1; overflow: auto">
          <div class="section-title">
            <span>
              <el-tag :type="resp.statusCode < 300 ? 'success' : (resp.statusCode < 400 ? 'warning' : 'danger')" size="small">
                {{ resp.version }} {{ resp.statusCode }} {{ resp.reason }}
              </el-tag>
              <span class="muted mono" style="margin-left: 8px">{{ resp.elapsedMs }}ms</span>
              <el-tag v-if="resp.chunked" size="small" style="margin-left: 6px">Chunked ({{ resp.chunkSizes?.join(', ') }})</el-tag>
              <el-tag v-if="resp.got100" size="small" type="info" style="margin-left: 6px">100 Continue</el-tag>
            </span>
          </div>
          <div v-if="resp.redirects?.length" class="muted mono" style="margin-bottom: 6px">重定向轨迹: {{ resp.redirects.join(' → ') }}</div>
          <div class="mono" style="font-size: 11px; color: var(--text-muted); margin-bottom: 6px">
            <div v-for="(h, i) in resp.headers" :key="i"><strong>{{ h.key }}</strong>: {{ h.value }}</div>
          </div>
          <pre class="hex-box" style="margin: 0; white-space: pre-wrap; max-height: 220px; overflow: auto">{{ resp.body || '(空响应体)' }}</pre>
        </div>
      </el-tab-pane>

      <el-tab-pane label="文件下载与上传" name="files">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">下载文件 (GET / Range 206 / Chunked)</div>
            <div style="display: flex; gap: 6px; margin-bottom: 6px">
              <el-input v-model="dlTarget" size="small" placeholder="/files/readme.txt" class="mono" />
              <el-button size="small" type="primary" @click="onDownloadFile(null)">下载保存</el-button>
            </div>
            <div class="toolbar-group" style="margin-bottom: 6px">
              <el-input v-model="dlRange" size="small" style="width: 155px" placeholder="Range 如 bytes=0-99" class="mono" />
              <el-input v-model="dlIfRange" size="small" style="width: 155px" placeholder="If-Range (ETag 可选)" class="mono" />
            </div>
            <div class="toolbar-group">
              <el-checkbox v-model="dlResume" size="small">断点续传(追加)</el-checkbox>
              <el-checkbox v-model="dlChunked" size="small">请求 Chunked</el-checkbox>
            </div>
            <div v-if="dlResult" class="muted mono" style="margin-top: 6px; word-break: break-all">
              HTTP {{ dlResult.statusCode }} {{ dlResult.reason }} | {{ formatBytes(dlResult.bytesWritten) }} | {{ dlResult.elapsedMs }}ms
              <span v-if="dlResult.contentRange"> | {{ dlResult.contentRange }}</span>
              <span v-if="dlResult.filename"> | {{ dlResult.filename }}</span>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">上传文件 (PUT / multipart / POST)</div>
            <div style="display: flex; gap: 6px; margin-bottom: 6px">
              <el-input v-model="upLocalPath" size="small" placeholder="选择本地文件" class="mono" readonly />
              <el-button size="small" @click="onPickUploadFile">选择文件</el-button>
            </div>
            <div class="toolbar-group" style="margin-bottom: 6px">
              <el-input v-model="upRemoteName" size="small" style="width: 155px" placeholder="远端文件名(可选)" class="mono" />
              <el-select v-model="upMode" size="small" style="width: 135px">
                <el-option value="put" label="PUT /files/name" />
                <el-option value="multipart" label="multipart/form-data" />
                <el-option value="post_raw" label="POST Raw" />
              </el-select>
              <el-button size="small" type="success" @click="onUploadFile">上传</el-button>
            </div>
            <div class="toolbar-group">
              <el-checkbox v-model="upChunked" size="small">Chunked 上传</el-checkbox>
              <el-checkbox v-model="upExpect100" size="small">Expect: 100-continue</el-checkbox>
            </div>
            <div v-if="upResult" class="muted mono" style="margin-top: 6px; word-break: break-all">
              HTTP {{ upResult.statusCode }} {{ upResult.reason }} | {{ formatBytes(upResult.bytesSent) }} | {{ upResult.elapsedMs }}ms
              <span v-if="upResult.got100"> | 100-continue</span>
              <span v-if="upResult.etag"> | {{ upResult.etag }}</span>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 6px">
          <span class="muted">服务端文件列表 (GET /files)</span>
          <el-button size="small" :icon="Refresh" @click="onListRemoteFiles">拉取列表</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="remoteFiles" border stripe size="small" height="100%" empty-text="点击“拉取列表”查看服务端文件">
            <el-table-column prop="name" label="文件名" min-width="170" class-name="mono" />
            <el-table-column label="大小" width="95" class-name="mono"><template #default="{ row }">{{ formatBytes(row.size) }}</template></el-table-column>
            <el-table-column prop="contentType" label="Content-Type" width="180" class-name="mono" />
            <el-table-column prop="etag" label="ETag" width="150" class-name="mono" />
            <el-table-column label="操作" width="120" fixed="right">
              <template #default="{ row }">
                <el-button size="small" type="primary" link @click="onDownloadFile(row)">下载</el-button>
                <el-button size="small" type="danger" link @click="onDeleteRemoteFile(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane label="原始报文测试 (RFC 9112)" name="raw">
        <div class="section-card">
          <div class="section-title">直接发送原始 HTTP/1.1 报文（支持 \r\n 转义，用于测试 400 防走私 / 缺 Host 等边界）</div>
          <el-input v-model="rawText" type="textarea" :rows="4" class="mono" style="margin-bottom: 8px" />
          <el-button size="small" type="primary" @click="onSendRaw">发送原始报文</el-button>
          <div v-if="rawResult" style="margin-top: 10px">
            <el-tag size="small" :type="rawResult.statusCode < 400 ? 'success' : 'danger'">{{ rawResult.statusCode }} {{ rawResult.reason }}</el-tag>
            <pre class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ rawResult.body }}</pre>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar">
          <span class="muted">定期探测 HTTP 端点并完整显示响应/错误</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">新增任务</el-button>
            <el-button size="small" type="primary" @click="savePolls">应用轮询配置</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="polls" border stripe size="small" height="100%">
            <el-table-column label="启用" width="60" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="方法" width="90"><template #default="{ row }"><el-select v-model="row.method" size="small"><el-option value="GET" label="GET" /><el-option value="HEAD" label="HEAD" /><el-option value="OPTIONS" label="OPTIONS" /></el-select></template></el-table-column>
            <el-table-column label="路径" width="160"><template #default="{ row }"><el-input v-model="row.target" size="small" class="mono" /></template></el-table-column>
            <el-table-column label="周期(ms)" width="105"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" size="small" controls-position="right" style="width: 85px" /></template></el-table-column>
            <el-table-column label="最新值 / 错误" min-width="280">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-all; line-height: 1.4" class="mono">
                  <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                  <span v-else>{{ row.lastValue || '-' }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" label="更新时间" width="100" class-name="mono" />
            <el-table-column label="操作" width="60" fixed="right"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removePoll($index)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
