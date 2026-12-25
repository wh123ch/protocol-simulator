<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  Refresh, Download, Upload, FolderOpened, FolderAdd, Folder,
  Document, ArrowUp, Delete, Plus, Promotion, InfoFilled,
} from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, saveTextFile, openTextFile, formatError } from '../api'
import { mergePollResults } from '../utils/polls'

const props = defineProps({
  running: Boolean,
})

const tab = ref('files')
const showAdv = ref(false)
const preferMlsd = ref(true)
const fileBusy = ref(false)
const fileProgress = ref(null)
const lastResult = ref(null)

const config = reactive({
  host: '127.0.0.1',
  port: 21,
  username: 'admin',
  password: 'admin123',
  dataMode: 'epsv',
  transferType: 'I',
  useUtf8: true,
  connectTimeoutMs: 5000,
  timeoutMs: 10000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  keepAliveSec: 30,
})

const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  localAddr: '',
  username: '',
  cwd: '/',
  systemType: '',
  features: [],
  lastError: '',
  totalCmd: 0,
  totalOk: 0,
  totalErr: 0,
  bytesSent: 0,
  bytesRecv: 0,
})

const pathInput = ref('/')
const listModeUsed = ref('')
const entries = ref([])

const uploadLocalPath = ref('')
const uploadRemotePath = ref('')
const uploadMode = ref('STOR')
const uploadRestOffset = ref(0)

const statDialog = ref(false)
const statData = ref(null)

const rawCmd = ref('SYST')
const rawResult = ref(null)
const rawHistory = ref([])

const polls = ref([])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return '已登录'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function formatFileSize(n) {
  const v = Number(n || 0)
  if (!Number.isFinite(v) || v < 0) return '0 B'
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  if (v < 1024 * 1024 * 1024) return `${(v / 1024 / 1024).toFixed(2)} MB`
  return `${(v / 1024 / 1024 / 1024).toFixed(2)} GB`
}

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先点击右上角“启动连接”并登录 FTP 服务端')
    return false
  }
  return true
}

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) Object.assign(config, snap.config)
    if (snap.status) {
      Object.assign(status, snap.status)
      if (snap.status.cwd) pathInput.value = snap.status.cwd
    }
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(`加载 FTP 客户端状态失败: ${formatError(e)}`)
  }
}

async function onListDir(targetDir = '') {
  if (!requireConnected()) return
  fileBusy.value = true
  try {
    const res = await invoke('list', { dir: targetDir, preferMlsd: preferMlsd.value })
    entries.value = Array.isArray(res?.entries) ? res.entries : []
    listModeUsed.value = res?.mode || ''
    if (res?.cwd) {
      status.cwd = res.cwd
      pathInput.value = res.cwd
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onChangeDir(dir) {
  if (!requireConnected()) return
  const target = String(dir ?? pathInput.value).trim() || '/'
  try {
    const res = await invoke('cd', { dir: target })
    if (res?.cwd) {
      status.cwd = res.cwd
      pathInput.value = res.cwd
    }
    await onListDir('')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function onEnterRow(row) {
  if (row?.isDir) onChangeDir(row.path || row.name)
}

async function onGoParent() {
  await onChangeDir('..')
}

async function onTypeChange(t) {
  if (status.state !== 'connected') return
  try {
    await invoke('set_type', { type: t })
    ElMessage.success(`已切换传输模式 TYPE ${t}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onMakeDir() {
  if (!requireConnected()) return
  try {
    const { value } = await ElMessageBox.prompt('请输入远端目录名', '新建远端目录 (MKD)', {
      inputValue: 'new_folder',
      inputValidator: (v) => (String(v || '').trim() ? true : '不能为空'),
    })
    await invoke('mkdir', { dir: value.trim() })
    ElMessage.success('目录创建成功')
    await onListDir('')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onRenameRow(row) {
  if (!requireConnected()) return
  try {
    const { value } = await ElMessageBox.prompt(`重命名 "${row.name}" 为:`, '重命名 (RNFR/RNTO)', {
      inputValue: row.name,
      inputValidator: (v) => (String(v || '').trim() ? true : '不能为空'),
    })
    const from = row.path || row.name
    const parent = from.includes('/') ? from.slice(0, from.lastIndexOf('/') + 1) : ''
    const to = value.trim().startsWith('/') ? value.trim() : parent + value.trim()
    await invoke('rename', { from, to })
    ElMessage.success('重命名成功')
    await onListDir('')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteRow(row) {
  if (!requireConnected()) return
  try {
    const cmd = row.isDir ? 'rmdir' : 'delete'
    const label = row.isDir ? `目录 "${row.name}" (RMD)` : `文件 "${row.name}" (DELE)`
    await ElMessageBox.confirm(`确认删除 ${label}？`, '确认删除', { type: 'warning' })
    if (cmd === 'rmdir') {
      await invoke('rmdir', { dir: row.path || row.name })
    } else {
      await invoke('delete', { path: row.path || row.name })
    }
    ElMessage.success('已删除')
    await onListDir('')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onStatRow(row) {
  if (!requireConnected()) return
  try {
    statData.value = await invoke('stat_file', { path: row.path || row.name })
    statDialog.value = true
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDownloadRow(row, askOffset = false) {
  if (!requireConnected() || row?.isDir) return
  try {
    let restOffset = 0
    if (askOffset) {
      const { value } = await ElMessageBox.prompt('请输入起始字节偏移量 (REST，0 表示从头下载)', '断点下载', {
        inputValue: '0',
        inputValidator: (v) => (/^\d+$/.test(String(v || '').trim()) ? true : '请输入非负整数'),
      })
      restOffset = Number.parseInt(value.trim(), 10) || 0
    }
    const localPath = await pickSaveFile(row.name, '*.*')
    if (!localPath) return
    fileBusy.value = true
    fileProgress.value = { direction: 'download', path: row.path || row.name, bytes: 0, total: row.size || 0 }
    const res = await invoke('download', {
      remotePath: row.path || row.name,
      localPath,
      restOffset,
    })
    lastResult.value = { kind: 'RETR 下载', ...res }
    ElMessage.success(`下载完成: ${formatFileSize(res?.bytes)}`)
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onPickUploadFile() {
  try {
    const p = await pickOpenFile('选择要上传的本地文件', '*.*')
    if (!p) return
    uploadLocalPath.value = p
    const base = p.split(/[\\/]/).pop() || ''
    if (base && uploadMode.value !== 'STOU') {
      uploadRemotePath.value = base
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onUploadFile() {
  if (!requireConnected()) return
  if (!uploadLocalPath.value) {
    ElMessage.warning('请先选择本地文件')
    return
  }
  fileBusy.value = true
  try {
    fileProgress.value = { direction: 'upload', path: uploadRemotePath.value || '(STOU)', bytes: 0, total: 0 }
    const res = await invoke('upload', {
      localPath: uploadLocalPath.value,
      remotePath: uploadMode.value === 'STOU' ? '' : uploadRemotePath.value.trim(),
      mode: uploadMode.value,
      restOffset: Number(uploadRestOffset.value || 0),
    })
    lastResult.value = { kind: `${res?.mode || uploadMode.value} 上传`, ...res }
    ElMessage.success(`上传完成: ${res?.remotePath || ''} (${formatFileSize(res?.bytes)})`)
    await onListDir('')
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

// --- Raw Command ---

const QUICK_CMDS = ['SYST', 'FEAT', 'PWD', 'NOOP', 'STAT', 'HELP', 'EPSV ALL', 'ABOR']

async function onSendRaw(presetCmd) {
  if (!requireConnected()) return
  const cmd = String(presetCmd ?? rawCmd.value).trim()
  if (!cmd) return
  if (presetCmd) rawCmd.value = presetCmd
  try {
    const res = await invoke('send_raw', { cmd })
    rawResult.value = { cmd, code: res?.code, lines: Array.isArray(res?.lines) ? res.lines : [] }
    rawHistory.value.unshift({
      time: new Date().toLocaleTimeString(),
      cmd: cmd.toUpperCase().startsWith('PASS ') ? 'PASS ******' : cmd,
      code: res?.code,
      text: (res?.lines || []).join('\n'),
    })
    if (rawHistory.value.length > 50) rawHistory.value.pop()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

// --- Periodic Polling ---

function addPollTask() {
  polls.value.push({
    id: `p_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    name: `任务${polls.value.length + 1}`,
    enabled: true,
    action: 'noop',
    path: '/',
    intervalMs: 2000,
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
    lastValue: '',
    lastError: '',
  })
}

async function savePolls() {
  try {
    const saved = await invoke('set_polls', polls.value)
    if (Array.isArray(saved)) polls.value = saved
    ElMessage.success('轮询任务已保存并生效')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function setAllPolls(enabled) {
  polls.value.forEach((p) => { p.enabled = enabled })
  await savePolls()
}

async function exportPolls() {
  try {
    const p = await saveTextFile('ftp-polls.json', JSON.stringify(polls.value, null, 2))
    if (p) ElMessage.success(`已导出: ${p}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function importPolls() {
  try {
    const raw = await openTextFile('导入 FTP 轮询任务 JSON', '*.json')
    if (!raw) return
    const list = JSON.parse(raw)
    if (!Array.isArray(list)) throw new Error('JSON 必须是数组')
    polls.value = list
    await savePolls()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('ftp:client_status', (st) => {
    if (!st) return
    const prev = status.state
    Object.assign(status, st)
    if (st.cwd) pathInput.value = st.cwd
    if (st.state === 'connected' && prev !== 'connected') {
      onListDir('')
    }
  }))
  unsubs.push(onEvent('ftp:file_progress', (pg) => {
    if (pg) fileProgress.value = pg
  }))
  unsubs.push(onEvent('ftp:polls', (list) => mergePollResults(polls.value, list)))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Connect & File Browser -->
    <el-tab-pane label="连接与文件浏览" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">服务端</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
              <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 78px" />
              <span class="muted">用户</span><el-input v-model="config.username" :disabled="running" style="width: 96px" class="mono" />
              <span class="muted">密码</span><el-input v-model="config.password" :disabled="running" show-password style="width: 112px" class="mono" />
              <span class="muted">数据模式</span>
              <el-select v-model="config.dataMode" :disabled="running" style="width: 88px">
                <el-option value="epsv" label="EPSV" />
                <el-option value="pasv" label="PASV" />
                <el-option value="eprt" label="EPRT" />
                <el-option value="port" label="PORT" />
              </el-select>
              <span class="muted">TYPE</span>
              <el-select v-model="config.transferType" style="width: 92px" @change="onTypeChange">
                <el-option value="I" label="I (二进制)" />
                <el-option value="A" label="A (ASCII)" />
              </el-select>
              <el-checkbox v-model="config.useUtf8" :disabled="running" label="UTF-8" />
              <el-checkbox v-model="config.autoReconnect" :disabled="running" label="自动重连" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? '收起参数' : '高级参数' }}</el-button>
            </div>
          </div>

          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="108px">
              <el-form-item label="连接超时(ms)"><el-input-number v-model="config.connectTimeoutMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item label="命令超时(ms)"><el-input-number v-model="config.timeoutMs" :min="500" :max="120000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item label="重连间隔(ms)"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item label="保活间隔(秒)"><el-input-number v-model="config.keepAliveSec" :min="5" :max="600" :disabled="running" /></el-form-item>
            </el-form>
          </div>

          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="toolbar-group">
              <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
                <span class="dot"></span>{{ statusLabel }}
              </span>
              <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size: 11px; color: var(--err)">
                {{ status.lastError }}
              </span>
              <span v-if="status.systemType" class="muted mono" style="font-size: 11px">SYST: {{ status.systemType }}</span>
              <span v-if="status.features?.length" class="muted mono" style="font-size: 11px">
                FEAT: {{ status.features.slice(0, 6).join(', ') }}{{ status.features.length > 6 ? '…' : '' }}
              </span>
              <span class="muted mono">命令: <strong>{{ status.totalCmd }}</strong></span>
              <span class="muted mono">OK: <strong style="color: var(--ok)">{{ status.totalOk }}</strong></span>
              <span class="muted mono">ERR: <strong style="color: var(--err)">{{ status.totalErr }}</strong></span>
              <span class="muted mono">发/收: {{ formatFileSize(status.bytesSent) }}/{{ formatFileSize(status.bytesRecv) }}</span>
            </div>
            <div class="toolbar-group">
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
            </div>
          </div>
        </div>

        <!-- Browser toolbar + Upload strip -->
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <el-button :icon="ArrowUp" :disabled="status.state !== 'connected'" @click="onGoParent">上级</el-button>
            <el-input v-model="pathInput" class="mono" style="flex: 1; min-width: 180px" @keyup.enter="onChangeDir(pathInput)" />
            <el-button @click="onChangeDir(pathInput)">跳转</el-button>
            <el-checkbox v-model="preferMlsd" label="优先 MLSD" />
            <el-button type="primary" :icon="Refresh" :loading="fileBusy" @click="onListDir('')">刷新目录</el-button>
            <el-button :icon="FolderAdd" :disabled="status.state !== 'connected'" @click="onMakeDir">新建目录</el-button>
            <span v-if="listModeUsed" class="muted mono" style="font-size: 11px">({{ listModeUsed }})</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 6px; border-top: 1px dashed var(--border)">
            <el-button :icon="FolderOpened" @click="onPickUploadFile">选择本地文件</el-button>
            <el-input v-model="uploadLocalPath" placeholder="本地文件路径" class="mono" style="flex: 1; min-width: 160px" readonly />
            <el-select v-model="uploadMode" style="width: 108px">
              <el-option value="STOR" label="STOR 覆盖" />
              <el-option value="APPE" label="APPE 追加" />
              <el-option value="STOU" label="STOU 唯一" />
            </el-select>
            <el-input v-model="uploadRemotePath" :disabled="uploadMode === 'STOU'" placeholder="远端文件名" class="mono" style="width: 150px" />
            <span class="muted" style="font-size: 12px">REST</span>
            <el-input-number v-model="uploadRestOffset" :min="0" :step="1024" controls-position="right" style="width: 96px" />
            <el-button type="warning" :icon="Upload" :loading="fileBusy" @click="onUploadFile">上传</el-button>
          </div>
        </div>

        <el-alert v-if="lastResult" type="success" :closable="true" @close="lastResult = null">
          <template #title>
            <span class="mono">
              {{ lastResult.kind }} 成功: {{ lastResult.remotePath }} — {{ formatFileSize(lastResult.bytes) }}
              <template v-if="lastResult.restOffset"> (REST={{ lastResult.restOffset }})</template>
              · 耗时 {{ (lastResult.latencyMs ?? 0).toFixed(1) }} ms
            </span>
          </template>
        </el-alert>
        <el-progress
          v-if="fileBusy && fileProgress && fileProgress.total > 0"
          :percentage="Math.min(100, Math.round((fileProgress.bytes / fileProgress.total) * 100))"
          :stroke-width="10"
        />

        <div class="table-scroll">
          <el-table
            :data="entries"
            height="100%"
            border
            stripe
            size="small"
            empty-text="连接成功后自动拉取远端目录 (MLSD / LIST)"
            @row-dblclick="onEnterRow"
          >
            <el-table-column label="名称" min-width="210" class-name="mono">
              <template #default="{ row }">
                <div
                  style="display: flex; align-items: center; gap: 6px"
                  :style="row.isDir ? 'cursor: pointer; color: var(--accent)' : ''"
                  @click="row.isDir && onEnterRow(row)"
                >
                  <el-icon><Folder v-if="row.isDir" /><Document v-else /></el-icon>
                  <span>{{ row.name }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column label="类型" width="68" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.isDir ? 'warning' : 'info'">{{ row.isDir ? '目录' : '文件' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="大小" width="100" align="right" class-name="mono">
              <template #default="{ row }">{{ row.isDir ? '-' : formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" label="修改时间" width="155" class-name="mono" />
            <el-table-column prop="perm" label="Perm" width="80" align="center" class-name="mono" />
            <el-table-column label="操作" width="248" align="center">
              <template #default="{ row }">
                <el-button v-if="row.isDir" link type="primary" @click="onEnterRow(row)">进入</el-button>
                <template v-else>
                  <el-button link type="primary" :icon="Download" :disabled="fileBusy" @click="onDownloadRow(row, false)">下载</el-button>
                  <el-button link type="primary" :disabled="fileBusy" @click="onDownloadRow(row, true)">REST</el-button>
                </template>
                <el-button link :icon="InfoFilled" @click="onStatRow(row)">属性</el-button>
                <el-button link type="warning" @click="onRenameRow(row)">重命名</el-button>
                <el-button link type="danger" @click="onDeleteRow(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Raw FTP Command -->
    <el-tab-pane label="原始命令" name="raw">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">发送原始 FTP 控制命令</div>
          <div style="display: flex; gap: 8px; margin-bottom: 8px">
            <el-input v-model="rawCmd" class="mono" placeholder="例如 SYST / FEAT / SIZE readme.txt / OPTS UTF8 ON" @keyup.enter="onSendRaw()" />
            <el-button type="primary" :icon="Promotion" @click="onSendRaw()">发送</el-button>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap">
            <el-button v-for="c in QUICK_CMDS" :key="c" size="small" class="mono" @click="onSendRaw(c)">{{ c }}</el-button>
          </div>
        </div>

        <div v-if="rawResult" class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>最新应答: <span class="mono">{{ rawResult.cmd }}</span></span>
            <el-tag size="small" :type="rawResult.code >= 400 ? 'danger' : 'success'">{{ rawResult.code }}</el-tag>
          </div>
          <pre class="hex-box" style="margin: 0; white-space: pre-wrap; word-break: break-word">{{ rawResult.lines.join('\n') }}</pre>
        </div>

        <div class="table-scroll">
          <el-table :data="rawHistory" height="100%" border stripe size="small" empty-text="暂无原始命令记录">
            <el-table-column prop="time" label="时间" width="90" class-name="mono" />
            <el-table-column prop="cmd" label="命令" width="210" class-name="mono" />
            <el-table-column prop="code" label="状态码" width="76" align="center" class-name="mono" />
            <el-table-column label="应答内容" min-width="280" class-name="mono">
              <template #default="{ row }">
                <div style="white-space: pre-wrap; word-break: break-word; line-height: 1.4">{{ row.text }}</div>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Periodic Polling -->
    <el-tab-pane :label="`周期轮询 (${polls.length})`" name="polls">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button :icon="Plus" @click="addPollTask">新增任务</el-button>
          <el-button type="primary" @click="savePolls">保存并生效</el-button>
          <el-button @click="setAllPolls(true)">全部启用</el-button>
          <el-button @click="setAllPolls(false)">全部暂停</el-button>
        </div>
        <div class="toolbar-group">
          <el-button :icon="Upload" @click="importPolls">导入JSON</el-button>
          <el-button :icon="Download" @click="exportPolls">导出JSON</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="polls" height="100%" border stripe size="small" empty-text="暂无轮询任务，可点击“新增任务”周期执行 NOOP / PWD / LIST / SIZE / MDTM 等">
          <el-table-column label="启用" width="56" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column label="任务名" width="110">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column label="命令" width="102">
            <template #default="{ row }">
              <el-select v-model="row.action" style="width: 100%">
                <el-option value="noop" label="NOOP" />
                <el-option value="pwd" label="PWD" />
                <el-option value="list" label="LIST/MLSD" />
                <el-option value="size" label="SIZE" />
                <el-option value="mdtm" label="MDTM" />
                <el-option value="syst" label="SYST" />
                <el-option value="stat" label="STAT" />
                <el-option value="feat" label="FEAT" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="路径 / 参数" min-width="150">
            <template #default="{ row }"><el-input v-model="row.path" placeholder="如 readme.txt" class="mono" /></template>
          </el-table-column>
          <el-table-column label="周期(ms)" width="96">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :max="60000" :step="200" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="成功/错误" width="84" align="center" class-name="mono">
            <template #default="{ row }">
              <span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column label="延时" width="68" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column label="最新值 / 错误" min-width="220" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; overflow-wrap: anywhere; line-height: 1.45">
                <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                <span v-else>{{ row.lastValue || '-' }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column width="46" align="center">
            <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="polls.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>

  <!-- File Stat Dialog (SIZE / MDTM / MLST) -->
  <el-dialog v-model="statDialog" title="文件属性 (SIZE / MDTM / MLST)" width="540px">
    <el-descriptions v-if="statData" :column="1" border size="small">
      <el-descriptions-item label="路径"><span class="mono">{{ statData.path }}</span></el-descriptions-item>
      <el-descriptions-item label="SIZE (当前 TYPE 字节数)"><span class="mono">{{ statData.size ?? '-' }}</span></el-descriptions-item>
      <el-descriptions-item label="MDTM (UTC)"><span class="mono">{{ statData.mdtm || '-' }}</span></el-descriptions-item>
      <el-descriptions-item label="MLST">
        <div class="mono" style="white-space: normal; word-break: break-word">{{ statData.mlst || '-' }}</div>
      </el-descriptions-item>
    </el-descriptions>
    <template #footer>
      <el-button type="primary" @click="statDialog = false">关闭</el-button>
    </template>
  </el-dialog>
</template>
