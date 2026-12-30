<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  Refresh, Download, Upload, FolderOpened, FolderAdd, Folder,
  Document, ArrowUp, Delete, Plus, Promotion, InfoFilled,
} from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, saveTextFile, openTextFile, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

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
    case 'connected': return tr('已登录', 'Logged In')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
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
    ElMessage.warning(tr('请先点击右上角“启动连接”并登录 FTP 服务端', 'Please click "Start" at the top-right to connect and log in to the FTP server first'))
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
    ElMessage.error(tr(`加载 FTP 客户端状态失败: ${formatError(e)}`, `Failed to load FTP client status: ${formatError(e)}`))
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
    ElMessage.success(tr(`已切换传输模式 TYPE ${t}`, `Transfer mode switched to TYPE ${t}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onMakeDir() {
  if (!requireConnected()) return
  try {
    const { value } = await ElMessageBox.prompt(
      tr('请输入远端目录名', 'Enter remote directory name'),
      tr('新建远端目录 (MKD)', 'New Remote Folder (MKD)'),
      {
        inputValue: 'new_folder',
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValidator: (v) => (String(v || '').trim() ? true : tr('不能为空', 'Cannot be empty')),
      },
    )
    await invoke('mkdir', { dir: value.trim() })
    ElMessage.success(tr('目录创建成功', 'Directory created'))
    await onListDir('')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onRenameRow(row) {
  if (!requireConnected()) return
  try {
    const { value } = await ElMessageBox.prompt(
      tr(`重命名 "${row.name}" 为:`, `Rename "${row.name}" to:`),
      tr('重命名 (RNFR/RNTO)', 'Rename (RNFR/RNTO)'),
      {
        inputValue: row.name,
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValidator: (v) => (String(v || '').trim() ? true : tr('不能为空', 'Cannot be empty')),
      },
    )
    const from = row.path || row.name
    const parent = from.includes('/') ? from.slice(0, from.lastIndexOf('/') + 1) : ''
    const to = value.trim().startsWith('/') ? value.trim() : parent + value.trim()
    await invoke('rename', { from, to })
    ElMessage.success(tr('重命名成功', 'Renamed successfully'))
    await onListDir('')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteRow(row) {
  if (!requireConnected()) return
  try {
    const cmd = row.isDir ? 'rmdir' : 'delete'
    const label = row.isDir ? tr(`目录 "${row.name}" (RMD)`, `folder "${row.name}" (RMD)`) : tr(`文件 "${row.name}" (DELE)`, `file "${row.name}" (DELE)`)
    await ElMessageBox.confirm(
      tr(`确认删除 ${label}？`, `Delete ${label}?`),
      tr('确认删除', 'Confirm Delete'),
      {
        type: 'warning',
        confirmButtonText: tr('删除', 'Delete'),
        cancelButtonText: tr('取消', 'Cancel'),
      },
    )
    if (cmd === 'rmdir') {
      await invoke('rmdir', { dir: row.path || row.name })
    } else {
      await invoke('delete', { path: row.path || row.name })
    }
    ElMessage.success(tr('已删除', 'Deleted'))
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
      const { value } = await ElMessageBox.prompt(
        tr('请输入起始字节偏移量 (REST，0 表示从头下载)', 'Enter starting byte offset (REST, 0 = from start)'),
        tr('断点下载', 'Resume Download (REST)'),
        {
          inputValue: '0',
          confirmButtonText: tr('确定', 'OK'),
          cancelButtonText: tr('取消', 'Cancel'),
          inputValidator: (v) => (/^\d+$/.test(String(v || '').trim()) ? true : tr('请输入非负整数', 'Please enter a non-negative integer')),
        },
      )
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
    lastResult.value = { kind: 'RETR', ...res }
    ElMessage.success(tr(`下载完成: ${formatFileSize(res?.bytes)}`, `Download complete: ${formatFileSize(res?.bytes)}`))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onPickUploadFile() {
  try {
    const p = await pickOpenFile(tr('选择要上传的本地文件', 'Select local file to upload'), '*.*')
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
    ElMessage.warning(tr('请先选择本地文件', 'Please select a local file first'))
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
    lastResult.value = { kind: `${res?.mode || uploadMode.value}`, ...res }
    ElMessage.success(tr(`上传完成: ${res?.remotePath || ''} (${formatFileSize(res?.bytes)})`, `Upload complete: ${res?.remotePath || ''} (${formatFileSize(res?.bytes)})`))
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
    name: `${tr('任务', 'Task ')}${polls.value.length + 1}`,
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
    ElMessage.success(tr('轮询任务已保存并生效', 'Polling tasks saved and applied'))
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
    if (p) ElMessage.success(tr(`已导出: ${p}`, `Exported: ${p}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function importPolls() {
  try {
    const raw = await openTextFile(tr('导入 FTP 轮询任务 JSON', 'Import FTP Polling Tasks JSON'), '*.json')
    if (!raw) return
    const list = JSON.parse(raw)
    if (!Array.isArray(list)) throw new Error(tr('JSON 必须是数组', 'JSON must be an array'))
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
    <el-tab-pane :label="tr('连接与文件浏览', 'Connect & Files')" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">{{ tr('服务端', 'Server') }}</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
              <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 78px" />
              <span class="muted">{{ tr('用户', 'User') }}</span><el-input v-model="config.username" :disabled="running" style="width: 96px" class="mono" />
              <span class="muted">{{ tr('密码', 'Pass') }}</span><el-input v-model="config.password" :disabled="running" show-password style="width: 112px" class="mono" />
              <span class="muted">{{ tr('数据模式', 'Mode') }}</span>
              <el-select v-model="config.dataMode" :disabled="running" style="width: 88px">
                <el-option value="epsv" label="EPSV" />
                <el-option value="pasv" label="PASV" />
                <el-option value="eprt" label="EPRT" />
                <el-option value="port" label="PORT" />
              </el-select>
              <span class="muted">TYPE</span>
              <el-select v-model="config.transferType" style="width: 115px" @change="onTypeChange">
                <el-option value="I" :label="tr('I (二进制)', 'I (Binary)')" />
                <el-option value="A" label="A (ASCII)" />
              </el-select>
              <el-checkbox v-model="config.useUtf8" :disabled="running" label="UTF-8" />
              <el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? tr('收起参数', 'Hide Options') : tr('高级参数', 'Advanced') }}</el-button>
            </div>
          </div>

          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="148px">
              <el-form-item :label="tr('连接超时(ms)', 'Connect Timeout (ms)')"><el-input-number v-model="config.connectTimeoutMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item :label="tr('命令超时(ms)', 'Command Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="500" :max="120000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item :label="tr('重连间隔(ms)', 'Reconnect Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
              <el-form-item :label="tr('保活间隔(秒)', 'Keep-Alive (s)')"><el-input-number v-model="config.keepAliveSec" :min="5" :max="600" :disabled="running" /></el-form-item>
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
              <span class="muted mono">{{ tr('命令:', 'Cmds:') }} <strong>{{ status.totalCmd }}</strong></span>
              <span class="muted mono">OK: <strong style="color: var(--ok)">{{ status.totalOk }}</strong></span>
              <span class="muted mono">ERR: <strong style="color: var(--err)">{{ status.totalErr }}</strong></span>
              <span class="muted mono">{{ tr('发/收:', 'TX/RX:') }} {{ formatFileSize(status.bytesSent) }}/{{ formatFileSize(status.bytesRecv) }}</span>
            </div>
            <div class="toolbar-group">
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
            </div>
          </div>
        </div>

        <!-- Browser toolbar + Upload strip -->
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <el-button :icon="ArrowUp" :disabled="status.state !== 'connected'" @click="onGoParent">{{ tr('上级', 'Up') }}</el-button>
            <el-input v-model="pathInput" class="mono" style="flex: 1; min-width: 180px" @keyup.enter="onChangeDir(pathInput)" />
            <el-button @click="onChangeDir(pathInput)">{{ tr('跳转', 'Go') }}</el-button>
            <el-checkbox v-model="preferMlsd" :label="tr('优先 MLSD', 'Prefer MLSD')" />
            <el-button type="primary" :icon="Refresh" :loading="fileBusy" @click="onListDir('')">{{ tr('刷新目录', 'Refresh') }}</el-button>
            <el-button :icon="FolderAdd" :disabled="status.state !== 'connected'" @click="onMakeDir">{{ tr('新建目录', 'New Folder') }}</el-button>
            <span v-if="listModeUsed" class="muted mono" style="font-size: 11px">({{ listModeUsed }})</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 6px; border-top: 1px dashed var(--border)">
            <el-button :icon="FolderOpened" @click="onPickUploadFile">{{ tr('选择本地文件', 'Choose File') }}</el-button>
            <el-input v-model="uploadLocalPath" :placeholder="tr('本地文件路径', 'Local file path')" class="mono" style="flex: 1; min-width: 160px" readonly />
            <el-select v-model="uploadMode" style="width: 132px">
              <el-option value="STOR" :label="tr('STOR 覆盖', 'STOR (Overwrite)')" />
              <el-option value="APPE" :label="tr('APPE 追加', 'APPE (Append)')" />
              <el-option value="STOU" :label="tr('STOU 唯一', 'STOU (Unique)')" />
            </el-select>
            <el-input v-model="uploadRemotePath" :disabled="uploadMode === 'STOU'" :placeholder="tr('远端文件名', 'Remote filename')" class="mono" style="width: 150px" />
            <span class="muted" style="font-size: 12px">REST</span>
            <el-input-number v-model="uploadRestOffset" :min="0" :step="1024" controls-position="right" style="width: 96px" />
            <el-button type="warning" :icon="Upload" :loading="fileBusy" @click="onUploadFile">{{ tr('上传', 'Upload') }}</el-button>
          </div>
        </div>

        <el-alert v-if="lastResult" type="success" :closable="true" @close="lastResult = null">
          <template #title>
            <span class="mono">
              {{ lastResult.kind }} {{ tr('成功:', 'succeeded:') }} {{ lastResult.remotePath }} — {{ formatFileSize(lastResult.bytes) }}
              <template v-if="lastResult.restOffset"> (REST={{ lastResult.restOffset }})</template>
              · {{ tr('耗时', 'elapsed') }} {{ (lastResult.latencyMs ?? 0).toFixed(1) }} ms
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
            :empty-text="tr('连接成功后自动拉取远端目录 (MLSD / LIST)', 'Remote directory (MLSD / LIST) loads automatically once connected')"
            @row-dblclick="onEnterRow"
          >
            <el-table-column :label="tr('名称', 'Name')" min-width="210" class-name="mono">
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
            <el-table-column :label="tr('类型', 'Type')" width="80" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.isDir ? 'warning' : 'info'">{{ row.isDir ? tr('目录', 'Dir') : tr('文件', 'File') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('大小', 'Size')" width="100" align="right" class-name="mono">
              <template #default="{ row }">{{ row.isDir ? '-' : formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="155" class-name="mono" />
            <el-table-column prop="perm" label="Perm" width="80" align="center" class-name="mono" />
            <el-table-column :label="tr('操作', 'Actions')" width="330" align="center">
              <template #default="{ row }">
                <el-button v-if="row.isDir" link type="primary" @click="onEnterRow(row)">{{ tr('进入', 'Open') }}</el-button>
                <template v-else>
                  <el-button link type="primary" :icon="Download" :disabled="fileBusy" @click="onDownloadRow(row, false)">{{ tr('下载', 'Download') }}</el-button>
                  <el-button link type="primary" :disabled="fileBusy" @click="onDownloadRow(row, true)">REST</el-button>
                </template>
                <el-button link :icon="InfoFilled" @click="onStatRow(row)">{{ tr('属性', 'Stat') }}</el-button>
                <el-button link type="warning" @click="onRenameRow(row)">{{ tr('重命名', 'Rename') }}</el-button>
                <el-button link type="danger" @click="onDeleteRow(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Raw FTP Command -->
    <el-tab-pane :label="tr('原始命令', 'Raw Commands')" name="raw">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('发送原始 FTP 控制命令', 'Send Raw FTP Control Command') }}</div>
          <div style="display: flex; gap: 8px; margin-bottom: 8px">
            <el-input v-model="rawCmd" class="mono" :placeholder="tr('例如 SYST / FEAT / SIZE readme.txt / OPTS UTF8 ON', 'e.g. SYST / FEAT / SIZE readme.txt / OPTS UTF8 ON')" @keyup.enter="onSendRaw()" />
            <el-button type="primary" :icon="Promotion" @click="onSendRaw()">{{ tr('发送', 'Send') }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap">
            <el-button v-for="c in QUICK_CMDS" :key="c" size="small" class="mono" @click="onSendRaw(c)">{{ c }}</el-button>
          </div>
        </div>

        <div v-if="rawResult" class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('最新应答:', 'Latest Reply:') }} <span class="mono">{{ rawResult.cmd }}</span></span>
            <el-tag size="small" :type="rawResult.code >= 400 ? 'danger' : 'success'">{{ rawResult.code }}</el-tag>
          </div>
          <pre class="hex-box" style="margin: 0; white-space: pre-wrap; word-break: break-word">{{ rawResult.lines.join('\n') }}</pre>
        </div>

        <div class="table-scroll">
          <el-table :data="rawHistory" height="100%" border stripe size="small" :empty-text="tr('暂无原始命令记录', 'No raw commands sent yet')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="90" class-name="mono" />
            <el-table-column prop="cmd" :label="tr('命令', 'Command')" width="210" class-name="mono" />
            <el-table-column prop="code" :label="tr('状态码', 'Code')" width="76" align="center" class-name="mono" />
            <el-table-column :label="tr('应答内容', 'Response')" min-width="280" class-name="mono">
              <template #default="{ row }">
                <div style="white-space: pre-wrap; word-break: break-word; line-height: 1.4">{{ row.text }}</div>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Periodic Polling -->
    <el-tab-pane :label="`${tr('周期轮询', 'Periodic Polling')} (${polls.length})`" name="polls">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button :icon="Plus" @click="addPollTask">{{ tr('新增任务', 'Add Task') }}</el-button>
          <el-button type="primary" @click="savePolls">{{ tr('保存并生效', 'Save & Apply') }}</el-button>
          <el-button @click="setAllPolls(true)">{{ tr('全部启用', 'Enable All') }}</el-button>
          <el-button @click="setAllPolls(false)">{{ tr('全部暂停', 'Pause All') }}</el-button>
        </div>
        <div class="toolbar-group">
          <el-button :icon="Upload" @click="importPolls">{{ tr('导入JSON', 'Import JSON') }}</el-button>
          <el-button :icon="Download" @click="exportPolls">{{ tr('导出JSON', 'Export JSON') }}</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="polls" height="100%" border stripe size="small" :empty-text="tr('暂无轮询任务，可点击“新增任务”周期执行 NOOP / PWD / LIST / SIZE / MDTM 等', 'No polling tasks. Click Add Task to run NOOP / PWD / LIST / SIZE / MDTM periodically.')">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column :label="tr('任务名', 'Task Name')" width="120">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column :label="tr('命令', 'Command')" width="110">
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
          <el-table-column :label="tr('路径 / 参数', 'Path / Arg')" min-width="150">
            <template #default="{ row }"><el-input v-model="row.path" :placeholder="tr('如 readme.txt', 'e.g. readme.txt')" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="112">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :max="60000" :step="200" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('成功/错误', 'OK / Err')" width="90" align="center" class-name="mono">
            <template #default="{ row }">
              <span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('延时', 'Latency')" width="78" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="220" class-name="mono">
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
  <el-dialog v-model="statDialog" :title="tr('文件属性 (SIZE / MDTM / MLST)', 'File Attributes (SIZE / MDTM / MLST)')" width="540px">
    <el-descriptions v-if="statData" :column="1" border size="small">
      <el-descriptions-item :label="tr('路径', 'Path')"><span class="mono">{{ statData.path }}</span></el-descriptions-item>
      <el-descriptions-item :label="tr('SIZE (当前 TYPE 字节数)', 'SIZE (bytes in current TYPE)')"><span class="mono">{{ statData.size ?? '-' }}</span></el-descriptions-item>
      <el-descriptions-item label="MDTM (UTC)"><span class="mono">{{ statData.mdtm || '-' }}</span></el-descriptions-item>
      <el-descriptions-item label="MLST">
        <div class="mono" style="white-space: normal; word-break: break-word">{{ statData.mlst || '-' }}</div>
      </el-descriptions-item>
    </el-descriptions>
    <template #footer>
      <el-button type="primary" @click="statDialog = false">{{ tr('关闭', 'Close') }}</el-button>
    </template>
  </el-dialog>
</template>
