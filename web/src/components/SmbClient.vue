<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, FolderAdd, Delete, EditPen, Connection, ArrowUp, Promotion, Upload, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('files')

const config = reactive({
  host: '127.0.0.1',
  port: 445,
  transport: 'tcp',
  dialect: 'auto',
  share: 'share',
  authMode: 'guest',
  domain: 'WORKGROUP',
  username: 'admin',
  password: 'password',
  workstation: 'PROTOSIM-CLI',
  timeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  lastError: '',
  connected: false,
  remoteAddr: '',
  dialect: '',
  sessionId: '0x0',
  treeId: 0,
  share: '',
  authUser: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  lastRttMs: 0,
})

const currentDir = ref('')
const wildcard = ref('*')
const infoClass = ref(37)
const entries = ref([])
const lastInfo = ref(null)
const fsInfo = ref(null)
const newDirName = ref('')
const editor = reactive({ path: '', offset: 0, mode: 'text', text: '', hex: '', overwrite: true })
const rawHex = ref('')
const rawReplyHex = ref('')
const targetShare = ref('share')
const busy = ref(false)

const dialectOptions = computed(() => [
  { value: 'auto', label: tr('自动 (2.0.2–3.1.1)', 'Auto (2.0.2–3.1.1)') },
  { value: '2.0.2', label: 'SMB 2.0.2' },
  { value: '2.1', label: 'SMB 2.1' },
  { value: '3.0', label: 'SMB 3.0' },
  { value: '3.0.2', label: 'SMB 3.0.2' },
  { value: '3.1.1', label: 'SMB 3.1.1' },
])

const infoClassOptions = computed(() => [
  { value: 37, label: '37 FileIdBothDirInfo' },
  { value: 3, label: '3 FileBothDirInfo' },
  { value: 2, label: '2 FileFullDirInfo' },
  { value: 1, label: '1 FileDirInfo' },
  { value: 12, label: '12 FileNamesInfo' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('已停止', 'Stopped')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 445,
    timeoutMs: Number(config.timeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.currentDir !== undefined) currentDir.value = s.currentDir
  if (Array.isArray(s.entries)) entries.value = s.entries
  if (s.lastInfo) lastInfo.value = s.lastInfo
  if (s.fsInfo) fsInfo.value = s.fsInfo
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    targetShare.value = s.config.share || 'share'
  }
}

function joinPath(base, name) {
  const b = String(base || '').replace(/^\\+|\\+$/g, '')
  const n = String(name || '').replace(/^\\+|\\+$/g, '')
  return b ? `${b}\\${n}` : n
}

async function doReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.success(tr('已触发立即重连', 'Immediate reconnect triggered'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doEcho() {
  busy.value = true
  try {
    applySnap(await invoke('echo'), false)
    ElMessage.success(tr(`ECHO (0x0D) 成功 (${status.lastRttMs}ms)`, `ECHO (0x0D) OK (${status.lastRttMs}ms)`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doTreeConnect() {
  busy.value = true
  try {
    applySnap(await invoke('tree_connect', { share: targetShare.value.trim() }), false)
    currentDir.value = ''
    await doListDir('')
    ElMessage.success(tr(`已连接共享 ${targetShare.value}`, `Connected share ${targetShare.value}`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doListDir(dir = null) {
  const target = dir === null ? currentDir.value : dir
  busy.value = true
  try {
    applySnap(await invoke('list_dir', { path: target, pattern: wildcard.value.trim() || '*', infoClass: Number(infoClass.value) }), false)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function goParent() {
  if (!currentDir.value) return
  const parts = currentDir.value.split(/\\+/).filter(Boolean)
  parts.pop()
  await doListDir(parts.join('\\'))
}

async function openEntry(row) {
  const full = joinPath(currentDir.value, row.name)
  if (row.isDir) {
    await doListDir(full)
    return
  }
  await doRead(full)
}

async function doRead(filePath = '') {
  const target = filePath || editor.path.trim()
  if (!target) return ElMessage.warning(tr('请先选择或输入文件路径', 'Select or enter file path first'))
  busy.value = true
  try {
    const r = await invoke('read_file', { path: target, offset: Number(editor.offset) || 0, length: 65536 })
    applySnap(r, false)
    editor.path = target
    editor.text = r.result?.text || ''
    editor.hex = r.result?.dataHex || ''
    ElMessage.success(tr(`已读取 ${r.result?.length ?? 0}B`, `Read ${r.result?.length ?? 0}B`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doWrite() {
  if (!editor.path.trim()) return ElMessage.warning(tr('请输入目标文件路径', 'Enter target file path'))
  busy.value = true
  try {
    const payload = {
      path: editor.path.trim(),
      offset: Number(editor.offset) || 0,
      overwrite: Boolean(editor.overwrite),
    }
    if (editor.mode === 'hex') payload.hex = editor.hex.replace(/\s+/g, '')
    else payload.text = editor.text
    const r = await invoke('write_file', payload)
    applySnap(r, false)
    await doListDir()
    ElMessage.success(tr(`已写入 ${r.written ?? 0}B`, `Wrote ${r.written ?? 0}B`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doMkdir() {
  if (!newDirName.value.trim()) return ElMessage.warning(tr('请输入目录名', 'Enter directory name'))
  try {
    await invoke('mkdir', { path: joinPath(currentDir.value, newDirName.value.trim()) })
    newDirName.value = ''
    await doListDir()
    ElMessage.success(tr('目录已创建', 'Directory created'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doRename(row) {
  const oldPath = joinPath(currentDir.value, row.name)
  try {
    const { value } = await ElMessageBox.prompt(tr(`将 ${row.name} 重命名为：`, `Rename ${row.name} to:`), 'SMB2 SET_INFO (Rename)', {
      inputValue: row.name,
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    if (!value || value.trim() === row.name) return
    await invoke('rename', { oldPath, newPath: joinPath(currentDir.value, value.trim()), replace: true })
    await doListDir()
    ElMessage.success(tr('重命名成功', 'Renamed'))
  } catch (e) { if (e !== 'cancel') ElMessage.error(formatError(e)) }
}

async function doDelete(row) {
  const target = joinPath(currentDir.value, row.name)
  try {
    await invoke('delete', { path: target })
    await doListDir()
    ElMessage.success(tr(`已删除 ${row.name}`, `Deleted ${row.name}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doQueryInfo(row = null) {
  const target = row ? joinPath(currentDir.value, row.name) : (editor.path.trim() || currentDir.value)
  try {
    applySnap(await invoke('query_info', { path: target }), false)
    tab.value = 'session'
    ElMessage.success(tr('QUERY_INFO 查询成功', 'QUERY_INFO succeeded'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    const r = await invoke('send_raw', { hex: rawHex.value })
    applySnap(r, false)
    rawReplyHex.value = r.rxHex || ''
    ElMessage.success(tr('原始 SMB2 帧已发送', 'Raw SMB2 frame sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('smb:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.state === 'connected', warn: status.state === 'reconnecting' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span v-if="status.dialect" class="muted mono" style="font-size: 12px">{{ status.dialect }} · {{ status.authUser }} · \\{{ config.host }}\{{ status.share || config.share }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }} RTT={{ status.lastRttMs }}ms</span>
        <el-button size="small" :icon="Connection" :disabled="!running" @click="doReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="96px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('方言', 'Dialect')">
          <el-select v-model="config.dialect" :disabled="running" style="width: 155px">
            <el-option v-for="d in dialectOptions" :key="d.value" :value="d.value" :label="d.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('共享名', 'Share')"><el-input v-model="config.share" :disabled="running" class="mono" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('认证', 'Auth')">
          <el-select v-model="config.authMode" :disabled="running" style="width: 105px">
            <el-option value="guest" label="Guest" />
            <el-option value="ntlmv2" label="NTLMv2" />
          </el-select>
        </el-form-item>
        <template v-if="config.authMode === 'ntlmv2'">
          <el-form-item :label="tr('域', 'Domain')"><el-input v-model="config.domain" :disabled="running" class="mono" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('用户名', 'User')"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('密码', 'Pass')"><el-input v-model="config.password" :disabled="running" type="password" show-password style="width: 120px" /></el-form-item>
        </template>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 100px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('文件浏览与传输', 'Files & Transfer')" name="files">
        <div class="section-card" style="margin-bottom: 8px; padding: 8px 12px">
          <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center">
            <el-button size="small" :icon="ArrowUp" :disabled="!running || !currentDir" @click="goParent">{{ tr('上级', 'Up') }}</el-button>
            <span class="mono" style="font-size: 12px">\{{ currentDir }}</span>
            <el-input v-model="wildcard" size="small" class="mono" :placeholder="tr('通配符', 'Wildcard')" style="width: 90px" />
            <el-select v-model="infoClass" size="small" style="width: 158px">
              <el-option v-for="ic in infoClassOptions" :key="ic.value" :value="ic.value" :label="ic.label" />
            </el-select>
            <el-button size="small" type="primary" :icon="Refresh" :disabled="!running" :loading="busy" @click="doListDir()">{{ tr('刷新目录', 'List Dir') }}</el-button>
            <el-input v-model="newDirName" size="small" class="mono" :placeholder="tr('新目录名', 'New dir')" style="width: 115px" />
            <el-button size="small" :icon="FolderAdd" :disabled="!running" @click="doMkdir">{{ tr('新建目录', 'Mkdir') }}</el-button>
          </div>
        </div>

        <el-table :data="entries" border stripe size="small" max-height="190" :empty-text="tr('连接后点击「刷新目录」', 'Click List Dir after connecting')" @row-dblclick="openEntry">
          <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="170" class-name="mono" />
          <el-table-column :label="tr('类型', 'Type')" width="72" align="center">
            <template #default="{ row }">{{ row.isDir ? tr('目录', 'Dir') : tr('文件', 'File') }}</template>
          </el-table-column>
          <el-table-column prop="size" :label="tr('大小(B)', 'Size (B)')" width="96" align="right" class-name="mono" />
          <el-table-column prop="fileId" label="FileID" width="145" class-name="mono" />
          <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="155" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="215" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="openEntry(row)">{{ row.isDir ? tr('进入', 'Open') : tr('读取', 'Read') }}</el-button>
              <el-button link size="small" @click="doQueryInfo(row)">Info</el-button>
              <el-button link size="small" :icon="EditPen" @click="doRename(row)">{{ tr('重命名', 'Rename') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="doDelete(row)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>

        <div class="section-card" style="margin-top: 8px; margin-bottom: 0; padding: 8px 12px">
          <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 6px">
            <el-input v-model="editor.path" size="small" class="mono" :placeholder="tr('相对文件路径，如 demo\\sample.csv', 'Relative file path, e.g. demo\\sample.csv')" style="width: 220px" />
            <span class="muted" style="font-size: 12px">offset</span>
            <el-input-number v-model="editor.offset" size="small" :min="0" :controls="false" style="width: 72px" />
            <el-radio-group v-model="editor.mode" size="small">
              <el-radio-button value="text">Text</el-radio-button>
              <el-radio-button value="hex">HEX</el-radio-button>
            </el-radio-group>
            <el-checkbox v-model="editor.overwrite" size="small">{{ tr('覆盖写', 'Overwrite') }}</el-checkbox>
            <el-button size="small" :icon="Download" :disabled="!running" @click="doRead()">{{ tr('读取', 'Read') }}</el-button>
            <el-button size="small" type="primary" :icon="Upload" :disabled="!running" @click="doWrite">{{ tr('写入/上传', 'Write/Upload') }}</el-button>
          </div>
          <el-input v-if="editor.mode === 'text'" v-model="editor.text" type="textarea" :rows="4" class="mono" :placeholder="tr('文本内容...', 'Text content...')" />
          <el-input v-else v-model="editor.hex" type="textarea" :rows="4" class="mono" :placeholder="tr('十六进制字节 (无前缀)...', 'Hex bytes...')" />
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('会话与心跳', 'Session & Echo')" name="session">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('会话控制与 ECHO 保活', 'Session Controls & ECHO Keepalive') }}</span>
            <div class="toolbar-group">
              <el-input v-model="targetShare" size="small" class="mono" :placeholder="tr('共享名或 IPC$', 'Share or IPC$')" style="width: 130px" />
              <el-button size="small" :disabled="!running" @click="doTreeConnect">TREE_CONNECT</el-button>
              <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="doEcho">{{ tr('发送 ECHO (0x0D)', 'Send ECHO (0x0D)') }}</el-button>
              <el-button size="small" :disabled="!running" @click="doQueryInfo(null)">QUERY_INFO</el-button>
            </div>
          </div>
          <div class="mono" style="font-size: 12px; line-height: 1.8">
            Dialect: {{ status.dialect || '-' }} · SessionId: {{ status.sessionId }} · TreeId: {{ status.treeId }} · Share: {{ status.share || '-' }} · User: {{ status.authUser || '-' }}
          </div>
        </div>

        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">FileBasicInfo / FileStandardInfo</div>
            <div v-if="lastInfo" class="mono" style="font-size: 12px; line-height: 1.7">
              Path: {{ lastInfo.path || '\\' }}<br />
              Size / Alloc: {{ lastInfo.size }} / {{ lastInfo.allocSize }} B<br />
              Attrs: 0x{{ (lastInfo.attrs || 0).toString(16).toUpperCase() }} · IsDir: {{ lastInfo.isDir }}<br />
              DeletePending: {{ lastInfo.deletePending }}<br />
              Modified: {{ lastInfo.lastWriteTime || '-' }}
            </div>
            <div v-else class="muted" style="font-size: 12px">{{ tr('暂无数据', 'No data') }}</div>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">FileFsVolume / Size / Attribute</div>
            <div v-if="fsInfo" class="mono" style="font-size: 12px; line-height: 1.7">
              Volume: {{ fsInfo.volumeLabel }} (0x{{ (fsInfo.volumeSerial || 0).toString(16).toUpperCase() }})<br />
              FS: {{ fsInfo.fsName }}<br />
              Total: {{ fmtBytes(fsInfo.totalBytes) }}<br />
              Available: {{ fmtBytes(fsInfo.availableBytes) }}
            </div>
            <div v-else class="muted" style="font-size: 12px">{{ tr('暂无数据', 'No data') }}</div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始报文', 'Raw Packet')" name="raw">
        <div class="section-card">
          <div class="section-title">{{ tr('自定义原始 SMB2 报文（含 4B NetBIOS 头）', 'Custom Raw SMB2 Packet (including 4B NetBIOS prefix)') }}</div>
          <div style="display: flex; gap: 8px; margin-bottom: 8px">
            <el-input v-model="rawHex" class="mono" :placeholder="tr('输入完整 HEX 帧（00 00 00 44 FE 53 4D 42 40 00 ...）', 'Full HEX frame (00 00 00 44 FE 53 4D 42 40 00 ...)')" />
            <el-button type="primary" :disabled="!running" @click="sendRaw">{{ tr('发送', 'Send') }}</el-button>
          </div>
          <el-input v-if="rawReplyHex" v-model="rawReplyHex" type="textarea" :rows="4" readonly class="mono" />
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
