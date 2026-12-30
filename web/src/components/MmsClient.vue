<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Promotion, Search, Delete, Download, Upload, FolderOpened, Plus } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, saveTextFile, openTextFile, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'

const props = defineProps({
  running: Boolean,
})

const tab = ref('browse')
const showAdv = ref(false)
const DATA_TYPES = [
  'boolean', 'bit-string', 'integer', 'unsigned', 'float32', 'float64',
  'visible-string', 'mms-string', 'octet-string', 'utc-time', 'binary-time', 'bcd', 'obj-id',
]

const config = reactive({
  host: '127.0.0.1',
  port: 102,
  connectTimeoutMs: 5000,
  responseTimeoutMs: 3000,
  maxPduSize: 65000,
  maxOutstanding: 10,
  tpduSize: 1024,
  callingTsap: '00 01',
  calledTsap: '00 01',
  callingSsel: '00 01',
  calledSsel: '00 01',
  callingPsel: '00 00 00 01',
  calledPsel: '00 00 00 01',
  callingApTitle: '1.1.1.999.1',
  callingAeQual: 12,
  calledApTitle: '1.1.1.999.1',
  calledAeQual: 12,
  authEnabled: false,
  authPassword: '',
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  keepAliveSec: 30,
})

const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  localAddr: '',
  tpduSize: 1024,
  maxPduSize: 65000,
  lastError: '',
  totalSent: 0,
  totalOk: 0,
  totalErr: 0,
  reports: 0,
})

const browsed = reactive({
  domains: [],
  vmdVars: [],
  vmdDS: [],
  domVars: {},
  domDS: {},
})
const selectedDomain = ref('__ALL__')
const lastInfo = ref(null)
const reports = ref([])
const polls = ref([])

// File services state
const fileSpec = ref('')
const remoteFiles = ref([])
const uploadLocalPath = ref('')
const uploadRemoteName = ref('')
const fileBusy = ref(false)
const fileProgress = ref(null)
const lastFileResult = ref(null)

// Operations form
const opForm = reactive({
  scope: 'domain',
  domainId: 'IED1_MEAS',
  itemId: 'MMXU1$MX$TotW$mag$f',
  valueType: 'float32',
  rawValue: '100.5',
  dsDomain: 'IED1_LD0',
  dsName: 'LLN0$dsDynamic',
  dsMembers: 'IED1_LD0/XCBR1$ST$Pos$stVal\nIED1_MEAS/MMXU1$MX$TotW$mag$f',
  rawPduHex: 'A0 06 02 01 01 82 00',
})
const opResult = ref(null)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已关联', 'Associated')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Disconnected')
  }
})

const browseVarRows = computed(() => {
  const rows = []
  if (selectedDomain.value === '__ALL__' || selectedDomain.value === '__VMD__') {
    for (const v of browsed.vmdVars || []) rows.push({ scope: 'vmd', domainId: '', itemId: v })
  }
  for (const d of browsed.domains || []) {
    if (selectedDomain.value !== '__ALL__' && selectedDomain.value !== d) continue
    for (const v of browsed.domVars?.[d] || []) rows.push({ scope: 'domain', domainId: d, itemId: v })
  }
  return rows
})

const browseDSRows = computed(() => {
  const rows = []
  for (const ds of browsed.vmdDS || []) rows.push({ scope: 'vmd', domainId: '', itemId: ds })
  for (const d of browsed.domains || []) {
    for (const ds of browsed.domDS?.[d] || []) rows.push({ scope: 'domain', domainId: d, itemId: ds })
  }
  return rows
})

function formatDataValue(v) {
  if (!v) return '-'
  switch (v.type) {
    case 'boolean': return String(Boolean(v.boolVal))
    case 'bit-string': return `b'${v.strVal || ''}'`
    case 'integer':
    case 'bcd': return String(v.intVal ?? 0)
    case 'unsigned': return String(v.uintVal ?? 0)
    case 'float32':
    case 'float64': return String(v.floatVal ?? 0)
    case 'array':
    case 'structure': return JSON.stringify(v.children || [])
    default: return v.strVal ?? ''
  }
}

function buildDataValue(type, raw) {
  const s = String(raw ?? '').trim()
  switch (type) {
    case 'boolean': return { type, boolVal: ['1', 'true', 'yes', 'on'].includes(s.toLowerCase()) }
    case 'integer':
    case 'bcd': {
      const n = Number.parseInt(s, 10)
      if (!Number.isFinite(n)) throw new Error(tr('请输入合法整数', 'Enter a valid integer'))
      return { type, intVal: n }
    }
    case 'unsigned': {
      const n = Number.parseInt(s, 10)
      if (!Number.isFinite(n) || n < 0) throw new Error(tr('请输入合法非负整数', 'Enter a valid non-negative integer'))
      return { type, uintVal: n }
    }
    case 'float32':
    case 'float64': {
      const n = Number(s)
      if (!Number.isFinite(n)) throw new Error(tr('请输入合法浮点数', 'Enter a valid float'))
      return { type, floatVal: n }
    }
    default: return { type, strVal: String(raw ?? '') }
  }
}

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) Object.assign(config, snap.config)
    if (snap.status) Object.assign(status, snap.status)
    reports.value = Array.isArray(snap.reports) ? snap.reports : []
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(tr(`加载 MMS 客户端状态失败: ${formatError(e)}`, `Failed to load MMS client status: ${formatError(e)}`))
  }
}

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 MMS 关联', 'Click "Start Connection" at top-right to establish MMS association'))
    return false
  }
  return true
}

async function onStatus() {
  if (!requireConnected()) return
  try {
    lastInfo.value = { kind: 'Status', data: await invoke('status') }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onIdentify() {
  if (!requireConnected()) return
  try {
    lastInfo.value = { kind: 'Identify', data: await invoke('identify') }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowse() {
  if (!requireConnected()) return
  try {
    const res = await invoke('browse_model')
    browsed.domains = res.domains || []
    browsed.vmdVars = res.vmdVars || []
    browsed.vmdDS = res.vmdDS || []
    browsed.domVars = res.domVars || {}
    browsed.domDS = res.domDS || {}
    ElMessage.success(tr(`发现 ${browsed.domains.length} 个 Domain、${browseVarRows.value.length} 个变量、${browseDSRows.value.length} 个数据集`, `Found ${browsed.domains.length} domain(s), ${browseVarRows.value.length} variable(s), ${browseDSRows.value.length} dataset(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function currentObjectName() {
  if (opForm.scope === 'vmd') return { scope: 'vmd', itemId: opForm.itemId.trim() }
  return { scope: 'domain', domainId: opForm.domainId.trim(), itemId: opForm.itemId.trim() }
}

async function pickAndReadVar(row) {
  opForm.scope = row.scope
  opForm.domainId = row.domainId
  opForm.itemId = row.itemId
  tab.value = 'ops'
  await onReadVar()
}

async function onReadVar() {
  if (!requireConnected()) return
  try {
    const target = currentObjectName()
    const res = await invoke('read', { isListName: false, variables: [target] })
    opResult.value = { kind: 'Read', target: target.domainId ? `${target.domainId}/${target.itemId}` : target.itemId, ...res }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReadDS(row) {
  if (!requireConnected()) return
  try {
    const target = { scope: row.scope, domainId: row.domainId, itemId: row.itemId }
    const res = await invoke('read', { isListName: true, listName: target })
    opResult.value = { kind: 'ReadDataSet', target: target.domainId ? `${target.domainId}/${target.itemId}` : target.itemId, ...res }
    tab.value = 'ops'
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onVarAttrs() {
  if (!requireConnected()) return
  try {
    const target = currentObjectName()
    const res = await invoke('get_var_attrs', target)
    opResult.value = { kind: 'VarAttrs', target: target.domainId ? `${target.domainId}/${target.itemId}` : target.itemId, ...res }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onWriteVar() {
  if (!requireConnected()) return
  try {
    const target = currentObjectName()
    const val = buildDataValue(opForm.valueType, opForm.rawValue)
    const res = await invoke('write', { spec: { isListName: false, variables: [target] }, values: [val] })
    opResult.value = { kind: 'Write', target: target.domainId ? `${target.domainId}/${target.itemId}` : target.itemId, ...res }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDefineDS() {
  if (!requireConnected()) return
  try {
    const listName = opForm.dsDomain.trim()
      ? { scope: 'domain', domainId: opForm.dsDomain.trim(), itemId: opForm.dsName.trim() }
      : { scope: 'vmd', itemId: opForm.dsName.trim() }
    const members = opForm.dsMembers.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean).map((line) => {
      const idx = line.indexOf('/')
      return idx > 0 ? { scope: 'domain', domainId: line.slice(0, idx), itemId: line.slice(idx + 1) } : { scope: 'vmd', itemId: line }
    })
    const res = await invoke('define_dataset', { listName, members })
    opResult.value = { kind: 'DefineDS', target: opForm.dsName, ...res }
    ElMessage.success(tr('已发送 DefineNamedVariableList', 'Sent DefineNamedVariableList'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeleteDS(row) {
  if (!requireConnected()) return
  try {
    const target = { scope: row.scope, domainId: row.domainId, itemId: row.itemId }
    const res = await invoke('delete_dataset', target)
    ElMessage.success(`matched=${res.matched}, deleted=${res.deleted}`)
    await onBrowse()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRaw() {
  if (!requireConnected()) return
  try {
    opResult.value = { kind: 'Raw', ...(await invoke('send_raw_mms', { pduHex: opForm.rawPduHex })) }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearReports() {
  await invoke('clear_reports')
  reports.value = []
}

async function onClearStats() {
  await invoke('clear_stats')
}

function addPollTask() {
  polls.value.push({
    id: `mms-poll-${Date.now()}`,
    name: `${tr('轮询', 'Poll ')}${polls.value.length + 1}`,
    enabled: false,
    isListName: false,
    scope: 'domain',
    domainId: 'IED1_MEAS',
    itemId: 'MMXU1$MX$TotW$mag$f',
    intervalMs: 1000,
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
    lastValue: '',
    lastError: '',
  })
}

async function savePolls() {
  try {
    const clean = polls.value.map((t) => ({
      id: t.id,
      name: t.name,
      enabled: !!t.enabled,
      isListName: !!t.isListName,
      scope: t.scope || 'domain',
      domainId: String(t.domainId || '').trim(),
      itemId: String(t.itemId || '').trim(),
      intervalMs: Number(t.intervalMs) || 1000,
    }))
    polls.value = (await invoke('set_polls', clean)) || []
    ElMessage.success(tr('MMS 轮询任务已保存并生效', 'MMS poll tasks saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function setAllPolls(enabled) {
  polls.value.forEach((t) => { t.enabled = enabled })
  await savePolls()
}

async function exportPolls() {
  const clean = polls.value.map(({ id, name, enabled, isListName, scope, domainId, itemId, intervalMs }) => ({
    id, name, enabled, isListName, scope, domainId, itemId, intervalMs,
  }))
  const saved = await saveTextFile('mms-poll-tasks.json', JSON.stringify(clean, null, 2))
  if (saved) ElMessage.success(tr(`已导出到 ${saved}`, `Exported to ${saved}`))
}

async function importPolls() {
  try {
    const text = await openTextFile(tr('导入 MMS 轮询任务 JSON', 'Import MMS Poll Tasks JSON'), '*.json')
    if (!text) return
    const list = JSON.parse(text)
    polls.value = (await invoke('set_polls', list)) || []
    ElMessage.success(tr('已导入 MMS 轮询任务', 'MMS poll tasks imported'))
  } catch (e) {
    ElMessage.error(tr(`导入失败: ${formatError(e)}`, `Import failed: ${formatError(e)}`))
  }
}

async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function formatFileSize(bytes) {
  const n = Number(bytes || 0)
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

async function onBrowseFiles() {
  if (!requireConnected()) return
  fileBusy.value = true
  try {
    const res = await invoke('browse_files', { fileSpec: fileSpec.value.trim() })
    remoteFiles.value = Array.isArray(res?.files) ? res.files : []
    ElMessage.success(tr(`查询到 ${remoteFiles.value.length} 个文件`, `Found ${remoteFiles.value.length} file(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onPickUploadFile() {
  try {
    const chosen = await pickOpenFile(tr('选择要上传到 MMS 服务端的本地文件', 'Select Local File to Upload to MMS Server'), '*.*')
    if (!chosen) return
    uploadLocalPath.value = chosen
    const base = chosen.split(/[\\/]/).pop() || 'upload.bin'
    if (!uploadRemoteName.value.trim() || uploadRemoteName.value.startsWith('/')) {
      uploadRemoteName.value = `/${base}`
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onUploadFile() {
  if (!requireConnected()) return
  if (!uploadLocalPath.value.trim()) {
    ElMessage.warning(tr('请先选择要上传的本地文件', 'Select a local file to upload first'))
    return
  }
  fileBusy.value = true
  lastFileResult.value = null
  try {
    const res = await invoke('upload_file', {
      localPath: uploadLocalPath.value.trim(),
      remoteName: uploadRemoteName.value.trim(),
    })
    lastFileResult.value = { kind: tr('上传 (ObtainFile)', 'Upload (ObtainFile)'), ...res }
    ElMessage.success(tr(`上传成功: ${res.remoteName} (${formatFileSize(res.bytes)})`, `Uploaded: ${res.remoteName} (${formatFileSize(res.bytes)})`))
    await onBrowseFiles()
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onDownloadFile(row) {
  if (!requireConnected()) return
  const base = String(row.fileName || '').split('/').pop() || 'download.bin'
  let localPath = ''
  try {
    localPath = await pickSaveFile(base, '*.*')
  } catch (e) {
    ElMessage.error(formatError(e))
    return
  }
  if (!localPath) return
  fileBusy.value = true
  fileProgress.value = { direction: 'download', fileName: row.fileName, bytes: 0, total: row.sizeOfFile || 0, done: false }
  lastFileResult.value = null
  try {
    const res = await invoke('download_file', { remoteName: row.fileName, localPath })
    lastFileResult.value = { kind: tr('下载 (Open/Read/Close)', 'Download (Open/Read/Close)'), ...res }
    ElMessage.success(tr(`下载成功: ${formatFileSize(res.bytes)} → ${localPath}`, `Downloaded: ${formatFileSize(res.bytes)} → ${localPath}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onRenameRemoteFile(row) {
  if (!requireConnected()) return
  try {
    const { value: newName } = await ElMessageBox.prompt(
      tr('请输入新文件名 (MMS 路径)', 'Enter new file name (MMS path)'),
      tr('远端文件重命名', 'Rename Remote File'),
      {
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValue: row.fileName,
        inputValidator: (v) => (String(v || '').trim() ? true : tr('不能为空', 'Cannot be empty')),
      },
    )
    await invoke('rename_file', { oldName: row.fileName, newName: newName.trim() })
    ElMessage.success(tr('远端文件重命名成功', 'Remote file renamed'))
    await onBrowseFiles()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteRemoteFile(row) {
  if (!requireConnected()) return
  try {
    await ElMessageBox.confirm(
      tr(`确认删除服务端文件 "${row.fileName}"？`, `Delete server file "${row.fileName}"?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
    await invoke('delete_file', { name: row.fileName })
    ElMessage.success(tr('远端文件已删除', 'Remote file deleted'))
    await onBrowseFiles()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('mms:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('mms:reports', (list) => { if (Array.isArray(list)) reports.value = list }))
  unsubs.push(onEvent('mms:polls', (list) => mergePollResults(polls.value, list)))
  unsubs.push(onEvent('mms:file_progress', (p) => { if (p) fileProgress.value = p }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Connect & Browse -->
    <el-tab-pane :label="tr('关联与对象浏览', 'Associate & Browse')" name="browse">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">{{ tr('服务端IP', 'Server IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
              <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
              <span class="muted">{{ tr('超时(ms)', 'Timeout(ms)') }}</span><el-input-number v-model="config.responseTimeoutMs" :min="200" :max="60000" :step="200" :disabled="running" controls-position="right" style="width: 92px" />
              <span class="muted">TPDU</span>
              <el-select v-model="config.tpduSize" :disabled="running" style="width: 88px">
                <el-option :value="128" label="128" />
                <el-option :value="512" label="512" />
                <el-option :value="1024" label="1024" />
                <el-option :value="2048" label="2048" />
                <el-option :value="4096" label="4096" />
              </el-select>
              <el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? tr('收起 OSI 参数', 'Hide OSI Params') : tr('展开 OSI/认证参数', 'Show OSI/Auth Params') }}</el-button>
            </div>
          </div>

          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="112px">
              <el-form-item label="Calling TSAP"><el-input v-model="config.callingTsap" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Called TSAP"><el-input v-model="config.calledTsap" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Calling S-SEL"><el-input v-model="config.callingSsel" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Called S-SEL"><el-input v-model="config.calledSsel" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Calling P-SEL"><el-input v-model="config.callingPsel" :disabled="running" style="width: 118px" class="mono" /></el-form-item>
              <el-form-item label="Called P-SEL"><el-input v-model="config.calledPsel" :disabled="running" style="width: 118px" class="mono" /></el-form-item>
              <el-form-item :label="tr('密码认证', 'Auth')">
                <el-switch v-model="config.authEnabled" :disabled="running" />
                <el-input v-if="config.authEnabled" v-model="config.authPassword" :disabled="running" :placeholder="tr('密码', 'Password')" style="width: 140px; margin-left: 8px" />
              </el-form-item>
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
              <span v-if="status.localAddr" class="muted mono">TPDU={{ status.tpduSize }} MaxPDU={{ status.maxPduSize }}</span>
              <span class="muted mono">{{ tr('发送:', 'TX:') }} <strong>{{ status.totalSent }}</strong></span>
              <span class="muted mono">{{ tr('成功:', 'OK:') }} <strong style="color: var(--ok)">{{ status.totalOk }}</strong></span>
              <span class="muted mono">{{ tr('错误:', 'Err:') }} <strong style="color: var(--err)">{{ status.totalErr }}</strong></span>
              <span class="muted mono">{{ tr('收到报告:', 'Reports:') }} <strong style="color: var(--accent)">{{ status.reports }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button @click="onStatus">Status</el-button>
              <el-button @click="onIdentify">Identify</el-button>
              <el-button type="primary" :icon="Search" @click="onBrowse">{{ tr('浏览模型 (GetNameList)', 'Browse Model (GetNameList)') }}</el-button>
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
              <el-button @click="onClearStats">{{ tr('清零', 'Reset') }}</el-button>
            </div>
          </div>
        </div>

        <el-alert v-if="lastInfo" type="info" :closable="true" @close="lastInfo = null">
          <template #title>
            <span class="mono">
              <template v-if="lastInfo.kind === 'Status'">
                Status: logical={{ lastInfo.data.logicalStatus }}, physical={{ lastInfo.data.physicalStatus }} ({{ (lastInfo.data.latencyMs ?? 0).toFixed(2) }}ms)
              </template>
              <template v-else>
                Identify: {{ lastInfo.data.identify?.vendorName }} / {{ lastInfo.data.identify?.modelName }} / {{ lastInfo.data.identify?.revision }} ({{ (lastInfo.data.latencyMs ?? 0).toFixed(2) }}ms)
              </template>
            </span>
          </template>
        </el-alert>

        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">Domain:</span>
            <el-select v-model="selectedDomain" style="width: 170px">
              <el-option value="__ALL__" :label="tr('全部', 'All')" />
              <el-option value="__VMD__" :label="tr('VMD 级', 'VMD-level')" />
              <el-option v-for="d in browsed.domains" :key="d" :value="d" :label="d" />
            </el-select>
            <span class="muted">{{ tr(`变量 (${browseVarRows.length})`, `Variables (${browseVarRows.length})`) }}</span>
          </div>
        </div>
        <el-table :data="browseVarRows" border stripe size="small" max-height="220" :empty-text="tr('连接后点击“浏览模型 (GetNameList)”', 'Connect and click Browse Model (GetNameList)')">
          <el-table-column label="Domain" width="130" class-name="mono"><template #default="{ row }">{{ row.domainId || '(VMD)' }}</template></el-table-column>
          <el-table-column prop="itemId" :label="tr('变量名 (ItemID)', 'ItemID')" min-width="260" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="120" align="center">
            <template #default="{ row }"><el-button link type="primary" @click="pickAndReadVar(row)">{{ tr('读取该变量', 'Read') }}</el-button></template>
          </el-table-column>
        </el-table>

        <div class="section-title" style="margin-bottom: 0">{{ tr(`数据集 (${browseDSRows.length})`, `DataSets (${browseDSRows.length})`) }}</div>
        <el-table :data="browseDSRows" border stripe size="small" max-height="160" :empty-text="tr('暂无数据集', 'No datasets')">
          <el-table-column label="Domain" width="130" class-name="mono"><template #default="{ row }">{{ row.domainId || '(VMD)' }}</template></el-table-column>
          <el-table-column prop="itemId" :label="tr('数据集名', 'DataSet Name')" min-width="220" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="160" align="center">
            <template #default="{ row }">
              <el-button link type="primary" @click="onReadDS(row)">{{ tr('读取', 'Read') }}</el-button>
              <el-button link type="danger" @click="onDeleteDS(row)">{{ tr('删除', 'Delete') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Read / Write / DataSet / Raw -->
    <el-tab-pane :label="tr('读写 / 数据集 / 原始PDU', 'Read/Write / DataSet / Raw PDU')" name="ops">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('变量读写与属性查询', 'Variable Read/Write & Attributes') }}</div>
          <el-form inline label-width="84px">
            <el-form-item label="Scope">
              <el-select v-model="opForm.scope" style="width: 96px">
                <el-option value="domain" label="domain" />
                <el-option value="vmd" label="vmd" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="opForm.scope === 'domain'" label="Domain">
              <el-input v-model="opForm.domainId" style="width: 120px" class="mono" />
            </el-form-item>
            <el-form-item label="ItemID">
              <el-input v-model="opForm.itemId" style="width: 240px" class="mono" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Promotion" @click="onReadVar">Read</el-button>
              <el-button @click="onVarAttrs">GetVarAttrs</el-button>
            </el-form-item>
          </el-form>
          <el-form inline label-width="84px" style="margin-top: 6px">
            <el-form-item :label="tr('类型', 'Type')">
              <el-select v-model="opForm.valueType" style="width: 130px">
                <el-option v-for="t in DATA_TYPES" :key="t" :value="t" :label="t" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('写入值', 'Value')">
              <el-input v-model="opForm.rawValue" style="width: 220px" class="mono" />
            </el-form-item>
            <el-form-item>
              <el-button type="warning" @click="onWriteVar">Write</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div v-if="opResult" class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('最近结果:', 'Latest Result:') }} {{ opResult.kind }} — {{ opResult.target || '' }}</span>
            <span class="muted mono">{{ tr('耗时:', 'RTT:') }} {{ (opResult.latencyMs ?? 0).toFixed(2) }}ms</span>
          </div>
          <el-table v-if="opResult.results?.length" :data="opResult.results" size="small" border>
            <el-table-column type="index" label="#" width="46" align="center" />
            <el-table-column :label="tr('状态', 'Status')" width="90" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.ok ? 'success' : 'danger'">{{ row.ok ? 'OK' : 'FAIL' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="120" class-name="mono">
              <template #default="{ row }">{{ row.value?.type || '-' }}</template>
            </el-table-column>
            <el-table-column :label="tr('值 / 错误', 'Value / Error')" min-width="240" class-name="mono">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-word">
                  <span v-if="!row.ok" style="color: var(--err)">{{ row.errorName }}</span>
                  <span v-else-if="row.value">{{ formatDataValue(row.value) }}</span>
                  <span v-else>{{ tr('写入成功', 'Write OK') }}</span>
                </div>
              </template>
            </el-table-column>
          </el-table>
          <div v-else-if="opResult.kind === 'VarAttrs'" class="mono">
            typeSpec = {{ opResult.typeSpec }}, mmsDeletable = {{ opResult.deletable }}
          </div>
          <div v-if="opResult.rspHex" class="hex-box" style="margin-top: 6px; font-size: 11px">{{ opResult.rspHex }}</div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('定义动态数据集 / 自定义 MMS PDU', 'Define Dynamic DataSet / Raw MMS PDU') }}</div>
          <el-form inline label-width="102px">
            <el-form-item label="Domain"><el-input v-model="opForm.dsDomain" style="width: 120px" class="mono" /></el-form-item>
            <el-form-item :label="tr('数据集名', 'DataSet')"><el-input v-model="opForm.dsName" style="width: 170px" class="mono" /></el-form-item>
            <el-form-item><el-button @click="onDefineDS">DefineNamedVariableList</el-button></el-form-item>
          </el-form>
          <el-input v-model="opForm.dsMembers" type="textarea" :rows="2" class="mono" :placeholder="tr('成员每行一个: Domain/ItemID', 'One member per line: Domain/ItemID')" style="margin-bottom: 8px" />
          <div style="display: flex; gap: 8px; align-items: center">
            <span class="muted">{{ tr('原始 MMS PDU (Hex):', 'Raw MMS PDU (Hex):') }}</span>
            <el-input v-model="opForm.rawPduHex" class="mono" style="flex: 1" />
            <el-button @click="onSendRaw">{{ tr('发送 Raw', 'Send Raw') }}</el-button>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: File Services -->
    <el-tab-pane :label="tr(`文件服务 (${remoteFiles.length})`, `File Services (${remoteFiles.length})`)" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">{{ tr('目录过滤 (FileSpec):', 'Filter (FileSpec):') }}</span>
            <el-input v-model="fileSpec" :placeholder="tr('留空查询全部，支持 /COMTRADE/ 或 *.cfg', 'Blank for all; supports /COMTRADE/ or *.cfg')" class="mono" style="width: 280px" />
            <el-button type="primary" :icon="Search" :loading="fileBusy" @click="onBrowseFiles">{{ tr('查询目录 (FileDirectory)', 'List Dir (FileDirectory)') }}</el-button>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 8px; border-top: 1px dashed var(--border)">
            <el-button :icon="FolderOpened" @click="onPickUploadFile">{{ tr('选择本地文件', 'Choose Local File') }}</el-button>
            <el-input v-model="uploadLocalPath" :placeholder="tr('本地文件路径', 'Local file path')" class="mono" style="flex: 1; min-width: 200px" readonly />
            <span class="muted">{{ tr('远端路径:', 'Remote Path:') }}</span>
            <el-input v-model="uploadRemoteName" placeholder="/COMTRADE/upload.cfg" class="mono" style="width: 210px" />
            <el-button type="warning" :icon="Upload" :loading="fileBusy" @click="onUploadFile">{{ tr('上传 (ObtainFile)', 'Upload (ObtainFile)') }}</el-button>
          </div>
          <div class="muted" style="font-size: 11px; margin-top: 6px">
            {{ tr('说明：MMS 无 fileWrite 服务，上传通过 ObtainFile [46] 触发服务端反向向当前客户端发起 FileOpen → FileRead → FileClose 拉取完成。', 'Note: MMS has no fileWrite service. Upload uses ObtainFile [46] so the server pulls via FileOpen → FileRead → FileClose from this client.') }}
          </div>
        </div>

        <el-alert v-if="lastFileResult" type="success" :closable="true" @close="lastFileResult = null">
          <template #title>
            <span class="mono">
              {{ lastFileResult.kind }} {{ tr('成功:', 'OK:') }} {{ lastFileResult.remoteName }} — {{ formatFileSize(lastFileResult.bytes) }}
              <template v-if="lastFileResult.chunks"> ({{ lastFileResult.chunks }} {{ tr('分片', 'chunks') }})</template>
              · {{ tr('耗时', 'RTT') }} {{ (lastFileResult.latencyMs ?? 0).toFixed(1) }} ms
            </span>
          </template>
        </el-alert>
        <el-progress
          v-if="fileBusy && fileProgress && fileProgress.total > 0"
          :percentage="Math.min(100, Math.round((fileProgress.bytes / fileProgress.total) * 100))"
          :stroke-width="10"
        />

        <div class="table-scroll">
          <el-table :data="remoteFiles" height="100%" border stripe size="small" :empty-text="tr('连接后点击“查询目录 (FileDirectory)”', 'Connect and click List Dir (FileDirectory)')">
            <el-table-column prop="fileName" :label="tr('远端 MMS 文件路径', 'Remote MMS File Path')" min-width="260" class-name="mono" />
            <el-table-column :label="tr('大小', 'Size')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.sizeOfFile) }}</template>
            </el-table-column>
            <el-table-column prop="lastModified" :label="tr('最后修改 (GeneralizedTime)', 'Last Modified (GeneralizedTime)')" width="210" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="210" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" :disabled="fileBusy" @click="onDownloadFile(row)">{{ tr('下载', 'Download') }}</el-button>
                <el-button link type="warning" :disabled="fileBusy" @click="onRenameRemoteFile(row)">{{ tr('重命名', 'Rename') }}</el-button>
                <el-button link type="danger" :disabled="fileBusy" @click="onDeleteRemoteFile(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Periodic Polling -->
    <el-tab-pane :label="tr(`周期轮询 (${polls.length})`, `Polling (${polls.length})`)" name="polls">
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
        <el-table :data="polls" height="100%" border stripe size="small" :empty-text="tr('暂无轮询任务，可点击“新增任务”周期读取变量或数据集', 'No poll tasks yet. Click Add Task to poll variables or datasets.')">
          <el-table-column :label="tr('启用', 'On')" width="56" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column :label="tr('任务名', 'Name')" width="110">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column :label="tr('类型', 'Type')" width="96">
            <template #default="{ row }">
              <el-select v-model="row.isListName" style="width: 100%">
                <el-option :value="false" :label="tr('变量', 'Var')" />
                <el-option :value="true" :label="tr('数据集', 'DataSet')" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="Domain" width="115">
            <template #default="{ row }"><el-input v-model="row.domainId" :placeholder="tr('空=VMD', 'empty=VMD')" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('ItemID / 数据集名', 'ItemID / DataSet')" min-width="190">
            <template #default="{ row }"><el-input v-model="row.itemId" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="104">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :max="60000" :step="200" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('成功/错误', 'OK / Err')" width="84" align="center" class-name="mono">
            <template #default="{ row }">
              <span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('延时', 'RTT')" width="68" align="right" class-name="mono">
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

    <!-- Tab 5: Unsolicited Reports -->
    <el-tab-pane :label="tr(`主动报告接收 (${reports.length})`, `Reports (${reports.length})`)" name="reports">
      <div class="toolbar">
        <span class="muted">{{ tr('实时接收服务端推送的 MMS Unconfirmed InformationReport', 'Live MMS Unconfirmed InformationReports pushed by server') }}</span>
        <el-button :icon="Delete" @click="onClearReports">{{ tr('清空报告', 'Clear Reports') }}</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="reports" height="100%" border stripe :empty-text="tr('暂未收到服务端主动报告', 'No reports received yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="target" :label="tr('数据集/目标', 'DataSet / Target')" width="210" class-name="mono" />
          <el-table-column :label="tr('报告值列表', 'Report Values')" min-width="320" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; line-height: 1.45">
                {{ (row.results || []).map((r) => (r.ok ? formatDataValue(r.value) : `ERR:${r.errorName}`)).join(' | ') }}
              </div>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
