<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Promotion, Search, Delete, Download, Upload, FolderOpened, Plus } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, saveTextFile, openTextFile, formatError } from '../api'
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
    case 'connected': return '已关联'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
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
      if (!Number.isFinite(n)) throw new Error('请输入合法整数')
      return { type, intVal: n }
    }
    case 'unsigned': {
      const n = Number.parseInt(s, 10)
      if (!Number.isFinite(n) || n < 0) throw new Error('请输入合法非负整数')
      return { type, uintVal: n }
    }
    case 'float32':
    case 'float64': {
      const n = Number(s)
      if (!Number.isFinite(n)) throw new Error('请输入合法浮点数')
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
    ElMessage.error(`加载 MMS 客户端状态失败: ${formatError(e)}`)
  }
}

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先点击右上角“启动连接”建立 MMS 关联')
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
    ElMessage.success(`发现 ${browsed.domains.length} 个 Domain、${browseVarRows.value.length} 个变量、${browseDSRows.value.length} 个数据集`)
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
    ElMessage.success('已发送 DefineNamedVariableList')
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
    name: `轮询${polls.value.length + 1}`,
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
    ElMessage.success('MMS 轮询任务已保存并生效')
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
  if (saved) ElMessage.success(`已导出到 ${saved}`)
}

async function importPolls() {
  try {
    const text = await openTextFile('导入 MMS 轮询任务 JSON', '*.json')
    if (!text) return
    const list = JSON.parse(text)
    polls.value = (await invoke('set_polls', list)) || []
    ElMessage.success('已导入 MMS 轮询任务')
  } catch (e) {
    ElMessage.error(`导入失败: ${formatError(e)}`)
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
    ElMessage.success(`查询到 ${remoteFiles.value.length} 个文件`)
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onPickUploadFile() {
  try {
    const chosen = await pickOpenFile('选择要上传到 MMS 服务端的本地文件', '*.*')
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
    ElMessage.warning('请先选择要上传的本地文件')
    return
  }
  fileBusy.value = true
  lastFileResult.value = null
  try {
    const res = await invoke('upload_file', {
      localPath: uploadLocalPath.value.trim(),
      remoteName: uploadRemoteName.value.trim(),
    })
    lastFileResult.value = { kind: '上传 (ObtainFile)', ...res }
    ElMessage.success(`上传成功: ${res.remoteName} (${formatFileSize(res.bytes)})`)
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
    lastFileResult.value = { kind: '下载 (Open/Read/Close)', ...res }
    ElMessage.success(`下载成功: ${formatFileSize(res.bytes)} → ${localPath}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onRenameRemoteFile(row) {
  if (!requireConnected()) return
  try {
    const { value: newName } = await ElMessageBox.prompt('请输入新文件名 (MMS 路径)', '远端文件重命名', {
      inputValue: row.fileName,
      inputValidator: (v) => (String(v || '').trim() ? true : '不能为空'),
    })
    await invoke('rename_file', { oldName: row.fileName, newName: newName.trim() })
    ElMessage.success('远端文件重命名成功')
    await onBrowseFiles()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteRemoteFile(row) {
  if (!requireConnected()) return
  try {
    await ElMessageBox.confirm(`确认删除服务端文件 "${row.fileName}"？`, '确认', { type: 'warning' })
    await invoke('delete_file', { name: row.fileName })
    ElMessage.success('远端文件已删除')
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
    <el-tab-pane label="关联与对象浏览" name="browse">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">服务端IP</span><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
              <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
              <span class="muted">超时(ms)</span><el-input-number v-model="config.responseTimeoutMs" :min="200" :max="60000" :step="200" :disabled="running" controls-position="right" style="width: 92px" />
              <span class="muted">TPDU</span>
              <el-select v-model="config.tpduSize" :disabled="running" style="width: 88px">
                <el-option :value="128" label="128" />
                <el-option :value="512" label="512" />
                <el-option :value="1024" label="1024" />
                <el-option :value="2048" label="2048" />
                <el-option :value="4096" label="4096" />
              </el-select>
              <el-checkbox v-model="config.autoReconnect" :disabled="running" label="自动重连" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? '收起 OSI 参数' : '展开 OSI/认证参数' }}</el-button>
            </div>
          </div>

          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="96px">
              <el-form-item label="Calling TSAP"><el-input v-model="config.callingTsap" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Called TSAP"><el-input v-model="config.calledTsap" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Calling S-SEL"><el-input v-model="config.callingSsel" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Called S-SEL"><el-input v-model="config.calledSsel" :disabled="running" style="width: 92px" class="mono" /></el-form-item>
              <el-form-item label="Calling P-SEL"><el-input v-model="config.callingPsel" :disabled="running" style="width: 118px" class="mono" /></el-form-item>
              <el-form-item label="Called P-SEL"><el-input v-model="config.calledPsel" :disabled="running" style="width: 118px" class="mono" /></el-form-item>
              <el-form-item label="密码认证">
                <el-switch v-model="config.authEnabled" :disabled="running" />
                <el-input v-if="config.authEnabled" v-model="config.authPassword" :disabled="running" placeholder="密码" style="width: 140px; margin-left: 8px" />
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
              <span class="muted mono">发送: <strong>{{ status.totalSent }}</strong></span>
              <span class="muted mono">成功: <strong style="color: var(--ok)">{{ status.totalOk }}</strong></span>
              <span class="muted mono">错误: <strong style="color: var(--err)">{{ status.totalErr }}</strong></span>
              <span class="muted mono">收到报告: <strong style="color: var(--accent)">{{ status.reports }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button @click="onStatus">Status</el-button>
              <el-button @click="onIdentify">Identify</el-button>
              <el-button type="primary" :icon="Search" @click="onBrowse">浏览模型 (GetNameList)</el-button>
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
              <el-button @click="onClearStats">清零</el-button>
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
              <el-option value="__ALL__" label="全部" />
              <el-option value="__VMD__" label="VMD 级" />
              <el-option v-for="d in browsed.domains" :key="d" :value="d" :label="d" />
            </el-select>
            <span class="muted">变量 ({{ browseVarRows.length }})</span>
          </div>
        </div>
        <el-table :data="browseVarRows" border stripe size="small" max-height="220" empty-text="连接后点击“浏览模型 (GetNameList)”">
          <el-table-column label="Domain" width="130" class-name="mono"><template #default="{ row }">{{ row.domainId || '(VMD)' }}</template></el-table-column>
          <el-table-column prop="itemId" label="变量名 (ItemID)" min-width="260" class-name="mono" />
          <el-table-column label="操作" width="120" align="center">
            <template #default="{ row }"><el-button link type="primary" @click="pickAndReadVar(row)">读取该变量</el-button></template>
          </el-table-column>
        </el-table>

        <div class="section-title" style="margin-bottom: 0">数据集 ({{ browseDSRows.length }})</div>
        <el-table :data="browseDSRows" border stripe size="small" max-height="160" empty-text="暂无数据集">
          <el-table-column label="Domain" width="130" class-name="mono"><template #default="{ row }">{{ row.domainId || '(VMD)' }}</template></el-table-column>
          <el-table-column prop="itemId" label="数据集名" min-width="220" class-name="mono" />
          <el-table-column label="操作" width="160" align="center">
            <template #default="{ row }">
              <el-button link type="primary" @click="onReadDS(row)">读取</el-button>
              <el-button link type="danger" @click="onDeleteDS(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Read / Write / DataSet / Raw -->
    <el-tab-pane label="读写 / 数据集 / 原始PDU" name="ops">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">变量读写与属性查询</div>
          <el-form inline label-width="64px">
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
          <el-form inline label-width="64px" style="margin-top: 6px">
            <el-form-item label="类型">
              <el-select v-model="opForm.valueType" style="width: 130px">
                <el-option v-for="t in DATA_TYPES" :key="t" :value="t" :label="t" />
              </el-select>
            </el-form-item>
            <el-form-item label="写入值">
              <el-input v-model="opForm.rawValue" style="width: 220px" class="mono" />
            </el-form-item>
            <el-form-item>
              <el-button type="warning" @click="onWriteVar">Write</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div v-if="opResult" class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>最近结果: {{ opResult.kind }} — {{ opResult.target || '' }}</span>
            <span class="muted mono">耗时: {{ (opResult.latencyMs ?? 0).toFixed(2) }}ms</span>
          </div>
          <el-table v-if="opResult.results?.length" :data="opResult.results" size="small" border>
            <el-table-column type="index" label="#" width="46" align="center" />
            <el-table-column label="状态" width="90" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.ok ? 'success' : 'danger'">{{ row.ok ? 'OK' : 'FAIL' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="类型" width="120" class-name="mono">
              <template #default="{ row }">{{ row.value?.type || '-' }}</template>
            </el-table-column>
            <el-table-column label="值 / 错误" min-width="240" class-name="mono">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-word">
                  <span v-if="!row.ok" style="color: var(--err)">{{ row.errorName }}</span>
                  <span v-else-if="row.value">{{ formatDataValue(row.value) }}</span>
                  <span v-else>写入成功</span>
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
          <div class="section-title">定义动态数据集 / 自定义 MMS PDU</div>
          <el-form inline label-width="80px">
            <el-form-item label="Domain"><el-input v-model="opForm.dsDomain" style="width: 120px" class="mono" /></el-form-item>
            <el-form-item label="数据集名"><el-input v-model="opForm.dsName" style="width: 170px" class="mono" /></el-form-item>
            <el-form-item><el-button @click="onDefineDS">DefineNamedVariableList</el-button></el-form-item>
          </el-form>
          <el-input v-model="opForm.dsMembers" type="textarea" :rows="2" class="mono" placeholder="成员每行一个: Domain/ItemID" style="margin-bottom: 8px" />
          <div style="display: flex; gap: 8px; align-items: center">
            <span class="muted">原始 MMS PDU (Hex):</span>
            <el-input v-model="opForm.rawPduHex" class="mono" style="flex: 1" />
            <el-button @click="onSendRaw">发送 Raw</el-button>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: File Services -->
    <el-tab-pane :label="`文件服务 (${remoteFiles.length})`" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">目录过滤 (FileSpec):</span>
            <el-input v-model="fileSpec" placeholder="留空查询全部，支持 /COMTRADE/ 或 *.cfg" class="mono" style="width: 280px" />
            <el-button type="primary" :icon="Search" :loading="fileBusy" @click="onBrowseFiles">查询目录 (FileDirectory)</el-button>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 8px; border-top: 1px dashed var(--border)">
            <el-button :icon="FolderOpened" @click="onPickUploadFile">选择本地文件</el-button>
            <el-input v-model="uploadLocalPath" placeholder="本地文件路径" class="mono" style="flex: 1; min-width: 200px" readonly />
            <span class="muted">远端路径:</span>
            <el-input v-model="uploadRemoteName" placeholder="/COMTRADE/upload.cfg" class="mono" style="width: 210px" />
            <el-button type="warning" :icon="Upload" :loading="fileBusy" @click="onUploadFile">上传 (ObtainFile)</el-button>
          </div>
          <div class="muted" style="font-size: 11px; margin-top: 6px">
            说明：MMS 无 fileWrite 服务，上传通过 ObtainFile [46] 触发服务端反向向当前客户端发起 FileOpen → FileRead → FileClose 拉取完成。
          </div>
        </div>

        <el-alert v-if="lastFileResult" type="success" :closable="true" @close="lastFileResult = null">
          <template #title>
            <span class="mono">
              {{ lastFileResult.kind }} 成功: {{ lastFileResult.remoteName }} — {{ formatFileSize(lastFileResult.bytes) }}
              <template v-if="lastFileResult.chunks"> ({{ lastFileResult.chunks }} 分片)</template>
              · 耗时 {{ (lastFileResult.latencyMs ?? 0).toFixed(1) }} ms
            </span>
          </template>
        </el-alert>
        <el-progress
          v-if="fileBusy && fileProgress && fileProgress.total > 0"
          :percentage="Math.min(100, Math.round((fileProgress.bytes / fileProgress.total) * 100))"
          :stroke-width="10"
        />

        <div class="table-scroll">
          <el-table :data="remoteFiles" height="100%" border stripe size="small" empty-text="连接后点击“查询目录 (FileDirectory)”">
            <el-table-column prop="fileName" label="远端 MMS 文件路径" min-width="260" class-name="mono" />
            <el-table-column label="大小" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.sizeOfFile) }}</template>
            </el-table-column>
            <el-table-column prop="lastModified" label="最后修改 (GeneralizedTime)" width="190" class-name="mono" />
            <el-table-column label="操作" width="190" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" :disabled="fileBusy" @click="onDownloadFile(row)">下载</el-button>
                <el-button link type="warning" :disabled="fileBusy" @click="onRenameRemoteFile(row)">重命名</el-button>
                <el-button link type="danger" :disabled="fileBusy" @click="onDeleteRemoteFile(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Periodic Polling -->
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
        <el-table :data="polls" height="100%" border stripe size="small" empty-text="暂无轮询任务，可点击“新增任务”周期读取变量或数据集">
          <el-table-column label="启用" width="56" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column label="任务名" width="110">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column label="类型" width="90">
            <template #default="{ row }">
              <el-select v-model="row.isListName" style="width: 100%">
                <el-option :value="false" label="变量" />
                <el-option :value="true" label="数据集" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="Domain" width="115">
            <template #default="{ row }"><el-input v-model="row.domainId" placeholder="空=VMD" class="mono" /></template>
          </el-table-column>
          <el-table-column label="ItemID / 数据集名" min-width="190">
            <template #default="{ row }"><el-input v-model="row.itemId" class="mono" /></template>
          </el-table-column>
          <el-table-column label="周期(ms)" width="90">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :max="60000" :step="200" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="成功/错误" width="82" align="center" class-name="mono">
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

    <!-- Tab 5: Unsolicited Reports -->
    <el-tab-pane :label="`主动报告接收 (${reports.length})`" name="reports">
      <div class="toolbar">
        <span class="muted">实时接收服务端推送的 MMS Unconfirmed InformationReport</span>
        <el-button :icon="Delete" @click="onClearReports">清空报告</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="reports" height="100%" border stripe empty-text="暂未收到服务端主动报告">
          <el-table-column prop="time" label="时间" width="96" class-name="mono" />
          <el-table-column prop="target" label="数据集/目标" width="210" class-name="mono" />
          <el-table-column label="报告值列表" min-width="320" class-name="mono">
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
