<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

const props = defineProps({
  running: Boolean,
})

const tab = ref('model')
const domainFilter = ref('__ALL__')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')

const DATA_TYPES = [
  'boolean', 'bit-string', 'integer', 'unsigned', 'float32', 'float64',
  'visible-string', 'mms-string', 'octet-string', 'utc-time', 'binary-time', 'bcd', 'obj-id',
]

const config = reactive({
  host: '0.0.0.0',
  port: 102,
  maxConnections: 16,
  maxPduSize: 65000,
  maxOutstanding: 10,
  tpduSize: 1024,
  localTsap: '00 01',
  localSsel: '00 01',
  localPsel: '00 00 00 01',
  authEnabled: false,
  authPassword: '',
  ipWhitelistEnabled: false,
  ipWhitelist: ['127.0.0.1', '::1'],
  responseDelayMs: 0,
  keepAliveSec: 30,
  getNameListPage: 50,
  fileStoreDir: '',
  fileChunkSize: 4096,
  allowFileWrite: true,
  simRules: [],
  reportRules: [],
})
const whitelistText = ref('127.0.0.1\n::1')
const serverFiles = ref([])
const fileStoreDirInput = ref('')

const model = reactive({
  identify: { vendorName: 'ProtoSim', modelName: 'IED-MMS-SIM-01', revision: '1.0.0' },
  domains: [],
  variables: [],
  datasets: [],
})
const conns = ref([])
const stats = reactive({
  activeConns: 0,
  associatedConns: 0,
  totalRequests: 0,
  totalResponses: 0,
  totalReports: 0,
  totalErrors: 0,
  rejectedConns: 0,
})

// Variable editor dialog
const varDlg = ref(false)
const varForm = reactive({
  domain: 'IED1_LD0',
  name: '',
  type: 'float32',
  rawValue: '0',
  writable: true,
  description: '',
})

// Dataset editor dialog
const dsDlg = ref(false)
const dsForm = reactive({
  domain: 'IED1_LD0',
  name: '',
  deletable: true,
  membersText: '',
})

const filteredVars = computed(() => {
  if (domainFilter.value === '__ALL__') return model.variables
  if (domainFilter.value === '__VMD__') return model.variables.filter((v) => !v.domain)
  return model.variables.filter((v) => v.domain === domainFilter.value)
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
    case 'boolean':
      return { type, boolVal: ['1', 'true', 'yes', 'on'].includes(s.toLowerCase()) }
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
    default:
      return { type, strVal: String(raw ?? '') }
  }
}

function buildConfigPayload() {
  return {
    ...config,
    ipWhitelist: whitelistText.value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean),
    simRules: config.simRules.map((r) => ({ ...r })),
    reportRules: config.reportRules.map((r) => ({ ...r })),
  }
}
defineExpose({ buildConfigPayload })

function applyModel(m) {
  if (!m) return
  if (m.identify) Object.assign(model.identify, m.identify)
  model.domains = Array.isArray(m.domains) ? m.domains : []
  model.variables = Array.isArray(m.variables) ? m.variables : []
  model.datasets = Array.isArray(m.datasets) ? m.datasets : []
}

function applySnapshot(snap) {
  if (!snap) return
  if (snap.config) {
    Object.assign(config, snap.config)
    whitelistText.value = (snap.config.ipWhitelist || []).join('\n')
    config.simRules = Array.isArray(snap.config.simRules) ? snap.config.simRules : []
    config.reportRules = Array.isArray(snap.config.reportRules) ? snap.config.reportRules : []
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  listenAddr.value = snap.listenAddr || ''
  conns.value = Array.isArray(snap.conns) ? snap.conns : []
  if (snap.stats) Object.assign(stats, snap.stats)
  serverFiles.value = Array.isArray(snap.files) ? snap.files : []
  fileStoreDirInput.value = snap.fileStoreDir || snap.config?.fileStoreDir || ''
  applyModel(snap.model)
}

async function loadSnapshot() {
  try {
    applySnapshot(await invoke('get_snapshot'))
  } catch (e) {
    ElMessage.error(`加载 MMS 服务端状态失败: ${formatError(e)}`)
  }
}

async function refreshModel() {
  try {
    applyModel(await invoke('get_model'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveIdentify() {
  try {
    await invoke('set_identify', { ...model.identify })
    ElMessage.success('已保存 Identify 信息')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onAddDomain() {
  try {
    const { value } = await ElMessageBox.prompt('请输入 Domain (逻辑设备 LD) 名称', '新增 Domain', {
      inputValue: 'IED1_PROT',
      inputValidator: (v) => (String(v || '').trim() ? true : '不能为空'),
    })
    applyModel(await invoke('add_domain', { name: value.trim() }))
    ElMessage.success(`已新增 Domain: ${value.trim()}`)
  } catch {}
}

async function onDeleteDomain() {
  if (domainFilter.value === '__ALL__' || domainFilter.value === '__VMD__') return
  try {
    await ElMessageBox.confirm(`删除 Domain "${domainFilter.value}" 及其下所有变量和数据集？`, '确认', { type: 'warning' })
    applyModel(await invoke('delete_domain', { name: domainFilter.value }))
    domainFilter.value = '__ALL__'
  } catch {}
}

function openNewVar() {
  varForm.domain = domainFilter.value === '__ALL__' || domainFilter.value === '__VMD__' ? '' : domainFilter.value
  varForm.name = ''
  varForm.type = 'float32'
  varForm.rawValue = '0'
  varForm.writable = true
  varForm.description = ''
  varDlg.value = true
}

function openEditVar(row) {
  varForm.domain = row.domain || ''
  varForm.name = row.name
  varForm.type = row.value?.type || 'visible-string'
  if (varForm.type === 'boolean') varForm.rawValue = String(Boolean(row.value?.boolVal))
  else if (varForm.type === 'integer' || varForm.type === 'bcd') varForm.rawValue = String(row.value?.intVal ?? 0)
  else if (varForm.type === 'unsigned') varForm.rawValue = String(row.value?.uintVal ?? 0)
  else if (varForm.type === 'float32' || varForm.type === 'float64') varForm.rawValue = String(row.value?.floatVal ?? 0)
  else varForm.rawValue = String(row.value?.strVal ?? '')
  varForm.writable = Boolean(row.writable)
  varForm.description = row.description || ''
  varDlg.value = true
}

async function submitVar() {
  try {
    const val = buildDataValue(varForm.type, varForm.rawValue)
    applyModel(await invoke('upsert_variable', {
      domain: varForm.domain.trim(),
      name: varForm.name.trim(),
      value: val,
      writable: varForm.writable,
      description: varForm.description,
    }))
    varDlg.value = false
    ElMessage.success('变量已保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeleteVar(row) {
  try {
    applyModel(await invoke('delete_variable', { domain: row.domain || '', name: row.name }))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function openNewDS() {
  dsForm.domain = model.domains[0] || ''
  dsForm.name = 'LLN0$dsCustom'
  dsForm.deletable = true
  dsForm.membersText = model.variables.slice(0, 3).map((v) => (v.domain ? `${v.domain}/${v.name}` : v.name)).join('\n')
  dsDlg.value = true
}

async function submitDS() {
  try {
    const members = dsForm.membersText.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean).map((line) => {
      const idx = line.indexOf('/')
      if (idx > 0) return { scope: 'domain', domainId: line.slice(0, idx), itemId: line.slice(idx + 1) }
      return { scope: 'vmd', itemId: line }
    })
    applyModel(await invoke('save_dataset', {
      domain: dsForm.domain.trim(),
      name: dsForm.name.trim(),
      deletable: dsForm.deletable,
      members,
    }))
    dsDlg.value = false
    ElMessage.success('数据集已保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeleteDS(row) {
  try {
    applyModel(await invoke('delete_dataset', { domain: row.domain || '', name: row.name }))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPushReport(row) {
  try {
    const res = await invoke('push_report', { domain: row.domain || '', dataset: row.name })
    ElMessage.success(`已向 ${res?.sent ?? 0} 个已关联客户端推送 InformationReport`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onLoadDemo() {
  try {
    applyModel(await invoke('load_demo'))
    ElMessage.success('已重新加载 IEC 61850 MMS 示例模型')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onApplyConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success('MMS 服务端参数已应用并保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`已保存配置文件: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success('已重新加载配置文件')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile('选择 MMS 服务端配置文件', '*.json')
    if (!chosen) return
    applySnapshot(await invoke('load_config_file', { path: chosen }))
    ElMessage.success(`已切换配置: ${chosen}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveAsConfigFile() {
  try {
    const chosen = await pickSaveFile('mms-server.json', '*.json')
    if (!chosen) return
    const res = await invoke('save_config_file', { path: chosen, config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`已另存配置: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success('已恢复默认配置文件')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addSimRule() {
  const sample = model.variables.find((v) => v.value?.type === 'float32') || model.variables[0]
  config.simRules.push({
    id: `sim-${Date.now()}`,
    enabled: true,
    domain: sample?.domain || '',
    name: sample?.name || '',
    mode: 'sine',
    min: 100,
    max: 150,
    step: 1,
    intervalMs: 1000,
  })
}

async function saveSimRules() {
  try {
    await invoke('set_sim_rules', config.simRules)
    ElMessage.success('MMS 仿真规则已应用')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addReportRule() {
  const ds = model.datasets[0]
  config.reportRules.push({
    id: `rpt-${Date.now()}`,
    enabled: true,
    domain: ds?.domain || '',
    dataset: ds?.name || '',
    intervalMs: 3000,
  })
}

async function saveReportRules() {
  try {
    await invoke('set_report_rules', config.reportRules)
    ElMessage.success('周期报告推送规则已应用')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDisconnectConn(id) {
  await invoke('disconnect_conn', { id })
}

function formatFileSize(bytes) {
  const n = Number(bytes || 0)
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

function applyFileList(res) {
  if (!res) return
  serverFiles.value = Array.isArray(res.files) ? res.files : []
  if (res.dir !== undefined) {
    fileStoreDirInput.value = res.dir
    config.fileStoreDir = res.dir
  }
}

async function onRefreshFiles() {
  try {
    applyFileList(await invoke('list_files'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onApplyFileDir() {
  const dir = fileStoreDirInput.value.trim()
  if (!dir) {
    ElMessage.warning('请输入文件存储目录')
    return
  }
  try {
    applyFileList(await invoke('set_file_store_dir', { dir }))
    ElMessage.success('已切换 MMS 文件存储目录并保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportServerFile() {
  try {
    const localPath = await pickOpenFile('选择要导入到 MMS 服务端的本地文件', '*.*')
    if (!localPath) return
    const base = localPath.split(/[\\/]/).pop() || 'file.bin'
    const { value: remoteName } = await ElMessageBox.prompt('请输入在 MMS 文件服务中的路径', '导入文件', {
      inputValue: `/${base}`,
      inputValidator: (v) => (String(v || '').trim() ? true : '不能为空'),
    })
    applyFileList(await invoke('import_file', { localPath, remoteName: remoteName.trim() }))
    ElMessage.success(`已导入: ${remoteName.trim()}`)
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onExportServerFile(row) {
  try {
    const base = String(row.fileName || '').split('/').pop() || 'download.bin'
    const localPath = await pickSaveFile(base, '*.*')
    if (!localPath) return
    await invoke('export_file', { remoteName: row.fileName, localPath })
    ElMessage.success(`已导出到: ${localPath}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onRenameServerFile(row) {
  try {
    const { value: newName } = await ElMessageBox.prompt('请输入新文件名 (MMS 路径)', '重命名文件', {
      inputValue: row.fileName,
      inputValidator: (v) => (String(v || '').trim() ? true : '不能为空'),
    })
    applyFileList(await invoke('rename_file', { oldName: row.fileName, newName: newName.trim() }))
    ElMessage.success('重命名成功')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteServerFile(row) {
  try {
    await ElMessageBox.confirm(`确认删除文件 "${row.fileName}"？`, '确认', { type: 'warning' })
    applyFileList(await invoke('delete_file', { name: row.fileName }))
    ElMessage.success('已删除')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onSeedDemoFiles() {
  try {
    applyFileList(await invoke('init_demo_files'))
    ElMessage.success('已生成示例文件 (README.txt / COMTRADE/sample.*)')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('mms:data', () => { if (tab.value === 'model') refreshModel() }))
  unsubs.push(onEvent('mms:files', (payload) => applyFileList(payload)))
  unsubs.push(onEvent('mms:conns', (payload) => {
    if (!payload) return
    conns.value = payload.conns || []
    if (payload.stats) Object.assign(stats, payload.stats)
  }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: VMD Data Model -->
    <el-tab-pane label="VMD 数据模型 (Domain / 变量 / DataSet)" name="model">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
          <div class="toolbar" style="margin-bottom: 0">
            <div class="toolbar-group">
              <span class="muted">Identify:</span>
              <span class="muted">厂商</span><el-input v-model="model.identify.vendorName" style="width: 120px" />
              <span class="muted">型号</span><el-input v-model="model.identify.modelName" style="width: 140px" />
              <span class="muted">版本</span><el-input v-model="model.identify.revision" style="width: 90px" />
              <el-button @click="onSaveIdentify">保存标识</el-button>
            </div>
            <div class="toolbar-group">
              <el-button :icon="Refresh" @click="refreshModel">刷新</el-button>
              <el-button @click="onLoadDemo">加载示例</el-button>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">Domain 筛选:</span>
            <el-select v-model="domainFilter" style="width: 170px">
              <el-option value="__ALL__" label="全部变量" />
              <el-option value="__VMD__" label="VMD 级变量" />
              <el-option v-for="d in model.domains" :key="d" :value="d" :label="d" />
            </el-select>
            <el-button :icon="Plus" @click="onAddDomain">新增Domain</el-button>
            <el-button :icon="Delete" :disabled="domainFilter === '__ALL__' || domainFilter === '__VMD__'" @click="onDeleteDomain">删除Domain</el-button>
          </div>
          <div class="toolbar-group">
            <el-button type="primary" :icon="Plus" @click="openNewVar">新增变量</el-button>
            <el-button :icon="Plus" @click="openNewDS">新增 DataSet</el-button>
          </div>
        </div>

        <el-table :data="filteredVars" border stripe size="small" max-height="270" empty-text="暂无变量">
          <el-table-column label="Domain" width="115" class-name="mono">
            <template #default="{ row }">{{ row.domain || '(VMD)' }}</template>
          </el-table-column>
          <el-table-column prop="name" label="变量名 (ItemID)" min-width="220" class-name="mono" />
          <el-table-column label="类型" width="110" align="center" class-name="mono">
            <template #default="{ row }"><el-tag size="small" type="info">{{ row.value?.type }}</el-tag></template>
          </el-table-column>
          <el-table-column label="当前值" min-width="160" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word">{{ formatDataValue(row.value) }}</div>
            </template>
          </el-table-column>
          <el-table-column label="权限" width="68" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.writable ? 'success' : 'info'">{{ row.writable ? '读写' : '只读' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="description" label="说明" min-width="150" show-overflow-tooltip />
          <el-table-column label="操作" width="108" align="center">
            <template #default="{ row }">
              <el-button link type="primary" @click="openEditVar(row)">编辑</el-button>
              <el-button link type="danger" @click="onDeleteVar(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>

        <div class="section-title" style="margin-bottom: 0">
          <span>数据集 / NamedVariableList ({{ model.datasets.length }})</span>
        </div>
        <el-table :data="model.datasets" border stripe size="small" max-height="190" empty-text="暂无数据集">
          <el-table-column label="Domain" width="115" class-name="mono">
            <template #default="{ row }">{{ row.domain || '(VMD)' }}</template>
          </el-table-column>
          <el-table-column prop="name" label="名称" width="170" class-name="mono" />
          <el-table-column label="成员列表" min-width="260" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; line-height: 1.4">
                {{ (row.members || []).map((m) => (m.domainId ? `${m.domainId}/${m.itemId}` : m.itemId)).join(', ') }}
              </div>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="150" align="center">
            <template #default="{ row }">
              <el-button type="primary" link :icon="Promotion" @click="onPushReport(row)">推送报告</el-button>
              <el-button type="danger" link @click="onDeleteDS(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane label="连接与统计" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">活跃 TCP 连接</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">已关联会话</div><div class="stat-val ok">{{ stats.associatedConns }}</div></div>
        <div class="stat-card"><div class="stat-label">MMS 请求</div><div class="stat-val">{{ stats.totalRequests }}</div></div>
        <div class="stat-card"><div class="stat-label">MMS 应答</div><div class="stat-val ok">{{ stats.totalResponses }}</div></div>
        <div class="stat-card"><div class="stat-label">报告推送</div><div class="stat-val">{{ stats.totalReports }}</div></div>
        <div class="stat-card"><div class="stat-label">错误</div><div class="stat-val warn">{{ stats.totalErrors }}</div></div>
        <div class="stat-card"><div class="stat-label">拒绝连接</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>
      <div class="section-title">
        <span>已连接客户端 ({{ conns.length }})</span>
        <span v-if="listenAddr" class="muted mono">当前监听: {{ listenAddr }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe empty-text="暂无客户端连接">
          <el-table-column prop="id" label="ID" width="58" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" label="客户端地址" min-width="160" class-name="mono" />
          <el-table-column prop="state" label="状态" width="100" align="center" class-name="mono" />
          <el-table-column prop="tpduSize" label="TPDU" width="76" align="right" class-name="mono" />
          <el-table-column prop="connectedAt" label="连接时间" width="90" class-name="mono" />
          <el-table-column prop="lastActive" label="最后活动" width="90" class-name="mono" />
          <el-table-column prop="requests" label="请求" width="72" align="right" class-name="mono" />
          <el-table-column prop="reports" label="报告" width="72" align="right" class-name="mono" />
          <el-table-column prop="errors" label="错误" width="72" align="right" class-name="mono" />
          <el-table-column label="操作" width="76" align="center">
            <template #default="{ row }"><el-button type="danger" link @click="onDisconnectConn(row.id)">断开</el-button></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Config -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (mms-server.json)，启动不存在自动生成</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">保存</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">重新加载</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">打开其他配置</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">另存为</el-button>
            <el-button @click="onResetConfigPath">恢复默认</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">默认路径：{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">监听与 OSI/ACSE 参数</div>
          <el-form label-width="145px" style="max-width: 820px">
            <el-row :gutter="16">
              <el-col :span="12">
                <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="传输层协议"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="TPDU 大小 (字节)">
                  <el-select v-model="config.tpduSize" style="width: 140px">
                    <el-option :value="128" label="128 (0x07)" />
                    <el-option :value="256" label="256 (0x08)" />
                    <el-option :value="512" label="512 (0x09)" />
                    <el-option :value="1024" label="1024 (0x0A)" />
                    <el-option :value="2048" label="2048 (0x0B)" />
                    <el-option :value="4096" label="4096 (0x0C)" />
                    <el-option :value="8192" label="8192 (0x0D)" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="Max PDU 大小"><el-input-number v-model="config.maxPduSize" :min="512" :max="65535" :step="1000" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="最大并发连接"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="GetNameList 分页"><el-input-number v-model="config.getNameListPage" :min="1" :max="500" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="Local T-SEL (Hex)"><el-input v-model="config.localTsap" class="mono" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="Local S-SEL (Hex)"><el-input v-model="config.localSsel" class="mono" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="Local P-SEL (Hex)"><el-input v-model="config.localPsel" class="mono" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="应答延时 (ms)"><el-input-number v-model="config.responseDelayMs" :min="0" :max="30000" :step="50" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="文件读取分片 (B)"><el-input-number v-model="config.fileChunkSize" :min="256" :max="32768" :step="512" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="允许文件写删改"><el-switch v-model="config.allowFileWrite" active-text="允许 ObtainFile/重命名/删除" /></el-form-item>
              </el-col>
            </el-row>
            <el-form-item label="ACSE 密码认证">
              <div style="display: flex; gap: 10px; align-items: center">
                <el-switch v-model="config.authEnabled" active-text="启用" />
                <el-input v-if="config.authEnabled" v-model="config.authPassword" placeholder="认证密码" style="width: 220px" />
              </div>
            </el-form-item>
            <el-form-item label="IP 访问控制白名单">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" active-text="启用白名单" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">应用配置并保存</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: File Services Store -->
    <el-tab-pane :label="`文件服务 (${serverFiles.length})`" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">存储目录:</span>
            <el-input v-model="fileStoreDirInput" class="mono" style="flex: 1; min-width: 260px" />
            <el-button @click="onApplyFileDir">切换目录并保存</el-button>
            <el-button :icon="Refresh" @click="onRefreshFiles">刷新</el-button>
          </div>
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
            <div class="toolbar-group">
              <el-button type="primary" :icon="Upload" @click="onImportServerFile">导入本地文件</el-button>
              <el-button @click="onSeedDemoFiles">生成示例文件</el-button>
            </div>
            <span class="muted" style="font-size: 12px">
              已支持 FileDirectory / FileOpen / FileRead / FileClose / FileRename / FileDelete / ObtainFile（写入权限: {{ config.allowFileWrite ? '允许' : '只读' }}）
            </span>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="serverFiles" height="100%" border stripe size="small" empty-text="文件目录为空，可点击“导入本地文件”或“生成示例文件”">
            <el-table-column prop="fileName" label="MMS 文件路径" min-width="260" class-name="mono" />
            <el-table-column label="大小" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.sizeOfFile) }}</template>
            </el-table-column>
            <el-table-column prop="lastModified" label="最后修改 (GeneralizedTime)" width="190" class-name="mono" />
            <el-table-column label="操作" width="190" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" @click="onExportServerFile(row)">导出</el-button>
                <el-button link type="warning" @click="onRenameServerFile(row)">重命名</el-button>
                <el-button link type="danger" @click="onDeleteServerFile(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 5: Simulation & Periodic Reports -->
    <el-tab-pane label="自动仿真与周期报告推送" name="sim">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>变量自动仿真</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addSimRule">新增规则</el-button>
              <el-button type="primary" @click="saveSimRules">应用仿真规则</el-button>
            </div>
          </div>
          <el-table :data="config.simRules" border size="small" empty-text="暂无仿真规则">
            <el-table-column label="启用" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="Domain" width="120"><template #default="{ row }"><el-input v-model="row.domain" class="mono" /></template></el-table-column>
            <el-table-column label="变量名" min-width="190"><template #default="{ row }"><el-input v-model="row.name" class="mono" /></template></el-table-column>
            <el-table-column label="模式" width="102">
              <template #default="{ row }">
                <el-select v-model="row.mode" style="width: 100%">
                  <el-option value="sine" label="正弦波" />
                  <el-option value="ramp" label="递增" />
                  <el-option value="random" label="随机" />
                  <el-option value="toggle" label="翻转" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="Min" width="82"><template #default="{ row }"><el-input-number v-model="row.min" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column label="Max" width="82"><template #default="{ row }"><el-input-number v-model="row.max" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column label="Step" width="76"><template #default="{ row }"><el-input-number v-model="row.step" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column label="周期(ms)" width="94"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :step="100" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title">
            <span>周期推送 InformationReport (Unconfirmed)</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addReportRule">新增规则</el-button>
              <el-button type="primary" @click="saveReportRules">应用报告规则</el-button>
            </div>
          </div>
          <el-table :data="config.reportRules" border size="small" empty-text="暂无周期报告规则">
            <el-table-column label="启用" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="Domain" width="140"><template #default="{ row }"><el-input v-model="row.domain" class="mono" /></template></el-table-column>
            <el-table-column label="数据集 (DataSet)" min-width="200"><template #default="{ row }"><el-input v-model="row.dataset" class="mono" /></template></el-table-column>
            <el-table-column label="周期(ms)" width="110"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.reportRules.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <!-- Variable Modal -->
  <el-dialog v-model="varDlg" title="编辑 MMS 变量" width="480px">
    <el-form label-width="92px">
      <el-form-item label="Domain"><el-input v-model="varForm.domain" placeholder="留空表示 VMD 级变量" class="mono" /></el-form-item>
      <el-form-item label="变量名"><el-input v-model="varForm.name" placeholder="例如 MMXU1$MX$TotW$mag$f" class="mono" /></el-form-item>
      <el-form-item label="数据类型">
        <el-select v-model="varForm.type" style="width: 100%">
          <el-option v-for="t in DATA_TYPES" :key="t" :value="t" :label="t" />
        </el-select>
      </el-form-item>
      <el-form-item label="值"><el-input v-model="varForm.rawValue" class="mono" /></el-form-item>
      <el-form-item label="允许写入"><el-switch v-model="varForm.writable" /></el-form-item>
      <el-form-item label="说明"><el-input v-model="varForm.description" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="varDlg = false">取消</el-button>
      <el-button type="primary" @click="submitVar">保存</el-button>
    </template>
  </el-dialog>

  <!-- DataSet Modal -->
  <el-dialog v-model="dsDlg" title="编辑 MMS 数据集 (NamedVariableList)" width="520px">
    <el-form label-width="92px">
      <el-form-item label="Domain"><el-input v-model="dsForm.domain" class="mono" /></el-form-item>
      <el-form-item label="数据集名"><el-input v-model="dsForm.name" class="mono" /></el-form-item>
      <el-form-item label="可删除"><el-switch v-model="dsForm.deletable" /></el-form-item>
      <el-form-item label="成员(每行一个)">
        <el-input v-model="dsForm.membersText" type="textarea" :rows="6" placeholder="格式: Domain/ItemID 或 ItemID" class="mono" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="dsDlg = false">取消</el-button>
      <el-button type="primary" @click="submitDS">保存</el-button>
    </template>
  </el-dialog>
</template>
