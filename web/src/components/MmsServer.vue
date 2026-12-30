<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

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
    ElMessage.error(tr(`加载 MMS 服务端状态失败: ${formatError(e)}`, `Failed to load MMS server state: ${formatError(e)}`))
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
    ElMessage.success(tr('已保存 Identify 信息', 'Identify info saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onAddDomain() {
  try {
    const { value } = await ElMessageBox.prompt(
      tr('请输入 Domain (逻辑设备 LD) 名称', 'Enter Domain (LD) name'),
      tr('新增 Domain', 'Add Domain'),
      {
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValue: 'IED1_PROT',
        inputValidator: (v) => (String(v || '').trim() ? true : tr('不能为空', 'Cannot be empty')),
      },
    )
    applyModel(await invoke('add_domain', { name: value.trim() }))
    ElMessage.success(tr(`已新增 Domain: ${value.trim()}`, `Added Domain: ${value.trim()}`))
  } catch {}
}

async function onDeleteDomain() {
  if (domainFilter.value === '__ALL__' || domainFilter.value === '__VMD__') return
  try {
    await ElMessageBox.confirm(
      tr(`删除 Domain "${domainFilter.value}" 及其下所有变量和数据集？`, `Delete Domain "${domainFilter.value}" and all its variables and datasets?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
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
    ElMessage.success(tr('变量已保存', 'Variable saved'))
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
    ElMessage.success(tr('数据集已保存', 'DataSet saved'))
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
    ElMessage.success(tr(`已向 ${res?.sent ?? 0} 个已关联客户端推送 InformationReport`, `Pushed InformationReport to ${res?.sent ?? 0} associated client(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onLoadDemo() {
  try {
    applyModel(await invoke('load_demo'))
    ElMessage.success(tr('已重新加载 IEC 61850 MMS 示例模型', 'Reloaded IEC 61850 MMS demo model'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onApplyConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success(tr('MMS 服务端参数已应用并保存', 'MMS server parameters applied and saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已保存配置文件: ${configPath.value}`, `Saved config file: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success(tr('已重新加载配置文件', 'Config file reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile(tr('选择 MMS 服务端配置文件', 'Select MMS Server Config File'), '*.json')
    if (!chosen) return
    applySnapshot(await invoke('load_config_file', { path: chosen }))
    ElMessage.success(tr(`已切换配置: ${chosen}`, `Switched config: ${chosen}`))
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
    ElMessage.success(tr(`已另存配置: ${configPath.value}`, `Config saved as: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success(tr('已恢复默认配置文件', 'Restored default config file'))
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
    ElMessage.success(tr('MMS 仿真规则已应用', 'MMS simulation rules applied'))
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
    ElMessage.success(tr('周期报告推送规则已应用', 'Periodic report rules applied'))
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
    ElMessage.warning(tr('请输入文件存储目录', 'Enter a file store directory'))
    return
  }
  try {
    applyFileList(await invoke('set_file_store_dir', { dir }))
    ElMessage.success(tr('已切换 MMS 文件存储目录并保存', 'Switched MMS file store directory and saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportServerFile() {
  try {
    const localPath = await pickOpenFile(tr('选择要导入到 MMS 服务端的本地文件', 'Select Local File to Import into MMS Server'), '*.*')
    if (!localPath) return
    const base = localPath.split(/[\\/]/).pop() || 'file.bin'
    const { value: remoteName } = await ElMessageBox.prompt(
      tr('请输入在 MMS 文件服务中的路径', 'Enter target path in MMS file service'),
      tr('导入文件', 'Import File'),
      {
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValue: `/${base}`,
        inputValidator: (v) => (String(v || '').trim() ? true : tr('不能为空', 'Cannot be empty')),
      },
    )
    applyFileList(await invoke('import_file', { localPath, remoteName: remoteName.trim() }))
    ElMessage.success(tr(`已导入: ${remoteName.trim()}`, `Imported: ${remoteName.trim()}`))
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
    ElMessage.success(tr(`已导出到: ${localPath}`, `Exported to: ${localPath}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onRenameServerFile(row) {
  try {
    const { value: newName } = await ElMessageBox.prompt(
      tr('请输入新文件名 (MMS 路径)', 'Enter new file name (MMS path)'),
      tr('重命名文件', 'Rename File'),
      {
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValue: row.fileName,
        inputValidator: (v) => (String(v || '').trim() ? true : tr('不能为空', 'Cannot be empty')),
      },
    )
    applyFileList(await invoke('rename_file', { oldName: row.fileName, newName: newName.trim() }))
    ElMessage.success(tr('重命名成功', 'Renamed successfully'))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteServerFile(row) {
  try {
    await ElMessageBox.confirm(
      tr(`确认删除文件 "${row.fileName}"？`, `Delete file "${row.fileName}"?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
    applyFileList(await invoke('delete_file', { name: row.fileName }))
    ElMessage.success(tr('已删除', 'Deleted'))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onSeedDemoFiles() {
  try {
    applyFileList(await invoke('init_demo_files'))
    ElMessage.success(tr('已生成示例文件 (README.txt / COMTRADE/sample.*)', 'Generated demo files (README.txt / COMTRADE/sample.*)'))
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
    <el-tab-pane :label="tr('VMD 数据模型 (Domain / 变量 / DataSet)', 'VMD Data Model (Domain / Vars / DataSet)')" name="model">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
          <div class="toolbar" style="margin-bottom: 0">
            <div class="toolbar-group">
              <span class="muted">Identify:</span>
              <span class="muted">{{ tr('厂商', 'Vendor') }}</span><el-input v-model="model.identify.vendorName" style="width: 120px" />
              <span class="muted">{{ tr('型号', 'Model') }}</span><el-input v-model="model.identify.modelName" style="width: 140px" />
              <span class="muted">{{ tr('版本', 'Rev') }}</span><el-input v-model="model.identify.revision" style="width: 90px" />
              <el-button @click="onSaveIdentify">{{ tr('保存标识', 'Save Identify') }}</el-button>
            </div>
            <div class="toolbar-group">
              <el-button :icon="Refresh" @click="refreshModel">{{ tr('刷新', 'Refresh') }}</el-button>
              <el-button @click="onLoadDemo">{{ tr('加载示例', 'Load Demo') }}</el-button>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">{{ tr('Domain 筛选:', 'Domain:') }}</span>
            <el-select v-model="domainFilter" style="width: 170px">
              <el-option value="__ALL__" :label="tr('全部变量', 'All Variables')" />
              <el-option value="__VMD__" :label="tr('VMD 级变量', 'VMD-level')" />
              <el-option v-for="d in model.domains" :key="d" :value="d" :label="d" />
            </el-select>
            <el-button :icon="Plus" @click="onAddDomain">{{ tr('新增Domain', 'Add Domain') }}</el-button>
            <el-button :icon="Delete" :disabled="domainFilter === '__ALL__' || domainFilter === '__VMD__'" @click="onDeleteDomain">{{ tr('删除Domain', 'Delete Domain') }}</el-button>
          </div>
          <div class="toolbar-group">
            <el-button type="primary" :icon="Plus" @click="openNewVar">{{ tr('新增变量', 'Add Variable') }}</el-button>
            <el-button :icon="Plus" @click="openNewDS">{{ tr('新增 DataSet', 'Add DataSet') }}</el-button>
          </div>
        </div>

        <el-table :data="filteredVars" border stripe size="small" max-height="270" :empty-text="tr('暂无变量', 'No variables')">
          <el-table-column label="Domain" width="115" class-name="mono">
            <template #default="{ row }">{{ row.domain || '(VMD)' }}</template>
          </el-table-column>
          <el-table-column prop="name" :label="tr('变量名 (ItemID)', 'ItemID')" min-width="220" class-name="mono" />
          <el-table-column :label="tr('类型', 'Type')" width="110" align="center" class-name="mono">
            <template #default="{ row }"><el-tag size="small" type="info">{{ row.value?.type }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('当前值', 'Value')" min-width="160" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word">{{ formatDataValue(row.value) }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('权限', 'Access')" width="78" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.writable ? 'success' : 'info'">{{ row.writable ? tr('读写', 'R/W') : tr('只读', 'RO') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="description" :label="tr('说明', 'Description')" min-width="150" show-overflow-tooltip />
          <el-table-column :label="tr('操作', 'Action')" width="120" align="center">
            <template #default="{ row }">
              <el-button link type="primary" @click="openEditVar(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" @click="onDeleteVar(row)">{{ tr('删除', 'Delete') }}</el-button>
            </template>
          </el-table-column>
        </el-table>

        <div class="section-title" style="margin-bottom: 0">
          <span>{{ tr(`数据集 / NamedVariableList (${model.datasets.length})`, `DataSets / NamedVariableList (${model.datasets.length})`) }}</span>
        </div>
        <el-table :data="model.datasets" border stripe size="small" max-height="190" :empty-text="tr('暂无数据集', 'No datasets')">
          <el-table-column label="Domain" width="115" class-name="mono">
            <template #default="{ row }">{{ row.domain || '(VMD)' }}</template>
          </el-table-column>
          <el-table-column prop="name" :label="tr('名称', 'Name')" width="170" class-name="mono" />
          <el-table-column :label="tr('成员列表', 'Members')" min-width="260" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; line-height: 1.4">
                {{ (row.members || []).map((m) => (m.domainId ? `${m.domainId}/${m.itemId}` : m.itemId)).join(', ') }}
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Action')" width="170" align="center">
            <template #default="{ row }">
              <el-button type="primary" link :icon="Promotion" @click="onPushReport(row)">{{ tr('推送报告', 'Push Report') }}</el-button>
              <el-button type="danger" link @click="onDeleteDS(row)">{{ tr('删除', 'Delete') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃 TCP 连接', 'Active TCP') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('已关联会话', 'Associated') }}</div><div class="stat-val ok">{{ stats.associatedConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('MMS 请求', 'MMS Requests') }}</div><div class="stat-val">{{ stats.totalRequests }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('MMS 应答', 'MMS Responses') }}</div><div class="stat-val ok">{{ stats.totalResponses }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('报告推送', 'Reports Sent') }}</div><div class="stat-val">{{ stats.totalReports }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('错误', 'Errors') }}</div><div class="stat-val warn">{{ stats.totalErrors }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('拒绝连接', 'Rejected') }}</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>
      <div class="section-title">
        <span>{{ tr(`已连接客户端 (${conns.length})`, `Connected Clients (${conns.length})`) }}</span>
        <span v-if="listenAddr" class="muted mono">{{ tr('当前监听:', 'Listening:') }} {{ listenAddr }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe :empty-text="tr('暂无客户端连接', 'No connected clients')">
          <el-table-column prop="id" label="ID" width="58" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('客户端地址', 'Client Address')" min-width="160" class-name="mono" />
          <el-table-column :label="tr('状态', 'State')" width="110" align="center" class-name="mono">
            <template #default="{ row }">{{ mapStatus(row.state) }}</template>
          </el-table-column>
          <el-table-column prop="tpduSize" label="TPDU" width="76" align="right" class-name="mono" />
          <el-table-column prop="connectedAt" :label="tr('连接时间', 'Connected')" width="98" class-name="mono" />
          <el-table-column prop="lastActive" :label="tr('最后活动', 'Last Active')" width="98" class-name="mono" />
          <el-table-column prop="requests" :label="tr('请求', 'Reqs')" width="72" align="right" class-name="mono" />
          <el-table-column prop="reports" :label="tr('报告', 'Reports')" width="78" align="right" class-name="mono" />
          <el-table-column prop="errors" :label="tr('错误', 'Errors')" width="72" align="right" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="95" align="center">
            <template #default="{ row }"><el-button type="danger" link @click="onDisconnectConn(row.id)">{{ tr('断开', 'Disconnect') }}</el-button></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Config -->
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (mms-server.json)，启动不存在自动生成', 'Defaults to protocolSim next to the binary (mms-server.json); auto-created on startup') }}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">{{ tr('打开其他配置', 'Open Other') }}</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="onResetConfigPath">{{ tr('恢复默认', 'Restore Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('监听与 OSI/ACSE 参数', 'Listen & OSI/ACSE Parameters') }}</div>
          <el-form label-width="175px" style="max-width: 860px">
            <el-row :gutter="16">
              <el-col :span="12">
                <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('TPDU 大小 (字节)', 'TPDU Size (bytes)')">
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
                <el-form-item :label="tr('Max PDU 大小', 'Max PDU Size')"><el-input-number v-model="config.maxPduSize" :min="512" :max="65535" :step="1000" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('最大并发连接', 'Max Connections')"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('GetNameList 分页', 'GetNameList Page')"><el-input-number v-model="config.getNameListPage" :min="1" :max="500" /></el-form-item>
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
                <el-form-item :label="tr('应答延时 (ms)', 'Response Delay (ms)')"><el-input-number v-model="config.responseDelayMs" :min="0" :max="30000" :step="50" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('文件读取分片 (B)', 'File Chunk Size (B)')"><el-input-number v-model="config.fileChunkSize" :min="256" :max="32768" :step="512" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('允许文件写删改', 'Allow File Writes')"><el-switch v-model="config.allowFileWrite" :active-text="tr('允许 ObtainFile/重命名/删除', 'Allow ObtainFile/Rename/Delete')" /></el-form-item>
              </el-col>
            </el-row>
            <el-form-item :label="tr('ACSE 密码认证', 'ACSE Auth')">
              <div style="display: flex; gap: 10px; align-items: center">
                <el-switch v-model="config.authEnabled" :active-text="tr('启用', 'Enabled')" />
                <el-input v-if="config.authEnabled" v-model="config.authPassword" :placeholder="tr('认证密码', 'Password')" style="width: 220px" />
              </div>
            </el-form-item>
            <el-form-item :label="tr('IP 访问控制白名单', 'IP Whitelist')">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" :active-text="tr('启用白名单', 'Enable whitelist')" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">{{ tr('应用配置并保存', 'Apply & Save Config') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: File Services Store -->
    <el-tab-pane :label="tr(`文件服务 (${serverFiles.length})`, `File Services (${serverFiles.length})`)" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">{{ tr('存储目录:', 'Store Dir:') }}</span>
            <el-input v-model="fileStoreDirInput" class="mono" style="flex: 1; min-width: 260px" />
            <el-button @click="onApplyFileDir">{{ tr('切换目录并保存', 'Apply Dir & Save') }}</el-button>
            <el-button :icon="Refresh" @click="onRefreshFiles">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
            <div class="toolbar-group">
              <el-button type="primary" :icon="Upload" @click="onImportServerFile">{{ tr('导入本地文件', 'Import Local File') }}</el-button>
              <el-button @click="onSeedDemoFiles">{{ tr('生成示例文件', 'Seed Demo Files') }}</el-button>
            </div>
            <span class="muted" style="font-size: 12px">
              {{ tr(`已支持 FileDirectory / FileOpen / FileRead / FileClose / FileRename / FileDelete / ObtainFile（写入权限: ${config.allowFileWrite ? '允许' : '只读'}）`, `Supports FileDirectory / FileOpen / FileRead / FileClose / FileRename / FileDelete / ObtainFile (write: ${config.allowFileWrite ? 'allowed' : 'read-only'})`) }}
            </span>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="serverFiles" height="100%" border stripe size="small" :empty-text="tr('文件目录为空，可点击“导入本地文件”或“生成示例文件”', 'Directory is empty. Click Import Local File or Seed Demo Files.')">
            <el-table-column prop="fileName" :label="tr('MMS 文件路径', 'MMS File Path')" min-width="260" class-name="mono" />
            <el-table-column :label="tr('大小', 'Size')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.sizeOfFile) }}</template>
            </el-table-column>
            <el-table-column prop="lastModified" :label="tr('最后修改 (GeneralizedTime)', 'Last Modified (GeneralizedTime)')" width="210" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="210" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" @click="onExportServerFile(row)">{{ tr('导出', 'Export') }}</el-button>
                <el-button link type="warning" @click="onRenameServerFile(row)">{{ tr('重命名', 'Rename') }}</el-button>
                <el-button link type="danger" @click="onDeleteServerFile(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 5: Simulation & Periodic Reports -->
    <el-tab-pane :label="tr('自动仿真与周期报告推送', 'Simulation & Periodic Reports')" name="sim">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('变量自动仿真', 'Variable Auto Simulation') }}</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addSimRule">{{ tr('新增规则', 'Add Rule') }}</el-button>
              <el-button type="primary" @click="saveSimRules">{{ tr('应用仿真规则', 'Apply Sim Rules') }}</el-button>
            </div>
          </div>
          <el-table :data="config.simRules" border size="small" :empty-text="tr('暂无仿真规则', 'No simulation rules')">
            <el-table-column :label="tr('启用', 'On')" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="Domain" width="120"><template #default="{ row }"><el-input v-model="row.domain" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('变量名', 'Variable')" min-width="190"><template #default="{ row }"><el-input v-model="row.name" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('模式', 'Mode')" width="108">
              <template #default="{ row }">
                <el-select v-model="row.mode" style="width: 100%">
                  <el-option value="sine" :label="tr('正弦波', 'Sine')" />
                  <el-option value="ramp" :label="tr('递增', 'Ramp')" />
                  <el-option value="random" :label="tr('随机', 'Random')" />
                  <el-option value="toggle" :label="tr('翻转', 'Toggle')" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="Min" width="82"><template #default="{ row }"><el-input-number v-model="row.min" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column label="Max" width="82"><template #default="{ row }"><el-input-number v-model="row.max" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column label="Step" width="76"><template #default="{ row }"><el-input-number v-model="row.step" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="104"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :step="100" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('周期推送 InformationReport (Unconfirmed)', 'Periodic InformationReport Push (Unconfirmed)') }}</span>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addReportRule">{{ tr('新增规则', 'Add Rule') }}</el-button>
              <el-button type="primary" @click="saveReportRules">{{ tr('应用报告规则', 'Apply Report Rules') }}</el-button>
            </div>
          </div>
          <el-table :data="config.reportRules" border size="small" :empty-text="tr('暂无周期报告规则', 'No periodic report rules')">
            <el-table-column :label="tr('启用', 'On')" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="Domain" width="140"><template #default="{ row }"><el-input v-model="row.domain" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('数据集 (DataSet)', 'DataSet')" min-width="200"><template #default="{ row }"><el-input v-model="row.dataset" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="110"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" controls-position="right" style="width: 100%" /></template></el-table-column>
            <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.reportRules.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <!-- Variable Modal -->
  <el-dialog v-model="varDlg" :title="tr('编辑 MMS 变量', 'Edit MMS Variable')" width="480px">
    <el-form label-width="110px">
      <el-form-item label="Domain"><el-input v-model="varForm.domain" :placeholder="tr('留空表示 VMD 级变量', 'Leave empty for VMD-level variable')" class="mono" /></el-form-item>
      <el-form-item :label="tr('变量名', 'Variable')"><el-input v-model="varForm.name" :placeholder="tr('例如 MMXU1$MX$TotW$mag$f', 'e.g. MMXU1$MX$TotW$mag$f')" class="mono" /></el-form-item>
      <el-form-item :label="tr('数据类型', 'Data Type')">
        <el-select v-model="varForm.type" style="width: 100%">
          <el-option v-for="t in DATA_TYPES" :key="t" :value="t" :label="t" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('值', 'Value')"><el-input v-model="varForm.rawValue" class="mono" /></el-form-item>
      <el-form-item :label="tr('允许写入', 'Writable')"><el-switch v-model="varForm.writable" /></el-form-item>
      <el-form-item :label="tr('说明', 'Description')"><el-input v-model="varForm.description" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="varDlg = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="submitVar">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <!-- DataSet Modal -->
  <el-dialog v-model="dsDlg" :title="tr('编辑 MMS 数据集 (NamedVariableList)', 'Edit MMS DataSet (NamedVariableList)')" width="520px">
    <el-form label-width="135px">
      <el-form-item label="Domain"><el-input v-model="dsForm.domain" class="mono" /></el-form-item>
      <el-form-item :label="tr('数据集名', 'DataSet Name')"><el-input v-model="dsForm.name" class="mono" /></el-form-item>
      <el-form-item :label="tr('可删除', 'Deletable')"><el-switch v-model="dsForm.deletable" /></el-form-item>
      <el-form-item :label="tr('成员(每行一个)', 'Members (1/line)')">
        <el-input v-model="dsForm.membersText" type="textarea" :rows="6" :placeholder="tr('格式: Domain/ItemID 或 ItemID', 'Format: Domain/ItemID or ItemID')" class="mono" />
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="dsDlg = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="submitDS">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
