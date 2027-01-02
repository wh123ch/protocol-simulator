<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Upload, Delete, Plus, FolderAdd } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('shares')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const files = ref([])
const sessions = ref([])
const importShare = ref('share')
const importSubdir = ref('')
const newDirPath = ref('')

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
  totalCmds: 0,
  errCount: 0,
  authOK: 0,
  authFail: 0,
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
  port: 445,
  transport: 'tcp',
  serverName: 'PROTOSIM-SMB',
  domain: 'WORKGROUP',
  allowGuest: true,
  maxDialect: '3.1.1',
  maxReadWrite: 65536,
  rootDir: '',
  shares: [{ name: 'share', path: '', readOnly: false, comment: 'ProtoSim Demo Share' }],
  users: [{ username: 'admin', password: 'password', domain: 'WORKGROUP', enabled: true }],
  governance: defaultGovernance(),
})

const dialectOptions = computed(() => [
  { value: '2.0.2', label: 'SMB 2.0.2 (0x0202)' },
  { value: '2.1', label: 'SMB 2.1 (0x0210)' },
  { value: '3.0', label: 'SMB 3.0 (0x0300)' },
  { value: '3.0.2', label: 'SMB 3.0.2 (0x0302)' },
  { value: '3.1.1', label: 'SMB 3.1.1 (0x0311)' },
])

const opOptions = computed(() => [
  { value: 'NEGOTIATE', label: tr('NEGOTIATE (方言协商 0x00)', 'NEGOTIATE (0x00)') },
  { value: 'SESSION_SETUP', label: tr('SESSION_SETUP (会话认证 0x01)', 'SESSION_SETUP (0x01)') },
  { value: 'LOGOFF', label: tr('LOGOFF (注销 0x02)', 'LOGOFF (0x02)') },
  { value: 'TREE_CONNECT', label: tr('TREE_CONNECT (连接共享 0x03)', 'TREE_CONNECT (0x03)') },
  { value: 'TREE_DISCONNECT', label: tr('TREE_DISCONNECT (断开共享 0x04)', 'TREE_DISCONNECT (0x04)') },
  { value: 'CREATE', label: tr('CREATE (打开/创建 0x05)', 'CREATE (0x05)') },
  { value: 'CLOSE', label: tr('CLOSE (关闭句柄 0x06)', 'CLOSE (0x06)') },
  { value: 'FLUSH', label: tr('FLUSH (刷盘 0x07)', 'FLUSH (0x07)') },
  { value: 'READ', label: tr('READ (读取 0x08)', 'READ (0x08)') },
  { value: 'WRITE', label: tr('WRITE (写入 0x09)', 'WRITE (0x09)') },
  { value: 'ECHO', label: tr('ECHO (心跳 0x0D)', 'ECHO (0x0D)') },
  { value: 'QUERY_DIRECTORY', label: tr('QUERY_DIRECTORY (列目录 0x0E)', 'QUERY_DIRECTORY (0x0E)') },
  { value: 'QUERY_INFO', label: tr('QUERY_INFO (查信息 0x10)', 'QUERY_INFO (0x10)') },
  { value: 'SET_INFO', label: tr('SET_INFO (改信息 0x11)', 'SET_INFO (0x11)') },
])

const errorCodeOptions = computed(() => [
  { value: '0xC0000022', label: '0xC0000022 STATUS_ACCESS_DENIED' },
  { value: '0xC0000034', label: '0xC0000034 STATUS_OBJECT_NAME_NOT_FOUND' },
  { value: '0xC0000035', label: '0xC0000035 STATUS_OBJECT_NAME_COLLISION' },
  { value: '0xC00000CC', label: '0xC00000CC STATUS_BAD_NETWORK_NAME' },
  { value: '0xC000006D', label: '0xC000006D STATUS_LOGON_FAILURE' },
  { value: '0xC00000BB', label: '0xC00000BB STATUS_NOT_SUPPORTED' },
  { value: '0x80000006', label: '0x80000006 STATUS_NO_MORE_FILES' },
  { value: '0xC0000011', label: '0xC0000011 STATUS_END_OF_FILE' },
  { value: '0xC000000D', label: '0xC000000D STATUS_INVALID_PARAMETER' },
])

const extraStats = computed(() => [
  { label: tr('SMB2 命令数', 'SMB2 Commands'), value: stats.totalCmds ?? 0, tone: 'ok' },
  { label: tr('认证成功', 'Auth OK'), value: stats.authOK ?? 0, tone: 'ok' },
  { label: tr('认证失败', 'Auth Fail'), value: stats.authFail ?? 0, tone: (stats.authFail ?? 0) > 0 ? 'warn' : '' },
  { label: tr('NTSTATUS 错误', 'NTSTATUS Errors'), value: stats.errCount ?? 0, tone: (stats.errCount ?? 0) > 0 ? 'err' : '' },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovPayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/[\r\n,;]+/)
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
    port: Number(config.port) || 445,
    transport: 'tcp',
    serverName: config.serverName || 'PROTOSIM-SMB',
    domain: config.domain || 'WORKGROUP',
    allowGuest: Boolean(config.allowGuest),
    maxDialect: config.maxDialect || '3.1.1',
    maxReadWrite: Number(config.maxReadWrite) || 65536,
    rootDir: config.rootDir,
    shares: config.shares.map((s) => ({ ...s })),
    users: config.users.map((u) => ({ ...u })),
    governance: buildGovPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.files)) files.value = p.files
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, shares, users, ...rest } = p.config
    Object.assign(config, rest)
    config.shares = Array.isArray(shares) ? shares.map((s) => ({ ...s })) : []
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    if (config.shares.length && !config.shares.some((s) => s.name === importShare.value)) {
      importShare.value = config.shares[0].name
    }
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('SMB2/3 配置已保存并应用', 'SMB2/3 config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入规则已保存并实时生效', 'Connection controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats reset')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false); ElMessage.success(tr('已断开连接', 'Connection closed')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 SMB2/3 配置文件', 'Select SMB2/3 Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('smb-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) }
  catch (e) { ElMessage.error(formatError(e)) }
}

function addShare() {
  config.shares.push({ name: `share${config.shares.length + 1}`, path: config.rootDir, readOnly: false, comment: '' })
}
function addUser() {
  config.users.push({ username: '', password: '', domain: config.domain || 'WORKGROUP', enabled: true })
}

async function importFile() {
  try {
    const p = await pickOpenFile(tr('选择要导入到共享目录的文件', 'Select File to Import'), '*')
    if (!p) return
    applyData(await invoke('import_file', { share: importShare.value, path: p, subdir: importSubdir.value.trim() }), false)
    ElMessage.success(tr('文件已导入', 'File imported'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function createDir() {
  if (!newDirPath.value.trim()) return ElMessage.warning(tr('请输入目录名', 'Enter directory name'))
  try {
    applyData(await invoke('create_dir', { share: importShare.value, path: newDirPath.value.trim() }), false)
    newDirPath.value = ''
    ElMessage.success(tr('目录已创建', 'Directory created'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteFile(row) {
  try {
    applyData(await invoke('delete_file', { share: row.share, path: row.path }), false)
    ElMessage.success(tr(`已删除 ${row.path}`, `Deleted ${row.path}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('smb:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => {
    if (props.running) loadSnapshot(false)
  }, 2000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('共享与文件', 'Shares & Files')" name="shares">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('共享列表（含只读控制，保存配置后生效）', 'Shares (read-only flags apply after saving config)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addShare">{{ tr('新增共享', 'Add Share') }}</el-button>
            <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存共享配置', 'Save Shares') }}</el-button>
          </div>
        </div>
        <el-table :data="config.shares" border size="small" max-height="150">
          <el-table-column :label="tr('共享名', 'Share Name')" width="130">
            <template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('本地映射目录', 'Local Directory')" min-width="220">
            <template #default="{ row }"><el-input v-model="row.path" size="small" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('只读', 'RO')" width="68" align="center">
            <template #default="{ row }"><el-switch v-model="row.readOnly" /></template>
          </el-table-column>
          <el-table-column :label="tr('备注', 'Comment')" min-width="140">
            <template #default="{ row }"><el-input v-model="row.comment" size="small" /></template>
          </el-table-column>
          <el-table-column width="54" align="center">
            <template #default="{ $index }">
              <el-button link type="danger" :icon="Delete" :disabled="config.shares.length <= 1" @click="config.shares.splice($index, 1)" />
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('共享文件浏览', 'Share File Browser') }}</span>
          <div class="toolbar-group">
            <el-select v-model="importShare" size="small" style="width: 110px">
              <el-option v-for="s in config.shares" :key="s.name" :value="s.name" :label="s.name" />
            </el-select>
            <el-input v-model="importSubdir" size="small" class="mono" :placeholder="tr('子目录(可选)', 'Subdir (opt.)')" style="width: 115px" />
            <el-button size="small" type="primary" :icon="Upload" @click="importFile">{{ tr('导入文件', 'Import') }}</el-button>
            <el-input v-model="newDirPath" size="small" class="mono" :placeholder="tr('新目录', 'New dir')" style="width: 110px" />
            <el-button size="small" :icon="FolderAdd" @click="createDir">{{ tr('建目录', 'Mkdir') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" max-height="190" :empty-text="tr('共享目录为空', 'Share directory is empty')">
          <el-table-column prop="share" :label="tr('共享', 'Share')" width="96" class-name="mono" />
          <el-table-column prop="path" :label="tr('相对路径', 'Relative Path')" min-width="200" class-name="mono" />
          <el-table-column :label="tr('类型', 'Type')" width="72" align="center">
            <template #default="{ row }">
              <el-tag :type="row.isDir ? 'info' : 'primary'" size="small">{{ row.isDir ? tr('目录', 'Dir') : tr('文件', 'File') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="size" :label="tr('大小(B)', 'Size (B)')" width="96" align="right" class-name="mono" />
          <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="155" class-name="mono" />
          <el-table-column :label="tr('操作', 'Act')" width="68" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteFile(row)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr(`活动会话 (${sessions.length})`, `Active Sessions (${sessions.length})`) }}</span></div>
        <el-table :data="sessions" border stripe size="small" max-height="130" :empty-text="tr('暂无活动 SMB2 会话', 'No active SMB2 sessions')">
          <el-table-column prop="sessionId" label="SessionId" width="110" class-name="mono" />
          <el-table-column prop="remote" :label="tr('对端地址', 'Peer')" min-width="140" class-name="mono" />
          <el-table-column prop="dialect" :label="tr('方言', 'Dialect')" width="100" class-name="mono" />
          <el-table-column prop="authType" :label="tr('认证方式', 'Auth')" width="92" />
          <el-table-column prop="user" :label="tr('用户', 'User')" width="100" class-name="mono" />
          <el-table-column prop="trees" :label="tr('树连接', 'Trees')" width="72" align="right" />
          <el-table-column prop="handles" :label="tr('句柄数', 'Handles')" width="72" align="right" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('账户管理', 'Users')" name="users">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('本地 NTLMv2 认证账户（报文日志自动脱敏凭据哈希）', 'Local NTLMv2 Accounts (credentials redacted in frame logs)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addUser">{{ tr('添加账户', 'Add User') }}</el-button>
            <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存账户', 'Save Users') }}</el-button>
          </div>
        </div>
        <el-table :data="config.users" border size="small" :empty-text="tr('暂无本地账户（仅允许 Guest 访问）', 'No local accounts (Guest only if enabled)')">
          <el-table-column :label="tr('用户名', 'Username')" min-width="140">
            <template #default="{ row }"><el-input v-model="row.username" size="small" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('域 / 工作组', 'Domain')" width="150">
            <template #default="{ row }"><el-input v-model="row.domain" size="small" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('密码', 'Password')" min-width="180">
            <template #default="{ row }"><el-input v-model="row.password" size="small" type="password" show-password /></template>
          </el-table-column>
          <el-table-column :label="tr('启用', 'Enabled')" width="72" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column width="54" align="center">
            <template #default="{ $index }">
              <el-button link type="danger" :icon="Delete" @click="config.users.splice($index, 1)" />
            </template>
          </el-table-column>
        </el-table>
        <div class="muted" style="font-size: 12px; margin-top: 8px">
          {{ tr('注：仅用于本机协议模拟与 NTLMv2 HMAC-MD5 / MD4 握手校验，不支持 Kerberos / AD 域控。', 'Note: Local simulation for NTLMv2 HMAC-MD5 / MD4 handshake only; Kerberos / AD is not supported.') }}
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        transport="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('方言 / 用户身份', 'Dialect / User')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        transport="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('文件名/共享路径或空=全部', 'File/share path or blank=all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim/smb-server.json', 'Defaults to protocolSim/smb-server.json') }}</span>
        </div>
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
        <div class="section-title">{{ tr('监听与 SMB2/3 协议参数', 'Listen & SMB2/3 Parameters') }}</div>
        <el-form inline label-width="148px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 145px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 100px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('最高方言', 'Max Dialect')">
            <el-select v-model="config.maxDialect" style="width: 185px">
              <el-option v-for="d in dialectOptions" :key="d.value" :value="d.value" :label="d.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('服务端名称', 'Server Name')"><el-input v-model="config.serverName" class="mono" style="width: 155px" /></el-form-item>
          <el-form-item :label="tr('工作组/域', 'Domain')"><el-input v-model="config.domain" class="mono" style="width: 145px" /></el-form-item>
          <el-form-item :label="tr('最大读写块(B)', 'Max R/W (B)')"><el-input-number v-model="config.maxReadWrite" :min="4096" :max="1048576" :step="4096" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('允许 Guest', 'Allow Guest')"><el-switch v-model="config.allowGuest" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('边界说明：本插件为纯明文 Direct TCP (445) 核心文件共享子集（支持 4B NetBIOS 前缀、64B SMB2 协议头、NextCommand 复合链、3.1.1 协商上下文、Guest 与纯 Go NTLMv2、IPC$ 树连接占位及路径穿越防护）；不含 Kerberos、SMB 签名强制校验、AES-CCM/GCM 会话加密或 SMB3 压缩。', 'Scope: Plaintext Direct TCP (445) core file-sharing subset (4B NetBIOS prefix, 64B SMB2 header, NextCommand compounding, 3.1.1 negotiate contexts, Guest & pure-Go NTLMv2, IPC$ placeholder, traversal guard). No Kerberos, mandatory SMB signing, AES-CCM/GCM encryption, or SMB3 compression.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
