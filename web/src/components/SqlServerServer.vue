<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const sessions = ref([])
const tables = ref([])
const selectedTable = ref(null)
const tablePreview = ref(null)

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
  loginOk: 0,
  loginFail: 0,
  batchQueries: 0,
  rpcCalls: 0,
  attentions: 0,
  sqlErrors: 0,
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
  port: 1433,
  transport: 'tcp',
  serverName: 'PROTOSIM-MSSQL',
  instanceName: 'MSSQLSERVER',
  defaultDatabase: 'demo',
  allowAnonymous: false,
  packetSize: 4096,
  versionMajor: 15,
  versionMinor: 0,
  versionBuild: 4000,
  users: [],
  governance: defaultGovernance(),
})

const userForm = reactive({ userName: '', password: '', role: 'db_datareader', enabled: true })

const opOptions = computed(() => [
  { value: 'PRELOGIN', label: 'PRELOGIN (0x12)' },
  { value: 'LOGIN7', label: 'LOGIN7 (0x10)' },
  { value: 'SQL_BATCH', label: 'SQL_BATCH (0x01)' },
  { value: 'RPC_REQUEST', label: 'RPC_REQUEST (0x03)' },
  { value: 'ATTENTION', label: 'ATTENTION (0x06)' },
])

const errorCodeOptions = computed(() => [
  { value: '50000', label: tr('50000 (自定义 SQL ERROR)', '50000 (Custom SQL ERROR)') },
  { value: '18456', label: tr('18456 (登录失败)', '18456 (Login failed)') },
  { value: '208', label: tr('208 (对象名无效)', '208 (Invalid object name)') },
  { value: '102', label: tr('102 (语法错误)', '102 (Syntax error)') },
  { value: '1205', label: tr('1205 (死锁牺牲品)', '1205 (Deadlock victim)') },
])

const extraStats = computed(() => [
  { label: tr('登录成功', 'Login OK'), value: stats.loginOk ?? 0, tone: 'ok' },
  { label: tr('登录失败', 'Login Fail'), value: stats.loginFail ?? 0, tone: (stats.loginFail ?? 0) > 0 ? 'warn' : '' },
  { label: 'SQL_BATCH', value: stats.batchQueries ?? 0 },
  { label: 'RPC_REQUEST', value: stats.rpcCalls ?? 0 },
  { label: 'ATTENTION', value: stats.attentions ?? 0 },
  { label: tr('ERROR Token 数', 'ERROR Tokens'), value: stats.sqlErrors ?? 0, tone: (stats.sqlErrors ?? 0) > 0 ? 'err' : '' },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const wl = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: wl,
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovernancePayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl.length ? wl : ['127.0.0.1', '::1'],
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 1433,
    transport: 'tcp',
    serverName: config.serverName,
    instanceName: config.instanceName,
    defaultDatabase: config.defaultDatabase,
    allowAnonymous: Boolean(config.allowAnonymous),
    packetSize: Number(config.packetSize) || 4096,
    versionMajor: Number(config.versionMajor) || 15,
    versionMinor: Number(config.versionMinor) || 0,
    versionBuild: Number(config.versionBuild) || 4000,
    users: (config.users || []).map((u) => ({ ...u })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (Array.isArray(p.tables)) {
    tables.value = p.tables
    if (!selectedTable.value && tables.value.length > 0) {
      selectedTable.value = tables.value.find((x) => x.database === 'demo' && x.name === 'employees') || tables.value[0]
    }
  }
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, ...rest } = p.config
    Object.assign(config, rest)
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    syncGov(governance)
  }
}

async function loadTablePreview(tbl = selectedTable.value) {
  if (!tbl) {
    tablePreview.value = null
    return
  }
  selectedTable.value = tbl
  try {
    tablePreview.value = await invoke('query_table', { database: tbl.database, name: tbl.name })
  } catch {
    tablePreview.value = null
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
    if (tab.value === 'overview' && selectedTable.value) {
      await loadTablePreview(selectedTable.value)
    }
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function resetDatabases() {
  try {
    applyData(await invoke('reset_databases'), false)
    await loadTablePreview(tables.value.find((x) => x.database === 'demo' && x.name === 'employees') || tables.value[0])
    ElMessage.success(tr('已重置预置数据库 (master / demo)', 'Reset seeded databases (master / demo)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function upsertUser() {
  if (!userForm.userName.trim()) {
    return ElMessage.warning(tr('请输入用户名', 'Username is required'))
  }
  try {
    applyData(await invoke('upsert_user', {
      userName: userForm.userName.trim(),
      password: userForm.password,
      role: userForm.role.trim() || 'db_datareader',
      enabled: Boolean(userForm.enabled),
    }), true)
    userForm.userName = ''
    userForm.password = ''
    ElMessage.success(tr('账号已保存并持久化', 'Account saved and persisted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteUser(name) {
  try {
    applyData(await invoke('delete_user', { userName: name }), true)
    ElMessage.success(tr(`已删除账号 ${name}`, `Deleted account ${name}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('已保存 sqlserver-server.json', 'Saved sqlserver-server.json'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入规则已保存', 'Connection controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats reset')) } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 SQL Server 配置文件', 'Select SQL Server Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('sqlserver-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetCfg() {
  try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) }
}

const previewRows = computed(() => {
  const tp = tablePreview.value
  if (!tp || !Array.isArray(tp.columns)) return []
  return (tp.rows || []).map((r) => Object.fromEntries(tp.columns.map((col, idx) => [col, r[idx]])))
})

watch(() => props.running, () => { loadSnapshot(false) })

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  await loadTablePreview()
  unsubs.push(onEvent('sqlserver:data', (p) => applyData(p, false)))
  timer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('TDS 会话与内存数据库', 'TDS Sessions & Memory DB')" name="overview">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('活动会话', 'Active Sessions') }}</div><div class="stat-val ok">{{ sessions.length }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('登录成功 / 失败', 'Login OK / Fail') }}</div><div class="stat-val">{{ stats.loginOk }} / {{ stats.loginFail }}</div></div>
          <div class="stat-card"><div class="stat-label">SQL_BATCH / RPC</div><div class="stat-val">{{ stats.batchQueries }} / {{ stats.rpcCalls }}</div></div>
          <div class="stat-card"><div class="stat-label">ATTENTION / ERROR</div><div class="stat-val" :class="stats.sqlErrors ? 'err' : ''">{{ stats.attentions }} / {{ stats.sqlErrors }}</div></div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr(`活动 TDS 会话 (${sessions.length})`, `Active TDS Sessions (${sessions.length})`) }}</span>
              <el-tag type="warning" size="small">{{ tr('纯明文 ENCRYPT_NOT_SUP (0x02)', 'Plaintext ENCRYPT_NOT_SUP (0x02)') }}</el-tag>
            </div>
            <div class="toolbar-group">
              <span class="muted mono" style="font-size: 12px">TCP: {{ listenAddr || `${config.host}:${config.port}` }}</span>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <el-table :data="sessions" border stripe size="small" max-height="140" :empty-text="tr('暂无客户端连接', 'No connected clients')">
            <el-table-column prop="spid" label="SPID" width="66" align="center" class-name="mono" />
            <el-table-column prop="userName" :label="tr('用户', 'User')" width="100" class-name="mono" />
            <el-table-column prop="database" :label="tr('数据库', 'Database')" width="96" class-name="mono" />
            <el-table-column prop="appName" :label="tr('应用', 'App')" min-width="125" show-overflow-tooltip />
            <el-table-column prop="state" :label="tr('状态', 'State')" width="96" class-name="mono">
              <template #default="{ row }">{{ mapStatus(row.state) }}</template>
            </el-table-column>
            <el-table-column prop="remote" :label="tr('来源地址', 'Remote')" min-width="145" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`内存数据库表 (${tables.length})`, `In-Memory Tables (${tables.length})`) }}</span>
            <el-button size="small" :icon="Refresh" @click="resetDatabases">{{ tr('重置预置库', 'Reset Seeded DBs') }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px">
            <el-button
              v-for="tbl in tables"
              :key="`${tbl.database}.${tbl.name}`"
              size="small"
              :type="selectedTable?.database === tbl.database && selectedTable?.name === tbl.name ? 'primary' : 'default'"
              class="mono"
              @click="loadTablePreview(tbl)"
            >
              {{ tbl.database }}.dbo.{{ tbl.name }} ({{ tbl.rowCount }})
            </el-button>
          </div>
          <el-table v-if="tablePreview" :data="previewRows" border stripe size="small" max-height="220">
            <el-table-column
              v-for="(col, idx) in tablePreview.columns"
              :key="col"
              :prop="col"
              :label="`${col} (${tablePreview.types?.[idx] || ''})`"
              min-width="128"
              class-name="mono"
              show-overflow-tooltip
            />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('账号管理', 'Accounts')" name="accounts">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('SQL Server 登录账号（默认 sa / ProtoSim123!）', 'SQL Server Logins (default sa / ProtoSim123!)') }}</span>
          <div class="toolbar-group">
            <el-checkbox v-model="config.allowAnonymous" size="small" @change="saveCfg">{{ tr('允许免密登录', 'Allow Anonymous') }}</el-checkbox>
          </div>
        </div>
        <div class="toolbar-group" style="margin-bottom: 8px">
          <el-input v-model="userForm.userName" :placeholder="tr('用户名', 'Username')" size="small" class="mono" style="width: 140px" />
          <el-input v-model="userForm.password" :placeholder="tr('密码 (留空保留)', 'Password')" show-password size="small" class="mono" style="width: 140px" />
          <el-input v-model="userForm.role" :placeholder="tr('角色', 'Role')" size="small" class="mono" style="width: 130px" />
          <el-switch v-model="userForm.enabled" size="small" />
          <el-button size="small" type="primary" :icon="Plus" @click="upsertUser">{{ tr('添加/更新', 'Add / Update') }}</el-button>
        </div>
        <el-table :data="config.users" border stripe size="small" :empty-text="tr('暂无账号', 'No accounts')">
          <el-table-column prop="userName" :label="tr('用户名', 'Username')" width="150" class-name="mono" />
          <el-table-column prop="role" :label="tr('角色', 'Role')" width="150" class-name="mono" />
          <el-table-column :label="tr('状态', 'Status')" width="96" align="center">
            <template #default="{ row }">
              <el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? mapStatus('已启用') : mapStatus('已禁用') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="tr('密码', 'Password')" min-width="140">
            <template #default>
              <span class="muted mono">[REDACTED]</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Act')" width="70" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteUser(row.userName)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('用户@数据库 (SPID)', 'User@DB (SPID)')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('IP/用户名/SQL 关键词或空=全部', 'IP/user/SQL keyword or blank')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 sqlserver-server.json', 'Saved independently as sqlserver-server.json') }}</span>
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
        <div class="section-title">
          <span>{{ tr('监听与 TDS 协商参数（MS-TDS 7.4）', 'Listen & TDS Parameters (MS-TDS 7.4)') }}</span>
          <el-tag type="warning" size="small">{{ tr('纯明文 · 可选 TLS/NTLMSSP 未实现', 'Plaintext · TLS/NTLMSSP out of scope') }}</el-tag>
        </div>
        <el-form inline label-width="148px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 138px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 90px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('服务名称', 'Server Name')"><el-input v-model="config.serverName" style="width: 165px" class="mono" /></el-form-item>
          <el-form-item :label="tr('实例名 (INSTOPT)', 'Instance (INSTOPT)')"><el-input v-model="config.instanceName" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('默认数据库', 'Default Database')"><el-input v-model="config.defaultDatabase" style="width: 120px" class="mono" /></el-form-item>
          <el-form-item :label="tr('包大小 (PacketSize)', 'Packet Size')"><el-input-number v-model="config.packetSize" :min="512" :max="32767" :step="512" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('主版本 (Major)', 'Major Ver')"><el-input-number v-model="config.versionMajor" :min="10" :max="20" style="width: 92px" /></el-form-item>
          <el-form-item :label="tr('Build 版本', 'Build Ver')"><el-input-number v-model="config.versionBuild" :min="0" :max="65535" style="width: 102px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
