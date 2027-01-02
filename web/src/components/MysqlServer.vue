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
  queries: 0,
  pings: 0,
  initDbs: 0,
  stmtsExec: 0,
  mysqlErrors: 0,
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
  port: 3306,
  transport: 'tcp',
  serverVersion: '8.0.36-ProtoSim',
  defaultDatabase: 'demo',
  charsetId: 45,
  allowEmptyPassword: false,
  trustAuth: false,
  deprecateEOF: false,
  forceAuthSwitch: false,
  users: [],
  governance: defaultGovernance(),
})

const userForm = reactive({ userName: '', password: '', host: '%', role: 'SELECT', enabled: true })

const opOptions = computed(() => [
  { value: 'COM_PING', label: 'COM_PING (0x0E)' },
  { value: 'COM_INIT_DB', label: 'COM_INIT_DB (0x02)' },
  { value: 'COM_QUERY', label: 'COM_QUERY (0x03)' },
  { value: 'COM_STMT_PREPARE', label: 'COM_STMT_PREPARE (0x16)' },
  { value: 'COM_STMT_EXECUTE', label: 'COM_STMT_EXECUTE (0x17)' },
])

const errorCodeOptions = computed(() => [
  { value: '1205', label: tr('1205 (锁等待超时)', '1205 (Lock wait timeout)') },
  { value: '1064', label: tr('1064 (SQL 语法错误)', '1064 (SQL syntax error)') },
  { value: '1146', label: tr('1146 (表不存在)', '1146 (Table does not exist)') },
  { value: '1045', label: tr('1045 (拒绝访问)', '1045 (Access denied)') },
  { value: '1049', label: tr('1049 (未知数据库)', '1049 (Unknown database)') },
  { value: '1243', label: tr('1243 (未知预处理语句)', '1243 (Unknown prepared stmt)') },
])

const charsetOptions = computed(() => [
  { value: 45, label: '45 — utf8mb4_general_ci' },
  { value: 46, label: '46 — utf8mb4_bin' },
  { value: 33, label: '33 — utf8_general_ci' },
  { value: 255, label: '255 — utf8mb4_0900_ai_ci' },
])

const extraStats = computed(() => [
  { label: tr('登录成功', 'Login OK'), value: stats.loginOk ?? 0, tone: 'ok' },
  { label: tr('登录失败', 'Login Fail'), value: stats.loginFail ?? 0, tone: (stats.loginFail ?? 0) > 0 ? 'warn' : '' },
  { label: 'COM_QUERY', value: stats.queries ?? 0 },
  { label: 'COM_PING', value: stats.pings ?? 0 },
  { label: 'COM_INIT_DB', value: stats.initDbs ?? 0 },
  { label: 'STMT_EXECUTE', value: stats.stmtsExec ?? 0 },
  { label: tr('ERR_Packet 数', 'ERR Packets'), value: stats.mysqlErrors ?? 0, tone: (stats.mysqlErrors ?? 0) > 0 ? 'err' : '' },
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
    port: Number(config.port) || 3306,
    transport: 'tcp',
    serverVersion: config.serverVersion,
    defaultDatabase: config.defaultDatabase,
    charsetId: Number(config.charsetId) || 45,
    allowEmptyPassword: Boolean(config.allowEmptyPassword),
    trustAuth: Boolean(config.trustAuth),
    deprecateEOF: Boolean(config.deprecateEOF),
    forceAuthSwitch: Boolean(config.forceAuthSwitch),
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
      selectedTable.value = tables.value.find((x) => x.database === 'demo' && x.name === 'devices') || tables.value[0]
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
    await loadTablePreview(tables.value.find((x) => x.database === 'demo' && x.name === 'devices') || tables.value[0])
    ElMessage.success(tr('已重置预置数据库 (demo)', 'Reset seeded database (demo)'))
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
      host: userForm.host.trim() || '%',
      role: userForm.role.trim() || 'SELECT',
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
    ElMessage.success(tr('已保存 mysql-server.json', 'Saved mysql-server.json'))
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
    const c = await pickOpenFile(tr('选择 MySQL 配置文件', 'Select MySQL Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('mysql-server.json', '*.json')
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
  unsubs.push(onEvent('mysql:data', (p) => applyData(p, false)))
  timer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('会话与内存数据库', 'Sessions & Memory DB')" name="overview">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('活动会话', 'Active Sessions') }}</div><div class="stat-val ok">{{ sessions.length }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('登录成功 / 失败', 'Login OK / Fail') }}</div><div class="stat-val">{{ stats.loginOk }} / {{ stats.loginFail }}</div></div>
          <div class="stat-card"><div class="stat-label">QUERY / PING</div><div class="stat-val">{{ stats.queries }} / {{ stats.pings }}</div></div>
          <div class="stat-card"><div class="stat-label">STMT / ERR</div><div class="stat-val" :class="stats.mysqlErrors ? 'err' : ''">{{ stats.stmtsExec }} / {{ stats.mysqlErrors }}</div></div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr(`活动 MySQL 会话 (${sessions.length})`, `Active MySQL Sessions (${sessions.length})`) }}</span>
              <el-tag type="warning" size="small">{{ tr('纯明文 · 无 CLIENT_SSL', 'Plaintext · No CLIENT_SSL') }}</el-tag>
            </div>
            <div class="toolbar-group">
              <span class="muted mono" style="font-size: 12px">TCP: {{ listenAddr || `${config.host}:${config.port}` }}</span>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <el-table :data="sessions" border stripe size="small" max-height="140" :empty-text="tr('暂无客户端连接', 'No connected clients')">
            <el-table-column prop="connectionId" label="ConnID" width="76" align="center" class-name="mono" />
            <el-table-column prop="user" :label="tr('用户', 'User')" width="96" class-name="mono" />
            <el-table-column prop="database" :label="tr('数据库', 'Database')" width="96" class-name="mono" />
            <el-table-column :label="tr('事务 / 自动提交', 'TX / AC')" width="118" align="center">
              <template #default="{ row }">
                <el-tag :type="row.inTrans ? 'warning' : 'info'" size="small" class="mono">
                  {{ row.inTrans ? 'IN_TRANS' : 'IDLE' }} / {{ row.autocommit ? 'AC1' : 'AC0' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="stmtCount" :label="tr('预处理', 'Stmts')" width="68" align="center" class-name="mono" />
            <el-table-column prop="state" :label="tr('状态', 'State')" width="96" class-name="mono">
              <template #default="{ row }">{{ mapStatus(row.state) }}</template>
            </el-table-column>
            <el-table-column prop="remote" :label="tr('来源地址', 'Remote')" min-width="140" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`内存数据库表 (${tables.length})`, `In-Memory Tables (${tables.length})`) }}</span>
            <el-button size="small" :icon="Refresh" @click="resetDatabases">{{ tr('重置预置库', 'Reset Seeded DB') }}</el-button>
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
              {{ tbl.database }}.{{ tbl.name }} ({{ tbl.rowCount }})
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

    <el-tab-pane :label="tr('账号管理', 'Users')" name="users">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('MySQL 用户（默认 root/root123, admin/admin123）', 'MySQL Users (default root/root123, admin/admin123)') }}</span>
          <div class="toolbar-group">
            <el-checkbox v-model="config.allowEmptyPassword" size="small" @change="saveCfg">{{ tr('允许空密码', 'Allow Empty Password') }}</el-checkbox>
            <el-checkbox v-model="config.trustAuth" size="small" @change="saveCfg">{{ tr('信任模式 (免密校验)', 'Trust Mode (Skip Auth)') }}</el-checkbox>
          </div>
        </div>
        <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
          <el-input v-model="userForm.userName" :placeholder="tr('用户名', 'Username')" size="small" class="mono" style="width: 130px" />
          <el-input v-model="userForm.password" :placeholder="tr('密码 (留空保留)', 'Password')" show-password size="small" class="mono" style="width: 140px" />
          <el-input v-model="userForm.host" :placeholder="tr('主机 (%)', 'Host (%)')" size="small" class="mono" style="width: 90px" />
          <el-input v-model="userForm.role" :placeholder="tr('权限说明', 'Role / Privs')" size="small" class="mono" style="width: 140px" />
          <el-switch v-model="userForm.enabled" size="small" />
          <el-button size="small" type="primary" :icon="Plus" @click="upsertUser">{{ tr('添加/更新', 'Add / Update') }}</el-button>
        </div>
        <el-table :data="config.users" border stripe size="small" :empty-text="tr('暂无账号', 'No users')">
          <el-table-column prop="userName" :label="tr('用户名', 'Username')" width="130" class-name="mono" />
          <el-table-column prop="host" :label="tr('主机', 'Host')" width="90" class-name="mono" />
          <el-table-column prop="role" :label="tr('权限说明', 'Role')" min-width="150" class-name="mono" />
          <el-table-column :label="tr('状态', 'Status')" width="96" align="center">
            <template #default="{ row }">
              <el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? mapStatus('已启用') : mapStatus('已禁用') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="tr('密码', 'Password')" width="120">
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
        :identity-label="tr('用户@数据库 (ConnID)', 'User@DB (ConnID)')"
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
        :target-placeholder="tr('IP/SQL 关键词或空=全部', 'IP/SQL keyword or blank')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 mysql-server.json', 'Saved independently as mysql-server.json') }}</span>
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
          <span>{{ tr('监听与 MySQL Wire v10 参数', 'Listen & MySQL Wire v10 Parameters') }}</span>
          <el-tag type="warning" size="small">{{ tr('纯明文 · 不宣告 CLIENT_SSL', 'Plaintext · No CLIENT_SSL') }}</el-tag>
        </div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 138px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 90px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('服务端版本字符串', 'Server Version')"><el-input v-model="config.serverVersion" style="width: 185px" class="mono" /></el-form-item>
          <el-form-item :label="tr('默认数据库', 'Default Database')"><el-input v-model="config.defaultDatabase" style="width: 120px" class="mono" /></el-form-item>
          <el-form-item :label="tr('字符集/校对 ID', 'Charset ID')">
            <el-select v-model="config.charsetId" style="width: 210px">
              <el-option v-for="cs in charsetOptions" :key="cs.value" :value="cs.value" :label="cs.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('弃用 EOF (0xFE OK)', 'CLIENT_DEPRECATE_EOF')">
            <el-switch v-model="config.deprecateEOF" />
          </el-form-item>
          <el-form-item :label="tr('强制 AuthSwitchRequest', 'Force AuthSwitch')">
            <el-switch v-model="config.forceAuthSwitch" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
