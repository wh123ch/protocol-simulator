<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('users')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const acctRecords = ref([])

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  faultHits: 0,
  lastSummary: '',
  authRequests: 0,
  acceptCount: 0,
  rejectCount: 0,
  challengeCnt: 0,
  acctRequests: 0,
  coaRequests: 0,
  dmRequests: 0,
  badPackets: 0,
  badAuthCount: 0,
  badMsgAuth: 0,
  unknownNas: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 32,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 1812,
  acctPort: 1813,
  coaPort: 3799,
  transport: 'udp',
  sendMessageAuth: true,
  requireMessageAuth: false,
  users: [],
  clients: [],
  governance: defaultGovernance(),
})

const userDialog = ref(false)
const userForm = reactive({
  username: '',
  password: '',
  enabled: true,
  challengeMode: false,
  challengeCode: '654321',
  framedIp: '',
  sessionTimeout: 3600,
  idleTimeout: 600,
  filterId: '',
  replyMessage: '',
  vendorId: 0,
  vendorType: 0,
  vendorValue: '',
})

const clientDialog = ref(false)
const clientForm = reactive({
  id: '',
  name: '',
  ip: '127.0.0.1',
  secret: 'testing123',
  enabled: true,
  note: '',
})

const opOptions = computed(() => [
  { value: 'Access-Request', label: tr('Access-Request (认证)', 'Access-Request (Auth)') },
  { value: 'Accounting-Request', label: tr('Accounting-Request (计费)', 'Accounting-Request (Acct)') },
  { value: 'CoA-Request', label: tr('CoA-Request (授权变更)', 'CoA-Request (CoA)') },
  { value: 'Disconnect-Request', label: tr('Disconnect-Request (强制下线)', 'Disconnect-Request (DM)') },
])
const errorCodeOptions = computed(() => [
  { value: '401', label: tr('401 不支持的属性', '401 Unsupported Attribute') },
  { value: '402', label: tr('402 缺少必要属性', '402 Missing Attribute') },
  { value: '405', label: tr('405 不支持的服务类型', '405 Unsupported Service') },
  { value: '501', label: tr('501 管理策略禁止', '501 Administratively Prohibited') },
  { value: '503', label: tr('503 未找到会话上下文', '503 Session Context Not Found') },
])

const extraStats = computed(() => [
  { label: tr('认证请求', 'Auth Requests'), value: stats.authRequests ?? 0 },
  { label: tr('通过/拒绝/质询', 'Accept/Reject/Chall.'), value: `${stats.acceptCount ?? 0}/${stats.rejectCount ?? 0}/${stats.challengeCnt ?? 0}`, tone: 'ok' },
  { label: tr('计费请求', 'Acct Requests'), value: stats.acctRequests ?? 0 },
  { label: 'CoA / DM', value: `${stats.coaRequests ?? 0}/${stats.dmRequests ?? 0}` },
  { label: tr('MsgAuth 校验失败', 'MsgAuth Failures'), value: stats.badMsgAuth ?? 0, tone: (stats.badMsgAuth ?? 0) > 0 ? 'err' : '' },
  { label: tr('Auth 校验失败', 'Auth Failures'), value: stats.badAuthCount ?? 0, tone: (stats.badAuthCount ?? 0) > 0 ? 'warn' : '' },
  { label: tr('未知 NAS 丢弃', 'Unknown NAS Drops'), value: stats.unknownNas ?? 0, tone: (stats.unknownNas ?? 0) > 0 ? 'warn' : '' },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 1812,
    acctPort: Number(config.acctPort) || 0,
    coaPort: Number(config.coaPort) || 0,
    transport: 'udp',
    sendMessageAuth: Boolean(config.sendMessageAuth),
    requireMessageAuth: Boolean(config.requireMessageAuth),
    users: config.users.map((u) => ({ ...u })),
    clients: config.clients.map((c) => ({ ...c })),
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
      simRules: [],
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.acctRecords)) acctRecords.value = p.acctRecords
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, clients, ...rest } = p.config
    Object.assign(config, rest)
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    config.clients = Array.isArray(clients) ? clients.map((c) => ({ ...c })) : []
    syncGov(governance)
  } else if (p.config) {
    // Keep user/client lists fresh only on explicit CRUD calls, never overwrite edits during poll
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), true)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance, simRules: [] })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('异常注入配置已保存并实时生效', 'Fault injection config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 RADIUS 配置文件', 'Select RADIUS Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('radius-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), true); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

function openUserModal(row) {
  if (row) {
    Object.assign(userForm, {
      username: row.username || '',
      password: row.password || '',
      enabled: row.enabled !== false,
      challengeMode: Boolean(row.challengeMode),
      challengeCode: row.challengeCode || '654321',
      framedIp: row.framedIp || '',
      sessionTimeout: Number(row.sessionTimeout) || 0,
      idleTimeout: Number(row.idleTimeout) || 0,
      filterId: row.filterId || '',
      replyMessage: row.replyMessage || '',
      vendorId: Number(row.vendorId) || 0,
      vendorType: Number(row.vendorType) || 0,
      vendorValue: row.vendorValue || '',
    })
  } else {
    Object.assign(userForm, {
      username: '', password: '', enabled: true, challengeMode: false, challengeCode: '654321',
      framedIp: '', sessionTimeout: 3600, idleTimeout: 600, filterId: '', replyMessage: '',
      vendorId: 0, vendorType: 0, vendorValue: '',
    })
  }
  userDialog.value = true
}

async function submitUser() {
  try {
    const s = await invoke('upsert_user', {
      ...userForm,
      sessionTimeout: Number(userForm.sessionTimeout) || 0,
      idleTimeout: Number(userForm.idleTimeout) || 0,
      vendorId: Number(userForm.vendorId) || 0,
      vendorType: Number(userForm.vendorType) || 0,
    })
    applyData(s, true)
    userDialog.value = false
    ElMessage.success(tr('用户已保存', 'User saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteUser(username) {
  try {
    applyData(await invoke('delete_user', { username }), true)
    ElMessage.success(tr(`已删除用户 ${username}`, `Deleted user ${username}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function openClientModal(row) {
  if (row) {
    Object.assign(clientForm, {
      id: row.id || '', name: row.name || '', ip: row.ip || '',
      secret: row.secret || '', enabled: row.enabled !== false, note: row.note || '',
    })
  } else {
    Object.assign(clientForm, { id: '', name: '', ip: '', secret: 'testing123', enabled: true, note: '' })
  }
  clientDialog.value = true
}

async function submitClient() {
  try {
    applyData(await invoke('upsert_client', { ...clientForm }), true)
    clientDialog.value = false
    ElMessage.success(tr('NAS 客户端已保存', 'NAS client saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteClient(id) {
  try {
    applyData(await invoke('delete_client', { id }), true)
    ElMessage.success(tr('NAS 客户端已删除', 'NAS client deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearAcct() {
  try {
    applyData(await invoke('clear_acct'), false)
    ElMessage.success(tr('计费记录已清空', 'Accounting records cleared'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('radius:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('用户与 NAS 客户端', 'Users & NAS Clients')" name="users">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr(`本地认证用户表（${config.users.length}）`, `Local Auth Users (${config.users.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openUserModal(null)">{{ tr('新增用户', 'Add User') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(true)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="config.users" border stripe size="small" max-height="210" :empty-text="tr('暂无用户', 'No users')">
          <el-table-column prop="username" :label="tr('用户名', 'Username')" width="120" class-name="mono" />
          <el-table-column :label="tr('启用', 'On')" width="60" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('是', 'Yes') : tr('否', 'No') }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('质询模式', 'Challenge')" width="92" align="center">
            <template #default="{ row }"><el-tag v-if="row.challengeMode" type="warning" size="small">OTP</el-tag><span v-else class="muted">—</span></template>
          </el-table-column>
          <el-table-column prop="framedIp" label="Framed-IP" width="118" class-name="mono" />
          <el-table-column prop="sessionTimeout" :label="tr('会话超时(s)', 'Timeout (s)')" width="104" align="right" class-name="mono" />
          <el-table-column prop="filterId" label="Filter-Id" min-width="110" class-name="mono" />
          <el-table-column prop="replyMessage" label="Reply-Message" min-width="130" />
          <el-table-column label="VSA" width="108" class-name="mono">
            <template #default="{ row }">{{ row.vendorId ? `${row.vendorId}:${row.vendorType}` : '—' }}</template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="120" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openUserModal(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteUser(row.username)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('NAS 客户端共享密钥表（按源 IP / CIDR 匹配，RFC 2865 §3）', 'NAS Client Shared Secrets (matched by source IP / CIDR, RFC 2865 §3)') }}</span>
          <el-button size="small" type="primary" :icon="Plus" @click="openClientModal(null)">{{ tr('新增客户端', 'Add Client') }}</el-button>
        </div>
        <el-table :data="config.clients" border stripe size="small" max-height="190" :empty-text="tr('暂无客户端规则', 'No NAS client rules')">
          <el-table-column prop="name" :label="tr('名称', 'Name')" width="140" />
          <el-table-column prop="ip" :label="tr('源 IP / CIDR', 'Source IP / CIDR')" width="145" class-name="mono" />
          <el-table-column :label="tr('共享密钥', 'Secret')" width="105" align="center">
            <template #default><span class="muted mono">••••••</span></template>
          </el-table-column>
          <el-table-column :label="tr('启用', 'On')" width="60" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('是', 'Yes') : tr('否', 'No') }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="note" :label="tr('说明', 'Note')" min-width="150" />
          <el-table-column :label="tr('操作', 'Actions')" width="120" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openClientModal(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteClient(row.id)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('计费记录', 'Accounting Records')" name="acct">
      <div class="section-card" style="margin-bottom: 0; height: 100%; display: flex; flex-direction: column">
        <div class="section-title">
          <span>{{ tr(`Accounting 会话与计费记录（${acctRecords.length}，CoA / Disconnect 作用于在线会话）`, `Accounting Sessions & Records (${acctRecords.length}; CoA / Disconnect targets active sessions)`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" type="danger" plain :icon="Delete" @click="clearAcct">{{ tr('清空记录', 'Clear Records') }}</el-button>
          </div>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="acctRecords" height="100%" border stripe size="small" :empty-text="tr('暂无计费或会话记录', 'No accounting or session records')">
            <el-table-column prop="sessionId" label="Session-Id" width="135" class-name="mono" />
            <el-table-column prop="username" :label="tr('用户名', 'Username')" width="105" class-name="mono" />
            <el-table-column :label="tr('在线', 'Status')" width="78" align="center">
              <template #default="{ row }"><el-tag :type="row.active ? 'success' : 'info'" size="small">{{ row.active ? tr('在线', 'Online') : tr('结束', 'Ended') }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="statusName" :label="tr('状态类型', 'Status Type')" width="128" class-name="mono" />
            <el-table-column prop="framedIp" label="Framed-IP" width="115" class-name="mono" />
            <el-table-column prop="filterId" label="Filter-Id" width="105" class-name="mono" />
            <el-table-column prop="sessionTimeout" :label="tr('超时(s)', 'Timeout (s)')" width="96" align="right" class-name="mono" />
            <el-table-column :label="tr('流量 (In/Out B)', 'Octets (In/Out B)')" width="138" align="right" class-name="mono">
              <template #default="{ row }">{{ row.inputOctets }} / {{ row.outputOctets }}</template>
            </el-table-column>
            <el-table-column prop="sessionTime" :label="tr('时长(s)', 'Time (s)')" width="84" align="right" class-name="mono" />
            <el-table-column prop="terminateText" :label="tr('结束原因', 'Terminate Cause')" min-width="135" />
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="145" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('匹配 NAS 客户端', 'Matched NAS Client')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('用户名/SessionID 或空=全部', 'Username/SessionID or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (radius-server.json)', 'Defaults to protocolSim/radius-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听端口与安全选项（RFC 2865 / 2866 / 2869 / 5176）', 'Listen Ports & Security (RFC 2865 / 2866 / 2869 / 5176)') }}</div>
        <el-form inline label-width="148px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('认证端口 (Auth)', 'Auth Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('计费端口 (Acct)', 'Acct Port')"><el-input-number v-model="config.acctPort" :min="0" :max="65535" :disabled="running" style="width: 110px" /><span class="muted" style="margin-left: 6px; font-size: 11px">{{ tr('0=禁用', '0=disabled') }}</span></el-form-item>
          <el-form-item :label="tr('CoA/DM 端口', 'CoA/DM Port')"><el-input-number v-model="config.coaPort" :min="0" :max="65535" :disabled="running" style="width: 110px" /><span class="muted" style="margin-left: 6px; font-size: 11px">{{ tr('0=禁用', '0=disabled') }}</span></el-form-item>
          <el-form-item :label="tr('应答携带 Attr 80', 'Send Attr 80')"><el-switch v-model="config.sendMessageAuth" active-text="Message-Authenticator" /></el-form-item>
          <el-form-item :label="tr('强制要求 Attr 80', 'Require Attr 80')"><el-switch v-model="config.requireMessageAuth" :active-text="tr('缺失即静音丢弃', 'Drop if missing')" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('默认官方端口：认证 UDP `1812`、计费 UDP `1813`、动态授权 CoA/Disconnect UDP `3799`。日志自动脱敏 `User-Password (2)` 与共享密钥。已知边界：暂不含 RadSec (TLS/2083)、EAP 内部方法与上游 Proxy 转发。', 'Default ports: Auth UDP 1812, Acct UDP 1813, CoA/Disconnect UDP 3799. User-Password (2) and shared secrets are masked in logs. Boundaries: RadSec (TLS/2083), inner EAP methods, and upstream proxying are not included.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="userDialog" :title="tr('编辑 RADIUS 用户', 'Edit RADIUS User')" width="540px">
    <el-form label-width="142px" size="small">
      <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="userForm.username" class="mono" /></el-form-item>
      <el-form-item :label="tr('口令', 'Password')"><el-input v-model="userForm.password" type="password" show-password class="mono" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="userForm.enabled" /></el-form-item>
      <el-form-item :label="tr('OTP 质询模式', 'OTP Challenge Mode')"><el-switch v-model="userForm.challengeMode" /></el-form-item>
      <el-form-item v-if="userForm.challengeMode" :label="tr('预期 OTP 应答', 'Expected OTP Code')"><el-input v-model="userForm.challengeCode" class="mono" /></el-form-item>
      <el-form-item label="Framed-IP"><el-input v-model="userForm.framedIp" class="mono" :placeholder="tr('如 10.10.0.10', 'e.g. 10.10.0.10')" /></el-form-item>
      <el-form-item label="Session-Timeout"><el-input-number v-model="userForm.sessionTimeout" :min="0" style="width: 140px" /></el-form-item>
      <el-form-item label="Idle-Timeout"><el-input-number v-model="userForm.idleTimeout" :min="0" style="width: 140px" /></el-form-item>
      <el-form-item label="Filter-Id"><el-input v-model="userForm.filterId" class="mono" /></el-form-item>
      <el-form-item label="Reply-Message"><el-input v-model="userForm.replyMessage" /></el-form-item>
      <el-form-item label="VSA Vendor-ID"><el-input-number v-model="userForm.vendorId" :min="0" :max="16777215" style="width: 140px" /></el-form-item>
      <el-form-item :label="tr('VSA 子类型', 'VSA Sub-type')"><el-input-number v-model="userForm.vendorType" :min="0" :max="255" style="width: 120px" /></el-form-item>
      <el-form-item :label="tr('VSA 字符串值', 'VSA String Value')"><el-input v-model="userForm.vendorValue" class="mono" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="userDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="submitUser">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="clientDialog" :title="tr('编辑 NAS 客户端', 'Edit NAS Client')" width="480px">
    <el-form label-width="132px" size="small">
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="clientForm.name" /></el-form-item>
      <el-form-item :label="tr('源 IP / CIDR', 'Source IP / CIDR')"><el-input v-model="clientForm.ip" class="mono" :placeholder="tr('127.0.0.1 或 10.0.0.0/8', '127.0.0.1 or 10.0.0.0/8')" /></el-form-item>
      <el-form-item :label="tr('共享密钥', 'Shared Secret')"><el-input v-model="clientForm.secret" type="password" show-password class="mono" /></el-form-item>
      <el-form-item :label="tr('启用', 'Enabled')"><el-switch v-model="clientForm.enabled" /></el-form-item>
      <el-form-item :label="tr('说明', 'Note')"><el-input v-model="clientForm.note" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="clientDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="submitClient">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
