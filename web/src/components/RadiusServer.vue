<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const opOptions = [
  { value: 'Access-Request', label: 'Access-Request (认证)' },
  { value: 'Accounting-Request', label: 'Accounting-Request (计费)' },
  { value: 'CoA-Request', label: 'CoA-Request (授权变更)' },
  { value: 'Disconnect-Request', label: 'Disconnect-Request (强制下线)' },
]
const errorCodeOptions = [
  { value: '401', label: '401 不支持的属性' },
  { value: '402', label: '402 缺少必要属性' },
  { value: '405', label: '405 不支持的服务类型' },
  { value: '501', label: '501 管理策略禁止' },
  { value: '503', label: '503 未找到会话上下文' },
]

const extraStats = computed(() => [
  { label: '认证请求', value: stats.authRequests ?? 0 },
  { label: '通过/拒绝/质询', value: `${stats.acceptCount ?? 0}/${stats.rejectCount ?? 0}/${stats.challengeCnt ?? 0}`, tone: 'ok' },
  { label: '计费请求', value: stats.acctRequests ?? 0 },
  { label: 'CoA / DM', value: `${stats.coaRequests ?? 0}/${stats.dmRequests ?? 0}` },
  { label: 'MsgAuth 校验失败', value: stats.badMsgAuth ?? 0, tone: (stats.badMsgAuth ?? 0) > 0 ? 'err' : '' },
  { label: 'Auth 校验失败', value: stats.badAuthCount ?? 0, tone: (stats.badAuthCount ?? 0) > 0 ? 'warn' : '' },
  { label: '未知 NAS 丢弃', value: stats.unknownNas ?? 0, tone: (stats.unknownNas ?? 0) > 0 ? 'warn' : '' },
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
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance, simRules: [] })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('异常注入配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 RADIUS 配置文件', '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('radius-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), true); ElMessage.success('已另存为') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认') } catch (e) { ElMessage.error(formatError(e)) } }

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
    ElMessage.success('用户已保存')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteUser(username) {
  try {
    applyData(await invoke('delete_user', { username }), true)
    ElMessage.success(`已删除用户 ${username}`)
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
    ElMessage.success('NAS 客户端已保存')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteClient(id) {
  try {
    applyData(await invoke('delete_client', { id }), true)
    ElMessage.success('NAS 客户端已删除')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearAcct() {
  try {
    applyData(await invoke('clear_acct'), false)
    ElMessage.success('计费记录已清空')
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
    <el-tab-pane label="用户与 NAS 客户端" name="users">
      <div class="section-card">
        <div class="section-title">
          <span>本地认证用户表（{{ config.users.length }}）</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openUserModal(null)">新增用户</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(true)">刷新</el-button>
          </div>
        </div>
        <el-table :data="config.users" border stripe size="small" max-height="210" empty-text="暂无用户">
          <el-table-column prop="username" label="用户名" width="120" class-name="mono" />
          <el-table-column label="启用" width="60" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? '是' : '否' }}</el-tag></template>
          </el-table-column>
          <el-table-column label="质询模式" width="84" align="center">
            <template #default="{ row }"><el-tag v-if="row.challengeMode" type="warning" size="small">OTP</el-tag><span v-else class="muted">—</span></template>
          </el-table-column>
          <el-table-column prop="framedIp" label="Framed-IP" width="118" class-name="mono" />
          <el-table-column prop="sessionTimeout" label="会话超时(s)" width="94" align="right" class-name="mono" />
          <el-table-column prop="filterId" label="Filter-Id" min-width="110" class-name="mono" />
          <el-table-column prop="replyMessage" label="Reply-Message" min-width="130" />
          <el-table-column label="VSA" width="108" class-name="mono">
            <template #default="{ row }">{{ row.vendorId ? `${row.vendorId}:${row.vendorType}` : '—' }}</template>
          </el-table-column>
          <el-table-column label="操作" width="108" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openUserModal(row)">编辑</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteUser(row.username)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>NAS 客户端共享密钥表（按源 IP / CIDR 匹配，RFC 2865 §3）</span>
          <el-button size="small" type="primary" :icon="Plus" @click="openClientModal(null)">新增客户端</el-button>
        </div>
        <el-table :data="config.clients" border stripe size="small" max-height="190" empty-text="暂无客户端规则">
          <el-table-column prop="name" label="名称" width="140" />
          <el-table-column prop="ip" label="源 IP / CIDR" width="145" class-name="mono" />
          <el-table-column label="共享密钥" width="105" align="center">
            <template #default><span class="muted mono">••••••</span></template>
          </el-table-column>
          <el-table-column label="启用" width="60" align="center">
            <template #default="{ row }"><el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? '是' : '否' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="note" label="说明" min-width="150" />
          <el-table-column label="操作" width="108" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openClientModal(row)">编辑</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteClient(row.id)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="计费记录" name="acct">
      <div class="section-card" style="margin-bottom: 0; height: 100%; display: flex; flex-direction: column">
        <div class="section-title">
          <span>Accounting 会话与计费记录（{{ acctRecords.length }}，CoA / Disconnect 作用于在线会话）</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
            <el-button size="small" type="danger" plain :icon="Delete" @click="clearAcct">清空记录</el-button>
          </div>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="acctRecords" height="100%" border stripe size="small" empty-text="暂无计费或会话记录">
            <el-table-column prop="sessionId" label="Session-Id" width="135" class-name="mono" />
            <el-table-column prop="username" label="用户名" width="105" class-name="mono" />
            <el-table-column label="在线" width="66" align="center">
              <template #default="{ row }"><el-tag :type="row.active ? 'success' : 'info'" size="small">{{ row.active ? '在线' : '结束' }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="statusName" label="状态类型" width="128" class-name="mono" />
            <el-table-column prop="framedIp" label="Framed-IP" width="115" class-name="mono" />
            <el-table-column prop="filterId" label="Filter-Id" width="105" class-name="mono" />
            <el-table-column prop="sessionTimeout" label="超时(s)" width="78" align="right" class-name="mono" />
            <el-table-column label="流量 (In/Out B)" width="135" align="right" class-name="mono">
              <template #default="{ row }">{{ row.inputOctets }} / {{ row.outputOctets }}</template>
            </el-table-column>
            <el-table-column prop="sessionTime" label="时长(s)" width="76" align="right" class-name="mono" />
            <el-table-column prop="terminateText" label="结束原因" min-width="125" />
            <el-table-column prop="updatedAt" label="更新时间" width="145" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="匹配 NAS 客户端"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="用户名/SessionID 或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (radius-server.json)</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">监听端口与安全选项（RFC 2865 / 2866 / 2869 / 5176）</div>
        <el-form inline label-width="115px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="认证端口 (Auth)"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item label="计费端口 (Acct)"><el-input-number v-model="config.acctPort" :min="0" :max="65535" :disabled="running" style="width: 110px" /><span class="muted" style="margin-left: 6px; font-size: 11px">0=禁用</span></el-form-item>
          <el-form-item label="CoA/DM 端口"><el-input-number v-model="config.coaPort" :min="0" :max="65535" :disabled="running" style="width: 110px" /><span class="muted" style="margin-left: 6px; font-size: 11px">0=禁用</span></el-form-item>
          <el-form-item label="应答携带 Attr 80"><el-switch v-model="config.sendMessageAuth" active-text="Message-Authenticator" /></el-form-item>
          <el-form-item label="强制要求 Attr 80"><el-switch v-model="config.requireMessageAuth" active-text="缺失即静音丢弃" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          默认官方端口：认证 UDP `1812`、计费 UDP `1813`、动态授权 CoA/Disconnect UDP `3799`。日志自动脱敏 `User-Password (2)` 与共享密钥。已知边界：暂不含 RadSec (TLS/2083)、EAP 内部方法与上游 Proxy 转发。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="userDialog" title="编辑 RADIUS 用户" width="520px">
    <el-form label-width="120px" size="small">
      <el-form-item label="用户名"><el-input v-model="userForm.username" class="mono" /></el-form-item>
      <el-form-item label="口令"><el-input v-model="userForm.password" type="password" show-password class="mono" /></el-form-item>
      <el-form-item label="启用"><el-switch v-model="userForm.enabled" /></el-form-item>
      <el-form-item label="OTP 质询模式"><el-switch v-model="userForm.challengeMode" /></el-form-item>
      <el-form-item v-if="userForm.challengeMode" label="预期 OTP 应答"><el-input v-model="userForm.challengeCode" class="mono" /></el-form-item>
      <el-form-item label="Framed-IP"><el-input v-model="userForm.framedIp" class="mono" placeholder="如 10.10.0.10" /></el-form-item>
      <el-form-item label="Session-Timeout"><el-input-number v-model="userForm.sessionTimeout" :min="0" style="width: 140px" /></el-form-item>
      <el-form-item label="Idle-Timeout"><el-input-number v-model="userForm.idleTimeout" :min="0" style="width: 140px" /></el-form-item>
      <el-form-item label="Filter-Id"><el-input v-model="userForm.filterId" class="mono" /></el-form-item>
      <el-form-item label="Reply-Message"><el-input v-model="userForm.replyMessage" /></el-form-item>
      <el-form-item label="VSA Vendor-ID"><el-input-number v-model="userForm.vendorId" :min="0" :max="16777215" style="width: 140px" /></el-form-item>
      <el-form-item label="VSA 子类型"><el-input-number v-model="userForm.vendorType" :min="0" :max="255" style="width: 120px" /></el-form-item>
      <el-form-item label="VSA 字符串值"><el-input v-model="userForm.vendorValue" class="mono" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="userDialog = false">取消</el-button>
      <el-button type="primary" @click="submitUser">保存</el-button>
    </template>
  </el-dialog>

  <el-dialog v-model="clientDialog" title="编辑 NAS 客户端" width="460px">
    <el-form label-width="110px" size="small">
      <el-form-item label="名称"><el-input v-model="clientForm.name" /></el-form-item>
      <el-form-item label="源 IP / CIDR"><el-input v-model="clientForm.ip" class="mono" placeholder="127.0.0.1 或 10.0.0.0/8" /></el-form-item>
      <el-form-item label="共享密钥"><el-input v-model="clientForm.secret" type="password" show-password class="mono" /></el-form-item>
      <el-form-item label="启用"><el-switch v-model="clientForm.enabled" /></el-form-item>
      <el-form-item label="说明"><el-input v-model="clientForm.note" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="clientDialog = false">取消</el-button>
      <el-button type="primary" @click="submitClient">保存</el-button>
    </template>
  </el-dialog>
</template>
