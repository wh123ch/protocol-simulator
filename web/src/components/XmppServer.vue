<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('users')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const certPath = ref('')
const conns = ref([])
const sessions = ref([])
const messages = ref([])
const rosters = ref({})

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
  authOk: 0,
  authFail: 0,
  messages: 0,
  iqs: 0,
  presences: 0,
  streamErrors: 0,
  offlineQueued: 0,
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
  port: 5222,
  transport: 'tcp',
  domain: 'example.com',
  tlsPolicy: 'optional',
  certsDir: '',
  allowPlainWithoutTLS: true,
  users: [],
  governance: defaultGovernance(),
})

const userForm = reactive({ username: '', password: '', displayName: '' })
const msgForm = reactive({ to: '', type: 'headline', subject: '系统通知', body: '' })

const opOptions = [
  { value: 'AUTH', label: 'AUTH (SASL 认证)' },
  { value: 'IQ_PING', label: 'IQ_PING (XEP-0199 Ping)' },
  { value: 'IQ_ROSTER', label: 'IQ_ROSTER (名册 get/set)' },
  { value: 'IQ_DISCO', label: 'IQ_DISCO (disco#info/items)' },
  { value: 'MESSAGE', label: 'MESSAGE (即时消息路由)' },
  { value: 'PRESENCE', label: 'PRESENCE (在线状态)' },
]

const errorCodeOptions = [
  { value: 'service-unavailable', label: 'service-unavailable (服务不可用)' },
  { value: 'not-authorized', label: 'not-authorized (未授权/密码错)' },
  { value: 'forbidden', label: 'forbidden (权限不足)' },
  { value: 'item-not-found', label: 'item-not-found (目标不存在)' },
  { value: 'bad-request', label: 'bad-request (请求错误)' },
  { value: 'conflict', label: 'conflict (资源冲突)' },
  { value: 'internal-server-error', label: 'internal-server-error (内部错误)' },
]

const extraStats = computed(() => [
  { label: '认证成功', value: stats.authOk ?? 0, tone: 'ok' },
  { label: '认证失败', value: stats.authFail ?? 0, tone: (stats.authFail ?? 0) > 0 ? 'warn' : '' },
  { label: '消息数', value: stats.messages ?? 0 },
  { label: 'IQ 数', value: stats.iqs ?? 0 },
  { label: 'Presence', value: stats.presences ?? 0 },
  { label: '流错误', value: stats.streamErrors ?? 0, tone: (stats.streamErrors ?? 0) > 0 ? 'err' : '' },
  { label: '离线队列', value: stats.offlineQueued ?? 0 },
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
    port: Number(config.port) || 5222,
    transport: 'tcp',
    domain: config.domain,
    tlsPolicy: config.tlsPolicy,
    certsDir: config.certsDir,
    allowPlainWithoutTLS: Boolean(config.allowPlainWithoutTLS),
    users: Array.isArray(config.users) ? config.users.map((u) => ({ ...u })) : [],
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (Array.isArray(p.messages)) messages.value = p.messages
  if (p.rosters && typeof p.rosters === 'object') rosters.value = p.rosters
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, ...rest } = p.config
    Object.assign(config, rest)
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    syncGov(governance)
  } else if (p.config?.users && !includeConfig) {
    config.users = p.config.users.map((u) => ({ ...u }))
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success('XMPP 配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('连接控制与异常注入已保存并生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 XMPP 配置文件', '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('xmpp-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success('已另存为') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认') } catch (e) { ElMessage.error(formatError(e)) } }

async function upsertUser() {
  if (!userForm.username.trim() || !userForm.password) return ElMessage.warning('请填写用户名和密码')
  try {
    applyData(await invoke('upsert_user', { ...userForm }), false)
    userForm.username = ''
    userForm.password = ''
    userForm.displayName = ''
    ElMessage.success('用户已保存')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteUser(username) {
  try {
    applyData(await invoke('delete_user', { username }), false)
    ElMessage.success(`已删除用户 ${username}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendServerMsg() {
  if (!msgForm.body.trim()) return ElMessage.warning('请输入消息内容')
  try {
    const r = await invoke('send_message', { ...msgForm })
    applyData(r, false)
    msgForm.body = ''
    ElMessage.success(`已发往 ${r?.sentCount ?? 0} 个在线会话`)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function clearMessages() {
  try { applyData(await invoke('clear_messages'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('xmpp:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="用户、在线会话与消息" name="users">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>账户列表（域名：{{ config.domain }}）</span>
            <div class="toolbar-group">
              <el-input v-model="userForm.username" placeholder="用户名" class="mono" style="width: 110px" size="small" />
              <el-input v-model="userForm.password" placeholder="密码" show-password class="mono" style="width: 120px" size="small" />
              <el-input v-model="userForm.displayName" placeholder="显示名" style="width: 110px" size="small" />
              <el-button size="small" type="primary" :icon="Plus" @click="upsertUser">添加/更新</el-button>
            </div>
          </div>
          <el-table :data="config.users" border stripe size="small" max-height="145" empty-text="暂无账户">
            <el-table-column prop="username" label="用户名" width="140" class-name="mono" />
            <el-table-column label="Bare JID" min-width="200" class-name="mono">
              <template #default="{ row }">{{ row.username }}@{{ config.domain }}</template>
            </el-table-column>
            <el-table-column prop="displayName" label="显示名" width="130" />
            <el-table-column label="密码" width="120" class-name="mono">
              <template #default>••••••</template>
            </el-table-column>
            <el-table-column label="操作" width="70" align="center">
              <template #default="{ row }">
                <el-button link type="danger" size="small" :icon="Delete" @click="deleteUser(row.username)">删</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>在线会话（{{ sessions.length }}）</span>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
          </div>
          <el-table :data="sessions" border stripe size="small" max-height="155" empty-text="暂无客户端会话">
            <el-table-column prop="jid" label="Full JID" min-width="200" class-name="mono">
              <template #default="{ row }">{{ row.jid || row.bareJid || '(未认证)' }}</template>
            </el-table-column>
            <el-table-column prop="remoteAddr" label="对端地址" width="150" class-name="mono" />
            <el-table-column prop="stage" label="阶段" width="96" align="center" />
            <el-table-column label="TLS / SASL" width="130" align="center" class-name="mono">
              <template #default="{ row }">
                <el-tag :type="row.tlsActive ? 'success' : 'info'" size="small">{{ row.tlsActive ? 'TLS' : '明文' }}</el-tag>
                <span v-if="row.saslMechanism" style="margin-left: 4px; font-size: 11px">{{ row.saslMechanism }}</span>
              </template>
            </el-table-column>
            <el-table-column label="状态" width="120" align="center">
              <template #default="{ row }">
                <el-tag :type="row.available ? 'success' : 'info'" size="small">{{ row.available ? (row.show || '在线') : '未上线' }}</el-tag>
                <span v-if="row.statusText" class="muted" style="font-size: 11px; margin-left: 4px">{{ row.statusText }}</span>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="64" align="center">
              <template #default="{ row }"><el-button link type="danger" size="small" @click="disconnectConn(row.id)">断开</el-button></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>消息路由记录与服务端推送（{{ messages.length }}）</span>
            <el-button size="small" :icon="Delete" @click="clearMessages">清空记录</el-button>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <el-input v-model="msgForm.to" placeholder="目标 JID（留空广播全部在线会话）" class="mono" style="width: 240px" size="small" />
            <el-select v-model="msgForm.type" style="width: 108px" size="small">
              <el-option value="headline" label="headline" />
              <el-option value="chat" label="chat" />
              <el-option value="normal" label="normal" />
            </el-select>
            <el-input v-model="msgForm.subject" placeholder="主题(可选)" style="width: 130px" size="small" />
            <el-input v-model="msgForm.body" placeholder="输入推送消息正文" style="flex: 1; min-width: 180px" size="small" @keyup.enter="sendServerMsg" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendServerMsg">发送</el-button>
          </div>
          <el-table :data="messages" border stripe size="small" max-height="190" empty-text="暂无消息记录">
            <el-table-column prop="time" label="时间" width="78" class-name="mono" />
            <el-table-column prop="type" label="类型" width="80" align="center" class-name="mono" />
            <el-table-column prop="from" label="From" min-width="150" class-name="mono" />
            <el-table-column prop="to" label="To" min-width="150" class-name="mono" />
            <el-table-column label="正文" min-width="200">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-word">{{ row.body }}</div>
              </template>
            </el-table-column>
            <el-table-column prop="status" label="状态" width="96" align="center" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        identity-label="JID / 认证状态"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="JID/机制名或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (xmpp-server.json)</span></div>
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
        <div class="section-title">监听与安全策略（RFC 6120 / RFC 6121 / RFC 7590）</div>
        <el-form inline label-width="120px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="域名 (Domain)"><el-input v-model="config.domain" :disabled="running" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item label="STARTTLS 策略">
            <el-select v-model="config.tlsPolicy" :disabled="running" style="width: 150px">
              <el-option value="optional" label="optional (可选)" />
              <el-option value="required" label="required (强制)" />
              <el-option value="disabled" label="disabled (禁用)" />
            </el-select>
          </el-form-item>
          <el-form-item label="明文允许 PLAIN"><el-switch v-model="config.allowPlainWithoutTLS" /></el-form-item>
          <el-form-item label="证书目录"><el-input v-model="config.certsDir" :disabled="running" class="mono" style="width: 280px" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 8px">当前 TLS 证书：{{ certPath }}（TLS 1.2+ 自签名 ECDSA P-256，启动时自动生成并复用）</div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
