<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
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

const opOptions = computed(() => [
  { value: 'AUTH', label: tr('AUTH (SASL 认证)', 'AUTH (SASL Auth)') },
  { value: 'IQ_PING', label: 'IQ_PING (XEP-0199 Ping)' },
  { value: 'IQ_ROSTER', label: tr('IQ_ROSTER (名册 get/set)', 'IQ_ROSTER (get/set)') },
  { value: 'IQ_DISCO', label: 'IQ_DISCO (disco#info/items)' },
  { value: 'MESSAGE', label: tr('MESSAGE (即时消息路由)', 'MESSAGE (IM Routing)') },
  { value: 'PRESENCE', label: tr('PRESENCE (在线状态)', 'PRESENCE (Status)') },
])

const errorCodeOptions = computed(() => [
  { value: 'service-unavailable', label: tr('service-unavailable (服务不可用)', 'service-unavailable') },
  { value: 'not-authorized', label: tr('not-authorized (未授权/密码错)', 'not-authorized') },
  { value: 'forbidden', label: tr('forbidden (权限不足)', 'forbidden') },
  { value: 'item-not-found', label: tr('item-not-found (目标不存在)', 'item-not-found') },
  { value: 'bad-request', label: tr('bad-request (请求错误)', 'bad-request') },
  { value: 'conflict', label: tr('conflict (资源冲突)', 'conflict') },
  { value: 'internal-server-error', label: tr('internal-server-error (内部错误)', 'internal-server-error') },
])

const extraStats = computed(() => [
  { label: tr('认证成功', 'Auth OK'), value: stats.authOk ?? 0, tone: 'ok' },
  { label: tr('认证失败', 'Auth Fail'), value: stats.authFail ?? 0, tone: (stats.authFail ?? 0) > 0 ? 'warn' : '' },
  { label: tr('消息数', 'Messages'), value: stats.messages ?? 0 },
  { label: tr('IQ 数', 'IQs'), value: stats.iqs ?? 0 },
  { label: 'Presence', value: stats.presences ?? 0 },
  { label: tr('流错误', 'Stream Errors'), value: stats.streamErrors ?? 0, tone: (stats.streamErrors ?? 0) > 0 ? 'err' : '' },
  { label: tr('离线队列', 'Offline Queue'), value: stats.offlineQueued ?? 0 },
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
    ElMessage.success(tr('XMPP 配置已保存并实时生效', 'XMPP config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入已保存并生效', 'Connection controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 XMPP 配置文件', 'Select XMPP Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('xmpp-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

async function upsertUser() {
  if (!userForm.username.trim() || !userForm.password) return ElMessage.warning(tr('请填写用户名和密码', 'Username and password are required'))
  try {
    applyData(await invoke('upsert_user', { ...userForm }), false)
    userForm.username = ''
    userForm.password = ''
    userForm.displayName = ''
    ElMessage.success(tr('用户已保存', 'User saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteUser(username) {
  try {
    applyData(await invoke('delete_user', { username }), false)
    ElMessage.success(tr(`已删除用户 ${username}`, `Deleted user ${username}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendServerMsg() {
  if (!msgForm.body.trim()) return ElMessage.warning(tr('请输入消息内容', 'Message body is required'))
  try {
    const r = await invoke('send_message', { ...msgForm })
    applyData(r, false)
    msgForm.body = ''
    ElMessage.success(tr(`已发往 ${r?.sentCount ?? 0} 个在线会话`, `Sent to ${r?.sentCount ?? 0} active session(s)`))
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
    <el-tab-pane :label="tr('用户、在线会话与消息', 'Users, Sessions & Messages')" name="users">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`账户列表（域名：${config.domain}）`, `Accounts (Domain: ${config.domain})`) }}</span>
            <div class="toolbar-group">
              <el-input v-model="userForm.username" :placeholder="tr('用户名', 'Username')" class="mono" style="width: 110px" size="small" />
              <el-input v-model="userForm.password" :placeholder="tr('密码', 'Password')" show-password class="mono" style="width: 120px" size="small" />
              <el-input v-model="userForm.displayName" :placeholder="tr('显示名', 'Display Name')" style="width: 115px" size="small" />
              <el-button size="small" type="primary" :icon="Plus" @click="upsertUser">{{ tr('添加/更新', 'Add / Update') }}</el-button>
            </div>
          </div>
          <el-table :data="config.users" border stripe size="small" max-height="145" :empty-text="tr('暂无账户', 'No accounts')">
            <el-table-column prop="username" :label="tr('用户名', 'Username')" width="140" class-name="mono" />
            <el-table-column label="Bare JID" min-width="200" class-name="mono">
              <template #default="{ row }">{{ row.username }}@{{ config.domain }}</template>
            </el-table-column>
            <el-table-column prop="displayName" :label="tr('显示名', 'Display Name')" width="130" />
            <el-table-column :label="tr('密码', 'Password')" width="120" class-name="mono">
              <template #default>••••••</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Act')" width="70" align="center">
              <template #default="{ row }">
                <el-button link type="danger" size="small" :icon="Delete" @click="deleteUser(row.username)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`在线会话（${sessions.length}）`, `Online Sessions (${sessions.length})`) }}</span>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
          <el-table :data="sessions" border stripe size="small" max-height="155" :empty-text="tr('暂无客户端会话', 'No client sessions')">
            <el-table-column prop="jid" label="Full JID" min-width="200" class-name="mono">
              <template #default="{ row }">{{ row.jid || row.bareJid || tr('(未认证)', '(unauth)') }}</template>
            </el-table-column>
            <el-table-column prop="remoteAddr" :label="tr('对端地址', 'Remote Address')" width="150" class-name="mono" />
            <el-table-column prop="stage" :label="tr('阶段', 'Stage')" width="102" align="center">
              <template #default="{ row }">{{ mapStatus(row.stage) }}</template>
            </el-table-column>
            <el-table-column label="TLS / SASL" width="130" align="center" class-name="mono">
              <template #default="{ row }">
                <el-tag :type="row.tlsActive ? 'success' : 'info'" size="small">{{ row.tlsActive ? 'TLS' : tr('明文', 'Plain') }}</el-tag>
                <span v-if="row.saslMechanism" style="margin-left: 4px; font-size: 11px">{{ row.saslMechanism }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="tr('状态', 'Status')" width="128" align="center">
              <template #default="{ row }">
                <el-tag :type="row.available ? 'success' : 'info'" size="small">{{ row.available ? (row.show || tr('在线', 'Online')) : tr('未上线', 'Offline') }}</el-tag>
                <span v-if="row.statusText" class="muted" style="font-size: 11px; margin-left: 4px">{{ row.statusText }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Act')" width="90" align="center">
              <template #default="{ row }"><el-button link type="danger" size="small" @click="disconnectConn(row.id)">{{ tr('断开', 'Disconnect') }}</el-button></template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`消息路由记录与服务端推送（${messages.length}）`, `Routed Messages & Server Push (${messages.length})`) }}</span>
            <el-button size="small" :icon="Delete" @click="clearMessages">{{ tr('清空记录', 'Clear') }}</el-button>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <el-input v-model="msgForm.to" :placeholder="tr('目标 JID（留空广播全部在线会话）', 'Target JID (blank = broadcast)')" class="mono" style="width: 245px" size="small" />
            <el-select v-model="msgForm.type" style="width: 108px" size="small">
              <el-option value="headline" label="headline" />
              <el-option value="chat" label="chat" />
              <el-option value="normal" label="normal" />
            </el-select>
            <el-input v-model="msgForm.subject" :placeholder="tr('主题(可选)', 'Subject (opt.)')" style="width: 130px" size="small" />
            <el-input v-model="msgForm.body" :placeholder="tr('输入推送消息正文', 'Enter message body')" style="flex: 1; min-width: 180px" size="small" @keyup.enter="sendServerMsg" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendServerMsg">{{ tr('发送', 'Send') }}</el-button>
          </div>
          <el-table :data="messages" border stripe size="small" max-height="190" :empty-text="tr('暂无消息记录', 'No message records')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="78" class-name="mono" />
            <el-table-column prop="type" :label="tr('类型', 'Type')" width="80" align="center" class-name="mono" />
            <el-table-column prop="from" label="From" min-width="150" class-name="mono" />
            <el-table-column prop="to" label="To" min-width="150" class-name="mono" />
            <el-table-column :label="tr('正文', 'Body')" min-width="200">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-word">{{ row.body }}</div>
              </template>
            </el-table-column>
            <el-table-column prop="status" :label="tr('状态', 'Status')" width="102" align="center">
              <template #default="{ row }">{{ mapStatus(row.status) }}</template>
            </el-table-column>
          </el-table>
        </div>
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
        :identity-label="tr('JID / 认证状态', 'JID / Auth Status')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('JID/机制名或空=全部', 'JID/mechanism or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (xmpp-server.json)', 'Defaults to protocolSim/xmpp-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与安全策略（RFC 6120 / RFC 6121 / RFC 7590）', 'Listen & Security Policy (RFC 6120 / 6121 / 7590)') }}</div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('域名 (Domain)', 'Domain')"><el-input v-model="config.domain" :disabled="running" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item :label="tr('STARTTLS 策略', 'STARTTLS Policy')">
            <el-select v-model="config.tlsPolicy" :disabled="running" style="width: 160px">
              <el-option value="optional" :label="tr('optional (可选)', 'optional')" />
              <el-option value="required" :label="tr('required (强制)', 'required')" />
              <el-option value="disabled" :label="tr('disabled (禁用)', 'disabled')" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('明文允许 PLAIN', 'Allow PLAIN w/o TLS')"><el-switch v-model="config.allowPlainWithoutTLS" /></el-form-item>
          <el-form-item :label="tr('证书目录', 'Certs Directory')"><el-input v-model="config.certsDir" :disabled="running" class="mono" style="width: 280px" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 8px">{{ tr(`当前 TLS 证书：${certPath}（TLS 1.2+ 自签名 ECDSA P-256，启动时自动生成并复用）`, `Current TLS cert: ${certPath} (TLS 1.2+ self-signed ECDSA P-256, auto-generated & reused)`) }}</div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
