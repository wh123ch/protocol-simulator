<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, View } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('mailboxes')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const accounts = ref([])
const deliveries = ref([])
const storeStats = reactive({ accountCount: 0, totalMessages: 0, totalUnread: 0, totalBytes: 0 })

const selectedUser = ref('alice@example.com')
const selectedFolder = ref('INBOX')
const folders = ref([])
const messages = ref([])
const activeMessage = ref(null)
const previewTab = ref('text')
const newFolderName = ref('')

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
  delivered: 0,
  rejectedRcpt: 0,
  dataBytes: 0,
  tlsRejected: 0,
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
  port: 25,
  transport: 'tcp',
  domain: 'example.com',
  relayDomainsText: 'example.com\nlocal.test',
  greeting: 'ProtocolSim SMTP Server (RFC 5321/5322/4954, No TLS) ready',
  maxMessageSize: 10485760,
  maxRecipients: 100,
  requireAuth: false,
  allowRelay: false,
  autoCreateMailbox: false,
  saveToSent: true,
  idleTimeoutSec: 300,
  governance: defaultGovernance(),
})

const accountForm = reactive({
  email: '',
  password: '',
  displayName: '',
  enabled: true,
  quotaMB: 100,
})

const opOptions = computed(() => [
  { value: 'EHLO', label: 'EHLO / HELO' },
  { value: 'AUTH', label: tr('AUTH (SASL 认证)', 'AUTH (SASL Auth)') },
  { value: 'MAIL', label: 'MAIL FROM' },
  { value: 'RCPT', label: 'RCPT TO' },
  { value: 'DATA', label: tr('DATA (开始收信)', 'DATA (Begin Body)') },
  { value: 'RSET', label: 'RSET' },
  { value: 'VRFY', label: 'VRFY' },
  { value: 'EXPN', label: 'EXPN' },
  { value: 'NOOP', label: 'NOOP' },
])

const errorCodeOptions = computed(() => [
  { value: '450', label: tr('450 (邮箱暂时不可用)', '450 (Mailbox temporarily unavailable)') },
  { value: '451', label: tr('451 (本地处理错误)', '451 (Local error in processing)') },
  { value: '452', label: tr('452 (存储不足/收件人超限)', '452 (Insufficient storage)') },
  { value: '421', label: tr('421 (服务不可用关闭连接)', '421 (Service unavailable)') },
  { value: '500', label: tr('500 (语法错误)', '500 (Syntax error)') },
  { value: '503', label: tr('503 (命令顺序错误)', '503 (Bad sequence)') },
  { value: '530', label: tr('530 (需要身份认证)', '530 (Authentication required)') },
  { value: '535', label: tr('535 (认证凭据无效)', '535 (Auth credentials invalid)') },
  { value: '550', label: tr('550 (用户不存在/拒收)', '550 (Mailbox unavailable / rejected)') },
  { value: '552', label: tr('552 (邮件过大)', '552 (Message size exceeded)') },
  { value: '554', label: tr('554 (事务失败)', '554 (Transaction failed)') },
])

const extraStats = computed(() => [
  { label: tr('认证成功', 'Auth OK'), value: stats.authOk ?? 0, tone: 'ok' },
  { label: tr('认证失败', 'Auth Fail'), value: stats.authFail ?? 0, tone: (stats.authFail ?? 0) > 0 ? 'warn' : '' },
  { label: tr('成功投递', 'Delivered'), value: stats.delivered ?? 0, tone: 'ok' },
  { label: tr('拒收 RCPT', 'Rejected RCPT'), value: stats.rejectedRcpt ?? 0, tone: (stats.rejectedRcpt ?? 0) > 0 ? 'warn' : '' },
  { label: tr('DATA 流量', 'DATA Volume'), value: fmtBytes(stats.dataBytes ?? 0) },
  { label: tr('TLS 拒绝 (502)', 'TLS Rejected'), value: stats.tlsRejected ?? 0 },
  { label: tr('共享邮箱邮件', 'Shared Mail'), value: `${storeStats.totalMessages} (${storeStats.totalUnread} ${tr('未读', 'unread')})` },
])

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function deliveryStatusLabel(st) {
  switch (st) {
    case 'delivered': return tr('已投递', 'Delivered')
    case 'partial': return tr('部分投递', 'Partial')
    case 'rejected': return tr('已拒收', 'Rejected')
    default: return mapStatus(st)
  }
}

function deliveryTagType(st) {
  if (st === 'delivered') return 'success'
  if (st === 'partial') return 'warning'
  return 'danger'
}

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
  const relays = String(config.relayDomainsText || '')
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    host: config.host,
    port: Number(config.port) || 25,
    transport: 'tcp',
    domain: config.domain,
    relayDomains: relays.length ? relays : [config.domain || 'example.com'],
    greeting: config.greeting,
    maxMessageSize: Number(config.maxMessageSize) || 10485760,
    maxRecipients: Number(config.maxRecipients) || 100,
    requireAuth: Boolean(config.requireAuth),
    allowRelay: Boolean(config.allowRelay),
    autoCreateMailbox: Boolean(config.autoCreateMailbox),
    saveToSent: Boolean(config.saveToSent),
    idleTimeoutSec: Number(config.idleTimeoutSec) || 300,
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (p.storeStats) Object.assign(storeStats, p.storeStats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.deliveries)) deliveries.value = p.deliveries
  if (Array.isArray(p.accounts)) {
    accounts.value = p.accounts
    if (accounts.value.length > 0 && !accounts.value.some((a) => a.email === selectedUser.value)) {
      selectedUser.value = accounts.value[0].email
    }
    const curAcc = accounts.value.find((a) => a.email === selectedUser.value)
    if (curAcc && Array.isArray(curAcc.folders)) {
      folders.value = curAcc.folders
    }
  }
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, relayDomains, users, ...rest } = p.config
    Object.assign(config, rest)
    config.relayDomainsText = Array.isArray(relayDomains) ? relayDomains.join('\n') : 'example.com'
    syncGov(governance)
  }
}

async function loadMailboxMessages() {
  if (!selectedUser.value) {
    messages.value = []
    return
  }
  try {
    const r = await invoke('list_messages', { user: selectedUser.value, folder: selectedFolder.value || 'INBOX' })
    messages.value = Array.isArray(r?.messages) ? r.messages : []
  } catch {
    messages.value = []
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
    if (tab.value === 'mailboxes') {
      await loadMailboxMessages()
    }
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function onSelectMailbox() {
  const curAcc = accounts.value.find((a) => a.email === selectedUser.value)
  folders.value = curAcc?.folders || []
  if (folders.value.length && !folders.value.some((f) => f.name === selectedFolder.value)) {
    selectedFolder.value = folders.value[0].name
  }
  activeMessage.value = null
  await loadMailboxMessages()
}

async function viewMessage(row) {
  try {
    const r = await invoke('get_message', { user: selectedUser.value, folder: selectedFolder.value, uid: row.uid })
    activeMessage.value = r?.message || null
    previewTab.value = activeMessage.value?.textBody ? 'text' : activeMessage.value?.htmlBody ? 'html' : 'raw'
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function toggleSeen(row) {
  const isSeen = (row.flags || []).includes('\\Seen')
  try {
    await invoke('set_message_flags', {
      user: selectedUser.value,
      folder: selectedFolder.value,
      uid: row.uid,
      mode: isSeen ? 'remove' : 'add',
      flags: ['\\Seen'],
    })
    await loadSnapshot(false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteMessage(row) {
  try {
    const r = await invoke('delete_message', { user: selectedUser.value, folder: selectedFolder.value, uid: row.uid })
    messages.value = Array.isArray(r?.messages) ? r.messages : []
    if (r?.accounts) accounts.value = r.accounts
    if (r?.storeStats) Object.assign(storeStats, r.storeStats)
    if (activeMessage.value?.uid === row.uid) activeMessage.value = null
    ElMessage.success(tr('已删除邮件', 'Message deleted'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearFolder() {
  try {
    const r = await invoke('clear_folder', { user: selectedUser.value, folder: selectedFolder.value })
    messages.value = []
    if (r?.accounts) accounts.value = r.accounts
    if (r?.storeStats) Object.assign(storeStats, r.storeStats)
    activeMessage.value = null
    ElMessage.success(tr('已清空当前文件夹', 'Folder cleared'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function createFolder() {
  const name = newFolderName.value.trim()
  if (!name) return ElMessage.warning(tr('请输入文件夹名', 'Folder name is required'))
  try {
    await invoke('create_folder', { user: selectedUser.value, name })
    newFolderName.value = ''
    await loadSnapshot(false)
    ElMessage.success(tr(`已创建文件夹 ${name}`, `Created folder ${name}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearDeliveries() {
  try { applyData(await invoke('clear_deliveries'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function upsertAccount() {
  if (!accountForm.email.trim() || !accountForm.email.includes('@')) {
    return ElMessage.warning(tr('请填写有效的邮箱地址（如 user@example.com）', 'Enter a valid email address (e.g. user@example.com)'))
  }
  try {
    applyData(await invoke('upsert_account', {
      email: accountForm.email.trim(),
      password: accountForm.password,
      displayName: accountForm.displayName.trim(),
      enabled: Boolean(accountForm.enabled),
      quotaBytes: Math.max(1, Number(accountForm.quotaMB) || 100) * 1024 * 1024,
    }), false)
    accountForm.email = ''
    accountForm.password = ''
    accountForm.displayName = ''
    ElMessage.success(tr('账号已保存到共享邮箱库', 'Account saved to shared mailbox store'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteAccount(email) {
  try {
    applyData(await invoke('delete_account', { email }), false)
    await loadMailboxMessages()
    ElMessage.success(tr(`已删除账号 ${email}`, `Deleted account ${email}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('SMTP 配置已保存并生效', 'SMTP config saved and applied'))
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
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 SMTP 配置文件', 'Select SMTP Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('smtp-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
watch(tab, (next) => { if (next === 'mailboxes') loadMailboxMessages() })

let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  await loadMailboxMessages()
  unsubs.push(onEvent('smtp:data', (p) => {
    applyData(p, false)
    if (tab.value === 'mailboxes') loadMailboxMessages()
  }))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('邮箱与收件预览', 'Mailboxes & Delivery')" name="mailboxes">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr('共享邮箱预览（SMTP / POP3 / IMAP 互通）', 'Shared Mailbox Preview (SMTP / POP3 / IMAP)') }}</span>
              <el-tag type="info" size="small">{{ tr('纯明文 TCP · 无 TLS', 'Plain TCP · No TLS') }}</el-tag>
            </div>
            <div class="toolbar-group">
              <el-select v-model="selectedUser" size="small" class="mono" style="width: 195px" @change="onSelectMailbox">
                <el-option v-for="a in accounts" :key="a.email" :value="a.email" :label="`${a.email} (${a.unreadCount}/${a.messageCount})`" />
              </el-select>
              <el-select v-model="selectedFolder" size="small" class="mono" style="width: 120px" @change="loadMailboxMessages">
                <el-option v-for="f in folders" :key="f.name" :value="f.name" :label="`${f.name} (${f.exists})`" />
              </el-select>
              <el-input v-model="newFolderName" size="small" :placeholder="tr('新文件夹', 'New folder')" style="width: 108px" @keyup.enter="createFolder" />
              <el-button size="small" :icon="Plus" @click="createFolder">{{ tr('建夹', 'Add') }}</el-button>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
              <el-button size="small" :icon="Delete" @click="clearFolder">{{ tr('清空夹', 'Clear') }}</el-button>
            </div>
          </div>
          <el-table :data="messages" border stripe size="small" max-height="190" :empty-text="tr('当前文件夹暂无邮件', 'No messages in this folder')">
            <el-table-column prop="uid" label="UID" width="58" align="right" class-name="mono" />
            <el-table-column prop="from" label="From" min-width="155" class-name="mono" show-overflow-tooltip />
            <el-table-column :label="tr('主题', 'Subject')" min-width="180" show-overflow-tooltip>
              <template #default="{ row }">
                <span :style="{ fontWeight: (row.flags || []).includes('\\Seen') ? '400' : '600' }">{{ row.subject || tr('(无主题)', '(no subject)') }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="tr('附件', 'Att')" width="56" align="center">
              <template #default="{ row }">
                <el-tag v-if="row.hasAttachments" size="small" type="warning">{{ row.attachmentCount }}</el-tag>
                <span v-else class="muted">—</span>
              </template>
            </el-table-column>
            <el-table-column :label="tr('大小', 'Size')" width="78" align="right" class-name="mono">
              <template #default="{ row }">{{ fmtBytes(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="internalDate" :label="tr('时间', 'Time')" width="142" class-name="mono" />
            <el-table-column :label="tr('标记', 'Flags')" width="115" show-overflow-tooltip>
              <template #default="{ row }">
                <span class="mono" style="font-size: 11px">{{ (row.flags || []).join(' ') || '-' }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Actions')" width="142" align="center">
              <template #default="{ row }">
                <el-button link type="primary" size="small" :icon="View" @click="viewMessage(row)">{{ tr('查看', 'View') }}</el-button>
                <el-button link size="small" @click="toggleSeen(row)">{{ (row.flags || []).includes('\\Seen') ? tr('未读', 'Unread') : tr('已读', 'Read') }}</el-button>
                <el-button link type="danger" size="small" @click="deleteMessage(row)">{{ tr('删', 'Del') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div v-if="activeMessage" class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span class="mono" style="font-size: 12px">{{ activeMessage.subject || tr('(无主题)', '(no subject)') }} — UID {{ activeMessage.uid }}</span>
            <el-button size="small" @click="activeMessage = null">{{ tr('收起', 'Close') }}</el-button>
          </div>
          <div class="muted mono" style="font-size: 11px; margin-bottom: 6px; line-height: 1.5">
            <div>From: {{ activeMessage.from }}</div>
            <div>To: {{ (activeMessage.to || []).join(', ') }}<span v-if="activeMessage.cc?.length"> | Cc: {{ activeMessage.cc.join(', ') }}</span></div>
            <div v-if="activeMessage.attachments?.length">
              {{ tr('附件：', 'Attachments: ') }}
              <el-tag v-for="att in activeMessage.attachments" :key="att.partNumber" size="small" style="margin-right: 4px">
                {{ att.filename }} ({{ att.contentType }}, {{ fmtBytes(att.size) }})
              </el-tag>
            </div>
          </div>
          <el-tabs v-model="previewTab" size="small">
            <el-tab-pane :label="tr('纯文本', 'Plain Text')" name="text">
              <pre class="mono" style="margin: 0; max-height: 150px; overflow: auto; white-space: pre-wrap; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeMessage.textBody || tr('(无纯文本正文)', '(No plain text body)') }}</pre>
            </el-tab-pane>
            <el-tab-pane label="HTML" name="html">
              <pre class="mono" style="margin: 0; max-height: 150px; overflow: auto; white-space: pre-wrap; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeMessage.htmlBody || tr('(无 HTML 正文)', '(No HTML body)') }}</pre>
            </el-tab-pane>
            <el-tab-pane :label="tr('原始 RFC 5322', 'Raw RFC 5322')" name="raw">
              <pre class="mono" style="margin: 0; max-height: 180px; overflow: auto; white-space: pre-wrap; font-size: 11px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeMessage.raw }}</pre>
            </el-tab-pane>
          </el-tabs>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`最近 SMTP 投递记录（${deliveries.length}）`, `Recent SMTP Deliveries (${deliveries.length})`) }}</span>
            <el-button size="small" :icon="Delete" @click="clearDeliveries">{{ tr('清空记录', 'Clear') }}</el-button>
          </div>
          <el-table :data="deliveries" border stripe size="small" max-height="155" :empty-text="tr('暂无 SMTP 投递记录', 'No SMTP deliveries yet')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="78" class-name="mono" />
            <el-table-column prop="id" :label="tr('队列 ID', 'Queue ID')" width="96" class-name="mono" />
            <el-table-column prop="from" label="MAIL FROM" min-width="145" class-name="mono" show-overflow-tooltip />
            <el-table-column :label="tr('收件人', 'Recipients')" min-width="155" class-name="mono" show-overflow-tooltip>
              <template #default="{ row }">{{ (row.recipients || []).join(', ') }}</template>
            </el-table-column>
            <el-table-column prop="subject" :label="tr('主题', 'Subject')" min-width="150" show-overflow-tooltip />
            <el-table-column :label="tr('大小', 'Size')" width="72" align="right" class-name="mono">
              <template #default="{ row }">{{ fmtBytes(row.size) }}</template>
            </el-table-column>
            <el-table-column :label="tr('状态', 'Status')" width="92" align="center">
              <template #default="{ row }">
                <el-tag :type="deliveryTagType(row.status)" size="small">{{ deliveryStatusLabel(row.status) }}</el-tag>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('账号管理', 'Accounts')" name="accounts">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('共享邮箱账号库（供 SMTP / POP3 / IMAP 共用）', 'Shared Mailbox Accounts (SMTP / POP3 / IMAP)') }}</span>
            <div class="toolbar-group">
              <el-input v-model="accountForm.email" :placeholder="tr('邮箱地址', 'Email')" class="mono" style="width: 175px" size="small" />
              <el-input v-model="accountForm.password" :placeholder="tr('密码 (留空保留)', 'Password')" show-password class="mono" style="width: 125px" size="small" />
              <el-input v-model="accountForm.displayName" :placeholder="tr('显示名', 'Display Name')" style="width: 115px" size="small" />
              <el-input-number v-model="accountForm.quotaMB" :min="1" :max="10240" size="small" style="width: 86px" controls-position="right" />
              <span class="muted" style="font-size: 11px">MB</span>
              <el-switch v-model="accountForm.enabled" size="small" />
              <el-button size="small" type="primary" :icon="Plus" @click="upsertAccount">{{ tr('添加/更新', 'Add / Update') }}</el-button>
            </div>
          </div>
          <el-table :data="accounts" border stripe size="small" :empty-text="tr('暂无账号', 'No accounts')">
            <el-table-column prop="email" :label="tr('邮箱地址', 'Email')" min-width="190" class-name="mono" />
            <el-table-column prop="username" :label="tr('登录短名', 'Username')" width="110" class-name="mono" />
            <el-table-column prop="displayName" :label="tr('显示名', 'Display Name')" width="135" />
            <el-table-column :label="tr('状态', 'Status')" width="84" align="center">
              <template #default="{ row }">
                <el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? tr('已启用', 'Enabled') : tr('已禁用', 'Disabled') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('邮件 / 未读', 'Mail / Unread')" width="112" align="right" class-name="mono">
              <template #default="{ row }">{{ row.messageCount }} / {{ row.unreadCount }}</template>
            </el-table-column>
            <el-table-column :label="tr('已用 / 配额', 'Used / Quota')" width="142" align="right" class-name="mono">
              <template #default="{ row }">{{ fmtBytes(row.usedBytes) }} / {{ fmtBytes(row.quotaBytes) }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Act')" width="72" align="center">
              <template #default="{ row }">
                <el-button link type="danger" size="small" :icon="Delete" @click="deleteAccount(row.email)">{{ tr('删', 'Del') }}</el-button>
              </template>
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
        :identity-label="tr('认证用户 / 机制', 'Auth User / Mechanism')"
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
        :target-placeholder="tr('IP/邮箱或空=全部', 'IP/email or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 smtp-server.json', 'Saved independently as smtp-server.json') }}</span>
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
          <span>{{ tr('监听与策略（RFC 5321 / 5322 / 4954）', 'Listen & Policy (RFC 5321 / 5322 / 4954)') }}</span>
          <el-tag type="warning" size="small">{{ tr('不实现 TLS / STARTTLS（返回 502）', 'No TLS / STARTTLS (returns 502)') }}</el-tag>
        </div>
        <el-form inline label-width="150px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('主域名 (Domain)', 'Domain')"><el-input v-model="config.domain" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item :label="tr('欢迎语 (220)', 'Greeting (220)')"><el-input v-model="config.greeting" style="width: 310px" /></el-form-item>
          <el-form-item :label="tr('最大邮件 (B)', 'Max Size (B)')"><el-input-number v-model="config.maxMessageSize" :min="65536" :step="1048576" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('最大收件人', 'Max Recipients')"><el-input-number v-model="config.maxRecipients" :min="100" :max="1000" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="3600" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('强制 AUTH 认证', 'Require AUTH')"><el-switch v-model="config.requireAuth" /></el-form-item>
          <el-form-item :label="tr('允许外域中继', 'Allow Relay')"><el-switch v-model="config.allowRelay" /></el-form-item>
          <el-form-item :label="tr('自动建箱', 'Auto-Create Box')"><el-switch v-model="config.autoCreateMailbox" /></el-form-item>
          <el-form-item :label="tr('保存至 Sent', 'Save to Sent')"><el-switch v-model="config.saveToSent" /></el-form-item>
        </el-form>
        <div style="margin-bottom: 10px">
          <div class="muted" style="font-size: 12px; margin-bottom: 4px">{{ tr('本地 / 中继域名列表（每行一个）：', 'Local / Relay Domains (one per line):') }}</div>
          <el-input v-model="config.relayDomainsText" type="textarea" :rows="2" class="mono" style="max-width: 420px" />
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
