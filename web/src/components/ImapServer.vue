<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, View } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('mailboxes')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const accounts = ref([])
const storeStats = reactive({ accountCount: 0, totalMessages: 0, totalUnread: 0, totalBytes: 0 })

const selectedUser = ref('alice@example.com')
const selectedFolder = ref('INBOX')
const folders = ref([])
const messages = ref([])
const activeMessage = ref(null)
const previewTab = ref('text')
const newFolderName = ref('')
const renameTarget = ref('')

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
  activeIdle: 0,
  fetched: 0,
  appended: 0,
  expunged: 0,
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
  port: 143,
  transport: 'tcp',
  greeting: 'ProtocolSim IMAP4rev1 Server (RFC 3501/2177, No TLS) ready',
  maxLiteralBytes: 16777216,
  idleTimeoutSec: 1800,
  maxIdleWaitSec: 1740,
  allowPlainLogin: true,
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
  { value: 'CAPABILITY', label: 'CAPABILITY' },
  { value: 'LOGIN', label: 'LOGIN' },
  { value: 'AUTHENTICATE', label: 'AUTHENTICATE' },
  { value: 'SELECT', label: 'SELECT' },
  { value: 'EXAMINE', label: 'EXAMINE' },
  { value: 'LIST', label: 'LIST' },
  { value: 'LSUB', label: 'LSUB' },
  { value: 'STATUS', label: 'STATUS' },
  { value: 'APPEND', label: 'APPEND' },
  { value: 'SEARCH', label: 'SEARCH' },
  { value: 'FETCH', label: 'FETCH' },
  { value: 'STORE', label: 'STORE' },
  { value: 'COPY', label: 'COPY' },
  { value: 'MOVE', label: 'MOVE' },
  { value: 'EXPUNGE', label: 'EXPUNGE' },
  { value: 'CLOSE', label: 'CLOSE' },
  { value: 'IDLE', label: 'IDLE (RFC 2177)' },
  { value: 'NOOP', label: 'NOOP' },
  { value: 'CHECK', label: 'CHECK' },
])

const errorCodeOptions = computed(() => [
  { value: 'NO', label: tr('NO (操作失败/拒绝)', 'NO (Operational failure / rejected)') },
  { value: 'BAD', label: tr('BAD (协议语法/命令错误)', 'BAD (Protocol syntax error)') },
])

const extraStats = computed(() => [
  { label: tr('登录成功', 'Login OK'), value: stats.loginOk ?? 0, tone: 'ok' },
  { label: tr('登录失败', 'Login Fail'), value: stats.loginFail ?? 0, tone: (stats.loginFail ?? 0) > 0 ? 'warn' : '' },
  { label: tr('活跃 IDLE', 'Active IDLE'), value: stats.activeIdle ?? 0, tone: (stats.activeIdle ?? 0) > 0 ? 'ok' : '' },
  { label: tr('FETCH 次数', 'Fetched'), value: stats.fetched ?? 0 },
  { label: tr('APPEND 次数', 'Appended'), value: stats.appended ?? 0 },
  { label: tr('EXPUNGE 移除', 'Expunged'), value: stats.expunged ?? 0 },
  { label: tr('TLS 拒绝 (NO)', 'TLS Rejected'), value: stats.tlsRejected ?? 0 },
  { label: tr('共享邮箱邮件', 'Shared Mail'), value: `${storeStats.totalMessages} (${storeStats.totalUnread} ${tr('未读', 'unread')})` },
])

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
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
  return {
    host: config.host,
    port: Number(config.port) || 143,
    transport: 'tcp',
    greeting: config.greeting,
    maxLiteralBytes: Number(config.maxLiteralBytes) || 16777216,
    idleTimeoutSec: Number(config.idleTimeoutSec) || 1800,
    maxIdleWaitSec: Number(config.maxIdleWaitSec) || 1740,
    allowPlainLogin: Boolean(config.allowPlainLogin),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (p.storeStats) Object.assign(storeStats, p.storeStats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.accounts)) {
    accounts.value = p.accounts
    if (accounts.value.length > 0 && !accounts.value.some((a) => a.email === selectedUser.value)) {
      selectedUser.value = accounts.value[0].email
    }
    const curAcc = accounts.value.find((a) => a.email === selectedUser.value)
    if (curAcc && Array.isArray(curAcc.folders)) {
      folders.value = curAcc.folders
      if (folders.value.length && !folders.value.some((f) => f.name === selectedFolder.value)) {
        selectedFolder.value = folders.value[0].name
      }
    }
  }
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, ...rest } = p.config
    Object.assign(config, rest)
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

async function toggleFlag(row, flag) {
  const has = (row.flags || []).includes(flag)
  try {
    await invoke('set_message_flags', {
      user: selectedUser.value,
      folder: selectedFolder.value,
      uid: row.uid,
      mode: has ? 'remove' : 'add',
      flags: [flag],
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

async function renameFolder() {
  const next = renameTarget.value.trim()
  if (!next || selectedFolder.value.toUpperCase() === 'INBOX') return
  try {
    applyData(await invoke('rename_folder', { user: selectedUser.value, oldName: selectedFolder.value, newName: next }), false)
    selectedFolder.value = next
    renameTarget.value = ''
    await loadMailboxMessages()
    ElMessage.success(tr('已重命名文件夹', 'Folder renamed'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteFolder(name) {
  try {
    applyData(await invoke('delete_folder', { user: selectedUser.value, name }), false)
    selectedFolder.value = 'INBOX'
    await loadMailboxMessages()
    ElMessage.success(tr(`已删除文件夹 ${name}`, `Deleted folder ${name}`))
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
    ElMessage.success(tr('IMAP 配置已保存并生效', 'IMAP config saved and applied'))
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
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 IMAP 配置文件', 'Select IMAP Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('imap-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
watch(tab, (next) => { if (next === 'mailboxes') loadMailboxMessages() })

let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  await loadMailboxMessages()
  unsubs.push(onEvent('imap:data', (p) => {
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
    <el-tab-pane :label="tr('共享邮箱与文件夹', 'Shared Mailboxes & Folders')" name="mailboxes">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <span>{{ tr('共享邮箱浏览（SMTP / POP3 / IMAP 实时互通）', 'Shared Mailbox Browser (SMTP / POP3 / IMAP)') }}</span>
              <el-tag type="warning" size="small">{{ tr('纯明文 TCP · 无 TLS', 'Plain TCP · No TLS') }}</el-tag>
            </div>
            <div class="toolbar-group">
              <el-select v-model="selectedUser" size="small" class="mono" style="width: 195px" @change="onSelectMailbox">
                <el-option v-for="a in accounts" :key="a.email" :value="a.email" :label="`${a.email} (${a.unreadCount}/${a.messageCount})`" />
              </el-select>
              <el-input v-model="newFolderName" size="small" :placeholder="tr('新文件夹名', 'New folder')" style="width: 112px" @keyup.enter="createFolder" />
              <el-button size="small" :icon="Plus" @click="createFolder">{{ tr('建夹', 'Add') }}</el-button>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>

          <div style="display: flex; gap: 10px; flex-wrap: wrap; align-items: stretch">
            <div style="width: 220px; min-width: 185px; border: 1px solid var(--border-color, #e4e7ed); border-radius: 4px; padding: 6px; overflow: auto; max-height: 260px">
              <div
                v-for="f in folders"
                :key="f.name"
                style="display: flex; align-items: center; justify-content: space-between; padding: 4px 6px; border-radius: 4px; cursor: pointer; font-size: 12px"
                :style="{ background: f.name === selectedFolder ? 'var(--el-color-primary-light-9, #ecf5ff)' : 'transparent', fontWeight: f.name === selectedFolder ? '600' : '400' }"
                @click="selectedFolder = f.name; loadMailboxMessages()"
              >
                <span class="mono">{{ f.name }}</span>
                <div style="display: flex; align-items: center; gap: 4px">
                  <el-tag size="small" type="info">{{ f.unseen }}/{{ f.exists }}</el-tag>
                  <el-button v-if="f.name.toUpperCase() !== 'INBOX'" link type="danger" size="small" :icon="Delete" @click.stop="deleteFolder(f.name)" />
                </div>
              </div>
            </div>

            <div style="flex: 1; min-width: 360px; display: flex; flex-direction: column; gap: 6px">
              <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 6px">
                <span class="mono muted" style="font-size: 12px">{{ selectedUser }} / {{ selectedFolder }}</span>
                <div class="toolbar-group">
                  <template v-if="selectedFolder.toUpperCase() !== 'INBOX'">
                    <el-input v-model="renameTarget" size="small" :placeholder="tr('重命名为...', 'Rename to...')" style="width: 120px" @keyup.enter="renameFolder" />
                    <el-button size="small" @click="renameFolder">{{ tr('改名', 'Rename') }}</el-button>
                  </template>
                  <el-button size="small" :icon="Delete" @click="clearFolder">{{ tr('清空文件夹', 'Clear Folder') }}</el-button>
                </div>
              </div>
              <el-table :data="messages" border stripe size="small" max-height="220" :empty-text="tr('当前文件夹暂无邮件', 'No messages in this folder')">
                <el-table-column prop="uid" label="UID" width="56" align="right" class-name="mono" />
                <el-table-column prop="from" label="From" min-width="145" class-name="mono" show-overflow-tooltip />
                <el-table-column :label="tr('主题', 'Subject')" min-width="165" show-overflow-tooltip>
                  <template #default="{ row }">
                    <span :style="{ fontWeight: (row.flags || []).includes('\\Seen') ? '400' : '600' }">{{ row.subject || tr('(无主题)', '(no subject)') }}</span>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('附件', 'Att')" width="52" align="center">
                  <template #default="{ row }">
                    <el-tag v-if="row.hasAttachments" size="small" type="warning">{{ row.attachmentCount }}</el-tag>
                    <span v-else class="muted">—</span>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('大小', 'Size')" width="74" align="right" class-name="mono">
                  <template #default="{ row }">{{ fmtBytes(row.size) }}</template>
                </el-table-column>
                <el-table-column :label="tr('标记', 'Flags')" width="125" show-overflow-tooltip>
                  <template #default="{ row }">
                    <span class="mono" style="font-size: 11px">{{ (row.flags || []).join(' ') || '-' }}</span>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('操作', 'Actions')" width="180" align="center">
                  <template #default="{ row }">
                    <el-button link type="primary" size="small" :icon="View" @click="viewMessage(row)">{{ tr('看', 'View') }}</el-button>
                    <el-button link size="small" @click="toggleFlag(row, '\\Seen')">{{ (row.flags || []).includes('\\Seen') ? tr('未读', 'Unseen') : tr('已读', 'Seen') }}</el-button>
                    <el-button link type="warning" size="small" @click="toggleFlag(row, '\\Flagged')">★</el-button>
                    <el-button link type="danger" size="small" @click="deleteMessage(row)">{{ tr('删', 'Del') }}</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </div>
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
                [{{ att.partNumber }}] {{ att.filename }} ({{ att.contentType }}, {{ fmtBytes(att.size) }})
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
        :identity-label="tr('用户 / 选中文件夹', 'User / Selected Folder')"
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
        :target-placeholder="tr('IP/邮箱/文件夹或空=全部', 'IP/email/folder or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 imap-server.json', 'Saved independently as imap-server.json') }}</span>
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
          <span>{{ tr('监听与策略（RFC 3501 / RFC 2177 IDLE）', 'Listen & Policy (RFC 3501 / RFC 2177 IDLE)') }}</span>
          <el-tag type="warning" size="small">{{ tr('不实现 TLS / STARTTLS（返回 NO）', 'No TLS / STARTTLS (returns NO)') }}</el-tag>
        </div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('欢迎语 (* OK)', 'Greeting (* OK)')"><el-input v-model="config.greeting" style="width: 310px" /></el-form-item>
          <el-form-item :label="tr('最大字面量 (B)', 'Max Literal (B)')"><el-input-number v-model="config.maxLiteralBytes" :min="65536" :step="1048576" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="7200" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('IDLE 上限 (s)', 'Max IDLE Wait (s)')"><el-input-number v-model="config.maxIdleWaitSec" :min="10" :max="7200" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('允许明文 LOGIN', 'Allow Plain LOGIN')"><el-switch v-model="config.allowPlainLogin" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
