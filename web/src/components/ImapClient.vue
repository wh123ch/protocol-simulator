<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Plus, Delete, View, Promotion, Bell } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('mailbox')

const config = reactive({
  host: '127.0.0.1',
  port: 143,
  transport: 'tcp',
  username: 'alice@example.com',
  password: 'alice123',
  authMethod: 'login',
  autoLogin: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
})

const status = reactive({
  state: 'stopped',
  sessionState: 'Not Authenticated',
  connected: false,
  peer: '',
  localAddr: '',
  greeting: '',
  capabilities: [],
  authenticated: false,
  authUser: '',
  idling: false,
  selected: null,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const folders = ref([])
const messages = ref([])
const searchHits = ref([])
const idleEvents = ref([])
const activeDetail = ref(null)
const detailTab = ref('text')
const sectionQuery = ref('HEADER.FIELDS (From Subject)')
const sectionPartial = ref('')
const sectionResult = ref('')

const searchCriteria = ref('ALL')
const searchUseUID = ref(true)
const newFolderName = ref('')
const renameOld = ref('')
const renameNew = ref('')
const targetFolder = ref('Drafts')
const selectedSeqSet = ref('1')
const flagMode = ref('add')
const flagPick = ref('\\Flagged')
const storeSilent = ref(false)
const storeUseUID = ref(true)

const appendForm = reactive({
  folder: 'Drafts',
  from: 'alice@example.com',
  to: 'alice@example.com',
  subject: 'IMAP APPEND 测试草稿',
  textBody: '通过同步字面量 {N}\\r\\n 上传到 IMAP 服务器。',
  flags: ['\\Draft'],
})

const rawCmd = ref('CAPABILITY')
const lastReply = ref(null)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 143,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.folders)) folders.value = s.folders
  if (Array.isArray(s.messages)) messages.value = s.messages
  if (Array.isArray(s.searchHits)) searchHits.value = s.searchHits
  if (Array.isArray(s.idleEvents)) idleEvents.value = s.idleEvents
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 IMAP 服务端', 'Please connect to the IMAP server first'))
    return false
  }
  return true
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function refreshFolders() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('list_folders', { ref: '', pattern: '*' }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function selectFolder(name, readOnly = false) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('select_folder', { name, readOnly }), false)
    renameOld.value = name
    await fetchList()
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function queryStatus(name) {
  if (!ensureConnected()) return
  try {
    const r = await invoke('status_folder', { name })
    applySnap(r, false)
    if (r?.folderStatus) {
      ElMessage.info(`${name}: MESSAGES=${r.folderStatus.exists} UNSEEN=${r.folderStatus.unseen} RECENT=${r.folderStatus.recent} UIDNEXT=${r.folderStatus.uidNext}`)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function createFolder() {
  const name = newFolderName.value.trim()
  if (!name || !ensureConnected()) return
  try {
    applySnap(await invoke('create_folder', { name }), false)
    newFolderName.value = ''
    ElMessage.success(tr(`已创建 ${name}`, `Created ${name}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function renameFolder() {
  if (!renameOld.value || !renameNew.value.trim() || !ensureConnected()) return
  try {
    applySnap(await invoke('rename_folder', { oldName: renameOld.value, newName: renameNew.value.trim() }), false)
    renameOld.value = renameNew.value.trim()
    renameNew.value = ''
    ElMessage.success(tr('已重命名', 'Renamed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteFolder(name) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('delete_folder', { name }), false)
    ElMessage.success(tr(`已删除 ${name}`, `Deleted ${name}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function closeFolder() {
  if (!ensureConnected()) return
  try { applySnap(await invoke('close_folder'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function expungeFolder() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('expunge')
    applySnap(r, false)
    await fetchList()
    ElMessage.success(tr(`EXPUNGE 完成，移除 ${(r?.expunged || []).length} 封`, `EXPUNGE removed ${(r?.expunged || []).length} message(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function fetchList() {
  if (!ensureConnected()) return
  try { applySnap(await invoke('fetch_list', { seqSet: '1:*', useUid: false }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function runSearch() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('search', { criteria: searchCriteria.value, useUid: searchUseUID.value })
    applySnap(r, false)
    ElMessage.success(tr(`匹配 ${(r?.searchHits || []).length} 条: ${(r?.searchHits || []).join(', ') || '无'}`, `Matched ${(r?.searchHits || []).length}: ${(r?.searchHits || []).join(', ') || 'none'}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function viewDetail(row, peek = true) {
  if (!ensureConnected()) return
  try {
    const r = await invoke('fetch_message', { id: row.uid, useUid: true, peek })
    applySnap(r, false)
    activeDetail.value = r?.detail || null
    selectedSeqSet.value = String(row.uid)
    storeUseUID.value = true
    sectionResult.value = ''
    detailTab.value = activeDetail.value?.parsed?.textBody ? 'text' : 'raw'
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function fetchSection() {
  if (!activeDetail.value || !ensureConnected()) return
  try {
    const r = await invoke('fetch_section', {
      id: activeDetail.value.uid,
      section: sectionQuery.value,
      partial: sectionPartial.value,
      useUid: true,
      peek: true,
    })
    applySnap(r, false)
    sectionResult.value = r?.content ?? ''
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function applyStore(mode = flagMode.value, flags = [flagPick.value]) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('store_flags', {
      seqSet: selectedSeqSet.value.trim() || '1',
      mode,
      flags,
      silent: storeSilent.value,
      useUid: storeUseUID.value,
    }), false)
    await fetchList()
    ElMessage.success(tr('STORE 已执行', 'STORE applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function copyOrMove(move = false) {
  if (!ensureConnected()) return
  try {
    const fn = move ? 'move_messages' : 'copy_messages'
    applySnap(await invoke(fn, {
      seqSet: selectedSeqSet.value.trim() || '1',
      dstFolder: targetFolder.value,
      useUid: storeUseUID.value,
    }), false)
    if (move) await fetchList()
    ElMessage.success(move ? tr('已移动邮件', 'Messages moved') : tr('已复制邮件', 'Messages copied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function appendMail() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('append_message', {
      folder: appendForm.folder,
      from: appendForm.from,
      to: appendForm.to,
      subject: appendForm.subject,
      textBody: appendForm.textBody,
      flags: appendForm.flags,
    })
    applySnap(r, false)
    if (r?.reply) lastReply.value = { ...r.reply, time: new Date().toLocaleTimeString() }
    ElMessage.success(tr('APPEND 上传成功', 'APPEND succeeded'))
    if (status.selected?.name?.toLowerCase() === appendForm.folder.toLowerCase()) await fetchList()
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function toggleIdle() {
  if (!ensureConnected()) return
  try {
    const fn = status.idling ? 'idle_stop' : 'idle_start'
    applySnap(await invoke(fn), false)
    ElMessage.success(status.idling ? tr('已进入 IDLE 实时推送模式', 'IDLE push mode active') : tr('已发送 DONE 退出 IDLE', 'Sent DONE, IDLE terminated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearIdleEvents() {
  try { applySnap(await invoke('clear_idle_events'), false) } catch {}
}

async function sendRaw(cmdText = rawCmd.value) {
  if (!String(cmdText || '').trim() || !ensureConnected()) return
  try {
    const r = await invoke('send_raw', { cmd: String(cmdText) })
    applySnap(r, false)
    if (r?.reply) lastReply.value = { ...r.reply, time: new Date().toLocaleTimeString() }
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('imap:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <el-tag type="warning" size="small">{{ tr('纯明文 TCP · 无 TLS', 'Plain TCP · No TLS') }}</el-tag>
          <el-tag size="small" :type="status.authenticated ? 'success' : 'info'" class="mono">{{ status.sessionState }}</el-tag>
          <el-tag v-if="status.idling" type="success" effect="dark" size="small">{{ tr('IDLE 监听中', 'IDLE Active') }}</el-tag>
          <span v-if="status.selected" class="mono" style="font-size: 12px">
            {{ status.selected.name }} ({{ status.selected.readOnly ? 'RO' : 'RW' }}) EXISTS={{ status.selected.exists }} RECENT={{ status.selected.recent }}
          </span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :type="status.idling ? 'warning' : 'success'" :icon="Bell" :disabled="!running" @click="toggleIdle">
            {{ status.idling ? tr('退出 IDLE (DONE)', 'Stop IDLE (DONE)') : tr('开启 IDLE 推送', 'Start IDLE') }}
          </el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="90px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 126px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" /></el-form-item>
        <el-form-item :label="tr('认证', 'Auth')">
          <el-select v-model="config.authMethod" :disabled="running" style="width: 100px">
            <el-option value="login" label="LOGIN" />
            <el-option value="plain" label="PLAIN" />
            <el-option value="none" :label="tr('none', 'none')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('账号', 'Username')"><el-input v-model="config.username" :disabled="running || config.authMethod === 'none'" class="mono" style="width: 155px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running || config.authMethod === 'none'" show-password class="mono" style="width: 112px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('邮箱浏览与操作', 'Folders & Messages')" name="mailbox">
        <div style="display: flex; gap: 10px; height: 100%; overflow: auto; flex-wrap: wrap">
          <!-- Left: Folder Tree -->
          <div class="section-card" style="width: 245px; min-width: 215px; margin-bottom: 0; display: flex; flex-direction: column; gap: 6px">
            <div class="section-title">
              <span>{{ tr('文件夹树 (LIST)', 'Folders (LIST)') }}</span>
              <el-button size="small" :icon="Refresh" :disabled="!running" @click="refreshFolders" />
            </div>
            <div style="display: flex; gap: 4px">
              <el-input v-model="newFolderName" size="small" :placeholder="tr('新文件夹', 'New folder')" @keyup.enter="createFolder" />
              <el-button size="small" :icon="Plus" :disabled="!running" @click="createFolder" />
            </div>
            <div style="flex: 1; overflow: auto; max-height: 240px; border: 1px solid var(--border-color, #e4e7ed); border-radius: 4px; padding: 4px">
              <div
                v-for="f in folders"
                :key="f.rawName || f.name"
                style="padding: 4px 6px; border-radius: 4px; font-size: 12px; display: flex; align-items: center; justify-content: space-between; gap: 4px"
                :style="{ background: status.selected?.name === f.name ? 'var(--el-color-primary-light-9, #ecf5ff)' : 'transparent' }"
              >
                <span class="mono" style="cursor: pointer; flex: 1" @click="selectFolder(f.name, false)">{{ f.name }}</span>
                <el-button link size="small" @click="selectFolder(f.name, true)">RO</el-button>
                <el-button link size="small" @click="queryStatus(f.name)">ST</el-button>
                <el-button v-if="f.name.toUpperCase() !== 'INBOX'" link type="danger" size="small" :icon="Delete" @click="deleteFolder(f.name)" />
              </div>
              <div v-if="!folders.length" class="muted" style="font-size: 12px; padding: 8px; text-align: center">{{ tr('点击刷新加载 LIST', 'Click refresh for LIST') }}</div>
            </div>
            <div style="display: flex; flex-direction: column; gap: 4px">
              <div style="display: flex; gap: 4px">
                <el-input v-model="renameOld" size="small" :placeholder="tr('原名', 'Old')" class="mono" />
                <el-input v-model="renameNew" size="small" :placeholder="tr('新名', 'New')" class="mono" />
              </div>
              <div style="display: flex; gap: 4px">
                <el-button size="small" :disabled="!running" @click="renameFolder">{{ tr('重命名', 'Rename') }}</el-button>
                <el-button size="small" :disabled="!running || !status.selected" @click="closeFolder">CLOSE</el-button>
                <el-button size="small" type="danger" :disabled="!running || !status.selected" @click="expungeFolder">EXPUNGE</el-button>
              </div>
            </div>
          </div>

          <!-- Right: Search + Message List + Operations + Detail -->
          <div style="flex: 1; min-width: 420px; display: flex; flex-direction: column; gap: 8px">
            <div class="section-card" style="margin-bottom: 0">
              <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
                <el-input v-model="searchCriteria" size="small" class="mono" style="flex: 1; min-width: 210px" :placeholder="tr('SEARCH 条件，如 UNSEEN / OR FROM Bob FLAGGED', 'SEARCH criteria, e.g. UNSEEN / FROM Bob')" @keyup.enter="runSearch" />
                <el-checkbox v-model="searchUseUID" size="small">UID</el-checkbox>
                <el-button size="small" :icon="Search" :disabled="!running || !status.selected" @click="runSearch">SEARCH</el-button>
                <el-button size="small" :icon="Refresh" :disabled="!running || !status.selected" @click="fetchList">FETCH</el-button>
                <span v-if="searchHits.length" class="mono muted" style="font-size: 11px">{{ tr('命中:', 'Hits:') }} {{ searchHits.join(',') }}</span>
              </div>

              <el-table :data="messages" border stripe size="small" max-height="185" :empty-text="tr('请先选择文件夹并 FETCH', 'Select a folder and FETCH')">
                <el-table-column prop="seq" label="#" width="44" align="right" class-name="mono" />
                <el-table-column prop="uid" label="UID" width="52" align="right" class-name="mono" />
                <el-table-column prop="from" label="From" min-width="135" class-name="mono" show-overflow-tooltip />
                <el-table-column :label="tr('主题', 'Subject')" min-width="155" show-overflow-tooltip>
                  <template #default="{ row }">
                    <span :style="{ fontWeight: (row.flags || []).includes('\\Seen') ? '400' : '600' }">{{ row.subject || tr('(无主题)', '(no subject)') }}</span>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('大小', 'Size')" width="70" align="right" class-name="mono">
                  <template #default="{ row }">{{ fmtBytes(row.size) }}</template>
                </el-table-column>
                <el-table-column :label="tr('标记', 'Flags')" width="118" show-overflow-tooltip>
                  <template #default="{ row }"><span class="mono" style="font-size: 11px">{{ (row.flags || []).join(' ') || '-' }}</span></template>
                </el-table-column>
                <el-table-column :label="tr('查看', 'Read')" width="112" align="center">
                  <template #default="{ row }">
                    <el-button link type="primary" size="small" :icon="View" @click="viewDetail(row, true)">PEEK</el-button>
                    <el-button link type="success" size="small" @click="viewDetail(row, false)">BODY</el-button>
                  </template>
                </el-table-column>
              </el-table>

              <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-top: 8px">
                <el-input v-model="selectedSeqSet" size="small" class="mono" style="width: 82px" placeholder="1:2" />
                <el-checkbox v-model="storeUseUID" size="small">UID</el-checkbox>
                <el-select v-model="flagMode" size="small" style="width: 88px">
                  <el-option value="add" label="+FLAGS" />
                  <el-option value="remove" label="-FLAGS" />
                  <el-option value="replace" label="FLAGS" />
                </el-select>
                <el-select v-model="flagPick" size="small" filterable allow-create style="width: 114px">
                  <el-option value="\Seen" label="\Seen" />
                  <el-option value="\Flagged" label="\Flagged" />
                  <el-option value="\Answered" label="\Answered" />
                  <el-option value="\Deleted" label="\Deleted" />
                  <el-option value="\Draft" label="\Draft" />
                </el-select>
                <el-checkbox v-model="storeSilent" size="small">.SILENT</el-checkbox>
                <el-button size="small" :disabled="!running || !status.selected" @click="applyStore()">STORE</el-button>
                <el-select v-model="targetFolder" size="small" filterable allow-create style="width: 108px">
                  <el-option v-for="f in folders" :key="f.name" :value="f.name" :label="f.name" />
                </el-select>
                <el-button size="small" :disabled="!running || !status.selected" @click="copyOrMove(false)">COPY</el-button>
                <el-button size="small" type="warning" :disabled="!running || !status.selected" @click="copyOrMove(true)">MOVE</el-button>
              </div>
            </div>

            <div v-if="activeDetail" class="section-card" style="margin-bottom: 0">
              <div class="section-title">
                <span class="mono" style="font-size: 12px">UID={{ activeDetail.uid }} (SEQ={{ activeDetail.seq }}) — {{ (activeDetail.flags || []).join(' ') || '-' }}</span>
                <el-button size="small" @click="activeDetail = null">{{ tr('收起', 'Close') }}</el-button>
              </div>
              <el-tabs v-model="detailTab" size="small">
                <el-tab-pane :label="tr('正文', 'Body')" name="text">
                  <pre class="mono" style="margin: 0; max-height: 120px; overflow: auto; white-space: pre-wrap; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeDetail.parsed?.textBody || activeDetail.text }}</pre>
                </el-tab-pane>
                <el-tab-pane label="BODYSTRUCTURE" name="bs">
                  <pre class="mono" style="margin: 0; max-height: 120px; overflow: auto; white-space: pre-wrap; font-size: 11px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeDetail.bodyStructure }}</pre>
                </el-tab-pane>
                <el-tab-pane label="BODY[section]" name="sec">
                  <div style="display: flex; gap: 6px; margin-bottom: 6px; flex-wrap: wrap">
                    <el-input v-model="sectionQuery" size="small" class="mono" style="width: 240px" placeholder="HEADER / 1 / 1.1 / 2" />
                    <el-input v-model="sectionPartial" size="small" class="mono" style="width: 96px" placeholder="0.100" />
                    <el-button size="small" type="primary" @click="fetchSection">FETCH</el-button>
                  </div>
                  <pre class="mono" style="margin: 0; max-height: 120px; overflow: auto; white-space: pre-wrap; font-size: 11px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ sectionResult }}</pre>
                </el-tab-pane>
                <el-tab-pane :label="tr('原文', 'Raw')" name="raw">
                  <pre class="mono" style="margin: 0; max-height: 140px; overflow: auto; white-space: pre-wrap; font-size: 11px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeDetail.raw }}</pre>
                </el-tab-pane>
              </el-tabs>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('APPEND 上传', 'APPEND Upload')" name="append">
        <div class="section-card">
          <div class="section-title"><span>{{ tr('通过同步字面量 {N}\\r\\n 追加邮件', 'Upload Message via Synchronizing Literal {N}\\r\\n') }}</span></div>
          <el-form label-width="96px" size="small" style="max-width: 680px">
            <el-form-item :label="tr('目标文件夹', 'Folder')"><el-input v-model="appendForm.folder" class="mono" /></el-form-item>
            <el-form-item label="From"><el-input v-model="appendForm.from" class="mono" /></el-form-item>
            <el-form-item label="To"><el-input v-model="appendForm.to" class="mono" /></el-form-item>
            <el-form-item :label="tr('主题', 'Subject')"><el-input v-model="appendForm.subject" /></el-form-item>
            <el-form-item :label="tr('标志位', 'Flags')">
              <el-checkbox-group v-model="appendForm.flags">
                <el-checkbox value="\Seen">\Seen</el-checkbox>
                <el-checkbox value="\Draft">\Draft</el-checkbox>
                <el-checkbox value="\Flagged">\Flagged</el-checkbox>
                <el-checkbox value="\Answered">\Answered</el-checkbox>
              </el-checkbox-group>
            </el-form-item>
            <el-form-item :label="tr('正文', 'Body')"><el-input v-model="appendForm.textBody" type="textarea" :rows="4" class="mono" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="appendMail">APPEND</el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('IDLE 推送与原始调试', 'IDLE Push & Raw Debug')" name="debug">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('服务端 CAPABILITY（无 STARTTLS / 无 LOGINDISABLED）', 'Server CAPABILITY (No STARTTLS / No LOGINDISABLED)') }}</span></div>
            <div v-if="status.capabilities?.length" style="display: flex; gap: 6px; flex-wrap: wrap">
              <el-tag v-for="cap in status.capabilities" :key="cap" size="small" class="mono">{{ cap }}</el-tag>
            </div>
            <div v-else class="muted" style="font-size: 12px">{{ tr('连接后显示服务端能力', 'Connect to display capabilities') }}</div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr(`IDLE 异步推送事件（${idleEvents.length}）`, `IDLE Push Events (${idleEvents.length})`) }}</span>
              <div class="toolbar-group">
                <el-button size="small" :disabled="!running" @click="toggleIdle">{{ status.idling ? 'DONE' : 'IDLE' }}</el-button>
                <el-button size="small" :icon="Delete" @click="clearIdleEvents">{{ tr('清空', 'Clear') }}</el-button>
              </div>
            </div>
            <el-table :data="idleEvents" border stripe size="small" max-height="150" :empty-text="tr('开启 IDLE 后，SMTP 投递或修改标志位会实时推送至此', 'Start IDLE to receive live EXISTS/EXPUNGE/FETCH pushes')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="90" class-name="mono" />
              <el-table-column prop="rawLine" :label="tr('原始响应', 'Raw Line')" min-width="240" class-name="mono" />
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('原始 IMAP Tag 命令调试', 'Raw IMAP Command Debug') }}</span></div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px">
              <el-button size="small" :disabled="!running" @click="sendRaw('CAPABILITY')">CAPABILITY</el-button>
              <el-button size="small" :disabled="!running" @click="sendRaw('NOOP')">NOOP</el-button>
              <el-button size="small" type="warning" :disabled="!running" @click="sendRaw('STARTTLS')">{{ tr('测试 STARTTLS (NO)', 'Test STARTTLS (NO)') }}</el-button>
            </div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="rawCmd" class="mono" :placeholder="tr('如 A100 CAPABILITY / STATUS INBOX (MESSAGES UNSEEN)', 'e.g. A100 CAPABILITY / STATUS INBOX (MESSAGES UNSEEN)')" @keyup.enter="sendRaw()" />
              <el-button type="primary" :disabled="!running" @click="sendRaw()">{{ tr('发送', 'Send') }}</el-button>
            </div>
            <div v-if="lastReply" style="margin-top: 8px">
              <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px">
                <el-tag :type="lastReply.status === 'OK' ? 'success' : 'danger'" size="small" class="mono">{{ lastReply.tag }} {{ lastReply.status }}</el-tag>
                <span class="muted mono" style="font-size: 11px">{{ lastReply.time }}</span>
              </div>
              <pre class="mono" style="margin: 0; white-space: pre-wrap; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ (lastReply.lines || []).join('\n') }}</pre>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
