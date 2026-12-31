<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Download, Delete, View, Top as TopIcon, SwitchButton } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('maildrop')

const config = reactive({
  host: '127.0.0.1',
  port: 110,
  transport: 'tcp',
  authMethod: 'user_pass', // user_pass | apop | manual
  username: 'alice@example.com',
  password: 'alice123',
  autoCapa: true,
  autoRefresh: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
})

const status = reactive({
  state: 'stopped',
  sessionState: '',
  connected: false,
  peer: '',
  localAddr: '',
  greeting: '',
  apopTimestamp: '',
  capabilities: [],
  authenticated: false,
  authUser: '',
  authMethod: '',
  statCount: 0,
  statSize: 0,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const messages = ref([])
const activeMessage = ref(null)
const previewTab = ref('text')
const topLines = ref(5)
const rawCmd = ref('NOOP')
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
    port: Number(config.port) || 110,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.messages)) {
    messages.value = s.messages
    if (activeMessage.value) {
      const updated = messages.value.find((m) => m.seq === activeMessage.value.seq)
      activeMessage.value = updated || null
    }
  }
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 POP3 服务端', 'Please connect to the POP3 server first'))
    return false
  }
  return true
}

function recordReply(r) {
  if (r) lastReply.value = { ...r, time: new Date().toLocaleTimeString() }
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function runRefresh() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('refresh')
    applySnap(r, false)
    ElMessage.success(tr(`已刷新邮箱（${r?.stat?.count ?? 0} 封 / ${fmtBytes(r?.stat?.size ?? 0)}）`, `Refreshed (${r?.stat?.count ?? 0} msgs / ${fmtBytes(r?.stat?.size ?? 0)})`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runRetr(row) {
  if (!ensureConnected()) return
  try {
    const r = await invoke('retr', { msg: row.seq })
    applySnap(r, false)
    recordReply(r?.reply)
    if (r?.reply?.ok && r?.message) {
      activeMessage.value = r.message
      previewTab.value = r.message.textBody ? 'text' : r.message.htmlBody ? 'html' : 'raw'
    } else if (r?.reply) {
      ElMessage.error(r.reply.firstLine)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runTop(row) {
  if (!ensureConnected()) return
  try {
    const r = await invoke('top', { msg: row.seq, lines: Number(topLines.value) || 0 })
    applySnap(r, false)
    recordReply(r?.reply)
    if (r?.reply?.ok) {
      activeMessage.value = messages.value.find((m) => m.seq === row.seq) || row
      previewTab.value = 'top'
    } else if (r?.reply) {
      ElMessage.error(r.reply.firstLine)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runDele(row) {
  if (!ensureConnected()) return
  try {
    const r = await invoke('dele', { msg: row.seq })
    applySnap(r, false)
    recordReply(r?.reply)
    if (r?.reply?.ok) {
      ElMessage.success(tr(`已标记删除 #${row.seq}（QUIT 后提交）`, `Marked #${row.seq} deleted (commits on QUIT)`))
    } else if (r?.reply) {
      ElMessage.error(r.reply.firstLine)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runRset() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('rset')
    applySnap(r, false)
    recordReply(r?.reply)
    if (r?.reply?.ok) ElMessage.success(tr('已撤销全部删除标记', 'All delete marks cleared'))
    else if (r?.reply) ElMessage.error(r.reply.firstLine)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runQuit() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('quit')
    applySnap(r, false)
    recordReply(r?.reply)
    ElMessage.success(r?.reply?.firstLine || tr('已发送 QUIT', 'QUIT sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runSimple(method, params = null) {
  if (!ensureConnected()) return
  try {
    const r = await invoke(method, params)
    applySnap(r, false)
    recordReply(r?.reply)
    if (r?.reply && !r.reply.ok) ElMessage.error(r.reply.firstLine)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  if (!rawCmd.value.trim()) return
  await runSimple('send_raw', { cmd: rawCmd.value })
}

function downloadAttachment(att) {
  if (!att?.contentBase64) return
  try {
    const a = document.createElement('a')
    a.href = `data:${att.contentType || 'application/octet-stream'};base64,${att.contentBase64}`
    a.download = att.filename || 'attachment.bin'
    a.click()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('pop3:client', (p) => applySnap(p, false)))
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
          <el-tag v-if="status.sessionState" size="small" class="mono">{{ status.sessionState }}</el-tag>
          <el-tag type="warning" size="small">{{ tr('纯明文 TCP · 无 TLS', 'Plain TCP · No TLS') }}</el-tag>
          <el-tag v-if="status.authenticated" type="success" size="small" class="mono">{{ status.authMethod }}: {{ status.authUser }}</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="92px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" /></el-form-item>
        <el-form-item :label="tr('登录方式', 'Auth')">
          <el-select v-model="config.authMethod" :disabled="running" style="width: 124px">
            <el-option value="user_pass" label="USER / PASS" />
            <el-option value="apop" label="APOP (MD5)" />
            <el-option value="manual" :label="tr('手动分步', 'Manual')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 155px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 115px" /></el-form-item>
        <el-form-item :label="tr('自动 CAPA', 'Auto CAPA')"><el-checkbox v-model="config.autoCapa" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('登录后刷新', 'Auto Refresh')"><el-checkbox v-model="config.autoRefresh" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('收件箱 (STAT/LIST/UIDL/RETR)', 'Maildrop')" name="maildrop">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
                <span>{{ tr(`邮箱列表（STAT: ${status.statCount} 封 / ${fmtBytes(status.statSize)}）`, `Maildrop (STAT: ${status.statCount} msgs / ${fmtBytes(status.statSize)})`) }}</span>
                <span v-if="status.apopTimestamp" class="muted mono" style="font-size: 11px">APOP: {{ status.apopTimestamp }}</span>
              </div>
              <div class="toolbar-group">
                <el-button size="small" :icon="Refresh" :disabled="!running" @click="runRefresh">{{ tr('刷新列表', 'Refresh') }}</el-button>
                <el-button size="small" :disabled="!running" @click="runSimple('stat')">STAT</el-button>
                <el-button size="small" :disabled="!running" @click="runRset">RSET</el-button>
                <el-button size="small" :disabled="!running" @click="runSimple('noop')">NOOP</el-button>
                <span class="muted" style="font-size: 11px">{{ tr('TOP 行数', 'TOP lines') }}</span>
                <el-input-number v-model="topLines" :min="0" :max="200" size="small" controls-position="right" style="width: 72px" />
                <el-button size="small" type="warning" :icon="SwitchButton" :disabled="!running" @click="runQuit">{{ tr('QUIT (提交删除)', 'QUIT (Commit)') }}</el-button>
              </div>
            </div>

            <el-table :data="messages" border stripe size="small" max-height="200" :empty-text="tr('暂无邮件或尚未登录刷新', 'No messages (login and refresh)')">
              <el-table-column prop="seq" label="#" width="50" align="right" class-name="mono" />
              <el-table-column :label="tr('大小', 'Size')" width="78" align="right" class-name="mono">
                <template #default="{ row }">{{ fmtBytes(row.size) }}</template>
              </el-table-column>
              <el-table-column prop="uidl" label="UIDL" width="96" class-name="mono" show-overflow-tooltip />
              <el-table-column prop="from" label="From" min-width="150" class-name="mono" show-overflow-tooltip />
              <el-table-column :label="tr('主题', 'Subject')" min-width="180" show-overflow-tooltip>
                <template #default="{ row }">
                  <span :style="{ textDecoration: row.deleted ? 'line-through' : 'none', opacity: row.deleted ? 0.55 : 1 }">
                    {{ row.subject || (row.loaded ? tr('(无主题)', '(no subject)') : tr('(点击 RETR 获取)', '(click RETR)')) }}
                  </span>
                </template>
              </el-table-column>
              <el-table-column :label="tr('附件', 'Att')" width="54" align="center">
                <template #default="{ row }">
                  <el-tag v-if="row.attachments?.length" size="small" type="warning">{{ row.attachments.length }}</el-tag>
                  <span v-else class="muted">—</span>
                </template>
              </el-table-column>
              <el-table-column :label="tr('状态', 'Status')" width="86" align="center">
                <template #default="{ row }">
                  <el-tag v-if="row.deleted" type="danger" size="small">{{ tr('待删除', 'DELE') }}</el-tag>
                  <el-tag v-else-if="row.loaded" type="success" size="small">{{ tr('已收取', 'Loaded') }}</el-tag>
                  <el-tag v-else type="info" size="small">{{ tr('摘要', 'Listed') }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column :label="tr('操作', 'Actions')" width="190" align="center">
                <template #default="{ row }">
                  <el-button link type="primary" size="small" :icon="View" :disabled="!running || row.deleted" @click="runRetr(row)">RETR</el-button>
                  <el-button link size="small" :icon="TopIcon" :disabled="!running || row.deleted" @click="runTop(row)">TOP</el-button>
                  <el-button link type="danger" size="small" :icon="Delete" :disabled="!running || row.deleted" @click="runDele(row)">DELE</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>

          <div v-if="activeMessage" class="section-card" style="margin-bottom: 0; flex: 1; min-height: 180px">
            <div class="section-title">
              <span class="mono" style="font-size: 12px">#{{ activeMessage.seq }} — {{ activeMessage.subject || tr('(未加载或无主题)', '(unloaded / no subject)') }}</span>
              <el-button size="small" @click="activeMessage = null">{{ tr('收起', 'Close') }}</el-button>
            </div>
            <div class="muted mono" style="font-size: 11px; margin-bottom: 6px; line-height: 1.5">
              <div v-if="activeMessage.from">From: {{ activeMessage.from }}</div>
              <div v-if="activeMessage.to?.length">To: {{ activeMessage.to.join(', ') }}<span v-if="activeMessage.cc?.length"> | Cc: {{ activeMessage.cc.join(', ') }}</span></div>
              <div v-if="activeMessage.attachments?.length" style="display: flex; align-items: center; flex-wrap: wrap; gap: 6px; margin-top: 2px">
                <span>{{ tr('附件：', 'Attachments:') }}</span>
                <el-button v-for="att in activeMessage.attachments" :key="att.partNumber" size="small" :icon="Download" @click="downloadAttachment(att)">
                  {{ att.filename }} ({{ fmtBytes(att.size) }})
                </el-button>
              </div>
            </div>
            <el-tabs v-model="previewTab" size="small">
              <el-tab-pane :label="tr('纯文本', 'Plain Text')" name="text">
                <pre class="mono" style="margin: 0; max-height: 180px; overflow: auto; white-space: pre-wrap; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeMessage.textBody || tr('(无纯文本正文)', '(No plain text body)') }}</pre>
              </el-tab-pane>
              <el-tab-pane label="HTML" name="html">
                <pre class="mono" style="margin: 0; max-height: 180px; overflow: auto; white-space: pre-wrap; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeMessage.htmlBody || tr('(无 HTML 正文)', '(No HTML body)') }}</pre>
              </el-tab-pane>
              <el-tab-pane :label="tr('TOP 预览', 'TOP Preview')" name="top">
                <pre class="mono" style="margin: 0; max-height: 180px; overflow: auto; white-space: pre-wrap; font-size: 11px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeMessage.topPreview || tr('(尚未执行 TOP 命令)', '(Run TOP to preview headers + N lines)') }}</pre>
              </el-tab-pane>
              <el-tab-pane :label="tr('原始 RFC 5322', 'Raw RFC 5322')" name="raw">
                <pre class="mono" style="margin: 0; max-height: 200px; overflow: auto; white-space: pre-wrap; font-size: 11px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ activeMessage.raw || tr('(尚未执行 RETR 命令)', '(Run RETR to fetch full message)') }}</pre>
              </el-tab-pane>
            </el-tabs>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('认证与命令调试', 'Auth & Raw Debug')" name="debug">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('欢迎语与 CAPA 能力（无 STLS）', 'Greeting & CAPA Capabilities (No STLS)') }}</span></div>
            <div v-if="status.greeting" class="mono muted" style="font-size: 11px; margin-bottom: 6px">{{ status.greeting }}</div>
            <div v-if="status.capabilities?.length" style="display: flex; gap: 6px; flex-wrap: wrap">
              <el-tag v-for="cap in status.capabilities" :key="cap" size="small" class="mono">{{ cap }}</el-tag>
            </div>
            <div v-else class="muted" style="font-size: 12px">{{ tr('连接后展示服务端 CAPA 能力列表', 'Connect to display server CAPA capabilities') }}</div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('手动分步登录与快捷命令', 'Manual Login & Quick Commands') }}</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
              <el-button size="small" :disabled="!running" @click="runSimple('capa')">CAPA</el-button>
              <el-button size="small" :disabled="!running" @click="runSimple('user', { username: config.username })">USER</el-button>
              <el-button size="small" :disabled="!running" @click="runSimple('pass', { password: config.password })">PASS</el-button>
              <el-button size="small" :disabled="!running" @click="runSimple('apop', { username: config.username, password: config.password })">APOP</el-button>
              <el-button size="small" :disabled="!running" @click="runSimple('stat')">STAT</el-button>
              <el-button size="small" :disabled="!running" @click="runSimple('list', { msg: 0 })">LIST</el-button>
              <el-button size="small" :disabled="!running" @click="runSimple('uidl', { msg: 0 })">UIDL</el-button>
              <el-button size="small" :disabled="!running" @click="runSimple('noop')">NOOP</el-button>
              <el-button size="small" :disabled="!running" @click="runRset">RSET</el-button>
              <el-button size="small" type="warning" :disabled="!running" @click="runSimple('send_raw', { cmd: 'STLS' })">{{ tr('测试 STLS (-ERR)', 'Test STLS (-ERR)') }}</el-button>
              <el-button size="small" type="danger" :disabled="!running" @click="runQuit">QUIT</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('自定义原始 POP3 命令', 'Custom Raw POP3 Command') }}</span></div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="rawCmd" class="mono" :placeholder="tr('如 CAPA / STAT / LIST 1 / UIDL / TOP 1 3 / STLS', 'e.g. CAPA / STAT / LIST 1 / UIDL / TOP 1 3 / STLS')" @keyup.enter="sendRaw" />
              <el-button type="primary" :disabled="!running" @click="sendRaw">{{ tr('发送', 'Send') }}</el-button>
            </div>
            <div v-if="lastReply" style="margin-top: 10px">
              <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px">
                <el-tag :type="lastReply.ok ? 'success' : 'danger'" size="small" class="mono">{{ lastReply.status }}</el-tag>
                <el-tag v-if="lastReply.respCode" size="small" type="warning" class="mono">[{{ lastReply.respCode }}]</el-tag>
                <span class="muted mono" style="font-size: 11px">{{ lastReply.time }}</span>
              </div>
              <pre class="mono" style="margin: 0; max-height: 200px; overflow: auto; white-space: pre-wrap; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ lastReply.firstLine }}<template v-if="lastReply.lines?.length">{{ '\n' + lastReply.lines.join('\n') + '\n.' }}</template></pre>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
