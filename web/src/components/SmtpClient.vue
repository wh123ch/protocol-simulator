<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Delete, Paperclip } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('compose')
const fileInputRef = ref(null)

const config = reactive({
  host: '127.0.0.1',
  port: 25,
  transport: 'tcp',
  heloDomain: 'client.example.com',
  authMethod: 'auto',
  username: 'alice@example.com',
  password: 'alice123',
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  localAddr: '',
  greeting: '',
  capabilities: [],
  authenticated: false,
  authUser: '',
  authMethod: '',
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  sentCount: 0,
  reconnectAttempts: 0,
})

const sentHistory = ref([])

const mailForm = reactive({
  from: 'alice@example.com',
  toText: 'bob@example.com',
  ccText: '',
  replyTo: '',
  subject: 'SMTP 测试邮件（含中文主题）',
  bodyMode: 'both',
  textBody: '你好 Bob，\n这是一封通过 ProtoSim SMTP 客户端发送的测试邮件。\n.行首圆点透明转义测试！',
  htmlBody: '<p>你好 <b>Bob</b>，这是一封 <code>multipart/alternative</code> 测试邮件。</p>',
  attachments: [],
})

const vrfyUser = ref('bob@example.com')
const expnList = ref('all')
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
    port: Number(config.port) || 25,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.sent)) sentHistory.value = s.sent
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 SMTP 服务端', 'Please connect to the SMTP server first'))
    return false
  }
  return true
}

function splitAddrs(text) {
  return String(text || '')
    .split(/[;,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function triggerFilePick() {
  fileInputRef.value?.click()
}

function onFilesPicked(ev) {
  const files = Array.from(ev.target?.files || [])
  files.forEach((file) => {
    const reader = new FileReader()
    reader.onload = () => {
      const dataUrl = String(reader.result || '')
      const comma = dataUrl.indexOf(',')
      const b64 = comma >= 0 ? dataUrl.slice(comma + 1) : ''
      mailForm.attachments.push({
        filename: file.name,
        contentType: file.type || 'application/octet-stream',
        size: file.size,
        contentBase64: b64,
      })
    }
    reader.readAsDataURL(file)
  })
  if (ev.target) ev.target.value = ''
}

function removeAttachment(idx) {
  mailForm.attachments.splice(idx, 1)
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendMail() {
  if (!ensureConnected()) return
  const to = splitAddrs(mailForm.toText)
  if (!mailForm.from.trim() || !to.length) {
    return ElMessage.warning(tr('请填写发件人及至少一个收件人', 'From and at least one To recipient are required'))
  }
  const payload = {
    from: mailForm.from.trim(),
    to,
    cc: splitAddrs(mailForm.ccText),
    replyTo: mailForm.replyTo.trim(),
    subject: mailForm.subject,
    textBody: mailForm.bodyMode === 'html' ? '' : mailForm.textBody,
    htmlBody: mailForm.bodyMode === 'text' ? '' : mailForm.htmlBody,
    attachments: mailForm.attachments.map((a) => ({
      filename: a.filename,
      contentType: a.contentType,
      contentBase64: a.contentBase64,
    })),
  }
  try {
    const r = await invoke('send_mail', payload)
    applySnap(r, false)
    ElMessage.success(tr(`发送成功 (${r?.result?.code ?? 250})`, `Sent OK (${r?.result?.code ?? 250})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearSent() {
  try { applySnap(await invoke('clear_sent'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function runCmd(method, params = null) {
  if (!ensureConnected()) return
  try {
    const r = await invoke(method, params)
    applySnap(r, false)
    if (r?.reply) lastReply.value = { ...r.reply, time: new Date().toLocaleTimeString() }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendRaw() {
  if (!rawCmd.value.trim()) return
  await runCmd('send_raw', { cmd: rawCmd.value })
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('smtp:client', (p) => applySnap(p, false)))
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
          <el-tag v-if="status.authenticated" type="success" size="small" class="mono">AUTH {{ status.authMethod }}: {{ status.authUser }}</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="96px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" /></el-form-item>
        <el-form-item label="HELO"><el-input v-model="config.heloDomain" :disabled="running" class="mono" style="width: 145px" /></el-form-item>
        <el-form-item :label="tr('认证方式', 'Auth')">
          <el-select v-model="config.authMethod" :disabled="running" style="width: 112px">
            <el-option value="auto" label="auto" />
            <el-option value="plain" label="PLAIN" />
            <el-option value="login" label="LOGIN" />
            <el-option value="none" :label="tr('none (匿名)', 'none')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running || config.authMethod === 'none'" class="mono" style="width: 155px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running || config.authMethod === 'none'" show-password class="mono" style="width: 115px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('写信发件', 'Compose & Send')" name="compose">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <el-form label-width="88px" size="small">
              <div style="display: flex; gap: 10px; flex-wrap: wrap">
                <el-form-item :label="tr('发件人', 'From')" style="flex: 1; min-width: 220px"><el-input v-model="mailForm.from" class="mono" /></el-form-item>
                <el-form-item :label="tr('收件人', 'To')" style="flex: 1.4; min-width: 260px"><el-input v-model="mailForm.toText" class="mono" :placeholder="tr('多个邮箱用逗号分隔', 'Comma-separated emails')" /></el-form-item>
                <el-form-item :label="tr('抄送', 'Cc')" style="flex: 1; min-width: 200px"><el-input v-model="mailForm.ccText" class="mono" :placeholder="tr('可选', 'Optional')" /></el-form-item>
              </div>
              <div style="display: flex; gap: 10px; flex-wrap: wrap; align-items: center">
                <el-form-item :label="tr('主题', 'Subject')" style="flex: 2; min-width: 280px"><el-input v-model="mailForm.subject" /></el-form-item>
                <el-form-item :label="tr('正文模式', 'Format')" style="width: 250px">
                  <el-radio-group v-model="mailForm.bodyMode" size="small">
                    <el-radio-button value="text">{{ tr('纯文本', 'Text') }}</el-radio-button>
                    <el-radio-button value="html">HTML</el-radio-button>
                    <el-radio-button value="both">{{ tr('双格式', 'Both') }}</el-radio-button>
                  </el-radio-group>
                </el-form-item>
              </div>
              <el-form-item v-if="mailForm.bodyMode !== 'html'" :label="tr('纯文本', 'Plain Text')">
                <el-input v-model="mailForm.textBody" type="textarea" :rows="3" class="mono" />
              </el-form-item>
              <el-form-item v-if="mailForm.bodyMode !== 'text'" label="HTML">
                <el-input v-model="mailForm.htmlBody" type="textarea" :rows="2" class="mono" />
              </el-form-item>
              <el-form-item :label="tr('附件', 'Attachments')">
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
                  <input ref="fileInputRef" type="file" multiple style="display: none" @change="onFilesPicked" />
                  <el-button size="small" :icon="Paperclip" @click="triggerFilePick">{{ tr('添加附件 (Base64)', 'Add Attachment') }}</el-button>
                  <el-tag v-for="(att, idx) in mailForm.attachments" :key="`${att.filename}-${idx}`" closable size="small" @close="removeAttachment(idx)">
                    {{ att.filename }} ({{ fmtBytes(att.size) }})
                  </el-tag>
                  <el-button type="primary" size="small" :icon="Promotion" :disabled="!running" @click="sendMail">{{ tr('发送邮件', 'Send Mail') }}</el-button>
                </div>
              </el-form-item>
            </el-form>
          </div>

          <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 150px">
            <div class="section-title">
              <span>{{ tr(`发件记录（${sentHistory.length}）`, `Sent History (${sentHistory.length})`) }}</span>
              <el-button size="small" :icon="Delete" @click="clearSent">{{ tr('清空', 'Clear') }}</el-button>
            </div>
            <el-table :data="sentHistory" border stripe size="small" max-height="170" :empty-text="tr('暂无发件记录', 'No sent messages yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="78" class-name="mono" />
              <el-table-column prop="from" label="From" min-width="145" class-name="mono" show-overflow-tooltip />
              <el-table-column :label="tr('收件人', 'To')" min-width="150" class-name="mono" show-overflow-tooltip>
                <template #default="{ row }">{{ (row.to || []).join(', ') }}</template>
              </el-table-column>
              <el-table-column prop="subject" :label="tr('主题', 'Subject')" min-width="160" show-overflow-tooltip />
              <el-table-column :label="tr('附件', 'Att')" width="56" align="center">
                <template #default="{ row }">{{ row.attachmentCount || '-' }}</template>
              </el-table-column>
              <el-table-column :label="tr('大小', 'Size')" width="72" align="right" class-name="mono">
                <template #default="{ row }">{{ fmtBytes(row.size) }}</template>
              </el-table-column>
              <el-table-column prop="code" :label="tr('应答码', 'Code')" width="72" align="center" class-name="mono">
                <template #default="{ row }">
                  <el-tag :type="row.code < 400 ? 'success' : 'danger'" size="small">{{ row.code }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="reply" :label="tr('应答内容', 'Reply')" min-width="140" class-name="mono" show-overflow-tooltip />
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('协议命令调试', 'Commands & Raw Debug')" name="debug">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('EHLO 服务端能力通告（无 STARTTLS）', 'EHLO Server Capabilities (No STARTTLS)') }}</span></div>
            <div v-if="status.capabilities?.length" style="display: flex; gap: 6px; flex-wrap: wrap">
              <el-tag v-for="cap in status.capabilities" :key="cap" size="small" class="mono">{{ cap }}</el-tag>
            </div>
            <div v-else class="muted" style="font-size: 12px">{{ tr('连接后展示服务端 EHLO 能力列表', 'Connect to display server EHLO capabilities') }}</div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('快捷协议命令', 'Quick Protocol Commands') }}</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
              <el-button size="small" :disabled="!running" @click="runCmd('noop')">NOOP</el-button>
              <el-button size="small" :disabled="!running" @click="runCmd('rset')">RSET</el-button>
              <el-button size="small" :disabled="!running" @click="runCmd('help')">HELP</el-button>
              <el-button size="small" type="warning" :disabled="!running" @click="runCmd('send_raw', { cmd: 'STARTTLS' })">{{ tr('测试 STARTTLS (返 502)', 'Test STARTTLS (502)') }}</el-button>
              <el-input v-model="vrfyUser" size="small" class="mono" style="width: 170px" :placeholder="tr('VRFY 邮箱', 'VRFY address')" />
              <el-button size="small" :disabled="!running" @click="runCmd('vrfy', { user: vrfyUser })">VRFY</el-button>
              <el-input v-model="expnList" size="small" class="mono" style="width: 100px" :placeholder="tr('EXPN 列表', 'EXPN list')" />
              <el-button size="small" :disabled="!running" @click="runCmd('expn', { list: expnList })">EXPN</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('自定义原始 SMTP 命令', 'Custom Raw SMTP Command') }}</span></div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="rawCmd" class="mono" :placeholder="tr('如 NOOP / VRFY alice@example.com / STARTTLS', 'e.g. NOOP / VRFY alice@example.com / STARTTLS')" @keyup.enter="sendRaw" />
              <el-button type="primary" :disabled="!running" @click="sendRaw">{{ tr('发送', 'Send') }}</el-button>
            </div>
            <div v-if="lastReply" style="margin-top: 10px">
              <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px">
                <el-tag :type="lastReply.code < 400 ? 'success' : 'danger'" size="small" class="mono">{{ lastReply.code }}</el-tag>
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
