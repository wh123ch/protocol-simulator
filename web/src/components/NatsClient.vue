<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('pubsub')

const config = reactive({
  host: '127.0.0.1',
  port: 4222,
  transport: 'tcp',
  name: 'ProtoSim-NATS-Client',
  authMode: 'none',
  user: 'nats',
  pass: 'nats',
  authToken: '',
  verbose: false,
  pedantic: false,
  echo: true,
  headers: true,
  noResponders: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
  resubscribeOnReconnect: true,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  localAddr: '',
  serverName: '',
  serverVersion: '',
  clientId: 0,
  maxPayload: 0,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  okCount: 0,
  pingRx: 0,
  pongTx: 0,
  pingTx: 0,
  pongRx: 0,
  reconnectAttempts: 0,
})

const subs = ref([])
const messages = ref([])
const lastReply = ref(null)
const lastRtt = ref(null)

const subForm = reactive({
  subject: 'sensors.*',
  queue: '',
  sid: '',
  maxMsgs: 0,
})

const pubForm = reactive({
  subject: 'sensors.temperature',
  replyTo: '',
  payload: '{"temp":24.1}',
  timeoutMs: 3000,
  headers: [],
})

const rawText = ref('PING')
const rawAppendCRLF = ref(true)

const authModeOptions = computed(() => [
  { value: 'none', label: tr('无鉴权', 'None') },
  { value: 'userpass', label: tr('账号密码', 'User/Pass') },
  { value: 'token', label: 'Token' },
])

const rawTemplates = computed(() => [
  { label: 'PING', value: 'PING' },
  { label: 'SUB', value: 'SUB sensors.* 1' },
  { label: 'PUB', value: 'PUB sensors.temperature 5\r\nhello' },
  { label: 'UNSUB', value: 'UNSUB 1 2' },
  { label: 'HPUB', value: 'HPUB sensors.temperature 22 27\r\nNATS/1.0\r\nX-A: 1\r\n\r\nhello' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 4222,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.subs)) subs.value = s.subs
  if (Array.isArray(s.messages)) messages.value = s.messages
  if (s.reply) lastReply.value = s.reply
  if (s.rttMs !== undefined) lastRtt.value = s.rttMs
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 NATS 服务端', 'Please connect to the NATS server first'))
    return false
  }
  return true
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onPing() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('ping')
    applySnap(r, false)
    ElMessage.success(tr(`PONG 已收到 (${r?.rttMs ?? 0} ms)`, `PONG received (${r?.rttMs ?? 0} ms)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSubscribe() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('subscribe', {
      subject: subForm.subject.trim(),
      queue: subForm.queue.trim(),
      sid: subForm.sid.trim(),
      maxMsgs: Math.max(0, Number(subForm.maxMsgs) || 0),
    })
    applySnap(r, false)
    ElMessage.success(tr(`已订阅 ${subForm.subject}`, `Subscribed to ${subForm.subject}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onUnsub(sid) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('unsubscribe', { sid, maxMsgs: 0 }), false)
    ElMessage.success(tr(`已退订 SID=${sid}`, `Unsubscribed SID=${sid}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addHeader() {
  pubForm.headers.push({ key: '', value: '' })
}
function removeHeader(idx) {
  pubForm.headers.splice(idx, 1)
}

async function onPublish() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('publish', {
      subject: pubForm.subject.trim(),
      replyTo: pubForm.replyTo.trim(),
      payload: pubForm.payload,
      headers: pubForm.headers.filter((h) => h.key.trim() !== ''),
    }), false)
    ElMessage.success(tr('消息已发布', 'Message published'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onRequest() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('request', {
      subject: pubForm.subject.trim(),
      payload: pubForm.payload,
      headers: pubForm.headers.filter((h) => h.key.trim() !== ''),
      timeoutMs: Math.max(500, Number(pubForm.timeoutMs) || 3000),
    })
    applySnap(r, false)
    ElMessage.success(tr('已收到应答消息', 'Reply received'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendRaw() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_raw', { raw: rawText.value, appendCRLF: rawAppendCRLF.value }), false)
    ElMessage.success(tr('已发送原始帧', 'Raw frame sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearMessages() {
  try { applySnap(await invoke('clear_messages'), false) } catch {}
}

function formatHeaders(hdrs) {
  if (!Array.isArray(hdrs) || !hdrs.length) return ''
  return hdrs.map((h) => `${h.key}: ${h.value}`).join(' | ')
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('nats:client', (p) => applySnap(p, false)))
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
          <el-tag v-if="status.serverVersion" size="small" type="success" class="mono">NATS {{ status.serverVersion }}</el-tag>
          <el-tag v-if="status.clientId" size="small" class="mono">cid={{ status.clientId }}</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span v-if="lastRtt !== null" class="muted mono" style="font-size: 11px">RTT={{ lastRtt }}ms</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} PING={{ status.pingRx }}/{{ status.pongTx }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :disabled="status.state !== 'connected'" @click="onPing">PING</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="88px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 125px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 90px" /></el-form-item>
        <el-form-item :label="tr('客户端名', 'Name')"><el-input v-model="config.name" :disabled="running" class="mono" style="width: 145px" /></el-form-item>
        <el-form-item :label="tr('鉴权模式', 'Auth')">
          <el-select v-model="config.authMode" :disabled="running" style="width: 110px">
            <el-option v-for="o in authModeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <template v-if="config.authMode === 'userpass'">
          <el-form-item :label="tr('用户名', 'User')"><el-input v-model="config.user" :disabled="running" class="mono" style="width: 95px" /></el-form-item>
          <el-form-item :label="tr('密码', 'Pass')"><el-input v-model="config.pass" :disabled="running" show-password class="mono" style="width: 100px" /></el-form-item>
        </template>
        <template v-if="config.authMode === 'token'">
          <el-form-item :label="tr('令牌', 'Token')"><el-input v-model="config.authToken" :disabled="running" show-password class="mono" style="width: 140px" /></el-form-item>
        </template>
        <el-form-item :label="tr('选项', 'Flags')">
          <el-checkbox v-model="config.verbose" :disabled="running">verbose</el-checkbox>
          <el-checkbox v-model="config.pedantic" :disabled="running">pedantic</el-checkbox>
          <el-checkbox v-model="config.echo" :disabled="running">echo</el-checkbox>
          <el-checkbox v-model="config.headers" :disabled="running">headers</el-checkbox>
          <el-checkbox v-model="config.noResponders" :disabled="running">no_resp</el-checkbox>
        </el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 94px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('发布 / 请求 / 订阅', 'Publish / Request / Subscribe')" name="pubsub">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div style="display: grid; grid-template-columns: 1fr 1.25fr; gap: 10px">
            <div class="section-card" style="margin-bottom: 0">
              <div class="section-title"><span>{{ tr('订阅主题 (SUB / UNSUB max_msgs)', 'Subscribe (SUB / UNSUB max_msgs)') }}</span></div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
                <el-input v-model="subForm.subject" size="small" class="mono" style="flex: 1; min-width: 130px" :placeholder="tr('主题或 */ > 通配符', 'Subject / * / >')" />
                <el-input v-model="subForm.queue" size="small" class="mono" style="width: 96px" :placeholder="tr('队列组(选)', 'Queue (opt)')" />
                <el-input v-model="subForm.sid" size="small" class="mono" style="width: 68px" placeholder="SID" />
                <el-input-number v-model="subForm.maxMsgs" size="small" :min="0" controls-position="right" style="width: 82px" :title="tr('max_msgs (0=不限)', 'max_msgs (0=unlimited)')" />
                <el-button size="small" type="success" :disabled="status.state !== 'connected'" @click="onSubscribe">{{ tr('订阅', 'Subscribe') }}</el-button>
              </div>
              <div style="display: flex; flex-wrap: wrap; gap: 6px">
                <el-tag v-for="s in subs" :key="s.sid" closable size="small" class="mono" @close="onUnsub(s.sid)">
                  {{ s.sid }}: {{ s.subject }}{{ s.queue ? ` [${s.queue}]` : '' }}{{ s.maxMsgs ? ` (max ${s.received}/${s.maxMsgs})` : ` (${s.received})` }}
                </el-tag>
                <span v-if="!subs.length" class="muted" style="font-size: 12px">{{ tr('暂无活跃订阅', 'No active subscriptions') }}</span>
              </div>
            </div>

            <div class="section-card" style="margin-bottom: 0">
              <div class="section-title">
                <span>{{ tr('发布 / 请求-应答 (PUB / HPUB / _INBOX)', 'Publish / Request-Reply (PUB / HPUB / _INBOX)') }}</span>
                <el-button size="small" :icon="Plus" @click="addHeader">{{ tr('添加头', 'Header') }}</el-button>
              </div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
                <el-input v-model="pubForm.subject" size="small" class="mono" style="width: 165px" placeholder="subject" />
                <el-input v-model="pubForm.replyTo" size="small" class="mono" style="width: 145px" :placeholder="tr('reply-to (可选)', 'reply-to (opt)')" />
                <el-input-number v-model="pubForm.timeoutMs" size="small" :min="500" :max="60000" :step="500" controls-position="right" style="width: 96px" :title="tr('请求超时 (ms)', 'Request timeout (ms)')" />
              </div>
              <div v-for="(h, idx) in pubForm.headers" :key="idx" style="display: flex; gap: 6px; margin-bottom: 4px">
                <el-input v-model="h.key" size="small" class="mono" style="width: 130px" :placeholder="tr('头名称', 'Header key')" />
                <el-input v-model="h.value" size="small" class="mono" style="flex: 1" :placeholder="tr('头值', 'Header value')" />
                <el-button link type="danger" :icon="Delete" @click="removeHeader(idx)" />
              </div>
              <div style="display: flex; gap: 6px; align-items: center">
                <el-input v-model="pubForm.payload" size="small" class="mono" :placeholder="tr('消息载荷', 'Payload')" />
                <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="onPublish">{{ tr('发布', 'Publish') }}</el-button>
                <el-button size="small" type="warning" :disabled="status.state !== 'connected'" @click="onRequest">{{ tr('请求', 'Request') }}</el-button>
              </div>
              <div v-if="lastReply" class="mono muted" style="margin-top: 6px; font-size: 11px; white-space: normal; word-break: break-all">
                {{ tr('最近应答', 'Last Reply') }} [{{ lastReply.subject }}]: {{ lastReply.statusLine ? `(${lastReply.statusLine}) ` : '' }}{{ lastReply.payload }}
              </div>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 200px; display: flex; flex-direction: column">
            <div class="section-title">
              <span>{{ tr('实时接收消息 (MSG / HMSG)', 'Live Messages (MSG / HMSG)') }} ({{ messages.length }})</span>
              <el-button size="small" @click="onClearMessages">{{ tr('清空消息', 'Clear') }}</el-button>
            </div>
            <div class="table-scroll" style="flex: 1">
              <el-table :data="messages" border stripe size="small" height="100%" :empty-text="tr('暂无接收消息', 'No messages received yet')">
                <el-table-column prop="time" :label="tr('时间', 'Time')" width="102" class-name="mono" />
                <el-table-column prop="sid" label="SID" width="66" class-name="mono" />
                <el-table-column prop="subject" :label="tr('主题', 'Subject')" width="155" class-name="mono" />
                <el-table-column prop="replyTo" :label="tr('回复主题', 'Reply-To')" width="145" class-name="mono" show-overflow-tooltip />
                <el-table-column :label="tr('头部 (HMSG)', 'Headers')" min-width="140">
                  <template #default="{ row }">
                    <div class="mono" style="white-space: normal; word-break: break-all; font-size: 11px">
                      <el-tag v-if="row.statusLine" size="small" type="warning" style="margin-right: 4px">{{ row.statusLine }}</el-tag>
                      <span v-if="row.headers?.length">{{ formatHeaders(row.headers) }}</span>
                      <span v-else-if="!row.statusLine" class="muted">—</span>
                    </div>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('载荷', 'Payload')" min-width="230">
                  <template #default="{ row }">
                    <div class="mono" style="white-space: normal; word-break: break-all; line-height: 1.35">
                      <span>{{ row.payload }}</span>
                      <div v-if="row.isBinary && row.payloadHex" class="muted" style="font-size: 11px">HEX: {{ row.payloadHex }}</div>
                    </div>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始帧发送', 'Raw Frame')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('发送原始 NATS 协议命令', 'Send Raw NATS Protocol Command') }}</span>
            <div class="toolbar-group">
              <el-button v-for="tpl in rawTemplates" :key="tpl.label" size="small" @click="rawText = tpl.value">{{ tpl.label }}</el-button>
              <el-checkbox v-model="rawAppendCRLF" size="small">{{ tr('自动追加 \\r\\n', 'Append \\r\\n') }}</el-checkbox>
              <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="onSendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
            </div>
          </div>
          <el-input v-model="rawText" type="textarea" :rows="8" class="mono" :placeholder="tr('输入 NATS 文本命令（如 PING、SUB foo 1、PUB foo 5\\r\\nhello）', 'Enter raw NATS command')" />
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
