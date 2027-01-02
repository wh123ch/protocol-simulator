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
  port: 61613,
  transport: 'tcp',
  acceptVersion: '1.0,1.1,1.2',
  virtualHost: 'localhost',
  useStompCmd: false,
  login: 'guest',
  passcode: 'guest',
  heartbeatSendMs: 10000,
  heartbeatRecvMs: 10000,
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
  negotiatedVersion: '',
  sessionId: '',
  serverInfo: '',
  heartbeatSendMs: 0,
  heartbeatRecvMs: 0,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  heartbeatsTx: 0,
  heartbeatsRx: 0,
  reconnectAttempts: 0,
})

const subs = ref([])
const txns = ref([])
const messages = ref([])

const subForm = reactive({
  id: 'sub-1',
  destination: '/queue/orders',
  ackMode: 'client-individual',
  waitReceipt: true,
})

const sendForm = reactive({
  destination: '/queue/orders',
  contentType: 'application/json',
  body: '{"hello":"stomp"}',
  transaction: '',
  receipt: '',
  includeContentLength: true,
  waitReceipt: true,
  headers: [],
})

const txIdInput = ref('')
const ackTxId = ref('')
const rawFrameText = ref('SEND\ndestination:/queue/orders\ncontent-type:text/plain\n\nhello raw STOMP')
const rawAppendNull = ref(true)

const ackModeOptions = computed(() => [
  { value: 'auto', label: tr('auto (自动确认)', 'auto (Immediate)') },
  { value: 'client', label: tr('client (累积确认)', 'client (Cumulative)') },
  { value: 'client-individual', label: tr('client-individual (逐条)', 'client-individual') },
])

const ackStatusMap = computed(() => ({
  auto: tr('自动', 'Auto'),
  pending: tr('待确认', 'Pending'),
  acked: tr('已 ACK', 'Acked'),
  nacked: tr('已 NACK', 'Nacked'),
}))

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
    port: Number(config.port) || 61613,
    heartbeatSendMs: Math.max(0, Number(config.heartbeatSendMs) || 0),
    heartbeatRecvMs: Math.max(0, Number(config.heartbeatRecvMs) || 0),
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
  if (Array.isArray(s.txns)) txns.value = s.txns
  if (Array.isArray(s.messages)) messages.value = s.messages
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 STOMP 服务端', 'Please connect to the STOMP server first'))
    return false
  }
  return true
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDisconnect() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('disconnect', { waitReceipt: true }), false)
    ElMessage.success(tr('已发送 DISCONNECT 并优雅断开', 'Gracefully disconnected'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onHeartbeat() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_heartbeat'), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSubscribe() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('subscribe', {
      id: subForm.id.trim(),
      destination: subForm.destination.trim(),
      ackMode: subForm.ackMode,
      waitReceipt: subForm.waitReceipt,
    })
    applySnap(r, false)
    ElMessage.success(tr(`已订阅 ${subForm.destination}`, `Subscribed to ${subForm.destination}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onUnsub(id) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('unsubscribe', { id, waitReceipt: true }), false)
    ElMessage.success(tr(`已取消订阅 ${id}`, `Unsubscribed ${id}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addSendHeader() {
  sendForm.headers.push({ key: '', value: '' })
}
function removeSendHeader(idx) {
  sendForm.headers.splice(idx, 1)
}

async function onSend() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send', {
      destination: sendForm.destination.trim(),
      contentType: sendForm.contentType.trim(),
      body: sendForm.body,
      transaction: sendForm.transaction.trim(),
      receipt: sendForm.receipt.trim(),
      includeContentLength: sendForm.includeContentLength,
      waitReceipt: sendForm.waitReceipt,
      headers: sendForm.headers.filter((h) => h.key.trim() !== ''),
    }), false)
    ElMessage.success(tr('消息已发送', 'Message sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAck(row) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('ack', {
      id: row.ackId || row.messageId,
      transaction: ackTxId.value.trim(),
      waitReceipt: true,
    }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onNack(row) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('nack', {
      id: row.ackId || row.messageId,
      transaction: ackTxId.value.trim(),
      waitReceipt: true,
    }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onBegin() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('begin', { transaction: txIdInput.value.trim(), waitReceipt: true })
    applySnap(r, false)
    if (r?.transaction) sendForm.transaction = r.transaction
    ElMessage.success(tr(`已开启事务 ${r?.transaction || ''}`, `Started transaction ${r?.transaction || ''}`))
    txIdInput.value = ''
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onCommit(tx) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('commit', { transaction: tx, waitReceipt: true }), false)
    if (sendForm.transaction === tx) sendForm.transaction = ''
    if (ackTxId.value === tx) ackTxId.value = ''
    ElMessage.success(tr(`已提交事务 ${tx}`, `Committed transaction ${tx}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAbort(tx) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('abort', { transaction: tx, waitReceipt: true }), false)
    if (sendForm.transaction === tx) sendForm.transaction = ''
    if (ackTxId.value === tx) ackTxId.value = ''
    ElMessage.success(tr(`已回滚事务 ${tx}`, `Aborted transaction ${tx}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendRaw() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_raw', { raw: rawFrameText.value, appendNull: rawAppendNull.value }), false)
    ElMessage.success(tr('已发送原始帧', 'Raw frame sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearMessages() {
  try { applySnap(await invoke('clear_messages'), false) } catch {}
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('stomp:client', (p) => applySnap(p, false)))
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
          <el-tag v-if="status.negotiatedVersion" size="small" type="success" class="mono">STOMP {{ status.negotiatedVersion }}</el-tag>
          <el-tag v-if="status.sessionId" size="small" class="mono">{{ status.sessionId }}</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} HB={{ status.heartbeatsTx }}/{{ status.heartbeatsRx }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :disabled="status.state !== 'connected'" @click="onHeartbeat">{{ tr('心跳 (EOL)', 'Heartbeat') }}</el-button>
          <el-button size="small" type="warning" :disabled="status.state !== 'connected'" @click="onDisconnect">{{ tr('优雅断开', 'DISCONNECT') }}</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="92px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 125px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 90px" /></el-form-item>
        <el-form-item :label="tr('接受版本', 'Versions')"><el-input v-model="config.acceptVersion" :disabled="running" class="mono" style="width: 110px" /></el-form-item>
        <el-form-item :label="tr('虚拟主机', 'Host')"><el-input v-model="config.virtualHost" :disabled="running" class="mono" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('用户名', 'Login')"><el-input v-model="config.login" :disabled="running" class="mono" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('口令', 'Passcode')"><el-input v-model="config.passcode" :disabled="running" show-password class="mono" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('心跳 cx/cy', 'HB cx/cy')">
          <el-input-number v-model="config.heartbeatSendMs" :min="0" :max="300000" :step="1000" :disabled="running" controls-position="right" style="width: 88px" />
          <span class="muted" style="margin: 0 3px">,</span>
          <el-input-number v-model="config.heartbeatRecvMs" :min="0" :max="300000" :step="1000" :disabled="running" controls-position="right" style="width: 88px" />
        </el-form-item>
        <el-form-item :label="tr('用 STOMP 帧', 'Use STOMP')"><el-checkbox v-model="config.useStompCmd" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 94px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('订阅 / 发送与 ACK', 'Subscribe / Send / ACK')" name="pubsub">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div style="display: grid; grid-template-columns: 1fr 1.2fr; gap: 10px">
            <div class="section-card" style="margin-bottom: 0">
              <div class="section-title"><span>{{ tr('订阅目标 (SUBSCRIBE)', 'Subscribe (SUBSCRIBE)') }}</span></div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
                <el-input v-model="subForm.id" size="small" class="mono" style="width: 88px" placeholder="id" />
                <el-input v-model="subForm.destination" size="small" class="mono" style="flex: 1; min-width: 140px" :placeholder="tr('/queue/* 或 /topic/*', '/queue/* or /topic/*')" />
                <el-select v-model="subForm.ackMode" size="small" style="width: 155px">
                  <el-option v-for="o in ackModeOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
                <el-checkbox v-model="subForm.waitReceipt" size="small">Receipt</el-checkbox>
                <el-button size="small" type="success" :disabled="status.state !== 'connected'" @click="onSubscribe">{{ tr('订阅', 'Subscribe') }}</el-button>
              </div>
              <div style="display: flex; flex-wrap: wrap; gap: 6px">
                <el-tag v-for="s in subs" :key="s.id" closable size="small" class="mono" @close="onUnsub(s.id)">
                  {{ s.id }} → {{ s.destination }} ({{ s.ackMode }})
                </el-tag>
                <span v-if="!subs.length" class="muted" style="font-size: 12px">{{ tr('暂无活跃订阅', 'No active subscriptions') }}</span>
              </div>
            </div>

            <div class="section-card" style="margin-bottom: 0">
              <div class="section-title">
                <span>{{ tr('发送消息 (SEND)', 'Send Message (SEND)') }}</span>
                <el-button size="small" :icon="Plus" @click="addSendHeader">{{ tr('添加头', 'Header') }}</el-button>
              </div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
                <el-input v-model="sendForm.destination" size="small" class="mono" style="width: 150px" placeholder="destination" />
                <el-input v-model="sendForm.contentType" size="small" class="mono" style="width: 135px" placeholder="content-type" />
                <el-select v-model="sendForm.transaction" size="small" clearable style="width: 115px" :placeholder="tr('事务(可选)', 'Txn (opt)')">
                  <el-option v-for="tx in txns" :key="tx" :value="tx" :label="tx" />
                </el-select>
                <el-checkbox v-model="sendForm.includeContentLength" size="small">content-length</el-checkbox>
                <el-checkbox v-model="sendForm.waitReceipt" size="small">Receipt</el-checkbox>
              </div>
              <div v-for="(h, idx) in sendForm.headers" :key="idx" style="display: flex; gap: 6px; margin-bottom: 4px">
                <el-input v-model="h.key" size="small" class="mono" style="width: 130px" :placeholder="tr('头名称', 'Header key')" />
                <el-input v-model="h.value" size="small" class="mono" style="flex: 1" :placeholder="tr('头值', 'Header value')" />
                <el-button link type="danger" :icon="Delete" @click="removeSendHeader(idx)" />
              </div>
              <div style="display: flex; gap: 8px">
                <el-input v-model="sendForm.body" size="small" class="mono" :placeholder="tr('消息载荷', 'Payload')" />
                <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="onSend">{{ tr('发送', 'Send') }}</el-button>
              </div>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 190px; display: flex; flex-direction: column">
            <div class="section-title">
              <span>{{ tr('已接收消息', 'Received Messages') }} ({{ messages.length }})</span>
              <div class="toolbar-group">
                <el-select v-model="ackTxId" size="small" clearable style="width: 145px" :placeholder="tr('ACK/NACK 绑事务', 'ACK/NACK txn')">
                  <el-option v-for="tx in txns" :key="tx" :value="tx" :label="tx" />
                </el-select>
                <el-button size="small" @click="onClearMessages">{{ tr('清空消息', 'Clear') }}</el-button>
              </div>
            </div>
            <div class="table-scroll" style="flex: 1">
              <el-table :data="messages" border stripe size="small" height="100%" :empty-text="tr('暂无接收消息', 'No messages received yet')">
                <el-table-column prop="time" :label="tr('时间', 'Time')" width="102" class-name="mono" />
                <el-table-column prop="subscription" label="Sub" width="76" class-name="mono" />
                <el-table-column prop="destination" :label="tr('目标', 'Destination')" width="145" class-name="mono" />
                <el-table-column prop="messageId" label="MsgID" width="84" class-name="mono" />
                <el-table-column :label="tr('确认状态', 'ACK')" width="84" align="center">
                  <template #default="{ row }">
                    <el-tag size="small" :type="row.ackStatus === 'acked' ? 'success' : row.ackStatus === 'nacked' ? 'danger' : row.ackStatus === 'pending' ? 'warning' : 'info'">
                      {{ ackStatusMap[row.ackStatus] || row.ackStatus }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('载荷', 'Body')" min-width="230">
                  <template #default="{ row }">
                    <div class="mono" style="white-space: normal; word-break: break-all; line-height: 1.35">
                      <span>{{ row.body }}</span>
                      <div v-if="row.isBinary && row.bodyHex" class="muted" style="font-size: 11px">HEX: {{ row.bodyHex }}</div>
                    </div>
                  </template>
                </el-table-column>
                <el-table-column :label="tr('操作', 'Action')" width="118" align="center" fixed="right">
                  <template #default="{ row }">
                    <template v-if="row.ackStatus === 'pending'">
                      <el-button link type="success" size="small" @click="onAck(row)">ACK</el-button>
                      <el-button link type="danger" size="small" @click="onNack(row)">NACK</el-button>
                    </template>
                    <span v-else class="muted">—</span>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('事务与原始帧', 'Transactions & Raw Frame')" name="txn">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('事务管理 (BEGIN / COMMIT / ABORT)', 'Transactions (BEGIN / COMMIT / ABORT)') }}</span></div>
            <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 8px">
              <el-input v-model="txIdInput" size="small" class="mono" style="width: 190px" :placeholder="tr('事务 ID（留空自动生成）', 'Txn ID (auto if blank)')" />
              <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="onBegin">BEGIN</el-button>
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 8px">
              <div v-for="tx in txns" :key="tx" style="display: flex; align-items: center; gap: 4px; border: 1px solid var(--border, #dcdfe6); padding: 4px 8px; border-radius: 4px">
                <span class="mono" style="font-size: 12px">{{ tx }}</span>
                <el-button link type="success" size="small" @click="onCommit(tx)">COMMIT</el-button>
                <el-button link type="danger" size="small" @click="onAbort(tx)">ABORT</el-button>
              </div>
              <span v-if="!txns.length" class="muted" style="font-size: 12px">{{ tr('暂无活跃事务', 'No active transactions') }}</span>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('自定义原始 STOMP 帧发送', 'Send Raw STOMP Frame') }}</span>
              <div class="toolbar-group">
                <el-checkbox v-model="rawAppendNull" size="small">{{ tr('自动追加 \\x00', 'Append \\x00') }}</el-checkbox>
                <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="onSendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
              </div>
            </div>
            <el-input v-model="rawFrameText" type="textarea" :rows="8" class="mono" :placeholder="tr('输入完整 STOMP 帧（默认自动追加 NUL 终止符）', 'Enter raw STOMP frame')" />
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
