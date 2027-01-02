<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('messages')

const config = reactive({
  host: '127.0.0.1',
  port: 5555,
  transport: 'tcp',
  socketType: 'REQ',
  identity: 'protosim-zmq-cli',
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
  maxFrameBytes: 4194304,
  maxMultipartFrames: 64,
  resubscribeOnReconnect: true,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  localAddr: '',
  socketType: 'REQ',
  peerSocketType: '',
  peerIdentity: '',
  peerVersion: '',
  peerMechanism: '',
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  pingsTx: 0,
  pongsRx: 0,
  reconnectAttempts: 0,
})

const subs = ref([])
const messages = ref([])

const parts = ref([{ data: 'hello zeromq', isHex: false }])
const waitReply = ref(true)
const lastReply = ref([])

const subPrefix = ref('sensor.')
const pingTtl = ref(30)
const pingCtx = ref('cli-hb')
const rawHexInput = ref('00 05 48 45 4C 4C 4F')

const socketTypeOptions = computed(() => [
  { value: 'REQ', label: tr('REQ（请求-应答，自动前导空帧）', 'REQ (auto empty delimiter)') },
  { value: 'SUB', label: tr('SUB（前缀订阅端）', 'SUB (prefix subscriber)') },
  { value: 'PUSH', label: tr('PUSH（流水线发送端）', 'PUSH (pipeline sender)') },
  { value: 'PAIR', label: tr('PAIR（双向对等端）', 'PAIR (bidirectional peer)') },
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
    port: Number(config.port) || 5555,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    maxFrameBytes: Number(config.maxFrameBytes) || 4194304,
    maxMultipartFrames: Number(config.maxMultipartFrames) || 64,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.subs)) subs.value = s.subs
  if (Array.isArray(s.messages)) messages.value = s.messages
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 ZeroMQ 服务端', 'Please connect to the ZeroMQ server first'))
    return false
  }
  return true
}

function addPart() {
  parts.value.push({ data: '', isHex: false })
}
function removePart(idx) {
  if (parts.value.length > 1) parts.value.splice(idx, 1)
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendMultipart() {
  if (!ensureConnected()) return
  try {
    const res = await invoke('send_multipart', {
      parts: parts.value.map((p) => ({ data: p.data, isHex: Boolean(p.isHex) })),
      waitReply: status.socketType === 'REQ' ? Boolean(waitReply.value) : false,
    })
    applySnap(res, false)
    if (Array.isArray(res?.reply)) {
      lastReply.value = res.reply
      ElMessage.success(tr(`已收到 REP 应答 (${res.reply.length} 帧)`, `Received REP reply (${res.reply.length} part(s))`))
    } else {
      ElMessage.success(tr('消息已发送', 'Message sent'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSubscribe() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('subscribe', { prefix: subPrefix.value }), false)
    ElMessage.success(tr(`已发送订阅 0x01 "${subPrefix.value}"`, `Subscribed 0x01 "${subPrefix.value}"`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onUnsubscribe(pfx) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('unsubscribe', { prefix: pfx }), false)
    ElMessage.success(tr(`已发送退订 0x00 "${pfx}"`, `Unsubscribed 0x00 "${pfx}"`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onPing() {
  if (!ensureConnected()) return
  try {
    const res = await invoke('ping', { ttl: Number(pingTtl.value) || 0, context: pingCtx.value })
    applySnap(res, false)
    const p = res?.pong
    ElMessage.success(tr(`收到 PONG 回显: ${p?.text || ''}`, `Received PONG echo: ${p?.text || ''}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendRawHex() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_hex', { hex: rawHexInput.value }), false)
    ElMessage.success(tr('原始 HEX 字节已发送', 'Raw HEX bytes sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearMessages() {
  try { applySnap(await invoke('clear_messages'), false) } catch {}
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('zeromq:client', (p) => applySnap(p, false)))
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
          <el-tag v-if="status.peerSocketType" size="small" type="success" class="mono">{{ status.socketType }} ↔ {{ status.peerSocketType }}</el-tag>
          <el-tag v-if="status.peerVersion" size="small" class="mono">ZMTP {{ status.peerVersion }} / {{ status.peerMechanism || 'NULL' }}</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} PING={{ status.pingsTx }}/{{ status.pongsRx }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :disabled="status.state !== 'connected'" @click="onPing">PING</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="92px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 90px" /></el-form-item>
        <el-form-item :label="tr('Socket 类型', 'Socket Type')">
          <el-select v-model="config.socketType" :disabled="running" style="width: 240px">
            <el-option v-for="o in socketTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('节点 Identity', 'Identity')"><el-input v-model="config.identity" :disabled="running" class="mono" style="width: 145px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('重连自动续订', 'Resubscribe')"><el-checkbox v-model="config.resubscribeOnReconnect" :disabled="running" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('发送 / 订阅与收发箱', 'Send / Sub & Inbox')" name="messages">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div style="display: grid; grid-template-columns: 1.25fr 1fr; gap: 10px">
            <div class="section-card" style="margin-bottom: 0">
              <div class="section-title">
                <span>{{ tr('多帧消息发送器（MORE 标志自动编码）', 'Multipart Message Builder (MORE flag)') }}</span>
                <div class="toolbar-group">
                  <el-checkbox v-if="status.socketType === 'REQ'" v-model="waitReply" size="small">{{ tr('等待 REP 应答', 'Wait REP') }}</el-checkbox>
                  <el-button size="small" :icon="Plus" @click="addPart">{{ tr('添加帧', 'Add Part') }}</el-button>
                  <el-button size="small" type="primary" :disabled="status.state !== 'connected' || status.socketType === 'SUB'" @click="onSendMultipart">{{ tr('发送', 'Send') }}</el-button>
                </div>
              </div>
              <div v-for="(p, idx) in parts" :key="idx" style="display: flex; gap: 6px; align-items: center; margin-bottom: 5px">
                <span class="muted mono" style="font-size: 11px; width: 44px">#{{ idx }}</span>
                <el-input v-model="p.data" size="small" class="mono" style="flex: 1" :placeholder="p.isHex ? 'HEX bytes (e.g. 01 02 FF)' : tr('文本载荷（可留空发送空帧）', 'UTF-8 payload (blank = empty frame)')" />
                <el-checkbox v-model="p.isHex" size="small">HEX</el-checkbox>
                <el-button link type="danger" :icon="Delete" :disabled="parts.length <= 1" @click="removePart(idx)" />
              </div>
              <div v-if="status.socketType === 'REQ'" class="muted" style="font-size: 11px">
                {{ tr('REQ 模式会按 RFC 28 自动在前置空分隔帧 ""（0x00 0x00）。', 'REQ mode automatically prepends the RFC 28 empty delimiter frame "" (0x00 0x00).') }}
              </div>
              <div v-if="lastReply.length" style="margin-top: 6px; padding-top: 6px; border-top: 1px dashed var(--border, #dcdfe6)">
                <div class="muted" style="font-size: 11px; margin-bottom: 2px">{{ tr('最近一次 REP 应答：', 'Latest REP reply:') }}</div>
                <div v-for="pt in lastReply" :key="pt.index" class="mono" style="font-size: 12px; word-break: break-all">
                  [{{ pt.index }}/{{ pt.size }}B] {{ pt.size === 0 ? '<empty>' : pt.text }}
                  <span v-if="pt.isBinary && pt.hex" class="muted"> (HEX: {{ pt.hex }})</span>
                </div>
              </div>
            </div>

            <div class="section-card" style="margin-bottom: 0">
              <div class="section-title">
                <span>{{ tr('SUB 前缀订阅管理 (0x01 / 0x00)', 'SUB Prefix Manager (0x01 / 0x00)') }}</span>
              </div>
              <div style="display: flex; gap: 6px; align-items: center; margin-bottom: 8px">
                <el-input v-model="subPrefix" size="small" class="mono" style="flex: 1" :placeholder="tr('前缀，留空=订阅全部消息', 'Prefix (blank = subscribe all)')" />
                <el-button size="small" type="success" :disabled="status.state !== 'connected' || status.socketType !== 'SUB'" @click="onSubscribe">{{ tr('订阅 (0x01)', 'Subscribe') }}</el-button>
                <el-button size="small" type="warning" :disabled="status.state !== 'connected' || status.socketType !== 'SUB'" @click="onUnsubscribe(subPrefix)">{{ tr('退订 (0x00)', 'Unsubscribe') }}</el-button>
              </div>
              <div style="display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px">
                <el-tag v-for="s in subs" :key="s.prefix" closable size="small" class="mono" @close="onUnsubscribe(s.prefix)">
                  {{ s.prefix === '' ? tr('<全部>', '<all>') : s.prefix }} (×{{ s.count }})
                </el-tag>
                <span v-if="!subs.length" class="muted" style="font-size: 12px">{{ status.socketType === 'SUB' ? tr('暂无活跃订阅前缀', 'No active subscriptions') : tr('仅 SUB 模式可用', 'SUB mode only') }}</span>
              </div>
              <div style="display: flex; gap: 6px; align-items: center; padding-top: 6px; border-top: 1px dashed var(--border, #dcdfe6)">
                <span class="muted" style="font-size: 12px">PING TTL:</span>
                <el-input-number v-model="pingTtl" size="small" :min="0" :max="65535" controls-position="right" style="width: 88px" />
                <el-input v-model="pingCtx" size="small" class="mono" maxlength="16" style="flex: 1" placeholder="context (≤16B)" />
              </div>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 190px; display: flex; flex-direction: column">
            <div class="section-title">
              <span>{{ tr('实时消息收发箱', 'Live Message Inbox') }} ({{ messages.length }})</span>
              <el-button size="small" @click="onClearMessages">{{ tr('清空', 'Clear') }}</el-button>
            </div>
            <div class="table-scroll" style="flex: 1">
              <el-table :data="messages" border stripe size="small" height="100%" :empty-text="tr('暂无消息', 'No messages yet')">
                <el-table-column prop="time" :label="tr('时间', 'Time')" width="102" class-name="mono" />
                <el-table-column :label="tr('方向', 'Dir')" width="68" align="center">
                  <template #default="{ row }">
                    <el-tag size="small" :type="row.direction === 'IN' ? 'success' : 'primary'">{{ row.direction }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="topic" :label="tr('主题', 'Topic')" width="130" class-name="mono" />
                <el-table-column :label="tr('多帧内容 (Parts)', 'Multipart Frames')" min-width="260">
                  <template #default="{ row }">
                    <div v-for="pt in row.parts" :key="pt.index" class="mono" style="white-space: normal; word-break: break-all; line-height: 1.35">
                      <span class="muted">[{{ pt.index }}/{{ pt.size }}B]</span>
                      <span v-if="pt.size === 0" class="muted"> &lt;empty&gt;</span>
                      <span v-else> {{ pt.text }}</span>
                      <div v-if="pt.isBinary && pt.hex" class="muted" style="font-size: 11px">HEX: {{ pt.hex }}</div>
                    </div>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX 发送', 'Raw HEX')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('发送自定义原始 ZMTP 帧字节（HEX）', 'Send Arbitrary Raw ZMTP Bytes (HEX)') }}</span>
            <el-button size="small" type="primary" :disabled="status.state !== 'connected'" @click="onSendRawHex">{{ tr('发送 HEX', 'Send HEX') }}</el-button>
          </div>
          <el-input v-model="rawHexInput" type="textarea" :rows="6" class="mono" :placeholder="tr('如 00 05 48 45 4C 4C 4F 或 04 06 04 50 49 4E 47 ...', 'e.g. 00 05 48 45 4C 4C 4F')" />
          <div class="muted" style="font-size: 11px; margin-top: 6px">
            {{ tr('示例：短帧空消息 "00 00"；REQ 载荷 "hello" = "01 00 00 05 68 65 6C 6C 6F"；非法保留标志 "80 00" 可用于测试服务端报错。', 'Examples: empty frame "00 00"; REQ "hello" = "01 00 00 05 68 65 6C 6C 6F"; reserved flag "80 00" tests server error handling.') }}
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
