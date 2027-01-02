<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('workspace')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const peers = ref([])
const subs = ref([])
const messages = ref([])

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
  messagesIn: 0,
  messagesOut: 0,
  publishedCount: 0,
  subFramesIn: 0,
  pingsRx: 0,
  pongsTx: 0,
  errorFramesTx: 0,
  rejectedPeers: 0,
  activeSubs: 0,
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
  port: 5555,
  transport: 'tcp',
  socketType: 'REP',
  identity: 'protosim-zmq-srv',
  replyMode: 'echo',
  replyTemplate: 'OK: {{payload}}',
  pairAutoEcho: false,
  enablePingReply: true,
  maxFrameBytes: 4194304,
  maxMultipartFrames: 64,
  idleTimeoutSec: 300,
  governance: defaultGovernance(),
})

const pubForm = reactive({
  topic: 'sensor.temp',
  payload: '{"value":23.5}',
  extraFrame: '',
  isHex: false,
})

const pairForm = reactive({
  connId: '',
  frame1: 'hello from PAIR server',
  frame2: '',
  isHex: false,
})

const pingForm = reactive({
  connId: '',
  ttl: 30,
  context: 'srv-hb',
})

const socketTypeOptions = computed(() => [
  { value: 'REP', label: tr('REP（请求-应答服务端）', 'REP (Request-Reply server)') },
  { value: 'PUB', label: tr('PUB（发布端，按前缀过滤）', 'PUB (Publisher, prefix filter)') },
  { value: 'PULL', label: tr('PULL（流水线接收汇）', 'PULL (Pipeline sink)') },
  { value: 'PAIR', label: tr('PAIR（排他双向对等端）', 'PAIR (Exclusive bidirectional peer)') },
])

const replyModeOptions = computed(() => [
  { value: 'echo', label: tr('回显（Echo 原始多帧）', 'Echo (preserve multipart frames)') },
  { value: 'template', label: tr('模板（{{payload}} 占位符）', 'Template ({{payload}} placeholder)') },
  { value: 'json', label: tr('JSON 结构化应答', 'Structured JSON reply') },
])

const opOptions = computed(() => [
  { value: 'GREETING', label: tr('GREETING（64B 握手问候）', 'GREETING (64B handshake)') },
  { value: 'READY', label: tr('READY（元数据命令）', 'READY (Metadata command)') },
  { value: 'MESSAGE', label: tr('MESSAGE（业务消息）', 'MESSAGE (Data message)') },
  { value: 'SUBSCRIBE', label: tr('SUBSCRIBE（订阅控制）', 'SUBSCRIBE (Sub control)') },
  { value: 'PUBLISH', label: tr('PUBLISH（PUB 发布）', 'PUBLISH (PUB broadcast)') },
  { value: 'PING', label: tr('PING（心跳命令）', 'PING (Heartbeat)') },
])

const errorCodeOptions = computed(() => [
  { value: 'FAULT_INJECTED', label: tr('FAULT_INJECTED（模拟器注入）', 'FAULT_INJECTED (Simulated error)') },
  { value: 'INCOMPATIBLE_SOCKET', label: tr('INCOMPATIBLE_SOCKET（类型不兼容）', 'INCOMPATIBLE_SOCKET') },
  { value: 'AUTH_DENIED', label: tr('AUTH_DENIED（拒绝访问）', 'AUTH_DENIED') },
  { value: 'INTERNAL_ERROR', label: tr('INTERNAL_ERROR（内部错误）', 'INTERNAL_ERROR') },
])

const extraStats = computed(() => [
  { label: tr('收 / 发业务消息', 'Msg In / Out'), value: `${stats.messagesIn ?? 0} / ${stats.messagesOut ?? 0}` },
  { label: tr('已发布 / 活跃订阅', 'Published / Active Subs'), value: `${stats.publishedCount ?? 0} / ${stats.activeSubs ?? 0}` },
  { label: tr('订阅控制帧 / 拒绝握手', 'Sub Ctrl / Rejected Peers'), value: `${stats.subFramesIn ?? 0} / ${stats.rejectedPeers ?? 0}`, tone: (stats.rejectedPeers ?? 0) > 0 ? 'warn' : '' },
  { label: tr('PING RX / PONG TX', 'PING RX / PONG TX'), value: `${stats.pingsRx ?? 0} / ${stats.pongsTx ?? 0}` },
  { label: tr('ERROR 命令发送', 'ERROR Cmd TX'), value: stats.errorFramesTx ?? 0, tone: (stats.errorFramesTx ?? 0) > 0 ? 'err' : '' },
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
    port: Number(config.port) || 5555,
    transport: 'tcp',
    socketType: config.socketType || 'REP',
    identity: config.identity,
    replyMode: config.replyMode || 'echo',
    replyTemplate: config.replyTemplate,
    pairAutoEcho: Boolean(config.pairAutoEcho),
    enablePingReply: Boolean(config.enablePingReply),
    maxFrameBytes: Number(config.maxFrameBytes) || 4194304,
    maxMultipartFrames: Number(config.maxMultipartFrames) || 64,
    idleTimeoutSec: Math.max(0, Number(config.idleTimeoutSec) || 0),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.peers)) peers.value = p.peers
  if (Array.isArray(p.subs)) subs.value = p.subs
  if (Array.isArray(p.messages)) messages.value = p.messages
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function onPublish() {
  try {
    const extra = pubForm.extraFrame.trim() ? [pubForm.extraFrame] : []
    const res = await invoke('publish', {
      topic: pubForm.topic,
      payload: pubForm.payload,
      extraFrames: extra,
      isHex: pubForm.isHex,
    })
    applyData(res, false)
    ElMessage.success(tr(`已发布至 ${res?.delivered ?? 0} 个匹配订阅端`, `Published to ${res?.delivered ?? 0} matched subscriber(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendPair() {
  const frames = [pairForm.frame1]
  if (pairForm.frame2 !== '') frames.push(pairForm.frame2)
  try {
    const res = await invoke('send_pair', { connId: pairForm.connId, frames, isHex: pairForm.isHex })
    applyData(res, false)
    ElMessage.success(tr(`已发送至 ${res?.sent ?? 0} 个对端`, `Sent to ${res?.sent ?? 0} peer(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendPing() {
  try {
    const res = await invoke('send_ping', { connId: pingForm.connId, ttl: Number(pingForm.ttl) || 0, context: pingForm.context })
    applyData(res, false)
    ElMessage.success(tr(`已向 ${res?.sent ?? 0} 个对端发送 PING`, `Sent PING to ${res?.sent ?? 0} peer(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearMessages() {
  try { applyData(await invoke('clear_messages'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('ZeroMQ 配置已保存并生效', 'ZeroMQ config saved and applied'))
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
async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Statistics reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 ZeroMQ 配置文件', 'Select ZeroMQ Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('zeromq-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认', 'Restored default'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })

let pollTimer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('zeromq:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('模式 / 发布与消息', 'Pattern / Publish & Inbox')" name="workspace">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('Socket 模式', 'Socket Pattern') }}</div><div class="stat-val ok mono">{{ config.socketType }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('在线连接', 'Connections') }}</div><div class="stat-val ok">{{ stats.activeConns ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('收 / 发业务消息', 'Msg In / Out') }}</div><div class="stat-val">{{ stats.messagesIn ?? 0 }} / {{ stats.messagesOut ?? 0 }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('活跃订阅 / 拒绝握手', 'Subs / Rejected') }}</div><div class="stat-val" :class="(stats.rejectedPeers ?? 0) > 0 ? 'warn' : ''">{{ stats.activeSubs ?? 0 }} / {{ stats.rejectedPeers ?? 0 }}</div></div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('Socket 模式与操作（ZMTP 3.0 · NULL 明文）', 'Socket Pattern & Actions (ZMTP 3.0 · NULL plaintext)') }}</span>
            <div class="toolbar-group">
              <span class="muted mono" style="font-size: 11px">{{ listenAddr || `${config.host}:${config.port}` }}</span>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>

          <div v-if="config.socketType === 'PUB'" style="display: flex; flex-direction: column; gap: 8px">
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
              <el-input v-model="pubForm.topic" size="small" class="mono" style="width: 170px" :placeholder="tr('主题前缀（帧 0）', 'Topic prefix (part 0)')" />
              <el-input v-model="pubForm.payload" size="small" class="mono" style="flex: 1; min-width: 180px" :placeholder="tr('消息载荷（帧 1）', 'Payload (part 1)')" />
              <el-input v-model="pubForm.extraFrame" size="small" class="mono" style="width: 150px" :placeholder="tr('附加帧（可选）', 'Extra part (opt)')" />
              <el-checkbox v-model="pubForm.isHex" size="small">HEX</el-checkbox>
              <el-button size="small" type="primary" :disabled="!running" @click="onPublish">{{ tr('发布 (PUB)', 'Publish') }}</el-button>
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 6px; align-items: center">
              <span class="muted" style="font-size: 12px">{{ tr('当前 SUB 订阅前缀：', 'Active SUB prefixes:') }}</span>
              <el-tag v-for="(s, idx) in subs" :key="idx" size="small" class="mono">
                {{ s.prefix === '' ? tr('<全部>', '<all>') : s.prefix }} (×{{ s.count }}) · {{ s.peer }}
              </el-tag>
              <span v-if="!subs.length" class="muted" style="font-size: 12px">{{ tr('暂无订阅者', 'No active subscribers') }}</span>
            </div>
          </div>

          <div v-else-if="config.socketType === 'PAIR'" style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
            <el-select v-model="pairForm.connId" size="small" clearable style="width: 175px" :placeholder="tr('全部已握手对端', 'All handshaked peers')">
              <el-option v-for="p in peers" :key="p.id" :value="p.id" :label="`${p.peerSocketType} ${p.remoteAddr}`" />
            </el-select>
            <el-input v-model="pairForm.frame1" size="small" class="mono" style="flex: 1; min-width: 170px" :placeholder="tr('帧 0', 'Part 0')" />
            <el-input v-model="pairForm.frame2" size="small" class="mono" style="width: 155px" :placeholder="tr('帧 1（可选）', 'Part 1 (opt)')" />
            <el-checkbox v-model="pairForm.isHex" size="small">HEX</el-checkbox>
            <el-button size="small" type="primary" :disabled="!running" @click="onSendPair">{{ tr('发送 (PAIR)', 'Send PAIR') }}</el-button>
          </div>

          <div v-else-if="config.socketType === 'REP'" class="muted" style="font-size: 12px">
            {{ tr('REP 模式自动接收 REQ/DEALER 多帧请求，保留信封与空分隔帧并按策略应答（当前：', 'REP mode receives REQ/DEALER multipart requests, preserves envelope + empty delimiter, and replies using mode: ') }}<b class="mono">{{ config.replyMode }}</b>{{ tr('）。如需切换模式请在「服务配置」修改并重启。', '). Change pattern in Server Config while stopped.') }}
          </div>
          <div v-else class="muted" style="font-size: 12px">
            {{ tr('PULL 模式为单向流水线接收汇，自动收集 PUSH 客户端推送的单帧/多帧消息。', 'PULL mode is a unidirectional pipeline sink collecting single/multipart messages from PUSH peers.') }}
          </div>

          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; padding-top: 8px; border-top: 1px dashed var(--border, #dcdfe6)">
            <span class="muted" style="font-size: 12px">{{ tr('ZMTP 3.1 心跳探测：', 'ZMTP 3.1 PING:') }}</span>
            <el-select v-model="pingForm.connId" size="small" clearable style="width: 165px" :placeholder="tr('全部对端', 'All peers')">
              <el-option v-for="p in peers" :key="p.id" :value="p.id" :label="`${p.peerSocketType || '?'} ${p.remoteAddr}`" />
            </el-select>
            <el-input-number v-model="pingForm.ttl" size="small" :min="0" :max="65535" controls-position="right" style="width: 96px" />
            <el-input v-model="pingForm.context" size="small" class="mono" maxlength="16" style="width: 130px" placeholder="context (≤16B)" />
            <el-button size="small" :disabled="!running" @click="onSendPing">{{ tr('发送 PING', 'Send PING') }}</el-button>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 200px; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr('消息收发箱 (Inbox / Outbox)', 'Message Inbox / Outbox') }} ({{ messages.length }})</span>
            <el-button size="small" @click="onClearMessages">{{ tr('清空记录', 'Clear') }}</el-button>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="messages" border stripe size="small" height="100%" :empty-text="tr('暂无 ZeroMQ 业务消息', 'No ZeroMQ messages yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="102" class-name="mono" />
              <el-table-column :label="tr('方向', 'Dir')" width="68" align="center">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.direction === 'OUT' ? 'success' : 'primary'">{{ row.direction }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="socketType" label="Socket" width="76" class-name="mono" />
              <el-table-column prop="peer" :label="tr('对端', 'Peer')" width="145" class-name="mono" />
              <el-table-column prop="topic" :label="tr('主题', 'Topic')" width="130" class-name="mono" />
              <el-table-column :label="tr('多帧内容 (Parts)', 'Multipart Frames')" min-width="250">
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

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('对端 Socket-Type / Identity / 版本', 'Peer Socket-Type / Identity / Version')"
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
        :target-placeholder="tr('IP/载荷/主题或空=全部', 'IP/payload/topic or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('独立保存为 zeromq-server.json', 'Saved independently as zeromq-server.json') }}</span>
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

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('监听与 ZMTP 3.0 参数（仅明文 NULL 安全机制）', 'Listen & ZMTP 3.0 Settings (NULL plaintext only)') }}</span>
            <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
          </div>
          <el-form inline label-width="155px">
            <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 140px" /></el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 96px">
                <el-option value="tcp" label="TCP" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('Socket 类型', 'Socket Type')">
              <el-select v-model="config.socketType" :disabled="running" style="width: 245px">
                <el-option v-for="o in socketTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('节点 Identity', 'Node Identity')"><el-input v-model="config.identity" class="mono" style="width: 170px" /></el-form-item>
            <el-form-item :label="tr('REP 应答策略', 'REP Reply Mode')">
              <el-select v-model="config.replyMode" style="width: 235px">
                <el-option v-for="o in replyModeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('应答模板', 'Reply Template')"><el-input v-model="config.replyTemplate" class="mono" style="width: 210px" /></el-form-item>
            <el-form-item :label="tr('PAIR 自动回显', 'PAIR Auto Echo')"><el-switch v-model="config.pairAutoEcho" /></el-form-item>
            <el-form-item :label="tr('响应 PING 心跳', 'Reply to PING')"><el-switch v-model="config.enablePingReply" /></el-form-item>
            <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="7200" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('单帧上限 (B)', 'Max Frame (B)')"><el-input-number v-model="config.maxFrameBytes" :min="256" :max="67108864" :step="4096" style="width: 135px" /></el-form-item>
            <el-form-item :label="tr('多帧分片上限', 'Max Multipart')"><el-input-number v-model="config.maxMultipartFrames" :min="1" :max="1024" style="width: 110px" /></el-form-item>
          </el-form>
          <div class="muted" style="font-size: 11px; margin-top: 4px">
            {{ tr('边界说明：仅支持 ZMTP 3.0+ 明文 NULL 安全机制；对端请求 PLAIN / CURVE 或 ZMTP 1.0/2.0 时返回 ERROR 命令并断开连接。', 'Boundary note: Only ZMTP 3.0+ NULL plaintext mechanism is supported; PLAIN / CURVE or ZMTP 1.0/2.0 peers are rejected with ERROR and disconnected.') }}
          </div>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
