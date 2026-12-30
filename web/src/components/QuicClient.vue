<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion, Connection, Aim } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 4433,
  transport: 'udp',
  alpn: 'protosim-quic',
  serverName: 'localhost',
  insecureSkipVerify: true,
  idleTimeoutMs: 30000,
  handshakeTimeoutMs: 5000,
  requestTimeoutMs: 5000,
})

const status = reactive({ state: 'stopped', connected: false, lastError: '', totalTx: 0, totalRx: 0, totalErr: 0 })
const session = ref(null)
const messages = ref([])
const streamForm = reactive({ streamId: '', mode: 'text', data: 'Hello QUIC v1 (RFC 9000/9001)!' })
const pathChallengeHex = ref('')
const rawHex = ref('')
const lastResponse = ref('')
const lastResponseHex = ref('')
const busy = ref(false)

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 4433,
    idleTimeoutMs: Number(config.idleTimeoutMs) || 30000,
    handshakeTimeoutMs: Number(config.handshakeTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.session !== undefined) session.value = s.session
  if (Array.isArray(s.messages)) messages.value = s.messages
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function doSendStream() {
  busy.value = true
  try {
    const params = {}
    if (streamForm.streamId.trim() !== '') {
      const sid = Number(streamForm.streamId)
      if (!Number.isNaN(sid) && sid >= 0) params.streamId = sid
    }
    if (streamForm.mode === 'hex') params.hex = streamForm.data
    else params.data = streamForm.data
    const r = await invoke('send_stream', params)
    applySnap(r, false)
    lastResponse.value = r.responseText || ''
    lastResponseHex.value = r.responseHex || ''
    ElMessage.success(tr(`流 #${r.reply?.streamId ?? '-'} 响应成功 (${r.reply?.size ?? 0}B, ${r.reply?.rttMs?.toFixed(2) ?? '-'} ms)`, `Stream #${r.reply?.streamId ?? '-'} replied (${r.reply?.size ?? 0}B, ${r.reply?.rttMs?.toFixed(2) ?? '-'} ms)`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doPing() {
  busy.value = true
  try {
    const r = await invoke('ping')
    applySnap(r, false)
    ElMessage.success(tr(`PING ACK 成功 (RTT = ${Number(r.rttMs || 0).toFixed(2)} ms)`, `PING ACK OK (RTT = ${Number(r.rttMs || 0).toFixed(2)} ms)`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doPathChallenge() {
  busy.value = true
  try {
    const r = await invoke('path_challenge', { data: pathChallengeHex.value.trim() })
    applySnap(r, false)
    ElMessage.success(tr(`PATH_RESPONSE 校验通过 (${r.token}, ${Number(r.rttMs || 0).toFixed(2)} ms)`, `PATH_RESPONSE verified (${r.token}, ${Number(r.rttMs || 0).toFixed(2)} ms)`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value }), false)
    ElMessage.success(tr('原始 UDP 报文已发送', 'Raw UDP packet sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function statusLabel() {
  if (status.state === 'connected') return tr('QUIC v1 已连接', 'QUIC v1 Connected')
  if (status.state === 'connecting') return tr('TLS 1.3 握手中...', 'TLS 1.3 Handshaking...')
  if (status.state === 'error') return tr('连接异常', 'Connection Error')
  return tr('已停止', 'Stopped')
}

const unsubs = []
let pollTimer = null
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('quic:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(async () => {
    if (props.running) {
      try { applySnap(await invoke('get_snapshot'), false) } catch {}
    }
  }, 1500)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ statusLabel() }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="108px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 135px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item label="ALPN"><el-input v-model="config.alpn" :disabled="running" class="mono" style="width: 138px" /></el-form-item>
        <el-form-item label="SNI"><el-input v-model="config.serverName" :disabled="running" class="mono" style="width: 120px" /></el-form-item>
        <el-form-item :label="tr('跳过证书校验', 'Skip TLS Verify')"><el-checkbox v-model="config.insecureSkipVerify" :disabled="running" /></el-form-item>
      </el-form>
    </div>

    <div v-if="session" class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('TLS 1.3 密码套件', 'TLS 1.3 Cipher Suite') }}</div><div class="stat-val mono" style="font-size: 12px">{{ session.cipherSuite }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('协商 ALPN', 'Negotiated ALPN') }}</div><div class="stat-val mono ok" style="font-size: 13px">{{ session.alpn || '-' }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('平滑 RTT', 'Smoothed RTT') }}</div><div class="stat-val mono">{{ session.rttMs ? `${session.rttMs.toFixed(2)} ms` : '-' }}</div></div>
        <div class="stat-card"><div class="stat-label">Local SCID / Peer DCID</div><div class="stat-val mono" style="font-size: 11px">{{ session.localCid }} / {{ session.peerCid }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('对端 max_data / streams', 'Peer max_data / streams') }}</div><div class="stat-val mono" style="font-size: 12px">{{ session.peerMaxData }} / {{ session.peerMaxStreams }}</div></div>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
        <span class="muted" style="width: 56px">{{ tr('流发送', 'Stream') }}</span>
        <el-input v-model="streamForm.streamId" :placeholder="tr('自动(0,4,8)', 'Auto (0,4,8)')" class="mono" style="width: 112px" />
        <el-select v-model="streamForm.mode" style="width: 82px">
          <el-option value="text" :label="tr('文本', 'Text')" />
          <el-option value="hex" label="HEX" />
        </el-select>
        <el-input v-model="streamForm.data" :placeholder="tr('输入发送载荷', 'Enter payload')" class="mono" style="flex: 1; min-width: 180px" />
        <el-button type="primary" :icon="Promotion" :loading="busy" :disabled="!status.connected" @click="doSendStream">{{ tr('发送双向流', 'Send Stream') }}</el-button>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
        <el-button type="success" :icon="Connection" :loading="busy" :disabled="!status.connected" @click="doPing">{{ tr('发送 PING', 'Send PING') }}</el-button>
        <el-input v-model="pathChallengeHex" :placeholder="tr('可选 8B HEX（留空随机）', 'Optional 8B HEX (empty = random)')" class="mono" style="width: 240px" />
        <el-button type="warning" :icon="Aim" :loading="busy" :disabled="!status.connected" @click="doPathChallenge">{{ tr('PATH_CHALLENGE 探测', 'PATH_CHALLENGE Probe') }}</el-button>
      </div>
      <div v-if="lastResponse || lastResponseHex" style="margin-top: 8px; display: flex; flex-direction: column; gap: 4px">
        <div class="muted" style="font-size: 11px">{{ tr('最近响应文本：', 'Latest response text:') }}</div>
        <div class="mono" style="font-size: 12px; white-space: pre-wrap; word-break: break-all; padding: 6px; border: 1px solid var(--el-border-color); border-radius: 4px">{{ lastResponse }}</div>
        <div class="muted mono" style="font-size: 11px; white-space: normal; word-break: break-all">HEX: {{ lastResponseHex }}</div>
      </div>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title"><span>{{ tr(`流消息记录（${messages.length}）`, `Stream Messages (${messages.length})`) }}</span></div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="messages" height="100%" border stripe size="small" :empty-text="tr('发送双向流消息后显示收发记录', 'Send a bidirectional stream message to view traffic')">
          <el-table-column prop="direction" :label="tr('方向', 'Dir')" width="68" align="center">
            <template #default="{ row }">
              <el-tag :type="row.direction === 'OUT' ? 'primary' : 'success'" size="small">{{ row.direction }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="streamId" label="Stream ID" width="90" align="right" class-name="mono" />
          <el-table-column prop="size" :label="tr('大小(B)', 'Size (B)')" width="84" align="right" class-name="mono" />
          <el-table-column label="RTT(ms)" width="84" align="right" class-name="mono">
            <template #default="{ row }">{{ row.rttMs ? row.rttMs.toFixed(2) : '-' }}</template>
          </el-table-column>
          <el-table-column prop="preview" :label="tr('载荷内容', 'Payload')" min-width="200" class-name="mono">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.preview }}</span></template>
          </el-table-column>
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="84" class-name="mono" />
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; margin-top: 8px">
        <el-input v-model="rawHex" class="mono" :placeholder="tr('自定义原始 QUIC UDP 报文 HEX', 'Custom raw QUIC UDP packet HEX')" />
        <el-button :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
      </div>
    </div>
  </div>
</template>
