<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Phone, CloseBold } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('call')

const config = reactive({
  host: '127.0.0.1',
  transport: 'tcp',
  port: 1720,
  enableRas: true,
  rasPort: 1719,
  gatekeeperId: 'ProtoSim-GK',
  localAlias: '1001',
  displayName: 'ProtoSim Caller',
  targetAlias: '1002',
  preferredCodec: 'PCMU',
  enableRtp: false,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  remoteAddr: '',
  rasAddr: '',
  lastError: '',
  gkDiscovered: false,
  gkId: '',
  registered: false,
  endpointId: '',
  callState: 'idle',
  callId: '',
  crv: 0,
  targetAlias: '',
  h245Addr: '',
  h245Connected: false,
  masterSlave: '',
  codec: 'PCMU',
  logicalChannel: 0,
  lastCause: 0,
  rtpAddr: '',
  rtcpAddr: '',
  rtpTxPkts: 0,
  rtpRxPkts: 0,
  rtcpSr: 0,
  rtcpRr: 0,
  jitterMs: 0,
  lossPct: 0,
  totalTx: 0,
  totalRx: 0,
  reconnectCount: 0,
})

const withArq = ref(true)
const rawHex = ref('')

const transportOptions = computed(() => [{ value: 'tcp', label: 'TCP' }])
const codecOptions = computed(() => [
  { value: 'PCMU', label: 'G.711 µ-law (PCMU)' },
  { value: 'PCMA', label: 'G.711 A-law (PCMA)' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

const callStateText = computed(() => {
  switch (status.callState) {
    case 'calling': return tr('呼叫中', 'Calling')
    case 'proceeding': return tr('处理中', 'Proceeding')
    case 'alerting': return tr('振铃中', 'Alerting')
    case 'connected': return tr('已接通', 'Connected')
    case 'h245_ready': return tr('H.245 就绪', 'H.245 Ready')
    case 'released': return tr('已挂断', 'Released')
    default: return mapStatus('空闲')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 1720,
    rasPort: Number(config.rasPort) || 0,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function runCmd(cmd, payload = {}, okMsg = '') {
  try {
    applySnap(await invoke(cmd, payload), false)
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRaw() {
  if (!rawHex.value.trim()) {
    ElMessage.warning(tr('请输入 HEX 字节串', 'Please enter HEX bytes'))
    return
  }
  await runCmd('send_raw_hex', { hex: rawHex.value }, tr('已发送原始帧', 'Raw frame sent'))
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('h323:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: auto">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span
            class="status-pill"
            :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"
          >
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span class="muted mono" style="font-size: 11px">
            {{ callStateText }} · TX={{ status.totalTx }} RX={{ status.totalRx }} RECONN={{ status.reconnectCount }}
          </span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :disabled="!running" @click="runCmd('reset_stats')">{{ tr('统计清零', 'Reset Stats') }}</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="runCmd('reconnect', {}, tr('已触发重连', 'Reconnect triggered'))">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="96px">
        <el-form-item :label="tr('服务端地址', 'Server Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('Q.931 端口', 'Q.931 Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('启用 RAS', 'RAS UDP')"><el-checkbox v-model="config.enableRas" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('RAS 端口', 'RAS Port')"><el-input-number v-model="config.rasPort" :min="0" :max="65535" :disabled="running || !config.enableRas" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('主叫别名', 'Local Alias')"><el-input v-model="config.localAlias" :disabled="running" class="mono" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('被叫别名', 'Target Alias')"><el-input v-model="config.targetAlias" class="mono" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('音频编码', 'Codec')">
          <el-select v-model="config.preferredCodec" :disabled="running" style="width: 175px">
            <el-option v-for="o in codecOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('启用 RTP', 'Enable RTP')"><el-checkbox v-model="config.enableRtp" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 100px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('RAS 与呼叫控制', 'RAS & Call Control')" name="call">
        <div class="section-card">
          <div class="section-title">{{ tr('H.225.0 RAS (Gatekeeper)', 'H.225.0 RAS (Gatekeeper)') }}</div>
          <div class="toolbar-group" style="flex-wrap: wrap">
            <el-button size="small" :disabled="!running || !config.enableRas" @click="runCmd('ras_discover')">{{ tr('GRQ 发现', 'GRQ Discover') }}</el-button>
            <el-button size="small" type="primary" :disabled="!running || !config.enableRas" @click="runCmd('ras_register')">{{ tr('RRQ 注册', 'RRQ Register') }}</el-button>
            <el-button size="small" :disabled="!running || !config.enableRas" @click="runCmd('ras_admission', { target: config.targetAlias })">{{ tr('ARQ 准入', 'ARQ Admission') }}</el-button>
            <el-button size="small" :disabled="!running || !config.enableRas" @click="runCmd('ras_disengage')">{{ tr('DRQ 释放', 'DRQ Disengage') }}</el-button>
            <el-button size="small" :disabled="!running || !config.enableRas" @click="runCmd('ras_unregister')">{{ tr('URQ 注销', 'URQ Unregister') }}</el-button>
            <span class="muted mono" style="font-size: 12px">
              GK: {{ status.gkId || '—' }} · EP: {{ status.endpointId || '—' }} · {{ status.registered ? tr('已注册', 'Registered') : tr('未注册', 'Unregistered') }}
            </span>
          </div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('Q.931 呼叫与 H.245 媒体控制', 'Q.931 Call & H.245 Media Control') }}</div>
          <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 10px">
            <el-checkbox v-model="withArq" :disabled="!config.enableRas">{{ tr('呼叫前发 ARQ', 'Send ARQ first') }}</el-checkbox>
            <el-button size="small" type="success" :icon="Phone" :disabled="!status.connected" @click="runCmd('make_call', { target: config.targetAlias, withArq })">{{ tr('发起呼叫 (Setup)', 'Make Call (Setup)') }}</el-button>
            <el-button size="small" type="danger" :icon="CloseBold" :disabled="!status.connected" @click="runCmd('hangup', { cause: 16 })">{{ tr('挂断 (Release Complete)', 'Hangup (Release Complete)') }}</el-button>
          </div>
          <div class="stat-grid">
            <div class="stat-card"><div class="stat-label">{{ tr('呼叫状态', 'Call State') }}</div><div class="stat-val ok">{{ callStateText }}</div></div>
            <div class="stat-card"><div class="stat-label">CRV / Cause</div><div class="stat-val mono">{{ status.crv || '—' }} / {{ status.lastCause || '—' }}</div></div>
            <div class="stat-card"><div class="stat-label">H.245 / MSD</div><div class="stat-val mono">{{ status.h245Connected ? tr('已连接', 'Connected') : '—' }} / {{ status.masterSlave || '—' }}</div></div>
            <div class="stat-card"><div class="stat-label">LCN / Codec</div><div class="stat-val mono">{{ status.logicalChannel || '—' }} / {{ status.codec }}</div></div>
            <div class="stat-card"><div class="stat-label">{{ tr('RTP 发/收包', 'RTP TX / RX') }}</div><div class="stat-val mono">{{ status.rtpTxPkts }} / {{ status.rtpRxPkts }}</div></div>
            <div class="stat-card"><div class="stat-label">{{ tr('RTCP SR/RR', 'RTCP SR / RR') }}</div><div class="stat-val mono">{{ status.rtcpSr }} / {{ status.rtcpRr }}</div></div>
            <div class="stat-card"><div class="stat-label">{{ tr('抖动 (ms)', 'Jitter (ms)') }}</div><div class="stat-val mono">{{ Number(status.jitterMs || 0).toFixed(2) }}</div></div>
            <div class="stat-card"><div class="stat-label">{{ tr('丢包率 (%)', 'Loss (%)') }}</div><div class="stat-val mono">{{ Number(status.lossPct || 0).toFixed(1) }}</div></div>
          </div>
          <div class="muted mono" style="font-size: 11px; margin-top: 8px">
            Call-ID: {{ status.callId || '—' }} · H.245: {{ status.h245Addr || '—' }} · RTP: {{ status.rtpAddr || '—' }} · RTCP: {{ status.rtcpAddr || '—' }}
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX', 'Raw HEX')" name="raw">
        <div class="section-card">
          <div class="section-title">{{ tr('发送自定义 TPKT/Q.931 帧', 'Send Custom TPKT/Q.931 Frame') }}</div>
          <el-input v-model="rawHex" type="textarea" :rows="4" class="mono" placeholder="03 00 00 0B 08 02 00 01 75 ..." />
          <div style="margin-top: 8px">
            <el-button size="small" type="primary" :disabled="!status.connected" @click="onSendRaw">{{ tr('发送 HEX', 'Send HEX') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
