<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ mode: 'tcp', host: '127.0.0.1', port: 6980, transport: 'tcp', portName: '', baudRate: 9600, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1500, frameGapMs: 0, sa: '000000000001', ca: 1, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false, mode: 'tcp' })
const oad = ref('00100200')
const setVal = ref(123456)
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: config.mode === 'serial' ? tr('串口已打开', 'Serial Open') : tr('已连接', 'Connected'), reconnecting: tr('重连中', 'Reconnecting'), disconnected: tr('已断开', 'Disconnected') }[status.state] || tr('未连接', 'Disconnected')))
function buildConfigPayload() {
  const caNum = Number(config.ca)
  return {
    ...config,
    port: Number(config.port) || 6980,
    ca: Number.isFinite(caNum) ? caNum : 1,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() { try { const s = await invoke('get_snapshot'); if (s?.config) Object.assign(config, s.config); if (s?.status) Object.assign(status, s.status) } catch (e) { ElMessage.error(formatError(e)) } }
async function call(method, params = {}) {
  try {
    lastResult.value = await invoke(method, params)
    if (lastResult.value?.isException) {
      ElMessage.warning(lastResult.value?.summary || tr(`服务端返回错误 DAR=${lastResult.value?.darCode || ''}`, `Server returned error DAR=${lastResult.value?.darCode || ''}`))
    } else {
      ElMessage.success(lastResult.value?.summary || tr('成功', 'Success'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) {
      ElMessage.error(res?.error || tr('重连失败', 'Reconnect failed'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('dlt698:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
        <span class="muted">{{ tr('通信方式', 'Mode') }}</span>
        <el-radio-group v-model="config.mode" :disabled="running" size="small">
          <el-radio-button value="tcp">TCP</el-radio-button><el-radio-button value="serial">{{ tr('RS-485 串口', 'RS-485 Serial') }}</el-radio-button>
        </el-radio-group>
        <span class="muted">SA</span><el-input v-model="config.sa" :disabled="running" class="mono" style="width: 145px" />
        <span class="muted">CA</span><el-input-number v-model="config.ca" :min="0" :max="255" :disabled="running" controls-position="right" style="width: 82px" />
      </div>
      <div v-if="config.mode === 'tcp'" class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">{{ tr('服务端IP', 'Server IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 96px" />
        <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <span class="muted">{{ tr('重连间隔(ms)', 'Retry(ms)') }}</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 100px" />
        <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <SerialConfigBar v-else v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 6px; flex-wrap: wrap">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">{{ tr('DL/T 698.45 应用层服务 (CRC16/X.25 HCS+FCS)', 'DL/T 698.45 Application Services (CRC16/X.25 HCS+FCS)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 8px">
        <el-button @click="call('link_heartbeat')">0x01 LINK-Request</el-button>
        <el-button type="primary" @click="call('connect')">0x02 CONNECT-Request</el-button>
        <el-button @click="call('release')">0x03 RELEASE-Request</el-button>
      </div>
      <div class="toolbar-group" style="flex-wrap: wrap">
        <span class="muted">OAD</span><el-input v-model="oad" class="mono" style="width: 115px" />
        <el-button type="primary" @click="call('get_oad', { oad })">{{ tr('0x05 GET 读取', '0x05 GET Read') }}</el-button>
        <el-input-number v-model="setVal" :min="0" controls-position="right" style="width: 120px" />
        <el-button type="warning" @click="call('set_oad', { oad, value: setVal })">{{ tr('0x06 SET 写入', '0x06 SET Write') }}</el-button>
        <el-button @click="call('action_omd', { omd: '40000100' })">0x07 ACTION</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('应答：', 'Reply: ') }}{{ lastResult.summary }} <span v-if="lastResult.value !== undefined && lastResult.value !== null" class="mono" style="color: var(--ok)">{{ tr('值=', 'Val=') }}{{ lastResult.value }}</span></div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
