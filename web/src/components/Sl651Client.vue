<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const passwordHex = ref('1234')
const config = reactive({ host: '127.0.0.1', port: 6510, transport: 'tcp', centerAddr: 1, station: '0012345678', password: 0x1234, autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false })
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: config.transport === 'udp' ? tr('UDP 就绪', 'UDP Ready') : tr('已连接', 'Connected'), reconnecting: tr('重连中', 'Reconnecting'), disconnected: tr('已断开', 'Disconnected') }[status.state] || tr('未连接', 'Disconnected')))
function syncPwdFromConfig() { passwordHex.value = Number(config.password || 0).toString(16).toUpperCase().padStart(4, '0') }
function parsePwdHex() {
  const clean = String(passwordHex.value || '').replace(/[^0-9a-fA-F]/g, '')
  const v = parseInt(clean || '0', 16)
  return Number.isFinite(v) ? (v & 0xFFFF) : 0x1234
}
function buildConfigPayload() { return { ...config, port: Number(config.port) || 6510, centerAddr: Number(config.centerAddr) || 1, password: parsePwdHex(), timeoutMs: Number(config.timeoutMs) || 3000, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) { Object.assign(config, s.config); syncPwdFromConfig() }
    if (s?.status) Object.assign(status, s.status)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendFC(fc) { try { lastResult.value = await invoke('send_fc', { fc }); ElMessage.success(lastResult.value?.summary || tr('成功', 'Success')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res && res.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('sl651:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">{{ tr('中心站IP', 'Center IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
        <span class="muted">{{ tr('传输层协议', 'Transport') }}</span>
        <el-select v-model="config.transport" :disabled="running" style="width: 85px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">{{ tr('中心站', 'Center Addr') }}</span><el-input-number v-model="config.centerAddr" :min="1" :max="255" :disabled="running" controls-position="right" style="width: 78px" />
        <span class="muted">{{ tr('站号', 'Station ID') }}</span><el-input v-model="config.station" :disabled="running" class="mono" style="width: 115px" />
        <span class="muted">{{ tr('密码(HEX)', 'Password (HEX)') }}</span><el-input v-model="passwordHex" maxlength="4" :disabled="running" class="mono" style="width: 74px" />
        <span class="muted">{{ tr('超时(ms)', 'Timeout (ms)') }}</span><el-input-number v-model="config.timeoutMs" :min="200" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
        <template v-if="config.transport === 'tcp'">
          <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
          <span class="muted">{{ tr('重连间隔(ms)', 'Retry (ms)') }}</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
          <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </template>
      </div>
      <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="status.lastError" class="muted" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">{{ tr('SL 651-2014 水文报文（7E7E ... STX ... ETX/ETB CRC16-Modbus，日志密码已脱敏）', 'SL 651-2014 Hydrology Frames (7E7E ... STX ... ETX/ETB CRC16-Modbus, password masked in logs)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap">
        <el-button @click="sendFC(0x2f)">{{ tr('0x2F 心跳(维持报)', '0x2F Keep-Alive') }}</el-button>
        <el-button @click="sendFC(0x30)">{{ tr('0x30 测试报', '0x30 Test') }}</el-button>
        <el-button @click="sendFC(0x32)">{{ tr('0x32 定时报', '0x32 Scheduled') }}</el-button>
        <el-button type="warning" @click="sendFC(0x33)">{{ tr('0x33 加报报', '0x33 Extra') }}</el-button>
        <el-button @click="sendFC(0x34)">{{ tr('0x34 小时报', '0x34 Hourly') }}</el-button>
        <el-button type="primary" @click="sendFC(0x37)">{{ tr('0x37 查询实时数据', '0x37 Query Real-Time') }}</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('应答：', 'Reply: ') }}{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">{{ tr('TX (密码已脱敏):', 'TX (password masked):') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">{{ tr('RX (密码已脱敏):', 'RX (password masked):') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
