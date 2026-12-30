<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 7799, transport: 'tcp', srcAddr: '010000000000', dstAddr: '020000000000', autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false })
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: config.transport === 'udp' ? tr('UDP 就绪', 'UDP Ready') : tr('已连接', 'Connected'), reconnecting: tr('重连中', 'Reconnecting'), disconnected: tr('已断开', 'Disconnected') }[status.state] || tr('未连接', 'Disconnected')))
function buildConfigPayload() { return { ...config, port: Number(config.port) || 7799, timeoutMs: Number(config.timeoutMs) || 3000, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    if (s?.status) Object.assign(status, s.status)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function call(method) { try { lastResult.value = await invoke(method); ElMessage.success(lastResult.value?.summary || tr('成功', 'Success')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res && res.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('gbt26875:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">{{ tr('监控中心IP', 'Center IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
        <span class="muted">{{ tr('传输层协议', 'Transport') }}</span>
        <el-select v-model="config.transport" :disabled="running" style="width: 85px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">{{ tr('源地址(6B)', 'Src Addr (6B)') }}</span><el-input v-model="config.srcAddr" maxlength="12" :disabled="running" class="mono" style="width: 120px" />
        <span class="muted">{{ tr('目的地址(6B)', 'Dst Addr (6B)') }}</span><el-input v-model="config.dstAddr" maxlength="12" :disabled="running" class="mono" style="width: 120px" />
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
      <div class="section-title">{{ tr('消防用户信息传输装置报文 (GB/T 26875.3-2011)', 'Fire Information Transmitter Frames (GB/T 26875.3-2011)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap">
        <el-button @click="call('send_time_sync')">{{ tr('0x01 时间同步', '0x01 Time Sync') }}</el-button>
        <el-button type="danger" @click="call('send_alarm')">{{ tr('上报火警/部件状态 (Type 2)', 'Send Fire/Component Status (Type 2)') }}</el-button>
        <el-button @click="call('send_analog')">{{ tr('上报模拟量值 (Type 3)', 'Send Analog Values (Type 3)') }}</el-button>
        <el-button type="primary" @click="call('send_status')">{{ tr('上报用传运行状态 (Type 21)', 'Send Transmitter Status (Type 21)') }}</el-button>
        <el-button @click="call('send_operation')">{{ tr('上报操作信息 (Type 24)', 'Send Operation Info (Type 24)') }}</el-button>
        <el-button @click="call('send_config')">{{ tr('上报配置情况 (Type 26)', 'Send Config Info (Type 26)') }}</el-button>
        <el-button type="success" @click="call('send_request')">{{ tr('0x04 请求查询', '0x04 Query Request') }}</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('应答：', 'Reply: ') }}{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
