<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 6060, transport: 'tcp', region: '110100', station: 1, autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false })
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: config.transport === 'udp' ? 'UDP 就绪' : '已连接', reconnecting: '重连中', disconnected: '已断开' }[status.state] || '未连接'))
function buildConfigPayload() { return { ...config, port: Number(config.port) || 6060, station: Number(config.station) || 1, timeoutMs: Number(config.timeoutMs) || 3000, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    if (s?.status) Object.assign(status, s.status)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendAfn(afn) { try { lastResult.value = await invoke('send_afn', { afn }); ElMessage.success(lastResult.value?.summary || '成功') } catch (e) { ElMessage.error(formatError(e)) } }
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res && res.ok === false) ElMessage.error(res.error || '重连失败')
  } catch (e) { ElMessage.error(formatError(e)) }
}
const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('szy206:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">服务端IP</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
        <span class="muted">传输层协议</span>
        <el-select v-model="config.transport" :disabled="running" style="width: 85px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
        <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">行政区</span><el-input v-model="config.region" :disabled="running" class="mono" style="width: 90px" />
        <span class="muted">测站</span><el-input-number v-model="config.station" :min="1" :max="65534" :disabled="running" controls-position="right" style="width: 86px" />
        <span class="muted">超时(ms)</span><el-input-number v-model="config.timeoutMs" :min="200" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
        <template v-if="config.transport === 'tcp'">
          <el-checkbox v-model="config.autoReconnect" :disabled="running">自动重连</el-checkbox>
          <span class="muted">重连间隔(ms)</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
          <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
        </template>
      </div>
      <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="status.lastError" class="muted" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">SZY 206-2016 / SL/T 427-2021 指令（0x68 L 0x68 ... CRC8-0xE5 0x16）</div>
      <div class="toolbar-group" style="flex-wrap: wrap">
        <el-button @click="sendAfn(0x02)">AFN=0x02 链路检测</el-button>
        <el-button @click="sendAfn(0x10)">AFN=0x10 设置地址</el-button>
        <el-button @click="sendAfn(0x11)">AFN=0x11 设置时钟</el-button>
        <el-button @click="sendAfn(0x12)">AFN=0x12 设置工作方式</el-button>
        <el-button type="primary" @click="sendAfn(0xb0)">AFN=0xB0 查询实时数据</el-button>
        <el-button @click="sendAfn(0xb1)">AFN=0xB1 查询历史数据</el-button>
        <el-button type="success" @click="sendAfn(0xc0)">AFN=0xC0 自报实时数据</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">应答：{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
