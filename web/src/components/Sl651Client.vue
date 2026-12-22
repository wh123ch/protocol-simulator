<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 6510, transport: 'tcp', centerAddr: 1, station: '0012345678', password: 0x1234, autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false })
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: config.transport === 'udp' ? 'UDP 就绪' : '已连接', reconnecting: '重连中', disconnected: '已断开' }[status.state] || '未连接'))
function buildConfigPayload() { return { ...config, port: Number(config.port) || 6510, centerAddr: Number(config.centerAddr) || 1, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() { try { const s = await invoke('get_snapshot'); if (s?.config) Object.assign(config, s.config); if (s?.status) Object.assign(status, s.status) } catch {} }
async function sendFC(fc) { try { lastResult.value = await invoke('send_fc', { fc }); ElMessage.success(lastResult.value?.summary || '成功') } catch (e) { ElMessage.error(formatError(e)) } }
async function onReconnect() { try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) } }
const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('sl651:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">中心站IP</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
        <span class="muted">传输层协议</span>
        <el-select v-model="config.transport" :disabled="running" style="width: 85px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
        <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">站号</span><el-input v-model="config.station" :disabled="running" class="mono" style="width: 120px" />
        <template v-if="config.transport === 'tcp'">
          <el-checkbox v-model="config.autoReconnect" :disabled="running">自动重连</el-checkbox>
          <span class="muted">重连间隔(ms)</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
          <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
        </template>
      </div>
      <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <div class="section-card">
      <div class="section-title">SL 651-2014 水文报文（7E7E ... STX ... ETX CRC16-Modbus）</div>
      <div class="toolbar-group" style="flex-wrap: wrap">
        <el-button @click="sendFC(0x2f)">0x2F 心跳(维持报)</el-button>
        <el-button @click="sendFC(0x30)">0x30 测试报</el-button>
        <el-button @click="sendFC(0x32)">0x32 定时报</el-button>
        <el-button type="warning" @click="sendFC(0x33)">0x33 加报报</el-button>
        <el-button @click="sendFC(0x34)">0x34 小时报</el-button>
        <el-button type="primary" @click="sendFC(0x37)">0x37 查询实时数据</el-button>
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
