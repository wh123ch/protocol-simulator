<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 7600, transport: 'tcp', phone: '013800138000', is2019: true, plate: '京A12345', autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false, peer: '', authToken: '' })
const loc = reactive({ lat: 39.9042, lon: 116.4074, alt: 50, speed: 42.5, direction: 90, alarm: 0 })
const rawHex = ref('')
const lastResult = ref(null)

const statusLabel = computed(() => ({ connected: '已连接', reconnecting: '重连中', disconnected: '已断开' }[status.state] || '未连接'))
function buildConfigPayload() { return { ...config, port: Number(config.port) || 7600, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(showErr = false) {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    if (s?.status) Object.assign(status, s.status)
  } catch (e) {
    if (showErr) ElMessage.error(formatError(e))
  }
}
async function call(method, params = {}) {
  try {
    lastResult.value = await invoke(method, params)
    await loadSnapshot()
    ElMessage.success(lastResult.value?.summary || '发送成功')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || '重连失败')
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('jtt808:client_status', (st) => { if (st) Object.assign(status, st) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">服务端IP</span><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
        <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">协议版</span>
        <el-select v-model="config.is2019" :disabled="running" style="width: 90px"><el-option :value="true" label="2019" /><el-option :value="false" label="2013" /></el-select>
        <span class="muted">手机号</span><el-input v-model="config.phone" :disabled="running" style="width: 130px" class="mono" />
        <span class="muted">车牌</span><el-input v-model="config.plate" :disabled="running" style="width: 100px" />
        <el-checkbox v-model="config.autoReconnect" :disabled="running">自动重连</el-checkbox>
        <span class="muted">重连间隔(ms)</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 92px" />
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
          <span v-if="status.authToken" class="muted mono">Token={{ status.authToken }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
      </div>
    </div>

    <div class="section-card">
      <div class="section-title">车载终端业务指令 (JT/T 808)</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 10px">
        <el-button type="primary" @click="call('register')">0x0100 终端注册</el-button>
        <el-button type="success" @click="call('auth')">0x0102 终端鉴权</el-button>
        <el-button @click="call('heartbeat')">0x0002 心跳</el-button>
        <el-button type="warning" @click="call('unregister')">0x0003 注销</el-button>
      </div>
      <el-form inline label-width="72px">
        <el-form-item label="纬度"><el-input-number v-model="loc.lat" :precision="6" :step="0.001" style="width: 130px" /></el-form-item>
        <el-form-item label="经度"><el-input-number v-model="loc.lon" :precision="6" :step="0.001" style="width: 130px" /></el-form-item>
        <el-form-item label="速度"><el-input-number v-model="loc.speed" :step="5" style="width: 100px" /></el-form-item>
        <el-form-item label="方向角"><el-input-number v-model="loc.direction" :min="0" :max="359" style="width: 95px" /></el-form-item>
        <el-form-item><el-button type="primary" :icon="Promotion" @click="call('report_location', loc)">0x0200 位置汇报</el-button></el-form-item>
      </el-form>
      <div class="toolbar-group" style="margin-top: 6px">
        <el-input v-model="rawHex" class="mono" placeholder="自定义完整 JT/T 808 帧 (7E ... 7E)" style="max-width: 480px" />
        <el-button @click="call('send_raw', { hex: rawHex })">发送原始帧</el-button>
      </div>
    </div>

    <div v-if="lastResult" class="section-card">
      <div class="section-title">最近一次交互：{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX 帧:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX 帧:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
