<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 7600, transport: 'tcp', phone: '013800138000', is2019: true, plate: '京A12345', autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false, peer: '', authToken: '' })
const loc = reactive({ lat: 39.9042, lon: 116.4074, alt: 50, speed: 42.5, direction: 90, alarm: 0 })
const rawHex = ref('')
const lastResult = ref(null)

const statusLabel = computed(() => ({ connected: tr('已连接', 'Connected'), reconnecting: tr('重连中', 'Reconnecting'), disconnected: tr('已断开', 'Disconnected') }[status.state] || tr('未连接', 'Disconnected')))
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
    ElMessage.success(lastResult.value?.summary || tr('发送成功', 'Sent successfully'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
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
        <span class="muted">{{ tr('服务端IP', 'Server IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">{{ tr('协议版', 'Version') }}</span>
        <el-select v-model="config.is2019" :disabled="running" style="width: 90px"><el-option :value="true" label="2019" /><el-option :value="false" label="2013" /></el-select>
        <span class="muted">{{ tr('手机号', 'Phone') }}</span><el-input v-model="config.phone" :disabled="running" style="width: 130px" class="mono" />
        <span class="muted">{{ tr('车牌', 'Plate') }}</span><el-input v-model="config.plate" :disabled="running" style="width: 100px" />
        <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <span class="muted">{{ tr('重连间隔(ms)', 'Retry (ms)') }}</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 92px" />
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
          <span v-if="status.authToken" class="muted mono">Token={{ status.authToken }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
    </div>

    <div class="section-card">
      <div class="section-title">{{ tr('车载终端业务指令 (JT/T 808)', 'Terminal Commands (JT/T 808)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 10px">
        <el-button type="primary" @click="call('register')">{{ tr('0x0100 终端注册', '0x0100 Register') }}</el-button>
        <el-button type="success" @click="call('auth')">{{ tr('0x0102 终端鉴权', '0x0102 Auth') }}</el-button>
        <el-button @click="call('heartbeat')">{{ tr('0x0002 心跳', '0x0002 Heartbeat') }}</el-button>
        <el-button type="warning" @click="call('unregister')">{{ tr('0x0003 注销', '0x0003 Unregister') }}</el-button>
      </div>
      <el-form inline label-width="96px">
        <el-form-item :label="tr('纬度', 'Latitude')"><el-input-number v-model="loc.lat" :precision="6" :step="0.001" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('经度', 'Longitude')"><el-input-number v-model="loc.lon" :precision="6" :step="0.001" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('速度', 'Speed')"><el-input-number v-model="loc.speed" :step="5" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('方向角', 'Heading')"><el-input-number v-model="loc.direction" :min="0" :max="359" style="width: 95px" /></el-form-item>
        <el-form-item><el-button type="primary" :icon="Promotion" @click="call('report_location', loc)">{{ tr('0x0200 位置汇报', '0x0200 Report Location') }}</el-button></el-form-item>
      </el-form>
      <div class="toolbar-group" style="margin-top: 6px">
        <el-input v-model="rawHex" class="mono" :placeholder="tr('自定义完整 JT/T 808 帧 (7E ... 7E)', 'Custom full JT/T 808 frame (7E ... 7E)')" style="max-width: 480px" />
        <el-button @click="call('send_raw', { hex: rawHex })">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
      </div>
    </div>

    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('最近一次交互：', 'Latest exchange: ') }}{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">{{ tr('TX 帧:', 'TX Frame:') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">{{ tr('RX 帧:', 'RX Frame:') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
