<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 32960, transport: 'tcp', vin: 'LNBSCU3H9JU000001', iccid: '89860012345678901234', autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false, peer: '' })
const rt = reactive({ speed: 60, soc: 82, voltage: 360.5, current: 12.4, odo: 1024.5, lat: 39.9042, lon: 116.4074 })
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: tr('已连接', 'Connected'), reconnecting: tr('重连中', 'Reconnecting'), disconnected: tr('已断开', 'Disconnected') }[status.state] || tr('未连接', 'Disconnected')))
function buildConfigPayload() { return { ...config, port: Number(config.port) || 32960, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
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
async function call(method, params = {}) { try { lastResult.value = await invoke(method, params); ElMessage.success(lastResult.value?.summary || tr('成功', 'Success')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => { await loadSnapshot(true); unsubs.push(onEvent('gbt32960:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">{{ tr('服务端IP', 'Server IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" />
        <span class="muted">VIN</span><el-input v-model="config.vin" :disabled="running" style="width: 175px" class="mono" />
        <span class="muted">ICCID</span><el-input v-model="config.iccid" :disabled="running" style="width: 190px" class="mono" />
        <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <span class="muted">{{ tr('重连间隔(ms)', 'Retry (ms)') }}</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center; padding-top: 6px; border-top: 1px dashed var(--border)">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">{{ tr('T-BOX 业务指令 (GB/T 32960.3)', 'T-BOX Commands (GB/T 32960.3)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 10px">
        <el-button type="primary" @click="call('login')">{{ tr('0x01 车辆登入', '0x01 Login') }}</el-button>
        <el-button @click="call('heartbeat')">{{ tr('0x07 心跳', '0x07 Heartbeat') }}</el-button>
        <el-button @click="call('time_sync')">{{ tr('0x08 校时', '0x08 Time Sync') }}</el-button>
        <el-button type="warning" @click="call('logout')">{{ tr('0x04 车辆登出', '0x04 Logout') }}</el-button>
      </div>
      <el-form inline label-width="92px">
        <el-form-item :label="tr('车速', 'Speed')"><el-input-number v-model="rt.speed" :step="5" style="width: 95px" /></el-form-item>
        <el-form-item label="SOC"><el-input-number v-model="rt.soc" :min="0" :max="100" style="width: 85px" /></el-form-item>
        <el-form-item :label="tr('总电压', 'Voltage')"><el-input-number v-model="rt.voltage" :step="1" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('总电流', 'Current')"><el-input-number v-model="rt.current" :step="1" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('里程', 'Odometer')"><el-input-number v-model="rt.odo" :step="10" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('纬度', 'Latitude')"><el-input-number v-model="rt.lat" :precision="6" :step="0.001" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('经度', 'Longitude')"><el-input-number v-model="rt.lon" :precision="6" :step="0.001" style="width: 130px" /></el-form-item>
        <el-form-item><el-button type="primary" :icon="Promotion" @click="call('report_realtime', rt)">{{ tr('0x02 实时上报', '0x02 Real-time Report') }}</el-button></el-form-item>
        <el-form-item><el-button @click="call('report_reissue', rt)">{{ tr('0x03 补发上报', '0x03 Reissue Report') }}</el-button></el-form-item>
      </el-form>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('最近一次交互：', 'Latest exchange: ') }}{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
