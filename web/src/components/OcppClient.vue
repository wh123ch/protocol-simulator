<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 8887, chargeBoxId: 'CP-001', vendor: 'ProtoSim', model: 'EVSE-AC-7kW', idTag: 'TAG-1001', autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const result = ref('')
const meterWh = ref(1250)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Disconnected')
  }
})

function buildConfigPayload() { return { ...config, port: Number(config.port), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function call(action, payload) {
  try { const r = await invoke('call', { action, payload }); result.value = `${action} => ${r.response}` } catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 1500) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="96px">
      <el-form-item label="CSMS IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('WS 端口', 'WS Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item :label="tr('桩ID', 'Charger ID')"><el-input v-model="config.chargeBoxId" style="width:100px" :disabled="running" /></el-form-item>
      <el-form-item label="idTag"><el-input v-model="config.idTag" style="width:100px" /></el-form-item>
      <el-form-item><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" /></el-form-item>
      <el-form-item :label="tr('重连(ms)', 'Retry (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
    </div>
  </div>
  <div class="section-card">
    <div class="toolbar-group" style="flex-wrap:wrap;margin-bottom:8px">
      <el-button size="small" type="primary" :disabled="!running" @click="call('BootNotification', { chargePointVendor: config.vendor, chargePointModel: config.model })">BootNotification</el-button>
      <el-button size="small" :disabled="!running" @click="call('Heartbeat', {})">Heartbeat</el-button>
      <el-button size="small" :disabled="!running" @click="call('Authorize', { idTag: config.idTag })">Authorize</el-button>
      <el-button size="small" :disabled="!running" @click="call('StatusNotification', { connectorId: 1, errorCode: 'NoError', status: 'Available' })">StatusNotification</el-button>
      <el-button size="small" type="success" :disabled="!running" @click="call('StartTransaction', { connectorId: 1, idTag: config.idTag, meterStart: meterWh, timestamp: new Date().toISOString() })">StartTransaction</el-button>
      <el-button size="small" type="warning" :disabled="!running" @click="call('StopTransaction', { transactionId: 1, meterStop: meterWh + 500, timestamp: new Date().toISOString() })">StopTransaction</el-button>
    </div>
    <el-form size="small" :inline="true" label-width="136px">
      <el-form-item :label="tr('电表读数(Wh)', 'Meter Reading (Wh)')"><el-input-number v-model="meterWh" :min="0" /></el-form-item>
      <el-form-item><el-button size="small" :disabled="!running" @click="call('MeterValues', { connectorId: 1, meterValue: [{ timestamp: new Date().toISOString(), sampledValue: [{ value: String(meterWh), unit: 'Wh' }] }] })">{{ tr('上报 MeterValues', 'Send MeterValues') }}</el-button></el-form-item>
    </el-form>
    <el-input v-model="result" type="textarea" :rows="6" readonly class="mono" :placeholder="tr('OCPP JSON-RPC 应答', 'OCPP JSON-RPC response')" />
  </div>
</template>
