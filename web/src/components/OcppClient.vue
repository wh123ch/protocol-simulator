<script setup>
import { ref, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 8887, chargeBoxId: 'CP-001', vendor: 'ProtoSim', model: 'EVSE-AC-7kW', idTag: 'TAG-1001' })
const result = ref('')
const meterWh = ref(1250)

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function call(action, payload) {
  try { const r = await invoke('call', { action, payload }); result.value = `${action} => ${r.response}` } catch (e) { ElMessage.error(formatError(e)) }
}
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="75px">
      <el-form-item label="CSMS IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item label="WS 端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item label="桩ID"><el-input v-model="config.chargeBoxId" style="width:105px" :disabled="running" /></el-form-item>
      <el-form-item label="idTag"><el-input v-model="config.idTag" style="width:105px" /></el-form-item>
    </el-form>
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
    <el-form size="small" :inline="true">
      <el-form-item label="电表读数(Wh)"><el-input-number v-model="meterWh" :min="0" /></el-form-item>
      <el-form-item><el-button size="small" :disabled="!running" @click="call('MeterValues', { connectorId: 1, meterValue: [{ timestamp: new Date().toISOString(), sampledValue: [{ value: String(meterWh), unit: 'Wh' }] }] })">上报 MeterValues</el-button></el-form-item>
    </el-form>
    <el-input v-model="result" type="textarea" :rows="6" readonly class="mono" placeholder="OCPP JSON-RPC 应答" />
  </div>
</template>
