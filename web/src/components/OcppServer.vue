<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('chargers')
const configPath = ref('')
const listenAddr = ref('')
const chargers = ref([])
const cmd = reactive({ cpId: 'CP-001', action: 'RemoteStartTransaction', idTag: 'TAG-1001' })
const config = reactive({ host: '0.0.0.0', port: 8887, heartbeatInterval: 60 })

function buildConfigPayload() { return { ...config, port: Number(config.port), heartbeatInterval: Number(config.heartbeatInterval) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  chargers.value = Array.isArray(s.chargers) ? s.chargers : []
}
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 ocpp-server.json') } catch (e) { ElMessage.error(formatError(e)) } }
async function onSendAction() {
  const payload = cmd.action === 'RemoteStartTransaction' ? { connectorId: 1, idTag: cmd.idTag }
    : cmd.action === 'RemoteStopTransaction' ? { transactionId: 1 }
    : cmd.action === 'Reset' ? { type: 'Soft' }
    : { requestedMessage: 'Heartbeat' }
  try { await invoke('send_action', { cpId: cmd.cpId, action: cmd.action, payload }); ElMessage.success(`已向 ${cmd.cpId} 下发 ${cmd.action}`) } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('ocpp:chargers', (l) => { if (Array.isArray(l)) chargers.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="充电桩与 CSMS 下发" name="chargers">
      <div class="toolbar"><span class="muted mono">ws://{{ listenAddr || `0.0.0.0:${config.port}` }}/ocpp/&lt;ChargeBoxID&gt;</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button></div>
      <div class="section-card" style="margin-bottom:8px">
        <el-form size="small" :inline="true">
          <el-form-item label="桩ID"><el-input v-model="cmd.cpId" style="width:110px" /></el-form-item>
          <el-form-item label="动作"><el-select v-model="cmd.action" style="width:205px"><el-option value="RemoteStartTransaction" label="RemoteStartTransaction" /><el-option value="RemoteStopTransaction" label="RemoteStopTransaction" /><el-option value="Reset" label="Reset (Soft)" /><el-option value="TriggerMessage" label="TriggerMessage" /></el-select></el-form-item>
          <el-form-item v-if="cmd.action === 'RemoteStartTransaction'" label="idTag"><el-input v-model="cmd.idTag" style="width:110px" /></el-form-item>
          <el-form-item><el-button type="primary" :disabled="!running" @click="onSendAction">CSMS 下发</el-button></el-form-item>
        </el-form>
      </div>
      <el-table :data="chargers" border stripe size="small" max-height="240" empty-text="等待充电桩接入">
        <el-table-column prop="id" label="ChargeBoxID" width="120" class-name="mono" />
        <el-table-column prop="status" label="状态" width="110" />
        <el-table-column prop="transactionId" label="TransactionID" width="110" class-name="mono" />
        <el-table-column prop="meterWh" label="电量(Wh)" width="100" class-name="mono" />
        <el-table-column prop="lastAction" label="最近动作" width="145" />
        <el-table-column prop="lastSeen" label="心跳时间" width="95" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'ocpp-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="95px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item label="WS 端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="心跳周期(s)"><el-input-number v-model="config.heartbeatInterval" :min="5" :max="3600" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
