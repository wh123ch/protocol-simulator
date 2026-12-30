<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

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
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 ocpp-server.json', 'Saved ocpp-server.json')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onSendAction() {
  const payload = cmd.action === 'RemoteStartTransaction' ? { connectorId: 1, idTag: cmd.idTag }
    : cmd.action === 'RemoteStopTransaction' ? { transactionId: 1 }
    : cmd.action === 'Reset' ? { type: 'Soft' }
    : { requestedMessage: 'Heartbeat' }
  try { await invoke('send_action', { cpId: cmd.cpId, action: cmd.action, payload }); ElMessage.success(tr(`已向 ${cmd.cpId} 下发 ${cmd.action}`, `Sent ${cmd.action} to ${cmd.cpId}`)) } catch (e) { ElMessage.error(formatError(e)) }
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
    <el-tab-pane :label="tr('充电桩与 CSMS 下发', 'Chargers & CSMS')" name="chargers">
      <div class="toolbar"><span class="muted mono">ws://{{ listenAddr || `0.0.0.0:${config.port}` }}/ocpp/&lt;ChargeBoxID&gt;</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button></div>
      <div class="section-card" style="margin-bottom:8px">
        <el-form size="small" :inline="true">
          <el-form-item :label="tr('桩ID', 'Charger ID')"><el-input v-model="cmd.cpId" style="width:110px" /></el-form-item>
          <el-form-item :label="tr('动作', 'Action')"><el-select v-model="cmd.action" style="width:205px"><el-option value="RemoteStartTransaction" label="RemoteStartTransaction" /><el-option value="RemoteStopTransaction" label="RemoteStopTransaction" /><el-option value="Reset" label="Reset (Soft)" /><el-option value="TriggerMessage" label="TriggerMessage" /></el-select></el-form-item>
          <el-form-item v-if="cmd.action === 'RemoteStartTransaction'" label="idTag"><el-input v-model="cmd.idTag" style="width:110px" /></el-form-item>
          <el-form-item><el-button type="primary" :disabled="!running" @click="onSendAction">{{ tr('CSMS 下发', 'Send Action') }}</el-button></el-form-item>
        </el-form>
      </div>
      <el-table :data="chargers" border stripe size="small" max-height="240" :empty-text="tr('等待充电桩接入', 'Waiting for chargers to connect')">
        <el-table-column prop="id" label="ChargeBoxID" width="120" class-name="mono" />
        <el-table-column prop="status" :label="tr('状态', 'Status')" width="110">
          <template #default="{ row }">{{ mapStatus(row.status) }}</template>
        </el-table-column>
        <el-table-column prop="transactionId" label="TransactionID" width="110" class-name="mono" />
        <el-table-column prop="meterWh" :label="tr('电量(Wh)', 'Energy (Wh)')" width="108" class-name="mono" />
        <el-table-column prop="lastAction" :label="tr('最近动作', 'Last Action')" width="145" />
        <el-table-column prop="lastSeen" :label="tr('心跳时间', 'Last Seen')" width="100" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'ocpp-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="115px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('WS 端口', 'WS Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('心跳周期(s)', 'Heartbeat (s)')"><el-input-number v-model="config.heartbeatInterval" :min="5" :max="3600" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
