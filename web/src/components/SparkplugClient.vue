<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 1883, groupId: 'FactoryA', edgeNodeId: 'EdgeNode1', deviceId: 'PLC_Line1', hostAppId: 'ProtoSim-HostApp', clientId: 'protosim-spb-host', autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const messages = ref([])
const dcmd = reactive({ name: 'Counter', dataType: 7, value: '200' })

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已订阅', 'Subscribed')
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
  messages.value = Array.isArray(s.messages) ? s.messages : []
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onRebirth() { try { await invoke('rebirth'); ElMessage.success(tr('已发送 NCMD Rebirth 请求', 'Sent NCMD Rebirth request')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onSendDcmd() { try { await invoke('send_dcmd', { name: dcmd.name, dataType: Number(dcmd.dataType), value: dcmd.value }); ElMessage.success(tr('已发送 DCMD', 'Sent DCMD')) } catch (e) { ElMessage.error(formatError(e)) } }
function fmtMetrics(arr) { return Array.isArray(arr) ? arr.map((m) => `${m.name}=${m.value}`).join(', ') : '' }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('spb:messages', (l) => { if (Array.isArray(l)) messages.value = l }))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="88px">
      <el-form-item label="Broker IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item label="GroupID"><el-input v-model="config.groupId" style="width:100px" :disabled="running" /></el-form-item>
      <el-form-item label="EdgeNode"><el-input v-model="config.edgeNodeId" style="width:100px" :disabled="running" /></el-form-item>
      <el-form-item label="Device"><el-input v-model="config.deviceId" style="width:100px" :disabled="running" /></el-form-item>
      <el-form-item><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" /></el-form-item>
      <el-form-item :label="tr('重连(ms)', 'Retry(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
    </div>
  </div>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true">
      <el-form-item><el-button type="primary" :disabled="!running" @click="onRebirth">NCMD Rebirth</el-button></el-form-item>
      <el-form-item :label="tr('DCMD 指标', 'DCMD Metric')"><el-input v-model="dcmd.name" style="width:110px" /></el-form-item>
      <el-form-item :label="tr('类型', 'Type')"><el-select v-model="dcmd.dataType" style="width:95px"><el-option :value="7" label="UInt32" /><el-option :value="9" label="Float" /><el-option :value="11" label="Boolean" /><el-option :value="12" label="String" /></el-select></el-form-item>
      <el-form-item :label="tr('值', 'Value')"><el-input v-model="dcmd.value" style="width:95px" class="mono" /></el-form-item>
      <el-form-item><el-button type="warning" :disabled="!running" @click="onSendDcmd">{{ tr('发送 DCMD', 'Send DCMD') }}</el-button></el-form-item>
    </el-form>
  </div>
  <div class="section-title">{{ tr(`收到的 Sparkplug B 消息 (${messages.length})`, `Received Sparkplug B Messages (${messages.length})`) }}</div>
  <el-table :data="messages" border stripe size="small" max-height="240" :empty-text="tr('等待 NBIRTH/DBIRTH/DDATA', 'Waiting for NBIRTH/DBIRTH/DDATA')">
    <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
    <el-table-column prop="msgType" :label="tr('类型', 'Type')" width="80" class-name="mono" />
    <el-table-column prop="seq" label="Seq" width="55" class-name="mono" />
    <el-table-column :label="tr('指标', 'Metrics')" min-width="240" class-name="mono"><template #default="{ row }">{{ fmtMetrics(row.metrics) }}</template></el-table-column>
  </el-table>
</template>
