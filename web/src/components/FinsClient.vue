<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 9600, transport: 'tcp', serverNode: 10, clientNode: 0, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const form = reactive({ area: 'DM', start: 100, count: 4, writeVals: '42, 99' })
const result = ref('')

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Disconnected')
  }
})

function buildConfigPayload() { return { ...config, port: Number(config.port), serverNode: Number(config.serverNode), clientNode: Number(config.clientNode), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onRead() { try { const r = await invoke('read', { area: form.area, start: Number(form.start), count: Number(form.count) }); result.value = `READ ${form.area}${form.start} (${form.count}) => [${(r.values || []).join(', ')}]` } catch (e) { ElMessage.error(formatError(e)) } }
async function onWrite() {
  const vals = form.writeVals.split(/[,\s]+/).filter(Boolean).map((x) => Number(x))
  try { await invoke('write', { area: form.area, start: Number(form.start), values: vals }); ElMessage.success(tr('写入成功', 'Write succeeded')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onModel() { try { const r = await invoke('model'); result.value = `Controller Model => ${r.model}` } catch (e) { ElMessage.error(formatError(e)) } }

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 1500) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="105px">
      <el-form-item label="PLC IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item :label="tr('传输协议', 'Transport')"><el-select v-model="config.transport" style="width:85px" :disabled="running"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
      <el-form-item label="Srv Node"><el-input-number v-model="config.serverNode" :min="1" :max="254" :disabled="running" style="width:75px" controls-position="right" /></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'"><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto-Reconnect')" /></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'" :label="tr('重连(ms)', 'Retry (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button v-if="config.transport === 'tcp'" size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
    </div>
  </div>
  <div class="section-card">
    <el-form size="small" :inline="true">
      <el-form-item :label="tr('区域', 'Area')"><el-select v-model="form.area" style="width:80px"><el-option value="DM" label="DM" /><el-option value="CIO" label="CIO" /><el-option value="WR" label="WR" /><el-option value="HR" label="HR" /></el-select></el-form-item>
      <el-form-item :label="tr('起始', 'Start')"><el-input-number v-model="form.start" :min="0" style="width:90px" /></el-form-item>
      <el-form-item :label="tr('字数', 'Words')"><el-input-number v-model="form.count" :min="1" :max="120" style="width:80px" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onRead">{{ tr('0101 读取', '0101 Read') }}</el-button><el-button :disabled="!running" @click="onModel">{{ tr('0501 读型号', '0501 Model') }}</el-button></el-form-item>
    </el-form>
    <div style="display:flex;gap:6px;margin-bottom:8px"><el-input v-model="form.writeVals" size="small" class="mono" :placeholder="tr('逗号分隔 uint16 值，如 42, 99', 'Comma-separated uint16 values, e.g. 42, 99')" /><el-button size="small" type="warning" :disabled="!running" @click="onWrite">{{ tr('0102 写入', '0102 Write') }}</el-button></div>
    <div v-if="result" class="mono" style="font-size:13px">{{ result }}</div>
  </div>
</template>
