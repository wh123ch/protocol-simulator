<script setup>
import { reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 4059, clientWPort: 16, serverWPort: 1, password: '', maxPduSize: 1024, timeoutMs: 3000, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, associated: false, state: 'stopped', lastError: '' })
const form = reactive({ classId: 3, obis: '1.0.1.8.0.255', attr: 2, type: 'uint32', val: '8000', method: 1, result: '' })

const statusLabel = computed(() => {
  if (status.associated) return tr('已建立关联 (AARE)', 'Associated (AARE)')
  switch (status.state) {
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Disconnected')
  }
})

function buildConfigPayload() { return { ...config, port: Number(config.port), clientWPort: Number(config.clientWPort), serverWPort: Number(config.serverWPort), maxPduSize: Number(config.maxPduSize), timeoutMs: Number(config.timeoutMs), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onGet() {
  try { const r = await invoke('get', { classId: Number(form.classId), obis: form.obis, attr: Number(form.attr) }); form.result = `GET ${form.obis} attr${form.attr} => (${r.type}) ${r.val}` } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSet() {
  try { await invoke('set', { classId: Number(form.classId), obis: form.obis, attr: Number(form.attr), value: { type: form.type, val: form.val } }); ElMessage.success(tr('SET 成功', 'SET succeeded')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onAction() {
  try { await invoke('action', { classId: Number(form.classId), obis: form.obis, method: Number(form.method) }); ElMessage.success(tr('ACTION 成功', 'ACTION succeeded')) } catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 1500) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="105px">
      <el-form-item :label="tr('目标 IP', 'Target IP')"><el-input v-model="config.host" style="width:125px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('TCP 端口', 'TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item :label="tr('LLS 密码', 'LLS Password')"><el-input v-model="config.password" style="width:105px" :disabled="running" :placeholder="tr('可选', 'Optional')" /></el-form-item>
      <el-form-item label="Client/Srv WP">
        <el-input-number v-model="config.clientWPort" :min="1" style="width:65px" controls-position="right" :disabled="running" />
        <span style="margin:0 4px">/</span>
        <el-input-number v-model="config.serverWPort" :min="1" style="width:65px" controls-position="right" :disabled="running" />
      </el-form-item>
      <el-form-item><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" /></el-form-item>
      <el-form-item :label="tr('重连(ms)', 'Retry(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.associated, reconnecting: !status.associated && status.state === 'reconnecting', disconnected: !status.associated && status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
    </div>
  </div>
  <div class="section-card">
    <div class="section-title">xDLMS GET (0xC0) / SET (0xC1) / ACTION (0xC3)</div>
    <el-form size="small" :inline="true">
      <el-form-item label="Class ID"><el-input-number v-model="form.classId" :min="1" style="width:85px" /></el-form-item>
      <el-form-item label="OBIS"><el-input v-model="form.obis" style="width:140px" class="mono" /></el-form-item>
      <el-form-item label="Attr"><el-input-number v-model="form.attr" :min="1" :max="20" style="width:70px" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onGet">{{ tr('GET 读取', 'GET Read') }}</el-button></el-form-item>
    </el-form>
    <el-form size="small" :inline="true">
      <el-form-item :label="tr('类型', 'Type')"><el-select v-model="form.type" style="width:95px"><el-option value="uint32" label="uint32" /><el-option value="int32" label="int32" /><el-option value="float32" label="float32" /><el-option value="bool" label="bool" /><el-option value="string" label="string" /></el-select></el-form-item>
      <el-form-item :label="tr('值', 'Value')"><el-input v-model="form.val" style="width:130px" class="mono" /></el-form-item>
      <el-form-item><el-button type="warning" :disabled="!running" @click="onSet">{{ tr('SET 写入', 'SET Write') }}</el-button></el-form-item>
      <el-form-item label="Method"><el-input-number v-model="form.method" :min="1" :max="10" style="width:70px" /></el-form-item>
      <el-form-item><el-button type="danger" :disabled="!running" @click="onAction">{{ tr('ACTION 执行', 'ACTION Invoke') }}</el-button></el-form-item>
    </el-form>
    <div v-if="form.result" class="mono" style="margin-top:8px;font-size:13px">{{ form.result }}</div>
    <div class="muted" style="margin-top:8px;font-size:12px">{{ tr('常用示例：Class=3 OBIS=1.0.1.8.0.255（总电能）、1.0.32.7.0.255（电压）、Class=70 OBIS=0.0.96.3.10.255（Method 1=分闸 / 2=合闸）', 'Examples: Class=3 OBIS=1.0.1.8.0.255 (Total Energy), 1.0.32.7.0.255 (Voltage), Class=70 OBIS=0.0.96.3.10.255 (Method 1=Disconnect / 2=Reconnect)') }}</div>
  </div>
</template>
