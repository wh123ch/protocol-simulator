<script setup>
import { reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5094, transport: 'tcp', timeoutMs: 2500, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const form = reactive({ command: 3, message: 'HELLO HART', result: '' })

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('会话已建立', 'Session Active')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Disconnected')
  }
})

const cmdOptions = computed(() => [
  { value: 0, label: tr('CMD 0 - 读唯一标识', 'CMD 0 - Read Unique ID') },
  { value: 1, label: tr('CMD 1 - 读主变量 PV', 'CMD 1 - Read Primary Variable (PV)') },
  { value: 2, label: tr('CMD 2 - 读环路电流与百分比', 'CMD 2 - Read Loop Current & %') },
  { value: 3, label: tr('CMD 3 - 读全部动态变量', 'CMD 3 - Read Dynamic Variables') },
  { value: 9, label: tr('CMD 9 - 读带状态设备变量', 'CMD 9 - Read Device Vars w/ Status') },
  { value: 12, label: tr('CMD 12 - 读消息 (Packed ASCII)', 'CMD 12 - Read Message (Packed ASCII)') },
  { value: 13, label: tr('CMD 13 - 读 Tag/Descriptor/Date', 'CMD 13 - Read Tag/Descriptor/Date') },
  { value: 14, label: tr('CMD 14 - 读 PV 传感器信息', 'CMD 14 - Read PV Transducer Info') },
  { value: 16, label: tr('CMD 16 - 读最终装配号', 'CMD 16 - Read Final Assembly No.') },
  { value: 17, label: tr('CMD 17 - 写消息 (Packed ASCII)', 'CMD 17 - Write Message (Packed ASCII)') },
  { value: 33, label: tr('CMD 33 - 读设备变量', 'CMD 33 - Read Device Variables') },
  { value: 48, label: tr('CMD 48 - 读附加设备状态', 'CMD 48 - Read Additional Status') },
])

function buildConfigPayload() { return { ...config, port: Number(config.port), timeoutMs: Number(config.timeoutMs), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onKeepAlive() {
  try { await invoke('keep_alive'); ElMessage.success(tr('KeepAlive 成功', 'KeepAlive succeeded')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSend() {
  try {
    const r = await invoke('send_cmd', { command: Number(form.command), message: form.message })
    form.result = `CMD ${r.command} | RC=${r.responseCode} DS=0x${r.deviceStatus.toString(16)} | ${r.decoded}`
  } catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 1500) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="88px">
      <el-form-item :label="tr('目标 IP', 'Target IP')"><el-input v-model="config.host" style="width:125px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item :label="tr('传输协议', 'Transport')"><el-select v-model="config.transport" style="width:85px" :disabled="running"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'"><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" /></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'" :label="tr('重连(ms)', 'Retry(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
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
    <div class="toolbar"><span class="section-title">{{ tr('Pass-Through HART 命令', 'Pass-Through HART Command') }}</span><el-button size="small" :disabled="!running" @click="onKeepAlive">KeepAlive (0x02)</el-button></div>
    <el-form size="small" :inline="true">
      <el-form-item :label="tr('命令号', 'Command')"><el-select v-model="form.command" style="width:270px">
        <el-option v-for="o in cmdOptions" :key="o.value" :value="o.value" :label="o.label" />
      </el-select></el-form-item>
      <el-form-item v-if="form.command === 17" :label="tr('消息', 'Message')"><el-input v-model="form.message" style="width:180px" class="mono" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onSend">{{ tr('发送命令', 'Send Cmd') }}</el-button></el-form-item>
    </el-form>
    <div v-if="form.result" class="mono" style="margin-top:8px;font-size:13px">{{ form.result }}</div>
  </div>
</template>
