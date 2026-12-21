<script setup>
import { reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5094, transport: 'tcp', timeoutMs: 2500, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const form = reactive({ command: 3, message: 'HELLO HART', result: '' })

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return '会话已建立'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function buildConfigPayload() { return { ...config, port: Number(config.port), timeoutMs: Number(config.timeoutMs), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success('已触发重新连接') } catch (e) { ElMessage.error(formatError(e)) } }
async function onKeepAlive() {
  try { await invoke('keep_alive'); ElMessage.success('KeepAlive 成功') } catch (e) { ElMessage.error(formatError(e)) }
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
    <el-form size="small" :inline="true" label-width="75px">
      <el-form-item label="目标 IP"><el-input v-model="config.host" style="width:125px" :disabled="running" /></el-form-item>
      <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item label="传输协议"><el-select v-model="config.transport" style="width:85px" :disabled="running"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'"><el-checkbox v-model="config.autoReconnect" :disabled="running" label="自动重连" /></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'" label="重连(ms)"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button v-if="config.transport === 'tcp'" size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
    </div>
  </div>
  <div class="section-card">
    <div class="toolbar"><span class="section-title">Pass-Through HART 命令</span><el-button size="small" :disabled="!running" @click="onKeepAlive">KeepAlive (0x02)</el-button></div>
    <el-form size="small" :inline="true">
      <el-form-item label="命令号"><el-select v-model="form.command" style="width:230px">
        <el-option :value="0" label="CMD 0 - 读唯一标识" />
        <el-option :value="1" label="CMD 1 - 读主变量 PV" />
        <el-option :value="2" label="CMD 2 - 读环路电流与百分比" />
        <el-option :value="3" label="CMD 3 - 读全部动态变量" />
        <el-option :value="9" label="CMD 9 - 读带状态设备变量" />
        <el-option :value="12" label="CMD 12 - 读消息 (Packed ASCII)" />
        <el-option :value="13" label="CMD 13 - 读 Tag/Descriptor/Date" />
        <el-option :value="14" label="CMD 14 - 读 PV 传感器信息" />
        <el-option :value="16" label="CMD 16 - 读最终装配号" />
        <el-option :value="17" label="CMD 17 - 写消息 (Packed ASCII)" />
        <el-option :value="33" label="CMD 33 - 读设备变量" />
        <el-option :value="48" label="CMD 48 - 读附加设备状态" />
      </el-select></el-form-item>
      <el-form-item v-if="form.command === 17" label="消息"><el-input v-model="form.message" style="width:180px" class="mono" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onSend">发送命令</el-button></el-form-item>
    </el-form>
    <div v-if="form.result" class="mono" style="margin-top:8px;font-size:13px">{{ form.result }}</div>
  </div>
</template>
