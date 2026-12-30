<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5672, username: 'guest', password: 'guest', vhost: '/', exchange: 'industrial', queue: 'telemetry', routingKey: 'plc.data', autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const bodyText = ref('{"temp":42.5}')
const inbox = ref([])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() { return { ...config, port: Number(config.port), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  if (s.inbox) inbox.value = s.inbox
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onConsume() { try { await invoke('setup_consume', { exchange: config.exchange, queue: config.queue, routingKey: config.routingKey }); ElMessage.success(tr('已声明并开始消费', 'Declared and consuming')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onPublish() { try { await invoke('publish', { exchange: config.exchange, routingKey: config.routingKey, body: bodyText.value }); ElMessage.success(tr('Basic.Publish 已发送', 'Basic.Publish sent')) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('amqp:inbox', (l) => { if (Array.isArray(l)) inbox.value = l }))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="98px">
      <el-form-item label="Broker IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item label="VHost"><el-input v-model="config.vhost" style="width:65px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('用户/密码', 'User / Pass')">
        <el-input v-model="config.username" style="width:75px" :disabled="running" />
        <el-input v-model="config.password" style="width:75px;margin-left:4px" :disabled="running" />
      </el-form-item>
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
      <el-form-item label="Exchange"><el-input v-model="config.exchange" style="width:120px" class="mono" /></el-form-item>
      <el-form-item label="Queue"><el-input v-model="config.queue" style="width:120px" class="mono" /></el-form-item>
      <el-form-item label="RoutingKey"><el-input v-model="config.routingKey" style="width:120px" class="mono" /></el-form-item>
      <el-form-item><el-button size="small" type="primary" :disabled="!running" @click="onConsume">{{ tr('声明并订阅', 'Declare & Consume') }}</el-button></el-form-item>
    </el-form>
    <div style="display:flex;gap:6px"><el-input v-model="bodyText" size="small" class="mono" /><el-button size="small" type="warning" :disabled="!running" @click="onPublish">{{ tr('Publish 消息', 'Publish') }}</el-button></div>
  </div>
  <div class="section-title">{{ tr('收到的 Deliver 消息', 'Delivered Messages') }} ({{ inbox.length }})</div>
  <el-table :data="inbox" border stripe size="small" max-height="220" :empty-text="tr('暂无投递消息', 'No delivered messages yet')">
    <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
    <el-table-column prop="exchange" label="Exchange" width="120" class-name="mono" />
    <el-table-column prop="routingKey" label="RoutingKey" width="120" class-name="mono" />
    <el-table-column prop="body" :label="tr('消息体', 'Body')" min-width="200" class-name="mono" />
  </el-table>
</template>
