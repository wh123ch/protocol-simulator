<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5672, username: 'guest', password: 'guest', vhost: '/', exchange: 'industrial', queue: 'telemetry', routingKey: 'plc.data' })
const bodyText = ref('{"temp":42.5}')
const inbox = ref([])

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() { const s = await invoke('get_snapshot'); if (s?.inbox) inbox.value = s.inbox }
async function onConsume() { try { await invoke('setup_consume', { exchange: config.exchange, queue: config.queue, routingKey: config.routingKey }); ElMessage.success('已声明并开始消费') } catch (e) { ElMessage.error(formatError(e)) } }
async function onPublish() { try { await invoke('publish', { exchange: config.exchange, routingKey: config.routingKey, body: bodyText.value }); ElMessage.success('Basic.Publish 已发送') } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('amqp:inbox', (l) => { if (Array.isArray(l)) inbox.value = l }))
  timer = setInterval(loadSnapshot, 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="75px">
      <el-form-item label="Broker IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item label="VHost"><el-input v-model="config.vhost" style="width:70px" :disabled="running" /></el-form-item>
      <el-form-item label="用户/密码">
        <el-input v-model="config.username" style="width:80px" :disabled="running" />
        <el-input v-model="config.password" style="width:80px;margin-left:4px" :disabled="running" />
      </el-form-item>
    </el-form>
  </div>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true">
      <el-form-item label="Exchange"><el-input v-model="config.exchange" style="width:120px" class="mono" /></el-form-item>
      <el-form-item label="Queue"><el-input v-model="config.queue" style="width:120px" class="mono" /></el-form-item>
      <el-form-item label="RoutingKey"><el-input v-model="config.routingKey" style="width:120px" class="mono" /></el-form-item>
      <el-form-item><el-button size="small" type="primary" :disabled="!running" @click="onConsume">声明并订阅</el-button></el-form-item>
    </el-form>
    <div style="display:flex;gap:6px"><el-input v-model="bodyText" size="small" class="mono" /><el-button size="small" type="warning" :disabled="!running" @click="onPublish">Publish 消息</el-button></div>
  </div>
  <div class="section-title">收到的 Deliver 消息 ({{ inbox.length }})</div>
  <el-table :data="inbox" border stripe size="small" max-height="220" empty-text="暂无投递消息">
    <el-table-column prop="time" label="时间" width="95" class-name="mono" />
    <el-table-column prop="exchange" label="Exchange" width="120" class-name="mono" />
    <el-table-column prop="routingKey" label="RoutingKey" width="120" class-name="mono" />
    <el-table-column prop="body" label="消息体" min-width="200" class-name="mono" />
  </el-table>
</template>
