<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('broker')
const configPath = ref('')
const listenAddr = ref('')
const exchanges = ref(0)
const queues = ref(0)
const messages = ref([])
const config = reactive({ host: '0.0.0.0', port: 5672, username: 'guest', password: 'guest' })

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  exchanges.value = s.exchanges || 0
  queues.value = s.queues || 0
  messages.value = Array.isArray(s.messages) ? s.messages : []
}
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 amqp-server.json', 'Saved amqp-server.json')) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('amqp:messages', (l) => { if (Array.isArray(l)) messages.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('Broker 状态与消息', 'Broker Status & Messages')" name="broker">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('监听地址', 'Listen Addr') }}</div><div class="stat-val mono">{{ listenAddr || config.port }}</div></div>
        <div class="stat-card"><div class="stat-label">Exchange</div><div class="stat-val ok">{{ exchanges }}</div></div>
        <div class="stat-card"><div class="stat-label">Queue</div><div class="stat-val ok">{{ queues }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('消息数', 'Messages') }}</div><div class="stat-val">{{ messages.length }}</div></div>
      </div>
      <div class="toolbar"><span class="muted">{{ tr('AMQP 0-9-1 嵌入式 Broker', 'Embedded AMQP 0-9-1 Broker') }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button></div>
      <el-table :data="messages" border stripe size="small" max-height="260" :empty-text="tr('等待 Basic.Publish 消息', 'Waiting for Basic.Publish messages')">
        <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
        <el-table-column prop="exchange" label="Exchange" width="120" class-name="mono" />
        <el-table-column prop="routingKey" label="RoutingKey" width="120" class-name="mono" />
        <el-table-column prop="queue" label="Queue" width="110" class-name="mono" />
        <el-table-column prop="body" :label="tr('消息体', 'Body')" min-width="180" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'amqp-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="116px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('TCP 端口', 'TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" style="width:110px" /></el-form-item>
          <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" style="width:110px" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
