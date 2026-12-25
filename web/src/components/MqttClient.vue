<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'

defineProps({
  running: Boolean,
})

const tab = ref('pubsub')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 1883,
  protocolVersion: '5.0',
  clientId: 'protosim-mqtt-cli',
  cleanSession: true,
  sessionExpirySec: 0,
  username: '',
  password: '',
  keepAliveSec: 30,
  willEnabled: false,
  willTopic: 'status/protosim-mqtt-cli',
  willPayload: 'offline',
  willQoS: 1,
  willRetain: false,
  willDelaySec: 0,
  connectTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  assignedClientId: '',
  sessionPresent: false,
  protocolVersion: '5.0',
  lastError: '',
  sentCount: 0,
  recvCount: 0,
  pingCount: 0,
})

const pubTopic = ref('sensor/room1/temp')
const pubPayload = ref('{"temp":24.6,"hum":55}')
const pubQoS = ref(1)
const pubRetain = ref(false)
const pubContentType = ref('application/json')
const pubResponseTopic = ref('')

const subFilter = ref('sensor/#')
const subQoS = ref(2)
const subNoLocal = ref(false)
const subRAP = ref(false)
const subRH = ref(0)

const subs = ref([])
const messages = ref([])
const polls = ref([])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return '已连接'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先点击右上角“启动连接”连接 MQTT Broker')
    return false
  }
  return true
}

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) Object.assign(config, snap.config)
    if (snap.status) Object.assign(status, snap.status)
    subs.value = Array.isArray(snap.subs) ? snap.subs : []
    messages.value = Array.isArray(snap.messages) ? snap.messages : []
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(`加载 MQTT 客户端状态失败: ${formatError(e)}`)
  }
}

async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onPublish() {
  if (!requireConnected()) return
  try {
    const res = await invoke('publish', {
      topic: pubTopic.value,
      payload: pubPayload.value,
      qos: Number(pubQoS.value),
      retain: pubRetain.value,
      contentType: pubContentType.value,
      responseTopic: pubResponseTopic.value,
    })
    ElMessage.success(res.qos === 0 ? '已发布 (QoS 0)' : `发布完成: ${res.reasonCode || 'OK'}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSubscribe() {
  if (!requireConnected()) return
  try {
    const res = await invoke('subscribe', {
      filter: subFilter.value,
      qos: Number(subQoS.value),
      noLocal: subNoLocal.value,
      retainAsPublished: subRAP.value,
      retainHandling: Number(subRH.value),
    })
    ElMessage.success(`订阅成功: ${res.granted}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onUnsub(filter) {
  if (!requireConnected()) return
  try {
    await invoke('unsubscribe', { filter })
    ElMessage.success(`已取消订阅 ${filter}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPing() {
  if (!requireConnected()) return
  try { await invoke('ping') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDisconnectWithWill() {
  if (!requireConnected()) return
  try { await invoke('disconnect_with_will') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearMessages() {
  try { await invoke('clear_messages') } catch {}
}

function addPoll() {
  polls.value.push({
    id: `mpoll-${Date.now()}`,
    enabled: true,
    topic: 'sensor/room1/temp',
    payload: '{"temp":25.0}',
    qos: 1,
    retain: false,
    intervalMs: 2000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
  })
}
function removePoll(i) {
  polls.value.splice(i, 1)
}
async function savePolls() {
  try {
    polls.value = await invoke('set_polls', polls.value)
    ElMessage.success('周期发布任务已更新')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('mqtt:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('mqtt:subs', (l) => { if (Array.isArray(l)) subs.value = l }))
  unsubs.push(onEvent('mqtt:messages', (l) => { if (Array.isArray(l)) messages.value = l }))
  unsubs.push(onEvent('mqtt:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 120px" placeholder="Broker IP" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        <el-select v-model="config.protocolVersion" :disabled="running" size="small" style="width: 90px">
          <el-option value="5.0" label="v5.0" />
          <el-option value="3.1.1" label="v3.1.1" />
        </el-select>
        <el-input v-model="config.clientId" :disabled="running" size="small" style="width: 150px" placeholder="ClientID" />
        <el-checkbox v-model="config.autoReconnect" size="small">自动重连</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? '收起参数' : '高级参数/遗嘱' }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">重连</el-button>
        <el-button v-if="status.state === 'connected'" size="small" @click="onPing">PING</el-button>
        <el-button v-if="status.state === 'connected' && config.protocolVersion === '5.0'" size="small" type="warning" @click="onDisconnectWithWill">遗嘱断开</el-button>
      </div>
    </div>

    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">
      {{ status.lastError }}
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form size="small" :inline="true">
        <el-form-item label="用户名"><el-input v-model="config.username" :disabled="running" style="width: 110px" /></el-form-item>
        <el-form-item label="密码"><el-input v-model="config.password" :disabled="running" show-password style="width: 110px" /></el-form-item>
        <el-form-item label="CleanStart"><el-switch v-model="config.cleanSession" :disabled="running" /></el-form-item>
        <el-form-item label="KeepAlive(s)"><el-input-number v-model="config.keepAliveSec" :disabled="running" :min="0" :max="65535" /></el-form-item>
        <el-form-item label="重连间隔(ms)"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" /></el-form-item>
        <el-form-item label="启用遗嘱"><el-switch v-model="config.willEnabled" :disabled="running" /></el-form-item>
        <el-form-item v-if="config.willEnabled" label="遗嘱主题"><el-input v-model="config.willTopic" :disabled="running" style="width: 150px" /></el-form-item>
        <el-form-item v-if="config.willEnabled" label="遗嘱载荷"><el-input v-model="config.willPayload" :disabled="running" style="width: 130px" /></el-form-item>
        <el-form-item v-if="config.willEnabled" label="延迟(s)"><el-input-number v-model="config.willDelaySec" :disabled="running" :min="0" :max="3600" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="发布 / 订阅与消息" name="pubsub">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">发布消息 (PUBLISH)</div>
            <div class="toolbar-group" style="margin-bottom: 6px">
              <el-input v-model="pubTopic" size="small" style="width: 180px" placeholder="Topic" class="mono" />
              <el-select v-model="pubQoS" size="small" style="width: 85px">
                <el-option :value="0" label="QoS 0" />
                <el-option :value="1" label="QoS 1" />
                <el-option :value="2" label="QoS 2" />
              </el-select>
              <el-checkbox v-model="pubRetain" size="small">Retain</el-checkbox>
            </div>
            <div style="display: flex; gap: 8px; margin-bottom: 6px">
              <el-input v-model="pubPayload" size="small" placeholder="Payload" class="mono" />
              <el-button size="small" type="primary" @click="onPublish">发布</el-button>
            </div>
            <div v-if="config.protocolVersion === '5.0'" class="toolbar-group">
              <el-input v-model="pubContentType" size="small" style="width: 140px" placeholder="Content-Type" />
              <el-input v-model="pubResponseTopic" size="small" style="width: 160px" placeholder="Response Topic" />
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">订阅主题 (SUBSCRIBE)</div>
            <div class="toolbar-group" style="margin-bottom: 6px">
              <el-input v-model="subFilter" size="small" style="width: 180px" placeholder="sensor/# 或 $share/g1/..." class="mono" />
              <el-select v-model="subQoS" size="small" style="width: 85px">
                <el-option :value="0" label="QoS 0" />
                <el-option :value="1" label="QoS 1" />
                <el-option :value="2" label="QoS 2" />
              </el-select>
              <el-button size="small" type="success" @click="onSubscribe">订阅</el-button>
            </div>
            <div v-if="config.protocolVersion === '5.0'" class="toolbar-group" style="margin-bottom: 6px">
              <el-checkbox v-model="subNoLocal" size="small">NoLocal</el-checkbox>
              <el-checkbox v-model="subRAP" size="small">RAP</el-checkbox>
              <span class="muted">RH</span>
              <el-select v-model="subRH" size="small" style="width: 65px">
                <el-option :value="0" label="0" />
                <el-option :value="1" label="1" />
                <el-option :value="2" label="2" />
              </el-select>
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 6px">
              <el-tag v-for="s in subs" :key="s.filter" closable size="small" @close="onUnsub(s.filter)">
                {{ s.filter }} (QoS {{ s.qos }})
              </el-tag>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 6px">
          <span class="muted">接收消息 ({{ messages.length }}) — 发: {{ status.sentCount }} / 收: {{ status.recvCount }} / 心跳: {{ status.pingCount }}</span>
          <el-button size="small" @click="onClearMessages">清空消息</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="messages" border stripe size="small" height="100%" empty-text="暂无接收消息">
            <el-table-column prop="time" label="时间" width="100" class-name="mono" />
            <el-table-column prop="topic" label="主题" width="180" class-name="mono" />
            <el-table-column prop="qos" label="QoS" width="55" align="center" />
            <el-table-column label="R" width="45" align="center"><template #default="{ row }">{{ row.retain ? '✓' : '' }}</template></el-table-column>
            <el-table-column label="载荷" min-width="240">
              <template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.payload }}</div></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane label="周期发布" name="poll">
        <div class="toolbar">
          <span class="muted">定时发布 MQTT 消息并完整展示状态/错误</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">新增任务</el-button>
            <el-button size="small" type="primary" @click="savePolls">应用配置</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="polls" border stripe size="small" height="100%">
            <el-table-column label="启用" width="60" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="主题" width="160"><template #default="{ row }"><el-input v-model="row.topic" size="small" class="mono" /></template></el-table-column>
            <el-table-column label="载荷" min-width="160"><template #default="{ row }"><el-input v-model="row.payload" size="small" class="mono" /></template></el-table-column>
            <el-table-column label="QoS" width="75"><template #default="{ row }"><el-select v-model="row.qos" size="small"><el-option :value="0" label="0" /><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></template></el-table-column>
            <el-table-column label="周期(ms)" width="105"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" size="small" controls-position="right" style="width: 85px" /></template></el-table-column>
            <el-table-column label="最新值 / 错误" min-width="240">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-all; line-height: 1.4" class="mono">
                  <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                  <span v-else>{{ row.lastValue || '-' }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" label="更新时间" width="100" class-name="mono" />
            <el-table-column label="操作" width="60" fixed="right"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removePoll($index)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
