<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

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
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”连接 MQTT Broker', 'Please click "Start" at the top-right to connect to the MQTT Broker first'))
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
    ElMessage.error(tr(`加载 MQTT 客户端状态失败: ${formatError(e)}`, `Failed to load MQTT client status: ${formatError(e)}`))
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
    ElMessage.success(res.qos === 0 ? tr('已发布 (QoS 0)', 'Published (QoS 0)') : tr(`发布完成: ${res.reasonCode || 'OK'}`, `Published: ${res.reasonCode || 'OK'}`))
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
    ElMessage.success(tr(`订阅成功: ${res.granted}`, `Subscribed: ${res.granted}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onUnsub(filter) {
  if (!requireConnected()) return
  try {
    await invoke('unsubscribe', { filter })
    ElMessage.success(tr(`已取消订阅 ${filter}`, `Unsubscribed from ${filter}`))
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
    ElMessage.success(tr('周期发布任务已更新', 'Periodic publish tasks updated'))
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
        <el-checkbox v-model="config.autoReconnect" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-button size="small" link @click="showAdv = !showAdv">{{ showAdv ? tr('收起参数', 'Hide Options') : tr('高级参数/遗嘱', 'Advanced / Will') }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        <el-button v-if="status.state === 'connected'" size="small" @click="onPing">PING</el-button>
        <el-button v-if="status.state === 'connected' && config.protocolVersion === '5.0'" size="small" type="warning" @click="onDisconnectWithWill">{{ tr('遗嘱断开', 'Disconnect w/ Will') }}</el-button>
      </div>
    </div>

    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">
      {{ status.lastError }}
    </div>

    <div v-if="showAdv" class="section-card" style="margin: 0 12px 6px; padding: 8px 12px">
      <el-form size="small" :inline="true">
        <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running" style="width: 110px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password style="width: 110px" /></el-form-item>
        <el-form-item label="CleanStart"><el-switch v-model="config.cleanSession" :disabled="running" /></el-form-item>
        <el-form-item label="KeepAlive(s)"><el-input-number v-model="config.keepAliveSec" :disabled="running" :min="0" :max="65535" /></el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Reconnect (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" /></el-form-item>
        <el-form-item :label="tr('启用遗嘱', 'Enable Will')"><el-switch v-model="config.willEnabled" :disabled="running" /></el-form-item>
        <el-form-item v-if="config.willEnabled" :label="tr('遗嘱主题', 'Will Topic')"><el-input v-model="config.willTopic" :disabled="running" style="width: 150px" /></el-form-item>
        <el-form-item v-if="config.willEnabled" :label="tr('遗嘱载荷', 'Will Payload')"><el-input v-model="config.willPayload" :disabled="running" style="width: 130px" /></el-form-item>
        <el-form-item v-if="config.willEnabled" :label="tr('延迟(s)', 'Delay (s)')"><el-input-number v-model="config.willDelaySec" :disabled="running" :min="0" :max="3600" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('发布 / 订阅与消息', 'Pub / Sub & Messages')" name="pubsub">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('发布消息 (PUBLISH)', 'Publish (PUBLISH)') }}</div>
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
              <el-button size="small" type="primary" @click="onPublish">{{ tr('发布', 'Publish') }}</el-button>
            </div>
            <div v-if="config.protocolVersion === '5.0'" class="toolbar-group">
              <el-input v-model="pubContentType" size="small" style="width: 140px" placeholder="Content-Type" />
              <el-input v-model="pubResponseTopic" size="small" style="width: 160px" placeholder="Response Topic" />
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('订阅主题 (SUBSCRIBE)', 'Subscribe (SUBSCRIBE)') }}</div>
            <div class="toolbar-group" style="margin-bottom: 6px">
              <el-input v-model="subFilter" size="small" style="width: 180px" :placeholder="tr('sensor/# 或 $share/g1/...', 'sensor/# or $share/g1/...')" class="mono" />
              <el-select v-model="subQoS" size="small" style="width: 85px">
                <el-option :value="0" label="QoS 0" />
                <el-option :value="1" label="QoS 1" />
                <el-option :value="2" label="QoS 2" />
              </el-select>
              <el-button size="small" type="success" @click="onSubscribe">{{ tr('订阅', 'Subscribe') }}</el-button>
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
          <span class="muted">{{ tr('接收消息', 'Received Messages') }} ({{ messages.length }}) — {{ tr('发:', 'TX:') }} {{ status.sentCount }} / {{ tr('收:', 'RX:') }} {{ status.recvCount }} / {{ tr('心跳:', 'PING:') }} {{ status.pingCount }}</span>
          <el-button size="small" @click="onClearMessages">{{ tr('清空消息', 'Clear') }}</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="messages" border stripe size="small" height="100%" :empty-text="tr('暂无接收消息', 'No messages received yet')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="100" class-name="mono" />
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" width="180" class-name="mono" />
            <el-table-column prop="qos" label="QoS" width="55" align="center" />
            <el-table-column label="R" width="45" align="center"><template #default="{ row }">{{ row.retain ? '✓' : '' }}</template></el-table-column>
            <el-table-column :label="tr('载荷', 'Payload')" min-width="240">
              <template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.payload }}</div></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期发布', 'Periodic Publish')" name="poll">
        <div class="toolbar">
          <span class="muted">{{ tr('定时发布 MQTT 消息并完整展示状态/错误', 'Publish MQTT messages periodically with full status/error feedback') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
            <el-button size="small" type="primary" @click="savePolls">{{ tr('应用配置', 'Apply') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="polls" border stripe size="small" height="100%">
            <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
            <el-table-column :label="tr('主题', 'Topic')" width="160"><template #default="{ row }"><el-input v-model="row.topic" size="small" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('载荷', 'Payload')" min-width="160"><template #default="{ row }"><el-input v-model="row.payload" size="small" class="mono" /></template></el-table-column>
            <el-table-column label="QoS" width="75"><template #default="{ row }"><el-select v-model="row.qos" size="small"><el-option :value="0" label="0" /><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></template></el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="114"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" size="small" controls-position="right" style="width: 92px" /></template></el-table-column>
            <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="240">
              <template #default="{ row }">
                <div style="white-space: normal; word-break: break-all; line-height: 1.4" class="mono">
                  <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                  <span v-else>{{ row.lastValue || '-' }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="104" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="72" fixed="right"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removePoll($index)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
