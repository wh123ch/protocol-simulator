<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('ua')
const config = reactive({ host: '127.0.0.1', port: 5060, transport: 'udp', domain: 'protosim.local', userName: '1001', password: 'sip1001', requestTimeoutMs: 5000, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ state: 'stopped', remoteAddr: '', transport: 'UDP', registered: false, callState: 'idle', callId: '', lastError: '' })
const target = ref('sip:1002@protosim.local')
const msgBody = ref('Hello from ProtoSim SIP!')
const resp = ref(null)
const polls = ref([])

const statusClass = computed(() => ({ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }))
const statusLabel = computed(() => {
  if (status.state === 'reconnecting') return tr('断开重连中...', 'Reconnecting...')
  if (status.state === 'disconnected') return tr('连接已断开', 'Disconnected')
  if (status.state !== 'connected') return tr('未连接', 'Not Connected')
  return `${status.registered ? tr('已注册', 'Registered') : tr('未注册', 'Unregistered')} / ${status.callState}`
})
function buildConfigPayload() { return { ...config, port: Number(config.port), reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function run(cmd, payload = {}) {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Please start connection first')); return }
  try {
    resp.value = await invoke(cmd, payload)
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `sp-${Date.now()}`, enabled: true, target: 'sip:protosim.local', intervalMs: 2000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success(tr('已应用 OPTIONS 保活', 'OPTIONS keep-alive applied')) }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('sip:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('sip:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 115px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 85px" controls-position="right" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 75px"><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /><el-option value="tls" label="TLS" /></el-select>
        <el-input v-model="config.userName" :disabled="running" size="small" style="width: 85px" :placeholder="tr('分机', 'Ext.')" />
        <el-input v-model="config.password" :disabled="running" size="small" style="width: 95px" :placeholder="tr('密码', 'Password')" type="password" show-password />
        <el-checkbox v-if="config.transport !== 'udp'" v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-input-number v-if="config.transport !== 'udp' && config.autoReconnect" v-model="config.reconnectIntervalMs" :disabled="running" :min="500" :max="60000" :step="500" size="small" style="width: 96px" controls-position="right" :title="tr('重连间隔(ms)', 'Reconnect interval (ms)')" />
        <el-button v-if="running && config.transport !== 'udp' && status.state !== 'connected'" size="small" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <div v-if="status.lastError && running && config.transport !== 'udp'" style="padding: 0 12px 4px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('信令控制与呼叫', 'Signaling & Call Control')" name="ua">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-button size="small" type="primary" @click="run('register', { expires: 3600 })">REGISTER (Digest)</el-button>
            <el-button size="small" @click="run('register', { expires: 0 })">{{ tr('注销 (Expires=0)', 'Unregister (Expires=0)') }}</el-button>
            <el-button size="small" @click="run('options', { target })">OPTIONS</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <span class="muted">{{ tr('目标 URI', 'Target URI') }}</span>
            <el-input v-model="target" size="small" style="width: 220px" class="mono" />
            <el-button size="small" type="success" @click="run('invite', { target })">{{ tr('INVITE 呼叫', 'INVITE Call') }}</el-button>
            <el-button size="small" type="warning" @click="run('cancel')">CANCEL</el-button>
            <el-button size="small" type="danger" @click="run('bye')">{{ tr('BYE 挂断', 'BYE Hangup') }}</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-input v-model="msgBody" size="small" style="width: 220px" :placeholder="tr('MESSAGE / INFO 内容', 'MESSAGE / INFO body')" />
            <el-button size="small" @click="run('message', { target, body: msgBody })">MESSAGE</el-button>
            <el-button size="small" @click="run('info', { body: msgBody })">INFO</el-button>
            <el-button size="small" @click="run('hold', { hold: true })">Hold</el-button>
            <el-button size="small" @click="run('hold', { hold: false })">Resume</el-button>
            <el-button size="small" @click="run('refer', { referTo: target })">REFER</el-button>
            <el-button size="small" @click="run('subscribe', { event: 'presence', expires: 60 })">SUBSCRIBE</el-button>
          </div>
          <pre v-if="resp" class="hex-box" style="margin-top: 8px; white-space: pre-wrap; max-height: 220px; overflow: auto">{{ JSON.stringify(resp, null, 2) }}</pre>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期 OPTIONS 保活', 'Periodic OPTIONS Keep-Alive')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('周期发送 OPTIONS 探测', 'Send periodic OPTIONS probes') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'On')" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column :label="tr('目标 URI', 'Target URI')" width="210"><template #default="{ row }"><el-input v-model="row.target" size="small" class="mono" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="112"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" size="small" controls-position="right" style="width: 88px" /></template></el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Last Value / Error')" min-width="240"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column :label="tr('操作', 'Act')" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
