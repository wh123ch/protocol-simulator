<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('req')
const config = reactive({ host: '127.0.0.1', port: 5683, transport: 'udp', requestTimeoutMs: 1500, maxRetransmit: 3, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ state: 'stopped', remoteAddr: '', transport: 'UDP', lastError: '', requests: 0, notifs: 0 })
const req = reactive({ method: 'GET', path: '/sensors/temp', payload: '{"temp":26.1}', msgType: 'CON', observe: false, cancelObserve: false, blockSize: 64, etagHex: '', ifMatchHex: '', ifNoneMatch: false })
const resp = ref(null)
const notifs = ref([])
const polls = ref([])

const statusClass = computed(() => ({ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }))
const statusLabel = computed(() => {
  if (status.state === 'connected') return tr(`已就绪 (${status.transport})`, `Ready (${status.transport})`)
  if (status.state === 'reconnecting') return tr('断开重连中...', 'Reconnecting...')
  if (status.state === 'disconnected') return tr('连接已断开', 'Disconnected')
  return tr('未连接', 'Not Connected')
})
function buildConfigPayload() { return { ...config, port: Number(config.port), requestTimeoutMs: Number(config.requestTimeoutMs), maxRetransmit: Number(config.maxRetransmit), reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  notifs.value = Array.isArray(s.notifs) ? s.notifs : []
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onSend(override = {}) {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Please start connection first')); return }
  try {
    resp.value = await invoke('request', { ...req, ...override, blockSize: Number((override.blockSize ?? req.blockSize) || 0), accept: -1 })
    if (resp.value?.etagHex) req.etagHex = resp.value.etagHex
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `cp-${Date.now()}`, enabled: true, path: '/sensors/temp', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success(tr('已更新轮询', 'Polling updated')) }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('coap:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('coap:notifs', (l) => { if (Array.isArray(l)) notifs.value = l }))
  unsubs.push(onEvent('coap:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 120px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 85px" controls-position="right" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 100px"><el-option value="udp" label="UDP 7252" /><el-option value="tcp" label="TCP 8323" /></el-select>
        <el-checkbox v-if="config.transport === 'tcp'" v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-input-number v-if="config.transport === 'tcp' && config.autoReconnect" v-model="config.reconnectIntervalMs" :disabled="running" :min="500" :max="60000" :step="500" size="small" style="width: 96px" controls-position="right" :title="tr('重连间隔(ms)', 'Reconnect interval (ms)')" />
        <el-button v-if="running && config.transport === 'tcp' && status.state !== 'connected'" size="small" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <div v-if="status.lastError && running && config.transport === 'tcp'" style="padding: 0 12px 4px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('CoAP 请求与 Observe', 'CoAP Request & Observe')" name="req">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-select v-model="req.method" size="small" style="width: 92px"><el-option v-for="m in ['GET','POST','PUT','DELETE','FETCH','PATCH','iPATCH','PING']" :key="m" :value="m" :label="m" /></el-select>
            <el-select v-model="req.msgType" size="small" style="width: 68px"><el-option value="CON" label="CON" /><el-option value="NON" label="NON" /></el-select>
            <el-input v-model="req.path" size="small" style="width: 195px" class="mono" />
            <el-checkbox v-model="req.observe" size="small">Observe</el-checkbox>
            <span class="muted">{{ tr('分块', 'Block') }}</span><el-input-number v-model="req.blockSize" :min="0" :max="1024" :step="16" size="small" style="width: 78px" />
            <el-button size="small" type="primary" @click="onSend()">{{ tr('发送', 'Send') }}</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-input v-model="req.etagHex" size="small" style="width: 115px" class="mono" placeholder="ETag Hex" />
            <el-input v-model="req.ifMatchHex" size="small" style="width: 115px" class="mono" placeholder="If-Match Hex" />
            <el-checkbox v-model="req.ifNoneMatch" size="small">If-None-Match</el-checkbox>
            <el-button size="small" @click="req.method='GET';req.path='/.well-known/core?rt=sensor';req.observe=false;onSend()">{{ tr('发现过滤', 'Discovery') }}</el-button>
            <el-button size="small" @click="req.method='GET';req.path='/separate';req.observe=false;onSend()">Separate</el-button>
            <el-button size="small" @click="onSend({ method:'GET', path:'/sensors/temp', cancelObserve:true, observe:false })">{{ tr('取消Observe', 'Cancel Observe') }}</el-button>
          </div>
          <el-input v-if="['PUT','POST','FETCH','PATCH','iPATCH'].includes(req.method)" v-model="req.payload" type="textarea" :rows="2" class="mono" :placeholder="tr('载荷（FETCH 可填 JSON 字段如 temp；PATCH 填 JSON Merge Patch）', 'Payload (FETCH: JSON fields like temp; PATCH: JSON Merge Patch)')" />
          <div v-if="resp" style="margin-top: 8px">
            <el-tag size="small" type="success">{{ resp.type }} {{ resp.code }}</el-tag>
            <span v-if="resp.etagHex" class="muted mono" style="margin-left: 8px">ETag={{ resp.etagHex }}</span>
            <span v-if="resp.maxAge" class="muted mono" style="margin-left: 8px">MaxAge={{ resp.maxAge }}s</span>
            <span v-if="resp.location" class="muted mono" style="margin-left: 8px">Loc={{ resp.location }}</span>
            <span v-if="resp.blocks" class="muted mono" style="margin-left: 8px">blocks={{ resp.blocks }}</span>
            <pre class="hex-box" style="margin-top: 6px; white-space: pre-wrap; max-height: 140px; overflow: auto">{{ resp.payload }}</pre>
          </div>
        </div>
        <div class="section-title">{{ tr('Observe 通知记录', 'Observe Notifications') }} ({{ notifs.length }})</div>
        <el-table :data="notifs" border stripe size="small" height="100%" :empty-text="tr('暂无 Observe 通知', 'No Observe notifications')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="100" class-name="mono" />
          <el-table-column prop="type" :label="tr('类型', 'Type')" width="62" align="center" />
          <el-table-column prop="seq" label="Seq" width="55" align="center" />
          <el-table-column prop="code" :label="tr('码', 'Code')" width="70" class-name="mono" />
          <el-table-column prop="payload" :label="tr('载荷', 'Payload')" min-width="240" class-name="mono" />
        </el-table>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('周期 GET 资源', 'Periodic GET requests') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'Enabled')" width="72" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column :label="tr('路径', 'Path')" width="170"><template #default="{ row }"><el-input v-model="row.path" size="small" class="mono" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="114"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 92px" /></template></el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="260"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="104" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
