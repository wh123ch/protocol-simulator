<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('req')
const config = reactive({ host: '127.0.0.1', port: 5683, requestTimeoutMs: 4000, autoReconnect: true })
const status = reactive({ state: 'stopped', remoteAddr: '', lastError: '', requests: 0, notifs: 0 })
const method = ref('GET')
const path = ref('/sensors/temp')
const payload = ref('{"temp":26.1}')
const observe = ref(false)
const blockSize = ref(64)
const resp = ref(null)
const notifs = ref([])
const polls = ref([])

const statusLabel = computed(() => status.state === 'connected' ? '已就绪' : '未连接')
function buildConfigPayload() { return { ...config } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  notifs.value = Array.isArray(s.notifs) ? s.notifs : []
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onSend() {
  if (status.state !== 'connected') { ElMessage.warning('请先启动连接'); return }
  try {
    resp.value = await invoke('request', { method: method.value, path: path.value, payload: payload.value, observe: observe.value, blockSize: Number(blockSize.value || 0) })
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `cp-${Date.now()}`, enabled: true, path: '/sensors/temp', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success('已更新轮询') }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('coap:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('coap:notifs', (l) => { if (Array.isArray(l)) notifs.value = l }))
  unsubs.push(onEvent('coap:polls', (l) => { if (Array.isArray(l)) polls.value = l }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 130px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 95px" controls-position="right" />
      </div>
      <span class="status-pill" :class="{ running: status.state === 'connected' }"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="CoAP 请求与 Observe" name="req">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-select v-model="method" size="small" style="width: 95px"><el-option v-for="m in ['GET','POST','PUT','DELETE','PING']" :key="m" :value="m" :label="m" /></el-select>
            <el-input v-model="path" size="small" style="width: 210px" class="mono" />
            <el-checkbox v-model="observe" size="small">Observe (RFC 7641)</el-checkbox>
            <span class="muted">分块(B)</span>
            <el-input-number v-model="blockSize" :min="0" :max="1024" :step="16" size="small" style="width: 85px" />
            <el-button size="small" type="primary" @click="onSend">发送</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-button size="small" @click="method='GET'; path='/.well-known/core'; observe=false">发现资源</el-button>
            <el-button size="small" @click="method='GET'; path='/large'; observe=false; blockSize=64">Block2 下载</el-button>
            <el-button size="small" @click="method='GET'; path='/sensors/temp'; observe=true">订阅 Observe</el-button>
          </div>
          <el-input v-if="method==='PUT'||method==='POST'" v-model="payload" type="textarea" :rows="2" class="mono" />
          <div v-if="resp" style="margin-top: 8px">
            <el-tag size="small" type="success">{{ resp.code }}</el-tag>
            <span v-if="resp.blocks" class="muted mono" style="margin-left: 8px">blocks={{ resp.blocks }}</span>
            <pre class="hex-box" style="margin-top: 6px; white-space: pre-wrap; max-height: 150px; overflow: auto">{{ resp.payload }}</pre>
          </div>
        </div>
        <div class="section-title">Observe 通知记录 ({{ notifs.length }})</div>
        <el-table :data="notifs" border stripe size="small" height="100%" empty-text="暂无 Observe 通知">
          <el-table-column prop="time" label="时间" width="100" class-name="mono" />
          <el-table-column prop="seq" label="Seq" width="60" align="center" />
          <el-table-column prop="code" label="码" width="75" class-name="mono" />
          <el-table-column prop="payload" label="载荷" min-width="240" class-name="mono" />
        </el-table>
      </el-tab-pane>
      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar"><span class="muted">周期 GET 资源</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">新增</el-button><el-button size="small" type="primary" @click="savePolls">应用</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column label="启用" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="路径" width="170"><template #default="{ row }"><el-input v-model="row.path" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="105"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 85px" /></template></el-table-column>
          <el-table-column label="最新值 / 错误" min-width="260"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" label="更新时间" width="100" class-name="mono" />
          <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
