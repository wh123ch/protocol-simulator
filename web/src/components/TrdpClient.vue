<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('pdmd')
const config = reactive({ host: '127.0.0.1', pdPort: 17224, mdPort: 17225, mdTransport: 'udp', sourceUri: 'cli.protosim.train', requestTimeoutMs: 4000, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ state: 'stopped', pdAddr: '', mdAddr: '', mdTransport: 'UDP', lastError: '' })
const pd = reactive({ comId: 1000, replyComId: 1000, dataHex: '00 64 01 02 03 04 05 06' })
const md = reactive({ comId: 2000, destUri: 'svc.protosim.train', text: '{"cmd":"status"}' })
const resp = ref(null)
const polls = ref([])

const statusClass = computed(() => ({ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }))
const statusLabel = computed(() => {
  if (status.state === 'connected') return tr(`已就绪 (MD:${status.mdTransport})`, `Ready (MD:${status.mdTransport})`)
  if (status.state === 'reconnecting') return tr('断开重连中...', 'Reconnecting...')
  if (status.state === 'disconnected') return tr('连接已断开', 'Disconnected')
  return tr('未连接', 'Disconnected')
})
function buildConfigPayload() { return { ...config, pdPort: Number(config.pdPort), mdPort: Number(config.mdPort), reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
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
async function run(cmd, payload) {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Start the connection first')); return }
  try { resp.value = await invoke(cmd, payload) } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `tr-${Date.now()}`, enabled: true, comId: 1000, replyComId: 1000, intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success(tr('已应用轮询', 'Polls applied')) }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('trdp:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('trdp:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 115px" />
        <span class="muted">PD:</span><el-input-number v-model="config.pdPort" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        <span class="muted">MD:</span><el-input-number v-model="config.mdPort" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        <el-select v-model="config.mdTransport" :disabled="running" size="small" style="width: 75px"><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /></el-select>
        <el-checkbox v-if="config.mdTransport === 'tcp'" v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-input-number v-if="config.mdTransport === 'tcp' && config.autoReconnect" v-model="config.reconnectIntervalMs" :disabled="running" :min="500" :max="60000" :step="500" size="small" style="width: 96px" controls-position="right" :title="tr('重连间隔(ms)', 'Retry interval (ms)')" />
        <el-button v-if="running && config.mdTransport === 'tcp' && status.state !== 'connected'" size="small" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <div v-if="status.lastError && running && config.mdTransport === 'tcp'" style="padding: 0 12px 4px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('PD 与 MD 报文交互', 'PD & MD Messaging')" name="pdmd">
        <div class="section-card">
          <div class="section-title">{{ tr('Process Data (UDP 40B 头 + IEEE CRC32 LE FCS)', 'Process Data (UDP 40B header + IEEE CRC32 LE FCS)') }}</div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <span class="muted">ComID</span><el-input-number v-model="pd.comId" :min="1" size="small" style="width: 90px" controls-position="right" />
            <span class="muted">ReplyComID</span><el-input-number v-model="pd.replyComId" :min="0" size="small" style="width: 90px" controls-position="right" />
            <el-button size="small" type="primary" @click="run('pd_request', { comId: Number(pd.comId), replyComId: Number(pd.replyComId) })">{{ tr('发送 Pr (请求 Pp)', 'Send Pr (Request Pp)') }}</el-button>
          </div>
          <div class="toolbar-group">
            <el-input v-model="pd.dataHex" size="small" style="width: 260px" class="mono" :placeholder="tr('Hex 数据', 'Hex data')" />
            <el-button size="small" @click="run('pd_publish', { comId: Number(pd.comId), dataHex: pd.dataHex })">{{ tr('发布 Pd 数据', 'Publish Pd') }}</el-button>
          </div>
        </div>
        <div class="section-card" style="margin-top: 8px">
          <div class="section-title">{{ tr('Message Data (UDP/TCP 116B 头，收到 Mq 自动回 Mc)', 'Message Data (UDP/TCP 116B header, auto-Mc on Mq)') }}</div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <span class="muted">ComID</span><el-input-number v-model="md.comId" :min="1" size="small" style="width: 90px" controls-position="right" />
            <el-input v-model="md.destUri" size="small" style="width: 180px" class="mono" />
          </div>
          <div class="toolbar-group">
            <el-input v-model="md.text" size="small" style="width: 260px" class="mono" />
            <el-button size="small" @click="run('md_notify', { comId: Number(md.comId), destUri: md.destUri, text: md.text })">{{ tr('发送 Mn 通知', 'Send Mn Notify') }}</el-button>
            <el-button size="small" type="primary" @click="run('md_request', { comId: Number(md.comId), destUri: md.destUri, text: md.text })">{{ tr('发送 Mr 请求', 'Send Mr Request') }}</el-button>
          </div>
        </div>
        <pre v-if="resp" class="hex-box" style="margin-top: 8px; white-space: pre-wrap; max-height: 180px; overflow: auto">{{ JSON.stringify(resp, null, 2) }}</pre>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期 PD 轮询', 'Cyclic PD Polling')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('周期发送 Pr 获取 Pp', 'Periodically send Pr to poll Pp') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'On')" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="ComID" width="90"><template #default="{ row }"><el-input-number v-model="row.comId" :min="1" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
          <el-table-column label="ReplyID" width="90"><template #default="{ row }"><el-input-number v-model="row.replyComId" :min="0" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Period(ms)')" width="102"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 78px" /></template></el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Last Value / Error')" min-width="240"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="66"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
