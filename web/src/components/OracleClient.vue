<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'

defineProps({ running: Boolean })
const tab = ref('sql')
const config = reactive({ host: '127.0.0.1', port: 1521, useTls: false, serviceName: 'ORCL', userName: 'SYSTEM', password: 'oracle', requestTimeoutMs: 5000, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ state: 'stopped', remoteAddr: '', serviceName: '', userName: '', lastError: '' })
const sqlText = ref('SELECT * FROM SIM_TABLE')
const result = ref(null)
const polls = ref([])

const statusClass = computed(() => ({ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }))
const statusLabel = computed(() => {
  if (status.state === 'connected') return '已连接并登录'
  if (status.state === 'reconnecting') return '断开重连中...'
  if (status.state === 'disconnected') return '连接已断开'
  return '未连接'
})
function buildConfigPayload() { return { ...config, port: Number(config.port), reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onExec(override) {
  if (status.state !== 'connected') { ElMessage.warning('请先启动连接并登录'); return }
  const q = override || sqlText.value
  sqlText.value = q
  try { result.value = await invoke('query', { sql: q }) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onMarker() {
  if (status.state !== 'connected') return
  try { await invoke('marker'); ElMessage.success('已发送 TNS Marker 并收到复位确认') } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `or-${Date.now()}`, enabled: true, sql: 'SELECT * FROM SIM_TABLE', intervalMs: 2000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success('已应用轮询') }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('oracle:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('oracle:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 110px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 85px" controls-position="right" />
        <el-input v-model="config.serviceName" :disabled="running" size="small" style="width: 85px" class="mono" placeholder="SERVICE" />
        <el-input v-model="config.userName" :disabled="running" size="small" style="width: 85px" placeholder="用户" />
        <el-input v-model="config.password" :disabled="running" size="small" style="width: 85px" type="password" show-password placeholder="密码" />
        <el-checkbox v-model="config.useTls" :disabled="running" size="small">TCPS</el-checkbox>
        <el-checkbox v-model="config.autoReconnect" :disabled="running" size="small">自动重连</el-checkbox>
        <el-input-number v-if="config.autoReconnect" v-model="config.reconnectIntervalMs" :disabled="running" :min="500" :max="60000" :step="500" size="small" style="width: 96px" controls-position="right" title="重连间隔(ms)" />
        <el-button v-if="running && status.state !== 'connected'" size="small" @click="onReconnect">重连</el-button>
      </div>
      <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <div v-if="status.lastError && running" style="padding: 0 12px 4px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="SQL 执行 (模拟引擎)" name="sql">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-button size="small" @click="onExec('SELECT * FROM SIM_TABLE')">查 SIM_TABLE</el-button>
            <el-button size="small" @click="onExec('SELECT * FROM V$VERSION')">查 V$VERSION</el-button>
            <el-button size="small" @click="onExec('SELECT SYSDATE FROM DUAL')">查 DUAL</el-button>
            <el-button size="small" @click="onExec('SELECT * FROM USER_TABLES')">USER_TABLES</el-button>
            <el-button size="small" @click="onExec('COMMIT')">COMMIT</el-button>
            <el-button size="small" @click="onExec('ROLLBACK')">ROLLBACK</el-button>
            <el-button size="small" @click="onMarker">发 Marker(12)</el-button>
          </div>
          <el-input v-model="sqlText" type="textarea" :rows="2" class="mono" placeholder="支持 DUAL / V$VERSION / SIM_TABLE 的 SELECT / INSERT / UPDATE / DELETE" />
          <div style="margin-top: 6px"><el-button size="small" type="primary" @click="onExec()">执行 SQL</el-button></div>
        </div>
        <div v-if="result?.error" style="margin-top: 8px; color: var(--err)" class="mono">{{ result.error }}</div>
        <div v-else-if="result && !result.columns?.length" style="margin-top: 8px" class="muted">影响行数: {{ result.rowsAffected }}</div>
        <el-table v-if="result?.columns?.length" :data="(result.rows || []).map((r) => Object.fromEntries(result.columns.map((c, i) => [c, r[i]])))" border stripe size="small" height="100%" style="margin-top: 8px">
          <el-table-column v-for="col in result.columns" :key="col" :prop="col" :label="col" min-width="120" class-name="mono" />
        </el-table>
      </el-tab-pane>
      <el-tab-pane label="周期查询轮询" name="poll">
        <div class="toolbar"><span class="muted">周期执行 SQL</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">新增</el-button><el-button size="small" type="primary" @click="savePolls">应用</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column label="启用" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="SQL" min-width="220"><template #default="{ row }"><el-input v-model="row.sql" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="95"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" size="small" controls-position="right" style="width: 78px" /></template></el-table-column>
          <el-table-column label="最新值 / 错误" min-width="220"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" label="时间" width="95" class-name="mono" />
          <el-table-column label="操作" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
