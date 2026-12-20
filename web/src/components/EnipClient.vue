<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('rw')
const config = reactive({ host: '127.0.0.1', port: 44818, connectTimeoutMs: 5000, requestTimeoutMs: 5000, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ state: 'stopped', remoteAddr: '', sessionHex: '', connIdHex: '', lastError: '', requests: 0, errors: 0 })
const tagName = ref('Temperature')
const tagType = ref('REAL')
const tagVal = ref('28.5')
const tagRes = ref(null)
const idInfo = ref(null)
const polls = ref([])

const statusLabel = computed(() => ({ connected: '已连接', reconnecting: '重连中', disconnected: '已断开' }[status.state] || '未连接'))
function buildConfigPayload() { return { ...config } }
defineExpose({ buildConfigPayload })
function reqConn() { if (status.state !== 'connected') { ElMessage.warning('请先启动连接'); return false } return true }

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onReconnect() { try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) } }
async function onRead() { if (!reqConn()) return; try { tagRes.value = await invoke('read_tag', { name: tagName.value }) } catch (e) { ElMessage.error(formatError(e)) } }
async function onWrite() { if (!reqConn()) return; try { await invoke('write_tag', { name: tagName.value, dataType: tagType.value, value: tagVal.value }); ElMessage.success('写入成功') } catch (e) { ElMessage.error(formatError(e)) } }
async function onListId() { if (!reqConn()) return; try { idInfo.value = await invoke('list_identity') } catch (e) { ElMessage.error(formatError(e)) } }
async function onListSvc() { if (!reqConn()) return; try { idInfo.value = await invoke('list_services') } catch (e) { ElMessage.error(formatError(e)) } }
async function onFwdOpen() { if (!reqConn()) return; try { const r = await invoke('forward_open'); ElMessage.success(`Forward_Open OK: ${r.otConnId}`) } catch (e) { ElMessage.error(formatError(e)) } }
async function onFwdClose() { if (!reqConn()) return; try { await invoke('forward_close'); ElMessage.success('Forward_Close OK') } catch (e) { ElMessage.error(formatError(e)) } }
function addPoll() { polls.value.push({ id: `ep-${Date.now()}`, enabled: true, tagName: 'Temperature', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success('已更新轮询') }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('enip:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('enip:polls', (l) => { if (Array.isArray(l)) polls.value = l }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 130px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 100px" controls-position="right" />
        <el-checkbox v-model="config.autoReconnect" size="small">自动重连</el-checkbox>
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state==='connected', reconnecting: status.state==='reconnecting', disconnected: status.state==='disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <el-button v-if="running && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">重连</el-button>
        <span v-if="status.sessionHex" class="muted mono">{{ status.sessionHex }}</span>
        <el-tag v-if="status.connIdHex" size="small" type="success">CIP {{ status.connIdHex }}</el-tag>
      </div>
    </div>
    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="Tag 读写与 CIP 控制" name="rw">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-input v-model="tagName" size="small" style="width: 160px" class="mono" placeholder="Tag 名称" />
            <el-button size="small" type="primary" @click="onRead">Read_Tag (0x4C)</el-button>
            <el-select v-model="tagType" size="small" style="width: 95px"><el-option v-for="t in ['BOOL','SINT','INT','DINT','REAL','STRING']" :key="t" :value="t" :label="t" /></el-select>
            <el-input v-model="tagVal" size="small" style="width: 120px" class="mono" />
            <el-button size="small" type="warning" @click="onWrite">Write_Tag (0x4D)</el-button>
          </div>
          <div v-if="tagRes" class="mono">值: <strong>{{ tagRes.value }}</strong> | 类型: {{ tagRes.dataType }} | 状态: {{ tagRes.status }}</div>
        </div>
        <div class="section-card">
          <div class="toolbar-group">
            <el-button size="small" @click="onListId">ListIdentity (0x63)</el-button>
            <el-button size="small" @click="onListSvc">ListServices (0x04)</el-button>
            <el-button size="small" type="success" @click="onFwdOpen">Forward_Open (0x54)</el-button>
            <el-button size="small" type="danger" @click="onFwdClose">Forward_Close (0x4E)</el-button>
          </div>
          <pre v-if="idInfo" class="hex-box" style="margin-top: 8px">{{ JSON.stringify(idInfo, null, 2) }}</pre>
        </div>
      </el-tab-pane>
      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar"><span class="muted">周期读取 CIP Tag</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">新增</el-button><el-button size="small" type="primary" @click="savePolls">应用</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column label="启用" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="Tag" width="160"><template #default="{ row }"><el-input v-model="row.tagName" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="105"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 85px" /></template></el-table-column>
          <el-table-column label="最新值 / 错误" min-width="260"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" label="更新时间" width="100" class-name="mono" />
          <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
