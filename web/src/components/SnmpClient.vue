<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('op')
const config = reactive({
  host: '127.0.0.1', port: 161, trapPort: 162, transport: 'udp', version: 'v2c', community: 'public',
  userName: 'simuser', authProto: 'SHA256', authPass: 'AuthPass1234', privProto: 'AES128', privPass: 'PrivPass1234',
  requestTimeoutMs: 4000, autoReconnect: true,
})
const status = reactive({ state: 'stopped', remoteAddr: '', trapAddr: '', engineId: '', lastError: '', requests: 0, traps: 0 })
const req = reactive({ op: 'get', oid: '1.3.6.1.2.1.1.1.0', type: 'STRING', value: 'Updated-By-Sim', maxRep: 6 })
const resp = ref(null)
const traps = ref([])
const polls = ref([])

const statusLabel = computed(() => status.state === 'connected' ? '已就绪' : '未连接')
function buildConfigPayload() { return { ...config, port: Number(config.port), trapPort: Number(config.trapPort) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  traps.value = Array.isArray(s.traps) ? s.traps : []
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onExec(opOverride) {
  if (status.state !== 'connected') { ElMessage.warning('请先启动连接'); return }
  const op = opOverride || req.op
  try {
    resp.value = await invoke('op', { op, oid: req.oid, type: req.type, value: req.value, maxRep: Number(req.maxRep || 5) })
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `sn-${Date.now()}`, enabled: true, oid: '1.3.6.1.2.1.1.3.0', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success('已应用轮询') }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('snmp:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('snmp:traps', (l) => { if (Array.isArray(l)) traps.value = l }))
  unsubs.push(onEvent('snmp:polls', (l) => { if (Array.isArray(l)) polls.value = l }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 115px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 85px" controls-position="right" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 72px"><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /></el-select>
        <el-select v-model="config.version" :disabled="running" size="small" style="width: 75px"><el-option value="v1" label="v1" /><el-option value="v2c" label="v2c" /><el-option value="v3" label="v3" /></el-select>
        <el-input v-if="config.version!=='v3'" v-model="config.community" :disabled="running" size="small" style="width: 95px" placeholder="community" />
        <el-input v-else v-model="config.userName" :disabled="running" size="small" style="width: 95px" placeholder="USM user" />
      </div>
      <span class="status-pill" :class="{ running: status.state === 'connected' }"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="OID 读写与 Walk" name="op">
        <div class="section-card">
          <div v-if="config.version==='v3'" class="toolbar-group" style="margin-bottom: 6px">
            <el-select v-model="config.authProto" :disabled="running" size="small" style="width: 95px"><el-option v-for="a in ['none','MD5','SHA1','SHA224','SHA256','SHA384','SHA512']" :key="a" :value="a" :label="a" /></el-select>
            <el-input v-model="config.authPass" :disabled="running" size="small" style="width: 120px" placeholder="Auth口令" />
            <el-select v-model="config.privProto" :disabled="running" size="small" style="width: 95px"><el-option v-for="p in ['none','DES','AES128','AES192','AES256']" :key="p" :value="p" :label="p" /></el-select>
            <el-input v-model="config.privPass" :disabled="running" size="small" style="width: 120px" placeholder="Priv口令" />
            <span v-if="status.engineId" class="muted mono">EID={{ status.engineId.slice(0,14) }}...</span>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-select v-model="req.op" size="small" style="width: 100px"><el-option v-for="o in ['get','getnext','getbulk','walk','set']" :key="o" :value="o" :label="o.toUpperCase()" /></el-select>
            <el-input v-model="req.oid" size="small" style="width: 220px" class="mono" />
            <el-input-number v-if="req.op==='getbulk'" v-model="req.maxRep" :min="1" :max="30" size="small" style="width: 75px" controls-position="right" />
            <el-button size="small" type="primary" @click="onExec()">发送</el-button>
            <el-button size="small" @click="req.oid='1.3.6.1.2.1.1'; onExec('walk')">Walk system</el-button>
          </div>
          <div v-if="req.op==='set'" class="toolbar-group">
            <el-select v-model="req.type" size="small" style="width: 105px"><el-option v-for="t in ['STRING','INT','GAUGE32','COUNTER32','IP','OID']" :key="t" :value="t" :label="t" /></el-select>
            <el-input v-model="req.value" size="small" style="width: 240px" class="mono" />
          </div>
        </div>
        <div v-if="resp" class="toolbar"><span class="muted">errorStatus: <strong class="mono">{{ resp.errorStatus }}</strong> (varBinds: {{ (resp.varBinds || []).length }})</span></div>
        <el-table :data="resp?.varBinds || []" border stripe size="small" height="100%" empty-text="执行 Get / Walk / Set 查看结果">
          <el-table-column prop="oid" label="OID" width="210" class-name="mono" />
          <el-table-column prop="type" label="类型" width="100" align="center" />
          <el-table-column label="值" min-width="240"><template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.value }}</div></template></el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane :label="`Trap/Inform 接收 (${traps.length})`" name="trap">
        <div class="toolbar"><span class="muted mono">监听 UDP {{ status.trapAddr || config.trapPort }} (Inform 自动回 ACK)</span></div>
        <el-table :data="traps" border stripe size="small" height="100%" empty-text="暂未收到 Trap / Inform">
          <el-table-column prop="time" label="时间" width="100" class-name="mono" />
          <el-table-column prop="from" label="来源" width="140" class-name="mono" />
          <el-table-column prop="kind" label="类型" width="115" />
          <el-table-column label="VarBinds" min-width="260"><template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.varBinds }}</div></template></el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar"><span class="muted">周期 SNMP Get</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">新增</el-button><el-button size="small" type="primary" @click="savePolls">应用</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column label="启用" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="OID" width="210"><template #default="{ row }"><el-input v-model="row.oid" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="100"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 82px" /></template></el-table-column>
          <el-table-column label="最新值 / 错误" min-width="240"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" label="时间" width="95" class-name="mono" />
          <el-table-column label="操作" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
