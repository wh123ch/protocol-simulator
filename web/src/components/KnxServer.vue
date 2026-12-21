<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('points')
const configPath = ref('')
const listenAddr = ref('')
const points = ref([])
const sessions = ref([])
const stats = reactive({ activeTunnels: 0, searchCount: 0, tunnelReqs: 0, routingInds: 0, groupWrites: 0, groupReads: 0 })
const config = reactive({
  host: '0.0.0.0', port: 3671, transport: 'udp', deviceName: 'ProtoSim KNX/IP Router', physicalAddress: '1.1.0',
  tunnelBaseAddr: '1.1.240', maxTunnels: 8, enableMulticast: false, multicastGroup: '224.0.23.12', points: [],
})

function buildConfigPayload() { return { ...config, port: Number(config.port), maxTunnels: Number(config.maxTunnels), points: config.points.map((p) => ({ ...p })) } }
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.points = Array.isArray(c.points) ? c.points.map((x) => ({ ...x })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  points.value = Array.isArray(s.points) ? s.points : []
  sessions.value = Array.isArray(s.sessions) ? s.sessions : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onUpdate(row) {
  try { points.value = await invoke('update_point', { address: row.address, value: row.value }); ElMessage.success(`${row.address} 已更新并广播`) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 knxnet-ip-server.json') } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoint() { config.points.push({ address: '1/1/10', name: 'New_Group', dpt: '1.001', value: '0', description: '', writable: true }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('knx:points', (l) => { if (Array.isArray(l)) points.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="组地址与隧道会话" name="points">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">活跃 Tunnel</div><div class="stat-val ok">{{ stats.activeTunnels }}</div></div>
        <div class="stat-card"><div class="stat-label">Search / Routing</div><div class="stat-val">{{ stats.searchCount }} / {{ stats.routingInds }}</div></div>
        <div class="stat-card"><div class="stat-label">Tunnel 请求</div><div class="stat-val">{{ stats.tunnelReqs }}</div></div>
        <div class="stat-card"><div class="stat-label">组读 / 组写</div><div class="stat-val ok">{{ stats.groupReads }} / {{ stats.groupWrites }}</div></div>
      </div>
      <div class="toolbar"><span class="muted mono">UDP: {{ listenAddr || config.port }} | 物理地址: {{ config.physicalAddress }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button></div>
      <el-table :data="points" border stripe size="small" max-height="230">
        <el-table-column prop="address" label="组地址" width="85" class-name="mono" />
        <el-table-column prop="name" label="名称" width="140" />
        <el-table-column prop="dpt" label="DPT" width="75" class-name="mono" />
        <el-table-column label="当前值" min-width="140"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column prop="description" label="描述" min-width="140" />
        <el-table-column label="操作" width="58"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdate(row)">应用</el-button></template></el-table-column>
      </el-table>
      <div class="section-title" style="margin-top:8px">隧道会话 ({{ sessions.length }})</div>
      <el-table :data="sessions" border stripe size="small" max-height="120" empty-text="暂无活跃隧道会话">
        <el-table-column prop="channelId" label="Channel" width="75" class-name="mono" />
        <el-table-column prop="tunnelAddr" label="分配地址" width="95" class-name="mono" />
        <el-table-column prop="ctrlAddr" label="控制端点" width="160" class-name="mono" />
        <el-table-column prop="dataAddr" label="数据端点" width="160" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'knxnet-ip-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoint">新增组地址</el-button><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="95px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" style="width:118px"><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /><el-option value="both" label="TCP + UDP" /></el-select></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="物理地址"><el-input v-model="config.physicalAddress" style="width:95px" class="mono" /></el-form-item>
          <el-form-item label="隧道起始地址"><el-input v-model="config.tunnelBaseAddr" style="width:95px" class="mono" /></el-form-item>
          <el-form-item label="组播 Routing"><el-switch v-model="config.enableMulticast" /></el-form-item>
          <el-form-item label="组播组"><el-input v-model="config.multicastGroup" style="width:125px" class="mono" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.points" border stripe size="small" max-height="230">
        <el-table-column label="组地址" width="95"><template #default="{ row }"><el-input v-model="row.address" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="名称" width="135"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="DPT" width="95"><template #default="{ row }"><el-select v-model="row.dpt" size="small"><el-option value="1.001" label="1.001" /><el-option value="5.001" label="5.001" /><el-option value="5.010" label="5.010" /><el-option value="9.001" label="9.001" /><el-option value="14.056" label="14.056" /><el-option value="16.001" label="16.001" /><el-option value="20.102" label="20.102" /></el-select></template></el-table-column>
        <el-table-column label="初值" width="90"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="可写" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column label="操作" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.points.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
