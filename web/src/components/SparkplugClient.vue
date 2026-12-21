<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 1883, groupId: 'FactoryA', edgeNodeId: 'EdgeNode1', deviceId: 'PLC_Line1', hostAppId: 'ProtoSim-HostApp', clientId: 'protosim-spb-host' })
const status = reactive({ connected: false })
const messages = ref([])
const dcmd = reactive({ name: 'Counter', dataType: 7, value: '200' })

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.status) Object.assign(status, s.status)
  messages.value = Array.isArray(s.messages) ? s.messages : []
}
async function onRebirth() { try { await invoke('rebirth'); ElMessage.success('已发送 NCMD Rebirth 请求') } catch (e) { ElMessage.error(formatError(e)) } }
async function onSendDcmd() { try { await invoke('send_dcmd', { name: dcmd.name, dataType: Number(dcmd.dataType), value: dcmd.value }); ElMessage.success('已发送 DCMD') } catch (e) { ElMessage.error(formatError(e)) } }
function fmtMetrics(arr) { return Array.isArray(arr) ? arr.map((m) => `${m.name}=${m.value}`).join(', ') : '' }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('spb:messages', (l) => { if (Array.isArray(l)) messages.value = l }))
  timer = setInterval(loadSnapshot, 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="80px">
      <el-form-item label="Broker IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item label="GroupID"><el-input v-model="config.groupId" style="width:105px" :disabled="running" /></el-form-item>
      <el-form-item label="EdgeNode"><el-input v-model="config.edgeNodeId" style="width:105px" :disabled="running" /></el-form-item>
      <el-form-item label="Device"><el-input v-model="config.deviceId" style="width:105px" :disabled="running" /></el-form-item>
      <el-form-item><el-tag :type="status.connected ? 'success' : 'info'" size="small">{{ status.connected ? '已订阅' : '未连接' }}</el-tag></el-form-item>
    </el-form>
  </div>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true">
      <el-form-item><el-button type="primary" :disabled="!running" @click="onRebirth">NCMD Rebirth</el-button></el-form-item>
      <el-form-item label="DCMD 指标"><el-input v-model="dcmd.name" style="width:110px" /></el-form-item>
      <el-form-item label="类型"><el-select v-model="dcmd.dataType" style="width:95px"><el-option :value="7" label="UInt32" /><el-option :value="9" label="Float" /><el-option :value="11" label="Boolean" /><el-option :value="12" label="String" /></el-select></el-form-item>
      <el-form-item label="值"><el-input v-model="dcmd.value" style="width:95px" class="mono" /></el-form-item>
      <el-form-item><el-button type="warning" :disabled="!running" @click="onSendDcmd">发送 DCMD</el-button></el-form-item>
    </el-form>
  </div>
  <div class="section-title">收到的 Sparkplug B 消息 ({{ messages.length }})</div>
  <el-table :data="messages" border stripe size="small" max-height="240" empty-text="等待 NBIRTH/DBIRTH/DDATA">
    <el-table-column prop="time" label="时间" width="95" class-name="mono" />
    <el-table-column prop="msgType" label="类型" width="80" class-name="mono" />
    <el-table-column prop="seq" label="Seq" width="55" class-name="mono" />
    <el-table-column label="指标" min-width="240" class-name="mono"><template #default="{ row }">{{ fmtMetrics(row.metrics) }}</template></el-table-column>
  </el-table>
</template>
