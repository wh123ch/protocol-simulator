<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 3671, mode: 'tunnel', timeoutMs: 2000, heartbeatSec: 30, autoReconnect: true, multicastGroup: '224.0.23.12' })
const status = reactive({ connected: false, channelId: 0, tunnelAddr: '' })
const form = reactive({ address: '2/1/1', dpt: '9.001', value: '24.5', result: '' })
const telegrams = ref([])
const searchRes = ref('')

function buildConfigPayload() { return { ...config, port: Number(config.port), timeoutMs: Number(config.timeoutMs), heartbeatSec: Number(config.heartbeatSec) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.status) Object.assign(status, s.status)
  telegrams.value = Array.isArray(s.telegrams) ? s.telegrams : []
}
async function onSearch() {
  try { const r = await invoke('search'); searchRes.value = r.message || ''; ElMessage.success(tr('搜索完成', 'Search complete')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onRead() {
  try { const r = await invoke('group_read', { address: form.address, dpt: form.dpt }); form.result = `${r.address} (${r.dpt}) = ${r.value} [Hex: ${r.rawHex}]` } catch (e) { ElMessage.error(formatError(e)) }
}
async function onWrite() {
  try { await invoke('group_write', { address: form.address, dpt: form.dpt, value: form.value }); ElMessage.success(tr(`已写入 ${form.address}`, `Wrote ${form.address}`)) } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('knx:telegrams', (l) => { if (Array.isArray(l)) telegrams.value = l }))
  timer = setInterval(loadSnapshot, 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="105px">
      <el-form-item :label="tr('目标 IP', 'Target IP')"><el-input v-model="config.host" style="width:125px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('UDP 端口', 'UDP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('模式', 'Mode')"><el-select v-model="config.mode" style="width:110px" :disabled="running"><el-option value="tunnel" label="Tunneling" /><el-option value="routing" label="Routing" /></el-select></el-form-item>
      <el-form-item :label="tr('心跳(s)', 'Heartbeat (s)')"><el-input-number v-model="config.heartbeatSec" :min="5" :max="120" :disabled="running" style="width:85px" /></el-form-item>
      <el-form-item><el-tag :type="status.connected ? 'success' : 'info'" size="small">{{ status.connected ? `${tr('已连接', 'Connected')} Ch=${status.channelId} (${status.tunnelAddr})` : tr('未连接', 'Disconnected') }}</el-tag></el-form-item>
    </el-form>
  </div>
  <div class="section-card" style="margin-bottom:8px">
    <div class="toolbar">
      <span class="section-title">{{ tr('发现与组对象读写 (cEMI L_Data)', 'Discovery & Group Object R/W (cEMI L_Data)') }}</span>
      <el-button size="small" :disabled="!running" @click="onSearch">Search (0x0201)</el-button>
    </div>
    <div v-if="searchRes" class="mono muted" style="font-size:12px;margin-bottom:6px">{{ searchRes }}</div>
    <el-form size="small" :inline="true">
      <el-form-item :label="tr('组地址', 'Group Addr')"><el-input v-model="form.address" style="width:95px" class="mono" /></el-form-item>
      <el-form-item label="DPT"><el-select v-model="form.dpt" style="width:95px"><el-option value="1.001" label="1.001" /><el-option value="5.001" label="5.001" /><el-option value="5.010" label="5.010" /><el-option value="9.001" label="9.001" /><el-option value="14.056" label="14.056" /><el-option value="16.001" label="16.001" /><el-option value="20.102" label="20.102" /></el-select></el-form-item>
      <el-form-item :label="tr('写入值', 'Write Value')"><el-input v-model="form.value" style="width:110px" class="mono" /></el-form-item>
      <el-form-item>
        <el-button type="primary" :disabled="!running" @click="onRead">GroupRead</el-button>
        <el-button type="warning" :disabled="!running" @click="onWrite">GroupWrite</el-button>
      </el-form-item>
    </el-form>
    <div v-if="form.result" class="mono" style="font-size:12px">{{ form.result }}</div>
  </div>
  <div class="section-title">{{ tr('收到的 cEMI 报文', 'Received cEMI Telegrams') }} ({{ telegrams.length }})</div>
  <el-table :data="telegrams" border stripe size="small" max-height="240" :empty-text="tr('暂无报文', 'No telegrams')">
    <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
    <el-table-column prop="code" label="MsgCode" width="80" class-name="mono" />
    <el-table-column :label="tr('动作', 'Action')" width="92"><template #default="{ row }">{{ mapStatus(row.action) }}</template></el-table-column>
    <el-table-column prop="src" :label="tr('源地址', 'Source')" width="88" class-name="mono" />
    <el-table-column prop="dst" :label="tr('组地址', 'Group Addr')" width="100" class-name="mono" />
    <el-table-column prop="hex" :label="tr('载荷 Hex', 'Payload Hex')" min-width="140" class-name="mono" />
  </el-table>
</template>
