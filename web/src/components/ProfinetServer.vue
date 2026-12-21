<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const listenAddr = ref('')
const rtAddr = ref('')
const ars = ref([])
const slots = ref([])
const records = ref([])
const stats = reactive({ activeARs: 0, requests: 0, reads: 0, writes: 0, rtFrames: 0, errors: 0 })
const config = reactive({
  host: '0.0.0.0', port: 34964, rtPort: 34965, stationName: 'protosim-pnio-dev1',
  vendorId: 42, deviceId: 769, orderId: '6ES7-155-6AU01-0BN0', serialNumber: 'PS-PNIO-20260001',
  hwRevision: 2, swRevisionPrefix: 'V', swRevision: '4.2.1',
  tagFunction: 'LINE1-IO-STATION', tagLocation: '+CAB01-A01', imDate: '2026-12-20 12:00',
  imDescriptor: '', imSignature: '', slots: [], records: [],
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port), rtPort: Number(config.rtPort),
    vendorId: Number(config.vendorId), deviceId: Number(config.deviceId), hwRevision: Number(config.hwRevision),
    slots: config.slots.map((s) => ({ ...s, api: Number(s.api || 0), slot: Number(s.slot), subslot: Number(s.subslot), iops: Number(s.iops || 0x80), iocs: Number(s.iocs || 0x80) })),
    records: config.records.map((r) => ({ ...r, api: Number(r.api || 0), slot: Number(r.slot), subslot: Number(r.subslot), index: Number(r.index) })),
  }
}
defineExpose({ buildConfigPayload })

function applyCfg(c) {
  if (!c) return
  Object.assign(config, c)
  config.slots = Array.isArray(c.slots) ? c.slots.map((s) => ({ ...s })) : []
  config.records = Array.isArray(c.records) ? c.records.map((r) => ({ ...r })) : []
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  rtAddr.value = s.rtAddr || ''
  ars.value = Array.isArray(s.ars) ? s.ars : []
  slots.value = Array.isArray(s.slots) ? s.slots : []
  records.value = Array.isArray(s.records) ? s.records : []
  if (s.stats) Object.assign(stats, s.stats)
}

async function onUpdateSlot(row) {
  try {
    slots.value = await invoke('update_slot', { api: row.api || 0, slot: row.slot, subslot: row.subslot, inputHex: row.inputHex, iops: row.iops || 0x80 })
    ElMessage.success(`Slot ${row.slot}/${row.subslot} 输入映像已更新`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSave() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success('已保存 profinet-io-server.json')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReset() {
  try {
    applyCfg(await invoke('reset_config'))
    ElMessage.success('已恢复默认配置')
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addSlot() { config.slots.push({ api: 0, slot: config.slots.length, subslot: 1, name: 'IO Module', inputHex: '00', outputHex: '', iops: 0x80, iocs: 0x80 }) }
function addRecord() { config.records.push({ api: 0, slot: 0, subslot: 1, index: 0x0002, name: 'Custom Record', dataHex: '01 02 03 04', writable: true }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('pnio:ars', (l) => { if (Array.isArray(l)) ars.value = l }))
  unsubs.push(onEvent('pnio:slots', (l) => { if (Array.isArray(l)) slots.value = l }))
  unsubs.push(onEvent('pnio:records', (l) => { if (Array.isArray(l)) records.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="IO Device 监控与槽位" name="overview">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">活动 AR</div><div class="stat-val ok">{{ stats.activeARs }}</div></div>
        <div class="stat-card"><div class="stat-label">RPC 请求 / 读 / 写</div><div class="stat-val">{{ stats.requests }} / {{ stats.reads }} / {{ stats.writes }}</div></div>
        <div class="stat-card"><div class="stat-label">RT 仿真帧</div><div class="stat-val">{{ stats.rtFrames }}</div></div>
        <div class="stat-card"><div class="stat-label">错误</div><div class="stat-val" :class="stats.errors ? 'err' : ''">{{ stats.errors }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">DCE/RPC: {{ listenAddr || `${config.host}:${config.port}` }} | RT仿真(UDP): {{ rtAddr || `${config.host}:${config.rtPort}` }}</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <div class="section-title">槽位 / 子槽位映像（二层 EtherType 0x8892 需 Npcap，本工具提供 UDP RT 仿真与完整 IOxS 帧）</div>
      <el-table :data="slots" border stripe size="small" max-height="220">
        <el-table-column prop="slot" label="Slot" width="55" align="center" />
        <el-table-column prop="subslot" label="Sub" width="55" align="center" />
        <el-table-column prop="name" label="模块名称" width="150" />
        <el-table-column label="Input (Hex)" min-width="150"><template #default="{ row }"><el-input v-model="row.inputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column prop="outputHex" label="Output (Hex)" min-width="120" class-name="mono" />
        <el-table-column label="IOPS/IOCS" width="95" align="center" class-name="mono"><template #default="{ row }">0x{{ (row.iops || 0).toString(16).toUpperCase().padStart(2,'0') }} / 0x{{ (row.iocs || 0).toString(16).toUpperCase().padStart(2,'0') }}</template></el-table-column>
        <el-table-column label="操作" width="70"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdateSlot(row)">写入</el-button></template></el-table-column>
      </el-table>
      <div class="section-title" style="margin-top: 8px">活动 AR 会话 ({{ ars.length }})</div>
      <el-table :data="ars" border stripe size="small" max-height="160" empty-text="暂无 IO Controller 建立 AR">
        <el-table-column prop="arUuid" label="ARUUID" min-width="260" class-name="mono" />
        <el-table-column prop="stationName" label="Controller 站名" width="150" />
        <el-table-column prop="state" label="状态" width="100" />
        <el-table-column prop="remoteAddr" label="来源地址" width="140" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置与 I&M" name="config">
      <div class="toolbar">
        <span class="muted">配置：<span class="mono">{{ configPath || 'profinet-io-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" @click="onReset">恢复默认</el-button>
          <el-button size="small" type="primary" @click="onSave">保存配置</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="105px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select model-value="UDP" style="width: 85px"><el-option value="UDP" label="UDP" /></el-select></el-form-item>
          <el-form-item label="DCE/RPC 端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="RT仿真 UDP"><el-input-number v-model="config.rtPort" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="站名"><el-input v-model="config.stationName" style="width: 165px" class="mono" /></el-form-item>
          <el-form-item label="OrderID"><el-input v-model="config.orderId" style="width: 170px" class="mono" /></el-form-item>
          <el-form-item label="SerialNo"><el-input v-model="config.serialNumber" style="width: 155px" class="mono" /></el-form-item>
          <el-form-item label="TagFunction"><el-input v-model="config.tagFunction" style="width: 165px" class="mono" /></el-form-item>
          <el-form-item label="TagLocation"><el-input v-model="config.tagLocation" style="width: 155px" class="mono" /></el-form-item>
        </el-form>
      </div>
      <div class="toolbar"><span class="section-title">槽位定义</span><el-button size="small" :icon="Plus" @click="addSlot">新增槽位</el-button></div>
      <el-table :data="config.slots" border stripe size="small" max-height="170">
        <el-table-column label="Slot" width="75"><template #default="{ row }"><el-input-number v-model="row.slot" :min="0" :max="65535" size="small" controls-position="right" style="width: 55px" /></template></el-table-column>
        <el-table-column label="Sub" width="75"><template #default="{ row }"><el-input-number v-model="row.subslot" :min="1" :max="65535" size="small" controls-position="right" style="width: 55px" /></template></el-table-column>
        <el-table-column label="名称" width="150"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="Input Hex" min-width="140"><template #default="{ row }"><el-input v-model="row.inputHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.slots.splice($index, 1)" /></template></el-table-column>
      </el-table>
      <div class="toolbar" style="margin-top: 8px"><span class="section-title">自定义 Record 索引</span><el-button size="small" :icon="Plus" @click="addRecord">新增 Record</el-button></div>
      <el-table :data="config.records" border stripe size="small" max-height="150">
        <el-table-column label="Slot" width="70"><template #default="{ row }"><el-input-number v-model="row.slot" :min="0" size="small" controls-position="right" style="width: 52px" /></template></el-table-column>
        <el-table-column label="Index" width="85"><template #default="{ row }"><el-input-number v-model="row.index" :min="0" :max="65535" size="small" controls-position="right" style="width: 68px" /></template></el-table-column>
        <el-table-column label="名称" width="135"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="Data Hex" min-width="140"><template #default="{ row }"><el-input v-model="row.dataHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="可写" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.records.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
