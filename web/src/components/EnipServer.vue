<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const listenAddr = ref('')
const discAddr = ref('')
const ioAddr = ref('')
const assemblyInHex = ref('')
const assemblyOutHex = ref('')
const editInHex = ref('01 02 03 04')
const sessions = ref([])
const tags = ref([])
const stats = reactive({ activeSessions: 0, activeCipConns: 0, requests: 0, readCount: 0, writeCount: 0, udpDiscCount: 0, udpIoCount: 0, errors: 0 })
const config = reactive({
  host: '0.0.0.0', port: 44818, transport: 'both', ioPort: 2222, vendorId: 1, deviceType: 12, productCode: 100,
  majorRev: 1, minorRev: 2, serialNumber: 539365920, productName: 'ProtoSim-ENIP-Adapter',
  maxSessions: 32, assemblyInSize: 32, assemblyOutSize: 32, tags: [],
})
const editName = ref('Temperature')
const editType = ref('REAL')
const editVal = ref('28.0')

function buildConfigPayload() { return { ...config, tags: config.tags.map((t) => ({ ...t })) } }
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.tags = Array.isArray(c.tags) ? c.tags.map((t) => ({ ...t })) : [] }

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) applyCfg(snap.config)
    configPath.value = snap.configPath || snap.defaultConfigPath || ''
    listenAddr.value = snap.listenAddr || ''
    discAddr.value = snap.discAddr || ''
    ioAddr.value = snap.ioAddr || ''
    if (snap.assemblyInHex !== undefined) assemblyInHex.value = snap.assemblyInHex || ''
    if (snap.assemblyOutHex !== undefined) assemblyOutHex.value = snap.assemblyOutHex || ''
    sessions.value = Array.isArray(snap.sessions) ? snap.sessions : []
    tags.value = Array.isArray(snap.tags) ? snap.tags : []
    if (snap.stats) Object.assign(stats, snap.stats)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSetTag() {
  try { await invoke('set_tag', { name: editName.value, dataType: editType.value, value: editVal.value }); await loadSnapshot(false); ElMessage.success('Tag 已更新') } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSetAssemblyIn() {
  try {
    const r = await invoke('set_assembly_in', { hex: editInHex.value })
    assemblyInHex.value = r.inHex || ''
    assemblyOutHex.value = r.outHex || ''
    ElMessage.success('Assembly T->O (Input) 已更新')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSaveConfig() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 enip-server.json') } catch (e) { ElMessage.error(formatError(e)) }
}
async function onImport() {
  const p = await pickOpenFile('导入 ENIP 配置', '*.json'); if (!p) return
  const r = await invoke('load_config_file', { path: p }); configPath.value = r.configPath; applyCfg(r.config)
}
async function onExport() {
  const p = await pickSaveFile('enip-server.json', '*.json'); if (!p) return
  const r = await invoke('save_config_file', { path: p, config: buildConfigPayload() }); configPath.value = r.configPath
}
async function onReset() { applyCfg(await invoke('reset_config')); ElMessage.success('已恢复默认') }
function addTag() { config.tags.push({ name: `Tag${config.tags.length + 1}`, dataType: 'DINT', value: '0', writable: true }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('enip:sessions', (l) => { if (Array.isArray(l)) sessions.value = l }))
  unsubs.push(onEvent('enip:tags', (l) => { if (Array.isArray(l)) tags.value = l }))
  unsubs.push(onEvent('enip:assembly', (a) => { if (a) { assemblyInHex.value = a.inHex || ''; assemblyOutHex.value = a.outHex || '' } }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="会话与统计" name="overview">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">ENIP 会话 / CIP 连接</div><div class="stat-val">{{ sessions.length }} / {{ stats.activeCipConns }}</div></div>
        <div class="stat-card"><div class="stat-label">总请求</div><div class="stat-val">{{ stats.requests }}</div></div>
        <div class="stat-card"><div class="stat-label">读 / 写 Tag</div><div class="stat-val ok">{{ stats.readCount }} / {{ stats.writeCount }}</div></div>
        <div class="stat-card"><div class="stat-label">UDP发现 / 隐式I/O</div><div class="stat-val">{{ stats.udpDiscCount }} / {{ stats.udpIoCount }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted">TCP: <span class="mono">{{ listenAddr || `${config.host}:${config.port}` }}</span> | UDP发现: <span class="mono">{{ discAddr || `${config.host}:${config.port}` }}</span> | UDP I/O: <span class="mono">{{ ioAddr || `${config.host}:${config.ioPort}` }}</span></span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <div class="section-card" style="margin-bottom: 8px">
        <div class="toolbar-group" style="margin-bottom: 6px">
          <span class="muted">Class 1 隐式 I/O (T->O Input Hex):</span>
          <el-input v-model="editInHex" size="small" style="width: 240px" class="mono" placeholder="如 01 02 03 04" />
          <el-button size="small" type="primary" @click="onSetAssemblyIn">更新 T->O</el-button>
        </div>
        <div class="mono muted" style="white-space: normal; word-break: break-all">当前 T->O: {{ assemblyInHex || '-' }} | 收到 O->T: {{ assemblyOutHex || '-' }}</div>
      </div>
      <el-table :data="sessions" border stripe size="small" height="100%" empty-text="暂无 ENIP 会话">
        <el-table-column prop="handle" label="SessionHandle" width="130" class-name="mono" />
        <el-table-column prop="remoteAddr" label="客户端地址" min-width="160" class-name="mono" />
        <el-table-column prop="requests" label="请求数" width="90" />
        <el-table-column prop="createdAt" label="建立时间" width="100" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="CIP Tag 实时值" name="tags">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-input v-model="editName" size="small" style="width: 140px" />
          <el-select v-model="editType" size="small" style="width: 95px"><el-option v-for="t in ['BOOL','SINT','INT','DINT','REAL','STRING']" :key="t" :value="t" :label="t" /></el-select>
          <el-input v-model="editVal" size="small" style="width: 110px" />
          <el-button size="small" type="primary" @click="onSetTag">写入</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <el-table :data="tags" border stripe size="small" height="100%">
        <el-table-column prop="name" label="Tag 名称" min-width="160" class-name="mono" />
        <el-table-column prop="dataType" label="类型" width="95" class-name="mono" />
        <el-table-column prop="value" label="当前值" min-width="160" class-name="mono" />
        <el-table-column label="权限" width="80"><template #default="{ row }">{{ row.writable ? 'RW' : 'RO' }}</template></el-table-column>
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="Tag 配置与参数" name="config">
      <div class="toolbar">
        <span class="muted">配置：<span class="mono">{{ configPath || 'enip-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addTag">加 Tag</el-button>
          <el-button size="small" :icon="Upload" @click="onImport">导入</el-button>
          <el-button size="small" :icon="Download" @click="onExport">导出</el-button>
          <el-button size="small" @click="onReset">默认</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="100px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 130px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" style="width: 118px"><el-option value="both" label="TCP + UDP" /><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
          <el-form-item label="TCP 端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="UDP I/O 端口"><el-input-number v-model="config.ioPort" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="产品名"><el-input v-model="config.productName" style="width: 180px" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.tags" border stripe size="small" max-height="260">
        <el-table-column label="名称" min-width="140"><template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="类型" width="100"><template #default="{ row }"><el-select v-model="row.dataType" size="small"><el-option v-for="t in ['BOOL','SINT','INT','DINT','REAL','STRING']" :key="t" :value="t" :label="t" /></el-select></template></el-table-column>
        <el-table-column label="初始值" width="120"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="可写" width="60" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column label="操作" width="60"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.tags.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
