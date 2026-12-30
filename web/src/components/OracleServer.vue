<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const listenAddr = ref('')
const sessions = ref([])
const rows = ref([])
const stats = reactive({ activeSessions: 0, connections: 0, queries: 0, refused: 0, errors: 0 })
const servicesText = ref('ORCL, XEPDB1, SIMDB')
const config = reactive({ host: '0.0.0.0', port: 1521, enableTls: false, tlsPort: 2484, serviceNames: [], banner: '', sduSize: 8192, users: [], rows: [] })

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port),
    sduSize: Number(config.sduSize || 8192),
    serviceNames: servicesText.value.split(',').map((s) => s.trim()).filter(Boolean),
    users: config.users.map((u) => ({ ...u })),
    rows: config.rows.map((r) => ({ ...r, id: Number(r.id) })),
  }
}
defineExpose({ buildConfigPayload })
function applyCfg(c) {
  if (!c) return
  Object.assign(config, c)
  servicesText.value = Array.isArray(c.serviceNames) ? c.serviceNames.join(', ') : ''
  config.users = Array.isArray(c.users) ? c.users.map((u) => ({ ...u })) : []
  config.rows = Array.isArray(c.rows) ? c.rows.map((r) => ({ ...r })) : []
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  sessions.value = Array.isArray(s.sessions) ? s.sessions : []
  rows.value = Array.isArray(s.rows) ? s.rows : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 oracle-server.json', 'Saved oracle-server.json')) } catch (e) { ElMessage.error(formatError(e)) }
}
function addUser() { config.users.push({ userName: 'APPUSER', password: 'secret', role: 'CONNECT' }) }
function addRow() { config.rows.push({ id: config.rows.length + 1, name: 'Item', val: 'OK' }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('oracle:sessions', (l) => { if (Array.isArray(l)) sessions.value = l }))
  unsubs.push(onEvent('oracle:rows', (l) => { if (Array.isArray(l)) rows.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('TNS 会话与内存 SIM_TABLE', 'TNS Sessions & SIM_TABLE')" name="overview">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('活动会话', 'Active Sessions') }}</div><div class="stat-val ok">{{ sessions.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('累计连接 / 拒绝', 'Connections / Refused') }}</div><div class="stat-val">{{ stats.connections }} / {{ stats.refused }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('SQL 执行数', 'SQL Queries') }}</div><div class="stat-val">{{ stats.queries }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('ORA 错误数', 'ORA Errors') }}</div><div class="stat-val" :class="stats.errors ? 'err' : ''">{{ stats.errors }}</div></div>
      </div>
      <div class="toolbar"><span class="muted mono">TCP: {{ listenAddr || `${config.host}:${config.port}` }} | {{ tr(`服务: ${servicesText}（模拟内存 SQL 引擎）`, `Services: ${servicesText} (in-memory SQL engine)`) }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button></div>
      <div class="section-title">{{ tr(`活动会话 (${sessions.length})`, `Active Sessions (${sessions.length})`) }}</div>
      <el-table :data="sessions" border stripe size="small" max-height="150" :empty-text="tr('暂无客户端连接', 'No connected clients')">
        <el-table-column prop="id" label="SID" width="60" align="center" />
        <el-table-column prop="serviceName" label="ServiceName" width="115" class-name="mono" />
        <el-table-column prop="userName" :label="tr('用户', 'User')" width="100" class-name="mono" />
        <el-table-column prop="state" :label="tr('状态', 'State')" width="115" />
        <el-table-column prop="remote" :label="tr('来源地址', 'Remote Address')" min-width="150" class-name="mono" />
      </el-table>
      <div class="section-title" style="margin-top: 8px">{{ tr(`模拟表 SIM_TABLE (${rows.length} 行)`, `Simulated Table SIM_TABLE (${rows.length} rows)`) }}</div>
      <el-table :data="rows" border stripe size="small" max-height="200">
        <el-table-column prop="id" label="ID" width="75" class-name="mono" />
        <el-table-column prop="name" label="NAME" width="180" class-name="mono" />
        <el-table-column prop="val" label="VAL" min-width="180" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置与账号', 'Server Config & Accounts')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'oracle-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="142px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width: 120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width: 85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('TCP 端口', 'TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('SDU 大小', 'SDU Size')"><el-input-number v-model="config.sduSize" :min="512" :max="65535" /></el-form-item>
          <el-form-item label="TCPS/TLS(2484)"><el-switch v-model="config.enableTls" /></el-form-item>
          <el-form-item :label="tr('服务名(逗号分隔)', 'Services (comma-sep)')"><el-input v-model="servicesText" style="width: 210px" class="mono" /></el-form-item>
        </el-form>
      </div>
      <div class="toolbar"><span class="section-title">{{ tr('数据库账号', 'Database Accounts') }}</span><el-button size="small" :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button></div>
      <el-table :data="config.users" border stripe size="small" max-height="140">
        <el-table-column :label="tr('用户名', 'Username')" width="140"><template #default="{ row }"><el-input v-model="row.userName" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('密码', 'Password')" width="140"><template #default="{ row }"><el-input v-model="row.password" size="small" /></template></el-table-column>
        <el-table-column :label="tr('角色', 'Role')" min-width="120"><template #default="{ row }"><el-input v-model="row.role" size="small" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Act')" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.users.splice($index, 1)" /></template></el-table-column>
      </el-table>
      <div class="toolbar" style="margin-top: 8px"><span class="section-title">{{ tr('初始 SIM_TABLE 数据', 'Initial SIM_TABLE Rows') }}</span><el-button size="small" :icon="Plus" @click="addRow">{{ tr('新增行', 'Add Row') }}</el-button></div>
      <el-table :data="config.rows" border stripe size="small" max-height="160">
        <el-table-column label="ID" width="80"><template #default="{ row }"><el-input-number v-model="row.id" size="small" controls-position="right" style="width: 62px" /></template></el-table-column>
        <el-table-column label="NAME" width="160"><template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="VAL" min-width="160"><template #default="{ row }"><el-input v-model="row.val" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Act')" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.rows.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
